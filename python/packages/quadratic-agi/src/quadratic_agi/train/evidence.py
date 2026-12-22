"""Construtor canônico de evidências RSI v2 compatível com `arkhe-ann-spec` e `arkhe_ann_py`."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import tarfile
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

import blake3

from .._bip340 import (
    _SECP256K1_G,
    _bip340_sign,
    _point_mul,
)
from .._bip340 import (
    _SECP256K1_N as _SECP256K1_N,
)
from .._bip340 import (
    _SECP256K1_P as _SECP256K1_P,
)
from .._bip340 import (
    _tagged_hash as _tagged_hash,
)
from ..policy import (
    NON_PRODUCTION_TAG,
    EnvKeyProvider,
    KeyProvider,
    KeyProviderError,
    VerificationPolicy,
    generate_ephemeral_bip340_secret_key,
    parse_bip340_secret_key_hex,
    validate_bip340_secret_key_bytes,
)

RSI_STEP_DELTA_SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
METRIC_SCALE = 1_000_000.0
FIXED_POINT_SCALE = 1_000_000
FORMAL_BUNDLE_LOCK_SCHEMA_VERSION = "arkhe-formal-bundle-lock-v2"
TRUSTED_BASE_MANIFEST_SCHEMA_VERSION = "arkhe-trusted-base-manifest-v1"
_REQUIRED_TRUSTED_BASE_FIELDS: tuple[str, ...] = (
    "schema_version",
    "source_hash",
    "binary_hash",
    "proof_hash",
    "compiler_version",
    "axioms_manifest_hash",
    "declared_scope",
    "residual_risks",
)
_DISALLOWED_COMPILER_PLACEHOLDERS: frozenset[str] = frozenset(
    {"unknown", "unpinned", "latest", "dev", "tbd", "none", "n/a"}
)
_FORBIDDEN_LEAN_KEYWORDS: tuple[str, ...] = ("admit", "axiom", "sorry")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _sha256_canonical_json(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_trusted_base_manifest(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(
            "FAIL_CLOSED: bloco obrigatório 'trusted_base_manifest' ausente ou inválido no lockfile"
        )
    missing = [f for f in _REQUIRED_TRUSTED_BASE_FIELDS if f not in raw]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: campos obrigatórios ausentes em trusted_base_manifest: {missing}"
        )
    unknown = sorted(set(raw.keys()) - set(_REQUIRED_TRUSTED_BASE_FIELDS))
    if unknown:
        raise ValueError(f"FAIL_CLOSED: campos não declarados em trusted_base_manifest: {unknown}")
    if raw["schema_version"] != TRUSTED_BASE_MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em trusted_base_manifest: "
            f"{raw['schema_version']!r}"
        )
    compiler_version = raw["compiler_version"]
    if (
        not isinstance(compiler_version, str)
        or not compiler_version.strip()
        or compiler_version.strip().lower() in _DISALLOWED_COMPILER_PLACEHOLDERS
    ):
        raise ValueError(
            f"FAIL_CLOSED: compiler_version inválido em trusted_base_manifest: {compiler_version!r}"
        )
    declared_scope = raw["declared_scope"]
    if not isinstance(declared_scope, str) or not declared_scope.strip():
        raise ValueError("FAIL_CLOSED: declared_scope inválido em trusted_base_manifest")
    residual_risks = raw["residual_risks"]
    if (
        not isinstance(residual_risks, list)
        or not residual_risks
        or any(not isinstance(item, str) or not item.strip() for item in residual_risks)
    ):
        raise ValueError("FAIL_CLOSED: residual_risks inválido em trusted_base_manifest")
    normalized: dict[str, Any] = {
        "compiler_version": compiler_version.strip(),
        "declared_scope": declared_scope.strip(),
        "residual_risks": [item.strip() for item in residual_risks],
        "schema_version": TRUSTED_BASE_MANIFEST_SCHEMA_VERSION,
    }
    for field in ("source_hash", "binary_hash", "proof_hash", "axioms_manifest_hash"):
        val = raw[field]
        if (
            not isinstance(val, str)
            or not _SHA256_HEX_RE.fullmatch(val.strip().lower())
            or all(ch == "0" for ch in val.strip())
        ):
            raise ValueError(f"FAIL_CLOSED: trusted_base_manifest.{field} inválido: {val!r}")
        normalized[field] = val.strip().lower()
    return normalized


def _discover_formal_bundle_lock() -> Path:
    env_override = os.environ.get("ARKHE_FORMAL_BUNDLE_LOCK")
    if env_override:
        return Path(env_override)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "formal" / "bundle.lock.json"
        if candidate.is_file():
            return candidate
    raise ValueError(
        "FAIL_CLOSED: formal/bundle.lock.json não encontrado nos diretórios ancestrais "
        "e ARKHE_FORMAL_BUNDLE_LOCK não foi definido."
    )


def load_locked_agi_params(lock_path: Path | None = None) -> dict[str, Decimal]:
    """Carrega `agi_params.json` do bundle formal offline validando SHA-256 (fail-closed)."""
    resolved_lock = (
        lock_path if lock_path is not None else _discover_formal_bundle_lock()
    ).resolve()
    if not resolved_lock.is_file():
        raise ValueError(f"FAIL_CLOSED: lockfile formal ausente: {resolved_lock}")

    lock = json.loads(resolved_lock.read_text(encoding="utf-8"))
    if (
        not isinstance(lock, dict)
        or lock.get("schema_version") != FORMAL_BUNDLE_LOCK_SCHEMA_VERSION
    ):
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em {resolved_lock}: {lock.get('schema_version')!r}"
        )

    trusted_base = _validate_trusted_base_manifest(lock.get("trusted_base_manifest"))

    expected_bundle_sha = lock.get("bundle_sha256")
    if not isinstance(expected_bundle_sha, str) or len(expected_bundle_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: bundle_sha256 inválido em {resolved_lock}")

    cache_rel = lock.get("cache_path")
    if not isinstance(cache_rel, str) or not cache_rel:
        raise ValueError(f"FAIL_CLOSED: cache_path ausente em {resolved_lock}")

    repo_root = resolved_lock.parent.parent.resolve()
    bundle_path = (repo_root / cache_rel).resolve()
    if repo_root not in bundle_path.parents:
        raise ValueError(f"FAIL_CLOSED: cache_path fora da raiz esperada: {cache_rel!r}")
    if not bundle_path.is_file():
        raise ValueError(f"FAIL_CLOSED: bundle formal offline ausente em {bundle_path}")

    tarball_bytes = bundle_path.read_bytes()
    actual_bundle_sha = hashlib.sha256(tarball_bytes).hexdigest()
    if actual_bundle_sha != expected_bundle_sha.lower():
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 do bundle formal diverge de {resolved_lock}: "
            f"esperado {expected_bundle_sha}, obtido {actual_bundle_sha}"
        )

    files_meta = lock.get("files")
    if not isinstance(files_meta, dict) or "agi_params.json" not in files_meta:
        raise ValueError(f"FAIL_CLOSED: agi_params.json ausente no mapa files de {resolved_lock}")
    expected_params_sha = files_meta["agi_params.json"].get("sha256")
    if not isinstance(expected_params_sha, str) or len(expected_params_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: sha256 de agi_params.json inválido em {resolved_lock}")

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(
                    f"FAIL_CLOSED: membro não-arquivo no bundle formal: {member.name!r}"
                )
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"FAIL_CLOSED: falha ao extrair {member.name!r} do bundle.")
            extracted[member.name] = fobj.read()

    if "agi_params.json" not in extracted:
        raise ValueError("FAIL_CLOSED: agi_params.json não encontrado no bundle formal.")
    params_bytes = extracted["agi_params.json"]

    actual_params_sha = hashlib.sha256(params_bytes).hexdigest()
    if actual_params_sha != expected_params_sha.lower():
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de agi_params.json diverge do lockfile: "
            f"esperado {expected_params_sha}, obtido {actual_params_sha}"
        )

    for required_member in ("manifest.json", "agi_kernel_abi.json", "agi_kernel_vectors.json"):
        if required_member not in extracted:
            raise ValueError(
                f"FAIL_CLOSED: artefato obrigatório {required_member!r} ausente no bundle formal."
            )
    bundle_manifest = json.loads(extracted["manifest.json"].decode("utf-8"))
    source_files = {
        name: hashlib.sha256(extracted[name]).hexdigest()
        for name in sorted(extracted)
        if name != "manifest.json"
    }
    derived_digests = {
        "source_hash": _sha256_canonical_json(
            {
                "files": source_files,
                "source_repo": str(
                    bundle_manifest.get("source_repo") or lock.get("source_repo") or ""
                ),
                "source_rev": str(
                    bundle_manifest.get("source_rev") or lock.get("source_rev") or ""
                ),
            }
        ),
        "binary_hash": actual_bundle_sha,
        "proof_hash": _sha256_canonical_json(
            {
                "agi_kernel_vectors_sha256": hashlib.sha256(
                    extracted["agi_kernel_vectors.json"]
                ).hexdigest(),
                "agi_params_sha256": actual_params_sha,
                **(
                    {"acal_tau_sha256": hashlib.sha256(extracted["AcalTau.lean"]).hexdigest()}
                    if "AcalTau.lean" in extracted
                    else {}
                ),
            }
        ),
        "axioms_manifest_hash": _sha256_canonical_json(
            {
                "agi_kernel_abi_sha256": hashlib.sha256(
                    extracted["agi_kernel_abi.json"]
                ).hexdigest(),
                "forbidden_lean_keywords": list(_FORBIDDEN_LEAN_KEYWORDS),
                "manifest_sha256": hashlib.sha256(extracted["manifest.json"]).hexdigest(),
            }
        ),
    }
    for field, expected_digest in derived_digests.items():
        if trusted_base[field] != expected_digest:
            raise ValueError(
                f"FAIL_CLOSED: divergência em trusted_base_manifest.{field}: "
                f"declarado {trusted_base[field]}, calculado {expected_digest}"
            )

    raw = json.loads(params_bytes.decode("utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("FAIL_CLOSED: agi_params.json deve ser um objeto JSON.")
    return {
        k: Decimal(v)
        for k, v in raw.items()
        if not isinstance(v, bool) and isinstance(v, (Decimal, int))
    }


def load_locked_max_weight_norm_fp(lock_path: Path | None = None) -> int:
    """Retorna `max_weight_norm` em ponto fixo (escala 1e6) a partir do bundle formal travado."""
    params = load_locked_agi_params(lock_path)
    if "max_weight_norm" not in params:
        raise ValueError("FAIL_CLOSED: chave 'max_weight_norm' ausente em agi_params.json.")
    val = params["max_weight_norm"]
    if not val.is_finite() or val <= Decimal("0"):
        raise ValueError(f"FAIL_CLOSED: max_weight_norm inválido em agi_params.json: {val}")
    scaled = val * Decimal(FIXED_POINT_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"FAIL_CLOSED: max_weight_norm excede precisão de {FIXED_POINT_SCALE}: {val}"
        )
    return int(scaled)


CANONICAL_MAX_WEIGHT_NORM_FP: int = load_locked_max_weight_norm_fp()

DEFAULT_CONVERGENCE_BOUNDS: dict[str, int] = {
    "max_entropy_fp": 100 * FIXED_POINT_SCALE,
    "max_loss_delta_fp": 100_000,
    "max_weight_norm_fp": CANONICAL_MAX_WEIGHT_NORM_FP,
    "min_entropy_fp": 0,
}


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _scale_metric(value: float, name: str) -> int:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"Métrica '{name}' deve ser um número finito, obtido {value!r}.")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"Métrica '{name}' não é finita: {value!r}.")
    # Arredondamento half-to-even compatível com Rust `scale_metric`
    return int(round(fval * METRIC_SCALE))


def _blake3_hex(data: bytes) -> str:
    return blake3.blake3(data).hexdigest()


def _blake3_bytes(data: bytes) -> bytes:
    return blake3.blake3(data).digest()


def _compute_transition_hash(
    previous_hash: bytes, winding_index: int, canonical_delta: bytes
) -> bytes:
    data = previous_hash + int(winding_index).to_bytes(8, "big", signed=False) + canonical_delta
    return _blake3_bytes(data)


def _resolve_bip340_signing_key(
    *,
    signing_key_hex: str | None,
    key_provider: KeyProvider | None,
    policy: VerificationPolicy,
) -> bytes:
    """Resolve e valida a chave secreta BIP-340 segundo `VerificationPolicy` e `KeyProvider`.

    Nunca deriva chaves secretas de `seed`, `mode` ou qualquer dado público.
    """
    if signing_key_hex is not None:
        return parse_bip340_secret_key_hex(signing_key_hex)

    effective_provider = key_provider if key_provider is not None else EnvKeyProvider()
    if policy.is_production and getattr(effective_provider, "is_ephemeral", False):
        raise KeyProviderError(
            "Provedor de chaves efêmero não é permitido sob política de produção."
        )
    candidate = effective_provider.get_bip340_signing_key()
    if candidate is not None:
        return validate_bip340_secret_key_bytes(candidate)
    if policy.allow_ephemeral_signing_key and not policy.is_production:
        return generate_ephemeral_bip340_secret_key()
    raise KeyProviderError(
        "Chave de assinatura BIP-340 ausente no KeyProvider sob política estrita."
    )


def build_rsi_evidence_bundle(
    trajectories: Sequence[dict[str, Any]],
    *,
    mode: str = "rlvr",
    optimizer: str = "quadratic_rlvr",
    dim: int = 4,
    seed: int = 0,
    quasi_periodic_modulus: int = 1024,
    script_version: str = "0.7.3",
    timestamp: str = "2026-01-01T00:00:00Z",
    created_at: int = 1_767_225_600,
    convergence_bounds: dict[str, int] | None = None,
    signing_key_hex: str | None = None,
    key_provider: KeyProvider | None = None,
    policy: VerificationPolicy | None = None,
) -> dict[str, Any]:
    """Converte trajetórias de treino em um `RsiEvidenceBundle` v2 verificável por `arkhe_ann_py`."""
    active_policy = policy if policy is not None else VerificationPolicy.strict()
    if not trajectories:
        raise ValueError(
            "Não é possível construir pacote de evidências RSI a partir de trajetórias vazias."
        )
    if quasi_periodic_modulus <= 0:
        raise ValueError("quasi_periodic_modulus deve ser > 0.")

    sk_bytes = _resolve_bip340_signing_key(
        signing_key_hex=signing_key_hex,
        key_provider=key_provider,
        policy=active_policy,
    )

    bounds = dict(DEFAULT_CONVERGENCE_BOUNDS)
    if convergence_bounds is not None:
        bounds.update({k: int(v) for k, v in convergence_bounds.items()})
    if bounds["max_weight_norm_fp"] <= 0:
        raise ValueError("FAIL_CLOSED: max_weight_norm_fp deve ser estritamente positivo.")
    if active_policy.is_production and bounds["max_weight_norm_fp"] > CANONICAL_MAX_WEIGHT_NORM_FP:
        raise ValueError(
            "FAIL_CLOSED: max_weight_norm_fp "
            f"({bounds['max_weight_norm_fp']}) excede o teto canônico de produção "
            f"({CANONICAL_MAX_WEIGHT_NORM_FP})."
        )

    acc_hash = b"\x00" * 32
    winding_index = 0
    steps: list[dict[str, Any]] = []
    concatenated_delta_digests = bytearray()

    last_purity = 1.0
    last_visibility = 1.0
    last_effective_rank = float(dim)
    prev_loss_e6: int | None = None
    ema_loss: float | None = None

    for idx, item in enumerate(trajectories, start=1):
        if "loss" in item:
            raw_loss = item["loss"]
            if (
                not isinstance(raw_loss, (int, float))
                or isinstance(raw_loss, bool)
                or not math.isfinite(float(raw_loss))
            ):
                raise ValueError(f"Perda não finita no passo {idx}: {raw_loss!r}")
            loss = max(0.0, float(raw_loss))
            reward = float(item.get("reward", max(0.0, 1.0 - loss)))
            ema_loss = loss
        else:
            raw_reward = item.get("reward", 0.0)
            if (
                not isinstance(raw_reward, (int, float))
                or isinstance(raw_reward, bool)
                or not math.isfinite(float(raw_reward))
            ):
                raise ValueError(f"Recompensa não finita no passo {idx}: {raw_reward!r}")
            reward = float(raw_reward)
            inst_loss = max(0.0, 1.0 - reward)
            if ema_loss is None:
                ema_loss = inst_loss
            else:
                ema_loss = 0.92 * ema_loss + 0.08 * inst_loss
            loss = ema_loss

        grad_norm = float(item.get("grad_norm", loss))
        entropy = float(item.get("entropy", 0.5 if reward == 0.0 else 0.1))
        purity = float(item.get("purity", 1.0 if reward > 0.0 else 0.5))
        visibility = float(item.get("visibility", 1.0))
        effective_rank = float(item.get("effective_rank", float(dim)))
        weight_norm = float(item.get("weight_norm", 1.0))

        last_purity = purity
        last_visibility = visibility
        last_effective_rank = effective_rank

        loss_e6 = _scale_metric(loss, "loss")
        loss_delta_e6 = 0 if prev_loss_e6 is None else (loss_e6 - prev_loss_e6)
        prev_loss_e6 = loss_e6

        canonical_metrics = {
            "effective_rank_e6": _scale_metric(effective_rank, "effective_rank"),
            "entropy_e6": _scale_metric(entropy, "entropy"),
            "grad_norm_e6": _scale_metric(grad_norm, "grad_norm"),
            "loss_delta_e6": loss_delta_e6,
            "loss_e6": loss_e6,
            "purity_e6": _scale_metric(purity, "purity"),
            "visibility_e6": _scale_metric(visibility, "visibility"),
            "weight_norm_e6": _scale_metric(weight_norm, "weight_norm"),
        }
        metric_delta_hash = _blake3_hex(_canonical_json_bytes(canonical_metrics))

        if isinstance(item.get("param_delta_hash"), str) and len(item["param_delta_hash"]) == 64:
            param_delta_hash = item["param_delta_hash"]
        else:
            param_summary = {
                "episode": int(item.get("episode", idx - 1)),
                "kind": str(item.get("kind", "unknown")),
                "reward_e6": _scale_metric(reward, "reward"),
            }
            param_delta_hash = _blake3_hex(_canonical_json_bytes(param_summary))

        payload = {
            "effective_rank_e6": canonical_metrics["effective_rank_e6"],
            "entropy_e6": canonical_metrics["entropy_e6"],
            "grad_norm_e6": canonical_metrics["grad_norm_e6"],
            "loss_delta_e6": canonical_metrics["loss_delta_e6"],
            "loss_e6": canonical_metrics["loss_e6"],
            "metric_delta_hash": metric_delta_hash,
            "mode": mode,
            "optimizer": optimizer,
            "param_delta_hash": param_delta_hash,
            "purity_e6": canonical_metrics["purity_e6"],
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "script_version": script_version,
            "step_index": idx,
            "visibility_e6": canonical_metrics["visibility_e6"],
            "weight_norm_e6": canonical_metrics["weight_norm_e6"],
        }

        canonical_delta = _canonical_json_bytes(payload)
        delta_digest_bytes = _blake3_bytes(canonical_delta)
        delta_digest_hex = delta_digest_bytes.hex()
        concatenated_delta_digests.extend(delta_digest_bytes)

        previous_acc_hex = acc_hash.hex()
        next_index = (winding_index + 1) % quasi_periodic_modulus
        next_acc_hash = _compute_transition_hash(acc_hash, next_index, canonical_delta)

        steps.append(
            {
                "accumulator_hash": next_acc_hash.hex(),
                "delta_digest": delta_digest_hex,
                "payload": payload,
                "previous_accumulator_hash": previous_acc_hex,
                "winding_index": next_index,
            }
        )

        acc_hash = next_acc_hash
        winding_index = next_index

    final_accumulator_hash = acc_hash.hex()
    delta_bundle_digest = _blake3_hex(bytes(concatenated_delta_digests))
    policy_digest = _blake3_hex(
        _canonical_json_bytes(
            {
                "max_entropy_fp": bounds["max_entropy_fp"],
                "max_loss_delta_fp": bounds["max_loss_delta_fp"],
                "max_weight_norm_fp": bounds["max_weight_norm_fp"],
                "min_entropy_fp": bounds["min_entropy_fp"],
            }
        )
    )
    bundle_header_digest = _blake3_hex(
        _canonical_json_bytes(
            {
                "dim": int(dim),
                "mode": mode,
                "n_samples": len(trajectories),
                "optimizer": optimizer,
                "quasi_periodic_modulus": int(quasi_periodic_modulus),
                "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
                "script_version": script_version,
                "seed": int(seed),
                "step_count": len(steps),
            }
        )
    )

    s_measure = max(0.0, min(1.0, last_purity))
    nostr_state = {
        "bundle_header_digest": bundle_header_digest,
        "dim": int(dim),
        "effective_rank_e6": _scale_metric(last_effective_rank, "effective_rank"),
        "mode": mode,
        "purity_e6": _scale_metric(last_purity, "purity"),
        "s_measure_e6": _scale_metric(s_measure, "s_measure"),
        "timestamp": timestamp,
        "version": script_version,
        "visibility_e6": _scale_metric(last_visibility, "visibility"),
    }
    state_digest = _blake3_hex(_canonical_json_bytes(nostr_state))

    nostr_content = {
        "accumulator_hash": final_accumulator_hash,
        "bundle_header_digest": bundle_header_digest,
        "delta_bundle_digest": delta_bundle_digest,
        "dim": int(dim),
        "effective_rank": last_effective_rank,
        "mode": mode,
        "policy_digest": policy_digest,
        "purity": last_purity,
        "s_measure": s_measure,
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "state_digest": state_digest,
        "timestamp": timestamp,
        "version": script_version,
        "visibility": last_visibility,
    }
    nostr_content_str = json.dumps(nostr_content, sort_keys=True, separators=(",", ":"))
    tags = [
        ["d", f"arkhe-rsi:{script_version}:{mode}"],
        ["schema", RSI_STEP_DELTA_SCHEMA_VERSION],
    ]
    if not active_policy.is_production:
        tags.append(["policy_profile", active_policy.profile_name])
        tags.append([NON_PRODUCTION_TAG[0], NON_PRODUCTION_TAG[1]])

    # Deriva chave pública BIP-340 antes de calcular o event_id NIP-01
    d0 = int.from_bytes(sk_bytes, "big")
    P = _point_mul(d0, _SECP256K1_G)
    assert P is not None
    pubkey_hex = P[0].to_bytes(32, "big").hex()

    nip01_serialized = json.dumps(
        [0, pubkey_hex, int(created_at), 39000, tags, nostr_content_str],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    event_id_bytes = hashlib.sha256(nip01_serialized).digest()
    event_id_hex = event_id_bytes.hex()
    aux_rand = os.urandom(32)
    signed_pubkey_hex, sig_hex = _bip340_sign(event_id_bytes, sk_bytes, aux_rand)
    assert signed_pubkey_hex == pubkey_hex

    return {
        "convergence_bounds": bounds,
        "dim": int(dim),
        "final_accumulator_hash": final_accumulator_hash,
        "mode": mode,
        "n_samples": len(trajectories),
        "nostr_event": {
            "content": nostr_content_str,
            "created_at": int(created_at),
            "id": event_id_hex,
            "kind": 39000,
            "pubkey": pubkey_hex,
            "sig": sig_hex,
            "tags": tags,
        },
        "optimizer": optimizer,
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "script_version": script_version,
        "seed": int(seed),
        "steps": steps,
    }


def compute_eval_verdict_digest(bundle: dict[str, Any]) -> str:
    """Retorna o digest BLAKE3 canônico de 32 bytes (64 hex) do acumulador final."""
    final_hash = bundle.get("final_accumulator_hash")
    if not isinstance(final_hash, str) or len(final_hash) != 64:
        raise ValueError("Pacote RSI inválido: final_accumulator_hash ausente ou malformado.")
    bytes.fromhex(final_hash)
    return final_hash
