"""Exportador de handoff ``WorkerExecutionRecord`` para ``arkhe-chain``.

Produz e valida payloads JSON compatíveis com:
- ``arkhe-chain/schemas/worker-execution-record.schema.json``
- ``arkhe-chain/cognition/arkhe-learning/src/lib.rs`` (``Proposal`` e ``propose``)

Todos os digests utilizam BLAKE3 (64 caracteres hexadecimais minúsculos), e o
``output_digest`` reproduz exatamente a separação de domínio
``b"AKG:LEARNING:PROPOSAL:v0\\0"`` usada em ``arkhe-learning``.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import urllib.parse
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import blake3
import numpy as np

from arkhe_rsi_jax import rsi_evidence
from arkhe_rsi_jax._canonical_jcs import CanonicalJcsError, strict_json_loads

DEFAULT_MODULE_ID = "arkhe-learning"
DEFAULT_MODULE_VERSION = "3.3.0"
DEFAULT_UNCERTAINTY_NOTE = "proposal only; requires containment review and shadow run"

LEARNING_PROPOSAL_DOMAIN = b"AKG:LEARNING:PROPOSAL:v0\0"
CHECKPOINT_DIGEST_DOMAIN = b"AKG:LEARNING:CHECKPOINT:v0\0"
ROLLBACK_CHECKPOINT_DOMAIN = b"AKG:LEARNING:ROLLBACK:v0\0"
EWC_METADATA_DOMAIN = b"AKG:LEARNING:EWC_METADATA:v0\0"

REQUIRED_WORKER_RECORD_FIELDS = (
    "module_id",
    "module_version",
    "input_digest",
    "output_digest",
    "evidence_refs",
    "execution_id",
)
ALLOWED_WORKER_RECORD_FIELDS = frozenset(
    {
        *REQUIRED_WORKER_RECORD_FIELDS,
        "confidence_bps",
        "uncertainty_note",
        "ewc_metadata",
        "ewc_metadata_digest",
    }
)


class HandoffValidationError(ValueError):
    """Erro disparado quando um registro de handoff viola o contrato ``arkhe-chain``."""


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def blake3_domain_hex(domain: bytes, payload: bytes) -> str:
    """Calcula BLAKE3 com prefixo de domínio idêntico a ``Digest32::blake3``."""
    hasher = blake3.blake3()
    hasher.update(domain)
    hasher.update(payload)
    return hasher.hexdigest()


def _serialize_checkpoint_arrays(params: Mapping[str, Any]) -> bytes:
    """Serializa tensores de checkpoint em fluxo determinístico little-endian float32."""
    if not isinstance(params, Mapping) or len(params) == 0:
        raise HandoffValidationError("Checkpoint deve ser um mapeamento não vazio de arrays.")
    chunks: list[bytes] = []
    for name in sorted(params.keys()):
        arr = np.ascontiguousarray(np.asarray(params[name], dtype=np.float32), dtype="<f4")
        if not np.all(np.isfinite(arr)):
            raise HandoffValidationError(f"Checkpoint contém valores não finitos em {name!r}.")
        shape_bytes = ",".join(str(dim) for dim in arr.shape).encode("ascii")
        chunks.append(name.encode("utf-8") + b":" + shape_bytes + b":" + arr.tobytes() + b"\0")
    return b"".join(chunks)


def compute_checkpoint_digest(params: Mapping[str, Any]) -> str:
    """Calcula digest BLAKE3 canônico de 64 hex chars para um checkpoint de modelo."""
    return blake3_domain_hex(CHECKPOINT_DIGEST_DOMAIN, _serialize_checkpoint_arrays(params))


def compute_rollback_checkpoint_digest(params: Mapping[str, Any]) -> str:
    """Calcula digest BLAKE3 de 64 hex chars do checkpoint de rollback."""
    return blake3_domain_hex(ROLLBACK_CHECKPOINT_DOMAIN, _serialize_checkpoint_arrays(params))


_VOLATILE_NOSTR_EVENT_KEYS = frozenset({"sig", "created_at", "id"})
_VOLATILE_NOSTR_CONTENT_KEYS = frozenset({"timestamp", "state_digest"})


def _canonical_evidence_bundle_for_digest(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Constrói visão canônica do bundle sem assinatura aleatória nem metadados de relógio."""
    canonical_bundle = {k: v for k, v in bundle.items() if k != "nostr_event"}
    nostr_event = bundle["nostr_event"]
    parsed_content = rsi_evidence.parse_nostr_content(nostr_event)
    canonical_content = {
        k: v for k, v in parsed_content.items() if k not in _VOLATILE_NOSTR_CONTENT_KEYS
    }
    canonical_nostr = {
        k: v
        for k, v in nostr_event.items()
        if k not in _VOLATILE_NOSTR_EVENT_KEYS and k != "content"
    }
    canonical_nostr["content"] = canonical_content
    canonical_bundle["nostr_event"] = canonical_nostr
    return canonical_bundle


def compute_evidence_bundle_digest(
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
) -> str:
    """Valida o bundle ``arkhe.rsi.step_delta.v2`` e retorna seu digest BLAKE3 determinístico.

    O bundle completo (incluindo a assinatura BIP-340 em ``nostr_event.sig`` contra
    ``trusted_pubkeys`` e os metadados de relógio) é validado antes do cálculo.
    O digest BLAKE3 é calculado sobre um payload canônico que exclui ``nostr_event.sig``
    e campos voláteis de relógio (``nostr_event.created_at``, ``nostr_event.id``,
    ``content.timestamp`` e ``content.state_digest``), preservando determinismo sob
    ``aux_rand`` aleatório.
    """
    rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=trusted_pubkeys)
    canonical_payload = _canonical_evidence_bundle_for_digest(bundle)
    return rsi_evidence.blake3_hex(rsi_evidence.canonical_json_bytes(canonical_payload))


def compute_learning_proposal_digest(
    *,
    baseline_ref: str,
    candidate_ref: str,
    evaluation_ref: str,
    rollback_ref: str,
) -> str:
    """Reproduz ``arkhe_learning::propose`` (``AKG:LEARNING:PROPOSAL:v0\\0``)."""
    for label, ref in (
        ("baseline_ref", baseline_ref),
        ("candidate_ref", candidate_ref),
        ("evaluation_ref", evaluation_ref),
        ("rollback_ref", rollback_ref),
    ):
        if not _is_hex64(ref):
            raise HandoffValidationError(
                f"{label} deve ser um digest BLAKE3 hexadecimal minúsculo de 64 caracteres: {ref!r}"
            )
    payload = (
        bytes.fromhex(baseline_ref)
        + bytes.fromhex(candidate_ref)
        + bytes.fromhex(evaluation_ref)
        + bytes.fromhex(rollback_ref)
    )
    return blake3_domain_hex(LEARNING_PROPOSAL_DOMAIN, payload)


def validate_ewc_metadata(ewc_metadata: Mapping[str, Any]) -> None:
    """Valida metadados EWC/replay exportados para avaliação pelo MetacognitiveGate."""
    if not isinstance(ewc_metadata, Mapping):
        raise HandoffValidationError("ewc_metadata deve ser um objeto JSON.")

    for bool_field in ("ewc_active", "replay_active"):
        if bool_field not in ewc_metadata or not isinstance(ewc_metadata[bool_field], bool):
            raise HandoffValidationError(f"ewc_metadata.{bool_field} deve ser booleano.")

    for float_field in (
        "ewc_lambda",
        "fisher_trace",
        "parameter_delta_l2",
        "mean_ewc_penalty",
        "max_ewc_penalty",
        "replay_weight",
    ):
        val = ewc_metadata.get(float_field)
        if (
            isinstance(val, bool)
            or not isinstance(val, (int, float))
            or not math.isfinite(float(val))
            or float(val) < 0.0
        ):
            raise HandoffValidationError(
                f"ewc_metadata.{float_field} deve ser número finito não negativo: {val!r}"
            )

    for int_field in ("replay_buffer_size", "replay_capacity"):
        val = ewc_metadata.get(int_field)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise HandoffValidationError(
                f"ewc_metadata.{int_field} deve ser inteiro não negativo: {val!r}"
            )


def compute_ewc_metadata_digest(ewc_metadata: Mapping[str, Any]) -> str:
    """Calcula digest BLAKE3 canônico separado por domínio dos metadados EWC/replay."""
    validate_ewc_metadata(ewc_metadata)
    canonical = rsi_evidence.canonical_json_bytes(dict(ewc_metadata))
    return blake3_domain_hex(EWC_METADATA_DOMAIN, canonical)


def build_worker_execution_record(
    *,
    baseline_ref: str,
    candidate_ref: str,
    evaluation_ref: str,
    rollback_ref: str,
    module_id: str = DEFAULT_MODULE_ID,
    module_version: str = DEFAULT_MODULE_VERSION,
    confidence_bps: int | None = None,
    uncertainty_note: str | None = DEFAULT_UNCERTAINTY_NOTE,
    ewc_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói um ``WorkerExecutionRecord`` compatível com ``arkhe-chain``."""
    output_digest = compute_learning_proposal_digest(
        baseline_ref=baseline_ref,
        candidate_ref=candidate_ref,
        evaluation_ref=evaluation_ref,
        rollback_ref=rollback_ref,
    )
    record: dict[str, Any] = {
        "module_id": str(module_id),
        "module_version": str(module_version),
        "input_digest": baseline_ref,
        "output_digest": output_digest,
        "evidence_refs": [evaluation_ref, rollback_ref],
        "confidence_bps": confidence_bps,
        "uncertainty_note": uncertainty_note,
        "execution_id": f"learn:{output_digest}",
    }
    if ewc_metadata is not None:
        validate_ewc_metadata(ewc_metadata)
        record["ewc_metadata"] = dict(ewc_metadata)
        record["ewc_metadata_digest"] = compute_ewc_metadata_digest(ewc_metadata)
    validate_worker_execution_record(record)
    return record


def validate_worker_execution_record(record: Mapping[str, Any]) -> None:
    """Valida um dicionário contra ``worker-execution-record.schema.json``."""
    if not isinstance(record, Mapping):
        raise HandoffValidationError("WorkerExecutionRecord deve ser um objeto JSON.")

    unknown_fields = sorted(set(record.keys()) - ALLOWED_WORKER_RECORD_FIELDS)
    if unknown_fields:
        raise HandoffValidationError(
            f"Campos desconhecidos não permitidos em WorkerExecutionRecord: {unknown_fields!r}"
        )

    for field in REQUIRED_WORKER_RECORD_FIELDS:
        if field not in record:
            raise HandoffValidationError(f"Campo obrigatório ausente: {field!r}")

    for str_field in ("module_id", "module_version", "execution_id"):
        val = record[str_field]
        if not isinstance(val, str) or not val.strip():
            raise HandoffValidationError(f"Campo {str_field!r} deve ser string não vazia.")

    for digest_field in ("input_digest", "output_digest"):
        val = record[digest_field]
        if not _is_hex64(val):
            raise HandoffValidationError(
                f"Campo {digest_field!r} deve corresponder a ^[0-9a-f]{{64}}$: {val!r}"
            )

    evidence_refs = record["evidence_refs"]
    if not isinstance(evidence_refs, list) or len(evidence_refs) < 2:
        raise HandoffValidationError(
            "evidence_refs deve ser uma lista com pelo menos [evaluation_ref, rollback_ref]."
        )
    for idx, ref in enumerate(evidence_refs):
        if not _is_hex64(ref):
            raise HandoffValidationError(
                f"evidence_refs[{idx}] deve corresponder a ^[0-9a-f]{{64}}$: {ref!r}"
            )

    confidence_bps = record.get("confidence_bps")
    if confidence_bps is not None:
        if (
            isinstance(confidence_bps, bool)
            or not isinstance(confidence_bps, int)
            or not (0 <= confidence_bps <= 10_000)
        ):
            raise HandoffValidationError(
                f"confidence_bps deve ser inteiro em [0, 10000] ou null: {confidence_bps!r}"
            )

    uncertainty_note = record.get("uncertainty_note")
    if uncertainty_note is not None and not isinstance(uncertainty_note, str):
        raise HandoffValidationError("uncertainty_note deve ser string ou null.")

    if "ewc_metadata" in record and record["ewc_metadata"] is not None:
        validate_ewc_metadata(record["ewc_metadata"])
        expected_ewc_digest = compute_ewc_metadata_digest(record["ewc_metadata"])
        actual_ewc_digest = record.get("ewc_metadata_digest")
        if actual_ewc_digest != expected_ewc_digest:
            raise HandoffValidationError(
                "ewc_metadata_digest ausente ou divergente de ewc_metadata."
            )
    elif "ewc_metadata_digest" in record and record["ewc_metadata_digest"] is not None:
        if not _is_hex64(record["ewc_metadata_digest"]):
            raise HandoffValidationError("ewc_metadata_digest deve corresponder a ^[0-9a-f]{64}$.")


def write_worker_execution_record(path: str | Path, record: Mapping[str, Any]) -> Path:
    """Valida e grava um ``WorkerExecutionRecord`` em JSON canônico."""
    validate_worker_execution_record(record)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(rsi_evidence.canonical_json_bytes(record) + b"\n")
    return out_path


def load_and_validate_worker_execution_record(path: str | Path) -> dict[str, Any]:
    """Carrega e valida um arquivo JSON ``WorkerExecutionRecord``."""
    try:
        raw = strict_json_loads(Path(path).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise HandoffValidationError(f"JSON inválido em WorkerExecutionRecord: {exc}") from exc
    validate_worker_execution_record(raw)
    return raw


MAX_HANDOFF_RESPONSE_BYTES: int = 2 * 1024 * 1024


class HandoffSubmissionError(RuntimeError):
    """Erro disparado ao submeter ``WorkerExecutionRecord`` via HTTP ao ``arkhe-runtime``."""


def _load_http_egress() -> Any:
    try:
        from arkhe_runtime import http_egress
    except ImportError as exc:
        raise HandoffSubmissionError(
            "FAIL_CLOSED: helper HTTP compartilhado arkhe_runtime.http_egress indisponível."
        ) from exc
    return http_egress


def validate_runtime_url(runtime_url: str) -> str:
    """Valida e normaliza a URL base do ``arkhe-runtime`` em modo fail-closed."""
    if not isinstance(runtime_url, str):
        raise HandoffSubmissionError("FAIL_CLOSED: runtime_url deve ser uma URL HTTP(S) válida.")
    cleaned = runtime_url.strip().rstrip("/")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise HandoffSubmissionError("FAIL_CLOSED: runtime_url deve ser uma URL HTTP(S) não vazia.")

    parsed = urllib.parse.urlsplit(cleaned)
    if "@" in parsed.netloc:
        raise HandoffSubmissionError(
            "FAIL_CLOSED: credenciais embutidas em runtime_url são proibidas."
        )
    if parsed.query or parsed.fragment:
        raise HandoffSubmissionError("FAIL_CLOSED: runtime_url não pode conter query ou fragmento.")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if hostname.endswith(".metadata.google.internal"):
        raise HandoffSubmissionError("FAIL_CLOSED: host de metadados bloqueado em runtime_url.")

    http_egress = _load_http_egress()
    try:
        http_egress.validate_egress_url(cleaned, allow_loopback_http=True)
    except http_egress.HttpEgressError as exc:
        raise HandoffSubmissionError(f"FAIL_CLOSED: runtime_url inválida: {exc}") from exc
    return cleaned


def submit_worker_execution_record(
    record: Mapping[str, Any],
    runtime_url: str,
    *,
    token: str | None = None,
    timeout_secs: float = 15.0,
) -> dict[str, Any]:
    """Valida e envia um ``WorkerExecutionRecord`` para ``POST /v1/cognition/handoff``.

    Opera em modo fail-closed: o registro é validado por
    ``validate_worker_execution_record`` antes de qualquer chamada de rede, e o
    transporte HTTP delega exclusivamente ao helper compartilhado
    ``arkhe_runtime.http_egress.post_bounded_json_object``.
    """
    validate_worker_execution_record(record)
    base = validate_runtime_url(runtime_url)

    http_egress = _load_http_egress()
    endpoint = f"{base}/v1/cognition/handoff"
    payload = rsi_evidence.canonical_json_bytes(record)
    headers: dict[str, str] | None = None
    if token and token.strip():
        headers = {"Authorization": f"Bearer {token.strip()}"}

    try:
        return http_egress.post_bounded_json_object(
            endpoint,
            payload,
            headers=headers,
            timeout_secs=timeout_secs,
            max_bytes=MAX_HANDOFF_RESPONSE_BYTES,
            allow_loopback_http=True,
        )
    except http_egress.HttpStatusError as exc:
        raise HandoffSubmissionError(
            f"arkhe-runtime rejeitou POST /v1/cognition/handoff (HTTP {exc.status_code}): {exc.detail}"
        ) from exc
    except http_egress.HttpTransportUnavailableError as exc:
        raise HandoffSubmissionError(
            f"falha de transporte ao conectar em {endpoint}: {exc}"
        ) from exc
    except http_egress.HttpEgressError as exc:
        raise HandoffSubmissionError(
            f"FAIL_CLOSED: violação de egress HTTP em {endpoint}: {exc}"
        ) from exc


def submit_worker_execution_record_file(
    path: str | Path,
    runtime_url: str,
    *,
    token: str | None = None,
    timeout_secs: float = 15.0,
) -> dict[str, Any]:
    """Carrega, valida e envia um arquivo JSON ``WorkerExecutionRecord`` ao ``arkhe-runtime``."""
    record = load_and_validate_worker_execution_record(path)
    return submit_worker_execution_record(
        record,
        runtime_url,
        token=token,
        timeout_secs=timeout_secs,
    )


def main(argv: list[str] | None = None) -> int:
    """Cliente CLI fino para submeter um ``WorkerExecutionRecord`` ao ``arkhe-runtime``."""
    parser = argparse.ArgumentParser(
        description="Envia um WorkerExecutionRecord validado para POST /v1/cognition/handoff."
    )
    parser.add_argument(
        "--record",
        required=True,
        help="Caminho para o arquivo JSON contendo o WorkerExecutionRecord.",
    )
    parser.add_argument(
        "--runtime-url",
        default=os.environ.get("ARKHE_RUNTIME_URL", ""),
        help="URL base do arkhe-runtime (ou variável ARKHE_RUNTIME_URL).",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("ARKHE_RUNTIME_TOKEN"),
        help="Token Bearer opcional (ou variável ARKHE_RUNTIME_TOKEN).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Timeout HTTP em segundos (padrão: 15.0).",
    )
    args = parser.parse_args(argv)
    result = submit_worker_execution_record_file(
        args.record,
        args.runtime_url,
        token=args.token,
        timeout_secs=args.timeout,
    )
    sys.stdout.write(
        json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
