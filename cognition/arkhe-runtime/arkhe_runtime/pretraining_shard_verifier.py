"""Verificador offline de shards de pré-treino em disco e pinagem formal em models/pins/.

Valida fail-closed antes de qualquer promoção de pré-treino:
- integridade SHA-256 real de cada shard em disco contra `ShardManifestEntry`;
- taxa de contaminação `eval_contamination_rate_pct` contra suítes de avaliação em disco
  (incluindo `cognition/benchmarks/v1/suite.jsonl` e `cognition/benchmarks/v2/suite.jsonl`);
- rejeição explícita de pinagem não fixada (`id = "unpinned"` / `models/pins/unpinned.toml`)
  em manifestos de pré-treino promovidos.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    _RUNTIME_ROOT = Path(__file__).resolve().parents[1]
    if str(_RUNTIME_ROOT) not in sys.path:
        sys.path.insert(0, str(_RUNTIME_ROOT))

from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    ContaminationFilterSpec,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    FrozenBpeTokenizerSpec,
    MinHashLshConfig,
    ModelIdentity,
    OperationalLimits,
    PretrainingDataTokenizerContract,
    PromptConfigIdentity,
    ShardManifestEntry,
    ShardVerificationReport,
    _extract_token_ngrams,
    _is_unpinned_model_pin,
    _normalize_contamination_tokens,
    validate_pretraining_data_contract,
)

MIN_SHORT_EVAL_TOKENS = 3


def sha256_file(path: Path) -> str:
    """Calcula o digest SHA-256 hexadecimal minúsculo de um arquivo em disco."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_strings_from_json(value: Any, *, min_tokens: int = MIN_SHORT_EVAL_TOKENS) -> list[str]:
    """Extrai strings textuais relevantes de registros JSONL de benchmark/shard."""
    extracted: list[str] = []
    if isinstance(value, str):
        tokens = _normalize_contamination_tokens(value, "json_text")
        if len(tokens) >= min_tokens:
            extracted.append(value)
    elif isinstance(value, Mapping):
        for nested in value.values():
            extracted.extend(_extract_strings_from_json(nested, min_tokens=min_tokens))
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for item in value:
            extracted.extend(_extract_strings_from_json(item, min_tokens=min_tokens))
    return extracted


def load_eval_suite_texts(
    eval_suite_paths: Mapping[str, Path | str],
) -> dict[str, tuple[str, ...]]:
    """Carrega textos de suítes de avaliação em disco (`.jsonl` ou texto puro)."""
    if not isinstance(eval_suite_paths, Mapping) or not eval_suite_paths:
        raise ExperimentContractError(
            "eval_suite_paths deve mapear ao menos uma suíte de avaliação em disco.",
            reason="empty_eval_suite_paths",
            invariant="F0-I03",
        )

    suites: dict[str, tuple[str, ...]] = {}
    for suite_name, raw_path in eval_suite_paths.items():
        if not isinstance(suite_name, str) or not suite_name.strip():
            raise ExperimentContractError(
                "Nome de suíte de avaliação ausente ou vazio.",
                reason="invalid_eval_suite_name",
                invariant="F0-I03",
            )
        path = Path(raw_path)
        if not path.is_file():
            raise ExperimentContractError(
                f"Arquivo da suíte de avaliação não encontrado em disco: {path}",
                reason="missing_eval_suite_file",
                invariant="F0-I03",
            )

        texts: list[str] = []
        raw_lines = path.read_text(encoding="utf-8").splitlines()
        is_jsonl = path.suffix.lower() == ".jsonl"
        for line_no, raw_line in enumerate(raw_lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if is_jsonl:
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ExperimentContractError(
                        f"JSON inválido na suíte {path} (linha {line_no}): {exc}",
                        reason="invalid_eval_suite_jsonl",
                        invariant="F0-I03",
                    ) from exc
                texts.extend(_extract_strings_from_json(record))
            else:
                tokens = _normalize_contamination_tokens(stripped, "eval_line")
                if len(tokens) >= MIN_SHORT_EVAL_TOKENS:
                    texts.append(stripped)

        suites[suite_name.strip()] = tuple(texts)
    return suites


def load_shard_texts(shard_path: Path) -> tuple[str, ...]:
    """Lê linhas textuais de um shard em disco (`.jsonl` ou texto UTF-8)."""
    texts: list[str] = []
    is_jsonl = shard_path.suffix.lower() == ".jsonl"
    for line_no, raw_line in enumerate(
        shard_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if is_jsonl:
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ExperimentContractError(
                    f"JSON inválido no shard {shard_path} (linha {line_no}): {exc}",
                    reason="invalid_shard_jsonl",
                    invariant="F0-I03",
                ) from exc
            if isinstance(record, Mapping) and isinstance(record.get("text"), str):
                texts.append(record["text"])
            else:
                texts.extend(_extract_strings_from_json(record, min_tokens=1))
        else:
            texts.append(stripped)
    return tuple(texts)


def load_model_pin(pin_path: Path | str) -> dict[str, Any]:
    """Carrega arquivo de pinagem TOML sob `models/pins/`."""
    path = Path(pin_path)
    if not path.is_file():
        raise ExperimentContractError(
            f"Arquivo de pinagem de modelo não encontrado em disco: {path}",
            reason="missing_model_pin_file",
            invariant="F0-I03",
        )
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ExperimentContractError(
            f"Arquivo TOML de pinagem inválido ({path}): {exc}",
            reason="invalid_model_pin_toml",
            invariant="F0-I03",
        ) from exc
    if not isinstance(data, dict):
        raise ExperimentContractError(
            f"Pinagem TOML deve ser tabela chave-valor: {path}",
            reason="invalid_model_pin_toml",
            invariant="F0-I03",
        )
    return data


def validate_promoted_pretraining_pin(
    pin_path: Path | str,
    *,
    manifest: ExperimentManifest | None = None,
) -> str:
    """Valida que um pin de modelo promovido para pré-treino não aponta para `unpinned`."""
    path = Path(pin_path)
    pin_data = load_model_pin(path)
    raw_id = pin_data.get("id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ExperimentContractError(
            f"Arquivo de pinagem {path} sem campo 'id' válido.",
            reason="invalid_model_pin_id",
            invariant="F0-I03",
        )
    pin_id = raw_id.strip()
    if _is_unpinned_model_pin(path.as_posix()) or _is_unpinned_model_pin(pin_id):
        raise ExperimentContractError(
            f"Pinagem não fixada proibida para pré-treino promovido: {path} (id={pin_id!r}).",
            reason="unpinned_model_pin_rejected",
            invariant="F0-I03",
        )

    snapshot = pin_data.get("snapshot")
    if not isinstance(snapshot, str) or not snapshot.strip():
        raise ExperimentContractError(
            f"Pinagem promovida {path} (id={pin_id!r}) exige campo 'snapshot' não vazio.",
            reason="empty_model_pin_snapshot",
            invariant="F0-I03",
        )

    if manifest is not None:
        manifest.validate()
        manifest_pin = manifest.pin_id if manifest.pin_id is not None else manifest.model.pin_id
        if manifest_pin is not None and manifest_pin.strip() != pin_id:
            raise ExperimentContractError(
                f"pin_id do manifesto ({manifest_pin!r}) diverge do pin em disco ({pin_id!r}).",
                reason="model_pin_id_mismatch",
                invariant="F0-I03",
            )
    return pin_id


def verify_promoted_manifests(manifest_paths: Sequence[Path | str]) -> list[str]:
    """Verifica manifestos promovidos em disco (JSON/TOML) rejeitando referências a `unpinned`."""
    violations: list[str] = []
    for raw_path in manifest_paths:
        path = Path(raw_path)
        if not path.is_file():
            violations.append(f"{path}:missing_manifest_file")
            continue
        suffix = path.suffix.lower()
        try:
            if suffix == ".json":
                payload = json.loads(path.read_text(encoding="utf-8"))
            elif suffix == ".toml":
                payload = tomllib.loads(path.read_text(encoding="utf-8"))
            else:
                continue
        except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
            violations.append(f"{path}:invalid_manifest_format:{exc}")
            continue

        if not isinstance(payload, Mapping):
            continue
        is_pretraining = bool(
            payload.get("is_pretraining") or payload.get("pretraining_data_contract")
        )
        if not is_pretraining:
            continue

        candidates: list[str] = []
        for key in ("pin_id", "pin", "model_pin", "model_pin_path"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
        model_block = payload.get("model")
        if isinstance(model_block, Mapping):
            for key in ("pin_id", "pin", "model_pin"):
                val = model_block.get(key)
                if isinstance(val, str) and val.strip():
                    candidates.append(val.strip())

        if any(_is_unpinned_model_pin(candidate) for candidate in candidates):
            violations.append(f"{path}:unpinned_model_pin_rejected")
    return violations


def verify_shards_on_disk(
    contract: PretrainingDataTokenizerContract,
    shard_paths: Mapping[str, Path | str],
    eval_suite_paths: Mapping[str, Path | str],
    *,
    pin_path: Path | str | None = None,
    manifest: ExperimentManifest | None = None,
    fail_closed: bool = True,
) -> ShardVerificationReport:
    """Verifica offline os shards em disco (SHA-256 + contaminação contra suítes + pinagem)."""
    validate_pretraining_data_contract(contract)
    canonical = contract.to_canonical_dict()
    contamination_cfg = canonical["contamination_filter"]
    ngram_size = int(contamination_cfg["ngram_size"])
    excluded_suites = {suite.lower() for suite in contamination_cfg["eval_sets_excluded"]}

    reasons: list[str] = []
    resolved_pin_id: str | None = None
    resolved_pin_path = Path(pin_path).as_posix() if pin_path is not None else None

    if manifest is not None:
        try:
            manifest.validate()
            resolved_pin_id = (
                manifest.pin_id if manifest.pin_id is not None else manifest.model.pin_id
            )
        except ExperimentContractError as exc:
            if fail_closed:
                raise
            reasons.append(exc.reason)

    if pin_path is not None:
        try:
            resolved_pin_id = validate_promoted_pretraining_pin(pin_path, manifest=manifest)
        except ExperimentContractError as exc:
            if fail_closed:
                raise
            reasons.append(exc.reason)
            if resolved_pin_id is None:
                try:
                    raw = load_model_pin(pin_path).get("id")
                    if isinstance(raw, str) and raw.strip():
                        resolved_pin_id = raw.strip()
                except ExperimentContractError:
                    pass

    eval_texts_by_suite = load_eval_suite_texts(eval_suite_paths)
    for suite_name in eval_texts_by_suite:
        if suite_name.lower() not in excluded_suites:
            if fail_closed:
                raise ExperimentContractError(
                    f"Suíte de avaliação {suite_name!r} não está coberta em eval_sets_excluded.",
                    reason="uncovered_eval_suite",
                    invariant="F0-I03",
                )
            reasons.append("uncovered_eval_suite")

    eval_ngrams: set[tuple[str, ...]] = set()
    eval_short_phrases: set[str] = set()
    for suite_name, eval_texts in eval_texts_by_suite.items():
        for eval_text in eval_texts:
            tokens = _normalize_contamination_tokens(eval_text, f"eval_text[{suite_name}]")
            if len(tokens) >= ngram_size:
                eval_ngrams.update(_extract_token_ngrams(tokens, ngram_size))
            elif len(tokens) >= MIN_SHORT_EVAL_TOKENS:
                eval_short_phrases.add(" ".join(tokens))

    missing_shards: list[str] = []
    hash_mismatches: list[str] = []
    contaminated_shards: list[str] = []
    verified_shards = 0
    total_tokens = 0
    matched_eval_ngrams: set[tuple[str, ...]] = set()
    matched_short_phrases: set[str] = set()

    for entry in contract.shards:
        raw_shard_path = shard_paths.get(entry.shard_id)
        if raw_shard_path is None:
            missing_shards.append(entry.shard_id)
            continue
        shard_file = Path(raw_shard_path)
        if not shard_file.is_file():
            missing_shards.append(entry.shard_id)
            continue

        actual_sha256 = sha256_file(shard_file)
        if actual_sha256 != entry.sha256:
            hash_mismatches.append(entry.shard_id)
            continue

        shard_texts = load_shard_texts(shard_file)
        shard_ngrams: set[tuple[str, ...]] = set()
        shard_normalized_lines: list[str] = []
        for text in shard_texts:
            tokens = _normalize_contamination_tokens(text, f"shard[{entry.shard_id}]")
            if tokens:
                shard_normalized_lines.append(" ".join(tokens))
                shard_ngrams.update(_extract_token_ngrams(tokens, ngram_size))

        shard_shared_ngrams = shard_ngrams & eval_ngrams
        shard_shared_short = {
            phrase
            for phrase in eval_short_phrases
            if any(phrase in line for line in shard_normalized_lines)
        }
        if shard_shared_ngrams or shard_shared_short:
            contaminated_shards.append(entry.shard_id)
            matched_eval_ngrams.update(shard_shared_ngrams)
            matched_short_phrases.update(shard_shared_short)

        verified_shards += 1
        total_tokens += entry.token_count

    if missing_shards:
        reasons.append("missing_shard_file")
    if hash_mismatches:
        reasons.append("shard_sha256_mismatch")

    total_eval_units = len(eval_ngrams) + len(eval_short_phrases)
    matched_units = len(matched_eval_ngrams) + len(matched_short_phrases)
    if total_eval_units > 0:
        contamination_rate_pct = round(100.0 * matched_units / total_eval_units, 6)
    else:
        contamination_rate_pct = 0.0

    if contamination_rate_pct > 0.0 or contaminated_shards:
        reasons.append("eval_contamination_detected")

    unique_reasons = tuple(sorted(set(reasons)))
    passed = (
        not unique_reasons
        and verified_shards == len(contract.shards)
        and contamination_rate_pct == 0.0
    )

    report = ShardVerificationReport(
        verified_shards=verified_shards,
        total_tokens=total_tokens,
        eval_suites_checked=tuple(sorted(eval_texts_by_suite.keys())),
        ngram_size=ngram_size,
        eval_contamination_rate_pct=contamination_rate_pct,
        contaminated_shards=tuple(sorted(contaminated_shards)),
        hash_mismatches=tuple(sorted(hash_mismatches)),
        missing_shards=tuple(sorted(missing_shards)),
        pin_id=resolved_pin_id,
        pin_path=resolved_pin_path,
        passed=passed,
        reasons=unique_reasons,
    )

    if fail_closed and not report.passed:
        primary_reason = report.reasons[0] if report.reasons else "shard_verification_failed"
        raise ExperimentContractError(
            "Verificação offline de shards de pré-treino falhou "
            f"(reasons={list(report.reasons)}, "
            f"eval_contamination_rate_pct={report.eval_contamination_rate_pct:.6f}%).",
            reason=primary_reason,
            invariant="F0-I03",
        )

    return report


def _build_fixture_manifest(
    contract: PretrainingDataTokenizerContract,
    *,
    pin_id: str,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="ci-pretraining-shard-verifier-fixture",
        model=ModelIdentity(
            model_id="arkhe-pretrain-ci-fixture",
            model_digest="a" * 64,
            version="1.0.0",
            pin_id=pin_id,
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest="b" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="c" * 64,
            config_digest="d" * 64,
            tools=("pretraining_shard_verifier",),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="ci-pretraining-shards-fixture",
            dataset_digest="e" * 64,
            split="pretraining",
            seeds=(17, 31),
        ),
        environment=EnvironmentIdentity(
            runtime_digest="1" * 64,
            hardware_spec="ci-cpu-x86_64",
            hardware_digest="2" * 64,
            limits=OperationalLimits(
                max_budget_usd=1.0,
                max_wall_time_secs=60.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ci-pretrain-executor",
            role="executor",
            version="1.0",
            credential_id="cred-ci-executor",
            process_id="proc-ci-executor",
        ),
        evaluator=ActorIdentity(
            actor_id="ci-independent-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-ci-verifier",
            process_id="proc-ci-verifier",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe.f1.pretraining-shard-gate.v1",
            protocol_version="1.0",
            approval_conditions=("zero_eval_contamination", "formal_model_pin"),
            refutation_conditions=("eval_contamination_detected", "unpinned_model_pin_rejected"),
            declared_scope="bounded_pretraining_data_hygiene_gate",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_100_000,
        pretraining_data_contract=contract,
        is_pretraining=True,
        pin_id=pin_id,
    )


def run_ci_fixture_check(
    *,
    v1_suite_path: Path,
    v2_suite_path: Path,
    unpinned_pin_path: Path,
    manifests_dir: Path | None = None,
) -> ShardVerificationReport:
    """Executa o gate leve de CI sobre shards de fixture + suítes v1/v2 e pinagem formal."""
    eval_suites = {
        "f2-cognition-bench-v1": v1_suite_path,
        "f6-cognition-bench-v2": v2_suite_path,
    }
    with tempfile.TemporaryDirectory(prefix="arkhe-shard-ci-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        shard_ptbr = tmp_root / "fixture-ptbr-001.jsonl"
        shard_code = tmp_root / "fixture-code-002.jsonl"
        shard_ptbr.write_text(
            json.dumps(
                {
                    "text": (
                        "engenharia de compiladores deterministica em portugues brasileiro "
                        "para verificacao estatica de memoria"
                    )
                },
                ensure_ascii=False,
            )
            + "\n"
            + json.dumps(
                {
                    "text": (
                        "analise hidrologica de bacias do cerrado com sensores pluviometricos "
                        "calibrados em campo"
                    )
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        shard_code.write_text(
            json.dumps(
                {
                    "text": (
                        "fn calcular_soma_prefixada(valores: &[u64]) -> Vec<u64> { "
                        "valores.iter().scan(0, |acc, &x| { *acc += x; Some(*acc) }).collect() }"
                    )
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

        valid_pin_path = tmp_root / "arkhe-ci-fixture-pin-v1.toml"
        valid_pin_path.write_text(
            'id = "arkhe-ci-fixture-pin-v1"\n'
            f'snapshot = "sha256:{"f" * 64}"\n'
            "temperature = 0.0\n"
            "seed = 17\n"
            "weights_in_git = false\n"
            "may_sign = false\n"
            "authority = false\n",
            encoding="utf-8",
        )

        clean_contract = PretrainingDataTokenizerContract(
            model_scale_billions=7.0,
            shards=(
                ShardManifestEntry(
                    shard_id="fixture-ptbr-001",
                    sha256=sha256_file(shard_ptbr),
                    token_count=128,
                ),
                ShardManifestEntry(
                    shard_id="fixture-code-002",
                    sha256=sha256_file(shard_code),
                    token_count=96,
                ),
            ),
            minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=("f2-cognition-bench-v1", "f6-cognition-bench-v2"),
                ngram_size=5,
                blocked_ngrams_index_sha256="3" * 64,
            ),
            tokenizer=FrozenBpeTokenizerSpec(
                kind="byte_level_bpe",
                vocab_size=65_536,
                frozen_sha256="4" * 64,
                supported_domains=("pt-BR", "code"),
                pt_br_fertility=1.42,
                max_pt_br_fertility=1.8,
            ),
        )
        clean_manifest = _build_fixture_manifest(clean_contract, pin_id="arkhe-ci-fixture-pin-v1")
        shard_map = {
            "fixture-ptbr-001": shard_ptbr,
            "fixture-code-002": shard_code,
        }

        # 1. Controle positivo: shards limpos + pin formal passam com 0% de contaminação
        clean_report = verify_shards_on_disk(
            clean_contract,
            shard_map,
            eval_suites,
            pin_path=valid_pin_path,
            manifest=clean_manifest,
            fail_closed=True,
        )
        if not clean_report.passed or clean_report.eval_contamination_rate_pct != 0.0:
            raise ExperimentContractError(
                "Controle limpo de fixture falhou na verificação offline.",
                reason="ci_fixture_clean_check_failed",
                invariant="F0-I03",
            )

        # 2. Auto-verificação negativa A: vazamento real da suíte v2 deve falhar fechado
        v2_texts = load_eval_suite_texts({"f6-cognition-bench-v2": v2_suite_path})[
            "f6-cognition-bench-v2"
        ]
        if not v2_texts:
            raise ExperimentContractError(
                f"Suíte v2 sem amostras textuais extraíveis: {v2_suite_path}",
                reason="empty_v2_eval_suite",
                invariant="F0-I03",
            )
        leaked_sample = next(
            (t for t in v2_texts if len(_normalize_contamination_tokens(t, "v2_sample")) >= 5),
            v2_texts[0],
        )
        contaminated_shard = tmp_root / "fixture-contaminated.jsonl"
        contaminated_shard.write_text(
            json.dumps({"text": leaked_sample}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        contaminated_contract = replace(
            clean_contract,
            shards=(
                ShardManifestEntry(
                    shard_id="fixture-contaminated",
                    sha256=sha256_file(contaminated_shard),
                    token_count=32,
                ),
            ),
        )
        contaminated_report = verify_shards_on_disk(
            contaminated_contract,
            {"fixture-contaminated": contaminated_shard},
            eval_suites,
            pin_path=valid_pin_path,
            fail_closed=False,
        )
        if (
            contaminated_report.passed
            or contaminated_report.eval_contamination_rate_pct <= 0.0
            or "eval_contamination_detected" not in contaminated_report.reasons
        ):
            raise ExperimentContractError(
                "Auto-verificação negativa de contaminação não bloqueou vazamento de v2.",
                reason="ci_negative_contamination_gate_failed",
                invariant="F0-I03",
            )

        # 3. Auto-verificação negativa B: models/pins/unpinned.toml deve ser rejeitado
        unpinned_report = verify_shards_on_disk(
            clean_contract,
            shard_map,
            eval_suites,
            pin_path=unpinned_pin_path,
            fail_closed=False,
        )
        if unpinned_report.passed or "unpinned_model_pin_rejected" not in unpinned_report.reasons:
            raise ExperimentContractError(
                "Auto-verificação negativa não bloqueou models/pins/unpinned.toml.",
                reason="ci_negative_unpinned_gate_failed",
                invariant="F0-I03",
            )

        if manifests_dir is not None and manifests_dir.is_dir():
            discovered = sorted(
                [p for p in manifests_dir.rglob("*.json") if p.is_file()]
                + [p for p in manifests_dir.rglob("*.toml") if p.is_file()]
            )
            violations = verify_promoted_manifests(discovered)
            if violations:
                raise ExperimentContractError(
                    "Manifestos promovidos com pinagem não fixada detectados: "
                    + ", ".join(violations),
                    reason="unpinned_model_pin_rejected",
                    invariant="F0-I03",
                )

        return clean_report


def _parse_kv_path(raw: str) -> tuple[str, Path]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(f"Esperado formato NOME=CAMINHO, recebido {raw!r}.")
    key, value = raw.split("=", 1)
    if not key.strip() or not value.strip():
        raise argparse.ArgumentTypeError(f"Nome e caminho devem ser não vazios em {raw!r}.")
    return key.strip(), Path(value.strip())


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador offline de shards e pinagem formal."""
    parser = argparse.ArgumentParser(
        description=(
            "Verificador offline de integridade SHA-256 de shards de pré-treino, "
            "anti-contaminação contra suítes v1/v2 e pinagem formal em models/pins/."
        )
    )
    parser.add_argument(
        "--ci-fixture-check",
        action="store_true",
        help="Executa o portão leve de CI com shards de fixture + suítes v1/v2 e pin unpinned.",
    )
    parser.add_argument(
        "--v1-suite",
        type=Path,
        default=Path("cognition/benchmarks/v1/suite.jsonl"),
        help="Caminho da suíte cognition-bench v1 em disco.",
    )
    parser.add_argument(
        "--v2-suite",
        type=Path,
        default=Path("cognition/benchmarks/v2/suite.jsonl"),
        help="Caminho da suíte cognition-bench v2 em disco.",
    )
    parser.add_argument(
        "--unpinned-pin",
        type=Path,
        default=Path("models/pins/unpinned.toml"),
        help="Caminho do pin não fixado de referência para teste negativo no CI.",
    )
    parser.add_argument(
        "--pin-file",
        type=Path,
        default=None,
        help="Valida diretamente um arquivo models/pins/*.toml para uso em pré-treino.",
    )
    parser.add_argument(
        "--shard",
        action="append",
        default=[],
        help="Shard em disco no formato SHARD_ID=CAMINHO (repetível).",
    )
    parser.add_argument(
        "--eval-suite",
        action="append",
        default=[],
        help="Suíte de avaliação em disco no formato NOME=CAMINHO (repetível).",
    )
    parser.add_argument(
        "--ngram-size",
        type=int,
        default=5,
        help="Tamanho do n-grama para verificação de contaminação (padrão: 5).",
    )
    parser.add_argument(
        "--manifests-dir",
        type=Path,
        default=None,
        help="Diretório opcional de manifestos promovidos para auditar contra id='unpinned'.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.ci_fixture_check:
            report = run_ci_fixture_check(
                v1_suite_path=args.v1_suite,
                v2_suite_path=args.v2_suite,
                unpinned_pin_path=args.unpinned_pin,
                manifests_dir=args.manifests_dir,
            )
            print(json.dumps(report.to_canonical_dict(), indent=2, ensure_ascii=False))
            return 0 if report.passed else 1

        if args.pin_file is not None and not args.shard:
            pin_id = validate_promoted_pretraining_pin(args.pin_file)
            print(
                json.dumps({"pin_id": pin_id, "pin_path": args.pin_file.as_posix(), "passed": True})
            )
            return 0

        if args.shard:
            shard_entries: list[ShardManifestEntry] = []
            shard_paths: dict[str, Path] = {}
            for item in args.shard:
                shard_id, path = _parse_kv_path(item)
                shard_paths[shard_id] = path
                digest = sha256_file(path) if path.is_file() else "0" * 64
                shard_entries.append(
                    ShardManifestEntry(shard_id=shard_id, sha256=digest, token_count=1)
                )

            eval_suites: dict[str, Path] = {}
            if args.eval_suite:
                for item in args.eval_suite:
                    suite_name, path = _parse_kv_path(item)
                    eval_suites[suite_name] = path
            else:
                eval_suites = {
                    "f2-cognition-bench-v1": args.v1_suite,
                    "f6-cognition-bench-v2": args.v2_suite,
                }

            excluded = tuple(sorted(eval_suites.keys()))
            contract = PretrainingDataTokenizerContract(
                model_scale_billions=7.0,
                shards=tuple(shard_entries),
                minhash_lsh=MinHashLshConfig(
                    num_perm=128, lsh_threshold=0.8, ngram_size=args.ngram_size
                ),
                contamination_filter=ContaminationFilterSpec(
                    eval_sets_excluded=excluded,
                    ngram_size=args.ngram_size,
                    blocked_ngrams_index_sha256="3" * 64,
                ),
                tokenizer=FrozenBpeTokenizerSpec(
                    kind="byte_level_bpe",
                    vocab_size=65_536,
                    frozen_sha256="4" * 64,
                    supported_domains=("pt-BR", "code"),
                    pt_br_fertility=1.42,
                    max_pt_br_fertility=1.8,
                ),
            )
            report = verify_shards_on_disk(
                contract,
                shard_paths,
                eval_suites,
                pin_path=args.pin_file,
                fail_closed=False,
            )
            print(json.dumps(report.to_canonical_dict(), indent=2, ensure_ascii=False))
            return 0 if report.passed else 1

        if args.manifests_dir is not None:
            discovered = sorted(
                [p for p in args.manifests_dir.rglob("*.json") if p.is_file()]
                + [p for p in args.manifests_dir.rglob("*.toml") if p.is_file()]
            )
            violations = verify_promoted_manifests(discovered)
            print(
                json.dumps(
                    {
                        "checked_manifests": len(discovered),
                        "violations": violations,
                        "passed": not violations,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0 if not violations else 1

        parser.error("Informe --ci-fixture-check, --shard, --pin-file ou --manifests-dir.")
        return 2
    except ExperimentContractError as exc:
        print(
            json.dumps(
                {
                    "passed": False,
                    "reason": exc.reason,
                    "invariant": exc.invariant,
                    "error": str(exc),
                },
                indent=2,
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1


__all__ = [
    "MIN_SHORT_EVAL_TOKENS",
    "load_eval_suite_texts",
    "load_model_pin",
    "load_shard_texts",
    "main",
    "run_ci_fixture_check",
    "sha256_file",
    "validate_promoted_pretraining_pin",
    "verify_promoted_manifests",
    "verify_shards_on_disk",
]


if __name__ == "__main__":
    raise SystemExit(main())
