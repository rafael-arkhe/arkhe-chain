"""Verificador offline determinístico em disco de shards de pré-treino e pinagem formal (Fase F1).

Implementa verificação fail-closed para arquivos de shards JSONL/TXT em disco:
- Streaming SHA-256 confrontado com `ShardManifestEntry.sha256` (qualquer mutação de 1 byte falha);
- Deduplicação determinística MinHash/LSH parametrizada por `MinHashLshConfig`
  (`num_permutations`, `num_bands`, `jaccard_threshold`, `seed`);
- Varredura de n-gramas contra as suítes congeladas `cognition/benchmarks/v1/suite.jsonl`
  e `cognition/benchmarks/v2/suite.jsonl`, reportando `eval_contamination_rate_pct` e
  `report_digest` determinístico;
- Rejeição explícita de pinagem não fixada (`id = "unpinned"` / `models/pins/unpinned.toml`)
  em manifestos de pré-treino promovidos e CLI leve para portão de CI.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import tempfile
import tomllib
from collections import defaultdict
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
    _require_non_empty_str,
    _require_strict_pos_int,
    validate_pretraining_data_contract,
)

_MERSENNE_PRIME = (1 << 61) - 1
_TEXT_CARRIER_KEYS = frozenset({"text", "content", "body", "document"})
_TEXT_WRAPPER_METADATA_KEYS = _TEXT_CARRIER_KEYS | frozenset({"id", "doc_id", "source", "lang"})
MIN_SHORT_EVAL_TOKENS = 3


def sha256_file(path: Path) -> str:
    """Calcula o digest SHA-256 hexadecimal minúsculo de um arquivo em disco."""
    return _stream_file_sha256(path, chunk_size_bytes=65_536)


def _default_frozen_benchmark_suites() -> dict[str, Path]:
    benchmarks_root = Path(__file__).resolve().parents[2] / "benchmarks"
    return {
        "cognition-bench/v1": benchmarks_root / "v1" / "suite.jsonl",
        "cognition-bench/v2": benchmarks_root / "v2" / "suite.jsonl",
    }


def _resolve_benchmark_suites(
    benchmark_suite_paths: (
        Sequence[str | os.PathLike[str]] | Mapping[str, str | os.PathLike[str]] | None
    ),
) -> dict[str, Path]:
    if benchmark_suite_paths is None:
        return _default_frozen_benchmark_suites()
    if isinstance(benchmark_suite_paths, Mapping):
        if not benchmark_suite_paths:
            raise ExperimentContractError(
                "benchmark_suite_paths não pode ser vazio.",
                reason="empty_benchmark_suite_paths",
                invariant="F0-I03",
            )
        resolved: dict[str, Path] = {}
        for suite_name, raw_path in sorted(benchmark_suite_paths.items()):
            clean_name = _require_non_empty_str(suite_name, "benchmark_suite_name")
            resolved[clean_name] = Path(raw_path)
        return resolved
    if isinstance(benchmark_suite_paths, (str, bytes)) or not isinstance(
        benchmark_suite_paths, Sequence
    ):
        raise ExperimentContractError(
            "benchmark_suite_paths deve ser sequência ou mapeamento de caminhos de suítes.",
            reason="invalid_benchmark_suite_paths",
            invariant="F0-I03",
        )
    if not benchmark_suite_paths:
        raise ExperimentContractError(
            "benchmark_suite_paths não pode ser vazio.",
            reason="empty_benchmark_suite_paths",
            invariant="F0-I03",
        )
    resolved_seq: dict[str, Path] = {}
    for idx, raw_path in enumerate(benchmark_suite_paths):
        path = Path(raw_path)
        suite_key = f"{path.parent.name}/{path.name}" if path.parent.name else f"suite-{idx}"
        if suite_key in resolved_seq:
            suite_key = f"{suite_key}#{idx}"
        resolved_seq[suite_key] = path
    return resolved_seq


def _stream_file_sha256(path: Path, *, chunk_size_bytes: int) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size_bytes)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _collect_json_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            out.append(stripped)
    elif isinstance(value, Mapping):
        for key in sorted(value.keys(), key=str):
            _collect_json_strings(value[key], out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_json_strings(item, out)


def _iter_shard_document_tokens(path: Path, *, shard_id: str) -> list[list[str]]:
    is_jsonl = path.suffix.lower() == ".jsonl"
    documents: list[list[str]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if is_jsonl:
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ExperimentContractError(
                        f"Linha JSONL inválida no shard {shard_id!r} (linha {line_no}): {exc}",
                        reason="invalid_shard_jsonl",
                        invariant="F0-I03",
                    ) from exc
                if isinstance(parsed, str):
                    tokens = _normalize_contamination_tokens(parsed, f"shard[{shard_id}]")
                elif isinstance(parsed, Mapping):
                    keys = {str(k) for k in parsed.keys()}
                    primary_text: str | None = None
                    if keys <= _TEXT_WRAPPER_METADATA_KEYS:
                        for carrier in ("text", "content", "body", "document"):
                            candidate = parsed.get(carrier)
                            if isinstance(candidate, str):
                                primary_text = candidate
                                break
                    if primary_text is not None:
                        tokens = _normalize_contamination_tokens(primary_text, f"shard[{shard_id}]")
                    else:
                        # Registro estruturado (ex.: item completo de benchmark injetado no shard)
                        extracted: list[str] = []
                        _collect_json_strings(parsed, extracted)
                        combined = f"{stripped} {' '.join(extracted)}" if extracted else stripped
                        tokens = _normalize_contamination_tokens(combined, f"shard[{shard_id}]")
                else:
                    tokens = _normalize_contamination_tokens(stripped, f"shard[{shard_id}]")
            else:
                tokens = _normalize_contamination_tokens(stripped, f"shard[{shard_id}]")
            if tokens:
                documents.append(tokens)
    return documents


def _minhash_coefficients(num_permutations: int, seed: int) -> list[tuple[int, int]]:
    coeffs: list[tuple[int, int]] = []
    for idx in range(num_permutations):
        material = f"arkhe:f1:minhash:{seed}:{idx}".encode()
        digest = hashlib.blake2b(material, digest_size=16).digest()
        a_val = (int.from_bytes(digest[:8], "big") % (_MERSENNE_PRIME - 1)) + 1
        b_val = int.from_bytes(digest[8:16], "big") % _MERSENNE_PRIME
        coeffs.append((a_val, b_val))
    return coeffs


def _hash_shingle(shingle: tuple[str, ...]) -> int:
    digest = hashlib.blake2b(" ".join(shingle).encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % _MERSENNE_PRIME


def _compute_minhash_signature(
    tokens: Sequence[str],
    *,
    shingle_size: int,
    coefficients: Sequence[tuple[int, int]],
) -> tuple[int, ...]:
    shingles = _extract_token_ngrams(tokens, shingle_size)
    if not shingles:
        shingles = {tuple(tokens)}
    hashed_shingles = [_hash_shingle(shingle) for shingle in shingles]
    return tuple(
        min((a_val * h_val + b_val) % _MERSENNE_PRIME for h_val in hashed_shingles)
        for a_val, b_val in coefficients
    )


def _count_minhash_lsh_duplicates(
    documents: Sequence[Sequence[str]],
    config: MinHashLshConfig,
) -> int:
    if len(documents) < 2:
        return 0
    num_permutations = config.num_permutations
    num_bands = config.resolved_num_bands()
    rows_per_band = num_permutations // num_bands
    jaccard_threshold = config.jaccard_threshold
    coefficients = _minhash_coefficients(num_permutations, config.seed)

    signatures = [
        _compute_minhash_signature(
            doc_tokens,
            shingle_size=config.ngram_size,
            coefficients=coefficients,
        )
        for doc_tokens in documents
    ]

    buckets: dict[tuple[int, tuple[int, ...]], list[int]] = defaultdict(list)
    candidate_pairs: set[tuple[int, int]] = set()
    for doc_idx, sig in enumerate(signatures):
        for band_idx in range(num_bands):
            start = band_idx * rows_per_band
            band_key = (band_idx, sig[start : start + rows_per_band])
            prior_docs = buckets[band_key]
            for prev_idx in prior_docs:
                candidate_pairs.add((prev_idx, doc_idx))
            prior_docs.append(doc_idx)

    duplicate_pairs = 0
    for idx_a, idx_b in sorted(candidate_pairs):
        sig_a = signatures[idx_a]
        sig_b = signatures[idx_b]
        matches = sum(1 for val_a, val_b in zip(sig_a, sig_b, strict=True) if val_a == val_b)
        estimated_jaccard = matches / num_permutations
        if estimated_jaccard >= jaccard_threshold:
            duplicate_pairs += 1
    return duplicate_pairs


def _load_eval_suite_item_views(suite_name: str, suite_path: Path) -> list[list[list[str]]]:
    if not suite_path.is_file():
        raise ExperimentContractError(
            f"Suíte congelada de avaliação não encontrada em disco: {suite_path}",
            reason="benchmark_suite_not_found",
            invariant="F0-I03",
        )
    is_jsonl = suite_path.suffix.lower() == ".jsonl"
    items: list[list[list[str]]] = []
    with suite_path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            views: list[list[str]] = []
            raw_tokens = _normalize_contamination_tokens(stripped, f"benchmark[{suite_name}]")
            if raw_tokens:
                views.append(raw_tokens)
            if is_jsonl:
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ExperimentContractError(
                        f"Linha JSONL inválida na suíte {suite_name!r} (linha {line_no}): {exc}",
                        reason="invalid_benchmark_suite_jsonl",
                        invariant="F0-I03",
                    ) from exc
                extracted_strings: list[str] = []
                _collect_json_strings(parsed, extracted_strings)
                if extracted_strings:
                    val_tokens = _normalize_contamination_tokens(
                        " ".join(extracted_strings), f"benchmark[{suite_name}]"
                    )
                    if val_tokens and val_tokens != raw_tokens:
                        views.append(val_tokens)
            if views:
                items.append(views)
    if not items:
        raise ExperimentContractError(
            f"Suíte de avaliação congelada {suite_name!r} está vazia: {suite_path}",
            reason="empty_benchmark_suite",
            invariant="F0-I03",
        )
    return items


def _is_eval_item_contaminated(
    item_views: Sequence[Sequence[str]],
    *,
    train_ngrams: set[tuple[str, ...]],
    train_short_texts: set[str],
    ngram_size: int,
) -> bool:
    """Verifica se alguma visão normalizada de um item de avaliação colide com o corpus de treino."""
    for view_tokens in item_views:
        if len(view_tokens) < ngram_size:
            if " ".join(view_tokens) in train_short_texts:
                return True
        else:
            eval_ngrams = _extract_token_ngrams(view_tokens, ngram_size)
            if eval_ngrams & train_ngrams:
                return True
    return False


def _compute_item_level_contamination(
    eval_items_by_suite: Mapping[str, Sequence[Sequence[Sequence[str]]]],
    *,
    train_ngrams: set[tuple[str, ...]],
    train_short_texts: set[str],
    ngram_size: int,
) -> tuple[dict[str, float], int, int, float, float]:
    """Calcula a taxa de contaminação por item/documento e por suíte de avaliação."""
    suite_rates: dict[str, float] = {}
    total_eval_items = 0
    total_contaminated_items = 0

    for suite_name, eval_items in sorted(eval_items_by_suite.items()):
        suite_contaminated = sum(
            1
            for item_views in eval_items
            if _is_eval_item_contaminated(
                item_views,
                train_ngrams=train_ngrams,
                train_short_texts=train_short_texts,
                ngram_size=ngram_size,
            )
        )
        suite_total = len(eval_items)
        total_eval_items += suite_total
        total_contaminated_items += suite_contaminated
        suite_rates[suite_name] = (
            round((suite_contaminated / suite_total) * 100.0, 6) if suite_total > 0 else 0.0
        )

    eval_contamination_ratio = (
        total_contaminated_items / total_eval_items if total_eval_items > 0 else 0.0
    )
    eval_contamination_rate_pct = round(eval_contamination_ratio * 100.0, 6)
    return (
        suite_rates,
        total_contaminated_items,
        total_eval_items,
        eval_contamination_ratio,
        eval_contamination_rate_pct,
    )


def verify_pretraining_shards_on_disk_impl(
    contract: PretrainingDataTokenizerContract,
    shard_paths: Mapping[str, str | os.PathLike[str]],
    *,
    benchmark_suite_paths: (
        Sequence[str | os.PathLike[str]] | Mapping[str, str | os.PathLike[str]] | None
    ) = None,
    chunk_size_bytes: int = 65_536,
) -> ShardVerificationReport:
    """Executa verificação offline fail-closed de shards em disco (SHA-256, MinHash/LSH e contaminação)."""
    validate_pretraining_data_contract(contract)
    chunk_size = _require_strict_pos_int(chunk_size_bytes, "chunk_size_bytes", min_value=1)

    if not isinstance(shard_paths, Mapping):
        raise ExperimentContractError(
            "shard_paths deve ser mapeamento de shard_id para caminho de arquivo em disco.",
            reason="invalid_shard_paths",
            invariant="F0-I03",
        )

    canonical_contract = contract.to_canonical_dict()
    contract_digest = contract.canonical_digest()
    manifest_entries = {
        entry.shard_id.strip(): entry
        for entry in sorted(contract.shards, key=lambda item: item.shard_id.strip())
    }
    provided_paths = {str(k).strip(): Path(v) for k, v in shard_paths.items()}

    missing_ids = sorted(set(manifest_entries.keys()) - set(provided_paths.keys()))
    if missing_ids:
        raise ExperimentContractError(
            f"Shards do manifesto ausentes em shard_paths: {', '.join(missing_ids)}.",
            reason="missing_shard_path",
            invariant="F0-I03",
        )
    unexpected_ids = sorted(set(provided_paths.keys()) - set(manifest_entries.keys()))
    if unexpected_ids:
        raise ExperimentContractError(
            f"Shards não declarados no manifesto fornecidos em shard_paths: {', '.join(unexpected_ids)}.",
            reason="unexpected_shard_path",
            invariant="F0-I03",
        )

    contamination_cfg = canonical_contract["contamination_filter"]
    contamination_ngram_size = int(contamination_cfg["ngram_size"])
    max_overlap_ratio = float(contamination_cfg["max_overlap_ratio"])

    verified_shards: list[str] = []
    shard_digests: dict[str, str] = {}
    all_documents: list[list[str]] = []
    train_ngrams: set[tuple[str, ...]] = set()
    train_short_texts: set[str] = set()

    for shard_id in sorted(manifest_entries.keys()):
        entry = manifest_entries[shard_id]
        path = provided_paths[shard_id]
        if not path.is_file():
            raise ExperimentContractError(
                f"Arquivo de shard {shard_id!r} não encontrado em disco: {path}",
                reason="shard_file_not_found",
                invariant="F0-I03",
            )

        computed_sha256 = _stream_file_sha256(path, chunk_size_bytes=chunk_size)
        if not hmac.compare_digest(computed_sha256, entry.sha256):
            raise ExperimentContractError(
                f"Divergência de SHA-256 no shard {shard_id!r} em disco "
                f"(esperado={entry.sha256}, calculado={computed_sha256}).",
                reason="shard_sha256_mismatch",
                invariant="F0-I03",
            )

        verified_shards.append(shard_id)
        shard_digests[shard_id] = computed_sha256

        shard_docs = _iter_shard_document_tokens(path, shard_id=shard_id)
        for doc_tokens in shard_docs:
            all_documents.append(doc_tokens)
            train_short_texts.add(" ".join(doc_tokens))
            train_ngrams.update(_extract_token_ngrams(doc_tokens, contamination_ngram_size))

    duplicate_pairs_detected = _count_minhash_lsh_duplicates(all_documents, contract.minhash_lsh)

    resolved_suites = _resolve_benchmark_suites(benchmark_suite_paths)
    eval_items_by_suite = {
        suite_name: _load_eval_suite_item_views(suite_name, suite_path)
        for suite_name, suite_path in sorted(resolved_suites.items())
    }
    (
        suite_rates,
        total_contaminated_items,
        total_eval_items,
        eval_contamination_ratio,
        eval_contamination_rate_pct,
    ) = _compute_item_level_contamination(
        eval_items_by_suite,
        train_ngrams=train_ngrams,
        train_short_texts=train_short_texts,
        ngram_size=contamination_ngram_size,
    )

    draft_report = ShardVerificationReport(
        verified_shards=tuple(verified_shards),
        duplicate_pairs_detected=duplicate_pairs_detected,
        eval_contamination_rate_pct=eval_contamination_rate_pct,
        report_digest="",
        contract_digest=contract_digest,
        shard_digests=shard_digests,
        suite_contamination_rates_pct=suite_rates,
        documents_scanned=len(all_documents),
        contaminated_eval_items=total_contaminated_items,
        total_eval_items=total_eval_items,
    )
    report = replace(draft_report, report_digest=draft_report.compute_digest())

    if (
        max_overlap_ratio == 0.0 and total_contaminated_items > 0
    ) or eval_contamination_ratio > max_overlap_ratio:
        raise ExperimentContractError(
            "Contaminação de avaliação detectada em shards de pré-treino em disco "
            f"(eval_contamination_rate_pct={report.eval_contamination_rate_pct:.6f}%, "
            f"contaminated_items={total_contaminated_items}/{total_eval_items}, "
            f"max_overlap_ratio={max_overlap_ratio:.6f}).",
            reason="pretraining_eval_contamination_detected",
            invariant="F0-I03",
            eval_contamination_rate_pct=report.eval_contamination_rate_pct,
            report=report,
        )

    return report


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
    contract_digest = contract.canonical_digest()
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

    if not isinstance(eval_suite_paths, Mapping) or not eval_suite_paths:
        raise ExperimentContractError(
            "eval_suite_paths deve mapear ao menos uma suíte de avaliação em disco.",
            reason="empty_eval_suite_paths",
            invariant="F0-I03",
        )
    resolved_suites = _resolve_benchmark_suites(eval_suite_paths)
    for suite_name in resolved_suites:
        if suite_name.lower() not in excluded_suites:
            if fail_closed:
                raise ExperimentContractError(
                    f"Suíte de avaliação {suite_name!r} não está coberta em eval_sets_excluded.",
                    reason="uncovered_eval_suite",
                    invariant="F0-I03",
                )
            reasons.append("uncovered_eval_suite")

    eval_items_by_suite = {
        suite_name: _load_eval_suite_item_views(suite_name, suite_path)
        for suite_name, suite_path in sorted(resolved_suites.items())
    }

    missing_shards: list[str] = []
    hash_mismatches: list[str] = []
    contaminated_shards: list[str] = []
    verified_shard_ids: list[str] = []
    shard_digests: dict[str, str] = {}
    all_documents: list[list[str]] = []
    total_tokens = 0
    train_ngrams: set[tuple[str, ...]] = set()
    train_short_texts: set[str] = set()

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
        if not hmac.compare_digest(actual_sha256, entry.sha256):
            hash_mismatches.append(entry.shard_id)
            continue

        shard_docs = _iter_shard_document_tokens(shard_file, shard_id=entry.shard_id)
        shard_ngrams: set[tuple[str, ...]] = set()
        shard_short_texts: set[str] = set()
        for doc_tokens in shard_docs:
            all_documents.append(doc_tokens)
            short_text = " ".join(doc_tokens)
            shard_short_texts.add(short_text)
            train_short_texts.add(short_text)
            doc_ngrams = _extract_token_ngrams(doc_tokens, ngram_size)
            shard_ngrams.update(doc_ngrams)
            train_ngrams.update(doc_ngrams)

        if any(
            _is_eval_item_contaminated(
                item_views,
                train_ngrams=shard_ngrams,
                train_short_texts=shard_short_texts,
                ngram_size=ngram_size,
            )
            for eval_items in eval_items_by_suite.values()
            for item_views in eval_items
        ):
            contaminated_shards.append(entry.shard_id)

        verified_shard_ids.append(entry.shard_id)
        shard_digests[entry.shard_id] = actual_sha256
        total_tokens += entry.token_count

    duplicate_pairs_detected = _count_minhash_lsh_duplicates(all_documents, contract.minhash_lsh)

    if missing_shards:
        reasons.append("missing_shard_file")
    if hash_mismatches:
        reasons.append("shard_sha256_mismatch")

    (
        suite_rates,
        total_contaminated_items,
        total_eval_items,
        _eval_contamination_ratio,
        contamination_rate_pct,
    ) = _compute_item_level_contamination(
        eval_items_by_suite,
        train_ngrams=train_ngrams,
        train_short_texts=train_short_texts,
        ngram_size=ngram_size,
    )

    if contamination_rate_pct > 0.0 or contaminated_shards:
        reasons.append("eval_contamination_detected")

    unique_reasons = tuple(sorted(set(reasons)))
    passed = (
        not unique_reasons
        and len(verified_shard_ids) == len(contract.shards)
        and contamination_rate_pct == 0.0
    )

    draft_report = ShardVerificationReport(
        verified_shards=tuple(sorted(verified_shard_ids)),
        duplicate_pairs_detected=duplicate_pairs_detected,
        eval_contamination_rate_pct=contamination_rate_pct,
        report_digest="",
        contract_digest=contract_digest,
        shard_digests=shard_digests,
        suite_contamination_rates_pct=suite_rates,
        documents_scanned=len(all_documents),
        contaminated_eval_items=total_contaminated_items,
        total_eval_items=total_eval_items,
        total_tokens=total_tokens,
        eval_suites_checked=tuple(sorted(eval_items_by_suite.keys())),
        ngram_size=ngram_size,
        contaminated_shards=tuple(sorted(contaminated_shards)),
        hash_mismatches=tuple(sorted(hash_mismatches)),
        missing_shards=tuple(sorted(missing_shards)),
        pin_id=resolved_pin_id,
        pin_path=resolved_pin_path,
        passed=passed,
        reasons=unique_reasons,
    )
    report = replace(draft_report, report_digest=draft_report.compute_digest())

    if fail_closed and not report.passed:
        primary_reason = report.reasons[0] if report.reasons else "shard_verification_failed"
        raise ExperimentContractError(
            "Verificação offline de shards de pré-treino falhou "
            f"(reasons={list(report.reasons)}, "
            f"eval_contamination_rate_pct={report.eval_contamination_rate_pct:.6f}%).",
            reason=primary_reason,
            invariant="F0-I03",
            eval_contamination_rate_pct=report.eval_contamination_rate_pct,
            report=report,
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
    "verify_pretraining_shards_on_disk_impl",
    "verify_promoted_manifests",
    "verify_shards_on_disk",
]


if __name__ == "__main__":
    raise SystemExit(main())
