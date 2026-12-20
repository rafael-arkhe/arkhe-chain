"""Verificador offline determinístico em disco de shards de pré-treino (Fase F1).

Implementa verificação fail-closed para arquivos de shards JSONL/TXT em disco:
- Streaming SHA-256 confrontado com `ShardManifestEntry.sha256` (qualquer mutação de 1 byte falha);
- Deduplicação determinística MinHash/LSH parametrizada por `MinHashLshConfig`
  (`num_permutations`, `num_bands`, `jaccard_threshold`, `seed`);
- Varredura de n-gramas contra as suítes congeladas `cognition/benchmarks/v1/suite.jsonl`
  e `cognition/benchmarks/v2/suite.jsonl`, reportando `eval_contamination_rate_pct` e
  `report_digest` determinístico.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    MinHashLshConfig,
    PretrainingDataTokenizerContract,
    ShardVerificationReport,
    _extract_token_ngrams,
    _normalize_contamination_tokens,
    _require_non_empty_str,
    _require_strict_pos_int,
    validate_pretraining_data_contract,
)

_MERSENNE_PRIME = (1 << 61) - 1
_TEXT_CARRIER_KEYS = frozenset({"text", "content", "body", "document"})
_TEXT_WRAPPER_METADATA_KEYS = _TEXT_CARRIER_KEYS | frozenset({"id", "doc_id", "source", "lang"})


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
    suite_rates: dict[str, float] = {}
    total_eval_items = 0
    total_contaminated_items = 0

    for suite_name, suite_path in sorted(resolved_suites.items()):
        eval_items = _load_eval_suite_item_views(suite_name, suite_path)
        suite_contaminated = 0
        for item_views in eval_items:
            contaminated = False
            for view_tokens in item_views:
                if len(view_tokens) < contamination_ngram_size:
                    if " ".join(view_tokens) in train_short_texts:
                        contaminated = True
                        break
                else:
                    eval_ngrams = _extract_token_ngrams(view_tokens, contamination_ngram_size)
                    if eval_ngrams & train_ngrams:
                        contaminated = True
                        break
            if contaminated:
                suite_contaminated += 1
        suite_total = len(eval_items)
        total_eval_items += suite_total
        total_contaminated_items += suite_contaminated
        suite_rates[suite_name] = round((suite_contaminated / suite_total) * 100.0, 6)

    eval_contamination_ratio = (
        total_contaminated_items / total_eval_items if total_eval_items > 0 else 0.0
    )
    eval_contamination_rate_pct = round(eval_contamination_ratio * 100.0, 6)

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


__all__ = ["verify_pretraining_shards_on_disk_impl"]
