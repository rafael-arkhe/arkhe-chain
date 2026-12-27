#!/usr/bin/env python3
"""Benchmark comparativo de fertilidade BPE byte-level (32k/64k/128k) sobre corpus congelado pt-BR.

Treina e compara tokenizers BPE byte-level usando Hugging Face `tokenizers` sobre os
shards F1 de pré-treino, serializa cada `tokenizer.json` congelado com digest SHA-256
determinístico, mede `pt_br_fertility` e `code_fertility` sobre o corpus congelado
(`cognition/benchmarks/v2/ptbr_tech_code_fertility.jsonl`) e emite o relatório
canônico `TokenizerFertilityBenchmarkReport` junto ao `FrozenBpeTokenizerSpec` correspondente.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
ARKHE_RUNTIME_ROOT = Path(__file__).resolve().parents[1]
if str(ARKHE_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_ROOT))

from arkhe_runtime.experiment_contract import (  # noqa: E402
    DEFAULT_BENCHMARK_VOCAB_SIZES,
    DEFAULT_MAX_PT_BR_FERTILITY,
    PRETRAINING_1B_PLUS_VOCAB_RANGE,
    PRETRAINING_SUB_1B_VOCAB_RANGE,
    ExperimentContractError,
    FrozenBpeTokenizerSpec,
    ShardManifestEntry,
    TokenizerFertilityBenchmarkReport,
    TokenizerFertilityEntry,
    measure_bpe_tokenizer_fertility,
    strict_json_loads,
)

DEFAULT_CORPUS_PATH = (
    REPO_ROOT / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
)
DEFAULT_CORPUS_ID = "ptbr_tech_code_fertility.v2"
DEFAULT_SPECIAL_TOKENS: tuple[str, ...] = (
    "<|endoftext|>",
    "<|pad|>",
    "<|unk|>",
    "<|bos|>",
    "<|eos|>",
)


def _import_hf_tokenizers() -> tuple[Any, Any, Any, Any, Any, Any]:
    """Importa componentes de treinamento BPE da biblioteca Hugging Face `tokenizers`."""
    try:
        from tokenizers import Tokenizer, decoders, models, pre_tokenizers, processors, trainers
    except ImportError as exc:
        raise RuntimeError(
            "A biblioteca Hugging Face `tokenizers` com suporte a `trainers.BpeTrainer` "
            "(ex.: tokenizers==0.23.3) é obrigatória para executar o benchmark BPE."
        ) from exc
    return Tokenizer, decoders, models, pre_tokenizers, processors, trainers


def vocab_label_for_size(vocab_size: int) -> str:
    """Converte tamanho inteiro de vocabulário em rótulo legível (ex.: 32000 -> '32k')."""
    if isinstance(vocab_size, bool) or not isinstance(vocab_size, int) or vocab_size <= 0:
        raise ExperimentContractError(
            f"vocab_size deve ser inteiro positivo: {vocab_size!r}",
            reason="invalid_vocab_size",
            invariant="F0-I03",
        )
    if vocab_size % 1000 == 0:
        return f"{vocab_size // 1000}k"
    return str(vocab_size)


def load_fertility_corpus(corpus_path: Path) -> tuple[list[str], list[str], str]:
    """Carrega corpus JSONL congelado separado em `pt-BR` e `code` e retorna seu SHA-256."""
    if not corpus_path.is_file():
        raise FileNotFoundError(f"Corpus congelado não encontrado: {corpus_path}")
    raw_bytes = corpus_path.read_bytes()
    corpus_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    pt_br_texts: list[str] = []
    code_texts: list[str] = []
    for line_no, raw_line in enumerate(raw_bytes.decode("utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            record = strict_json_loads(stripped)
        except ExperimentContractError as exc:
            raise ExperimentContractError(
                f"Linha {line_no} inválida no corpus congelado {corpus_path}: {exc}",
                reason=exc.reason,
                invariant=exc.invariant,
            ) from exc
        if not isinstance(record, dict):
            raise ValueError(f"Linha {line_no} do corpus congelado deve ser objeto JSON.")
        domain = str(record.get("domain", "")).strip().lower()
        text = record.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Linha {line_no} do corpus congelado possui campo 'text' vazio.")
        if domain == "pt-br":
            pt_br_texts.append(text)
        elif domain == "code":
            code_texts.append(text)
        elif domain == "digits":
            continue
        else:
            raise ValueError(
                f"Domínio não suportado na linha {line_no} do corpus congelado: {domain!r}"
            )

    if not pt_br_texts or not code_texts:
        raise ValueError("Corpus congelado deve conter registros não vazios para 'pt-BR' e 'code'.")
    return pt_br_texts, code_texts, corpus_sha256


def load_f1_shard_texts(
    shard_paths: Sequence[Path],
) -> tuple[list[str], tuple[ShardManifestEntry, ...]]:
    """Carrega textos dos shards F1 (`.txt` ou `.jsonl`) e constrói `ShardManifestEntry`."""
    if not shard_paths:
        raise ExperimentContractError(
            "Informe ao menos um shard F1 para treinar os tokenizers BPE.",
            reason="empty_shards",
            invariant="F0-I03",
        )

    all_texts: list[str] = []
    entries: list[ShardManifestEntry] = []
    for index, shard_path in enumerate(shard_paths, start=1):
        if not shard_path.is_file():
            raise FileNotFoundError(f"Shard F1 não encontrado: {shard_path}")
        raw_bytes = shard_path.read_bytes()
        shard_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        decoded = raw_bytes.decode("utf-8")

        shard_texts: list[str] = []
        if shard_path.suffix.lower() == ".jsonl":
            for line_no, raw_line in enumerate(decoded.splitlines(), start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    record = strict_json_loads(stripped)
                except ExperimentContractError as exc:
                    raise ExperimentContractError(
                        f"Shard JSONL {shard_path} linha {line_no} inválido sob disciplina F0.1: {exc}",
                        reason=exc.reason,
                        invariant=exc.invariant,
                    ) from exc
                if not isinstance(record, dict) or not isinstance(record.get("text"), str):
                    raise ValueError(
                        f"Shard JSONL {shard_path} linha {line_no} deve conter campo 'text'."
                    )
                text = record["text"].strip()
                if text:
                    shard_texts.append(text)
        else:
            shard_texts = [line.strip() for line in decoded.splitlines() if line.strip()]

        if not shard_texts:
            raise ValueError(f"Shard F1 vazio (sem textos utilizáveis): {shard_path}")

        word_count = sum(len(text.split()) for text in shard_texts)
        if word_count <= 0:
            raise ValueError(f"Shard F1 sem palavras contáveis: {shard_path}")

        shard_id = shard_path.stem or f"f1-shard-{index:04d}"
        entries.append(
            ShardManifestEntry(
                shard_id=shard_id,
                sha256=shard_sha256,
                token_count=word_count,
            )
        )
        all_texts.extend(shard_texts)

    return all_texts, tuple(entries)


def train_byte_level_bpe_tokenizer(
    texts: Sequence[str],
    *,
    vocab_size: int,
    min_frequency: int = 2,
    special_tokens: Sequence[str] = DEFAULT_SPECIAL_TOKENS,
    split_digits: bool = True,
) -> tuple[Any, bytes, str]:
    """Treina um tokenizer BPE byte-level com `tokenizers` e congela `tokenizer.json`."""
    Tokenizer, decoders, models, pre_tokenizers, processors, trainers = _import_hf_tokenizers()

    tokenizer = Tokenizer(models.BPE(unk_token="<|unk|>"))
    if split_digits:
        tokenizer.pre_tokenizer = pre_tokenizers.Sequence(
            [
                pre_tokenizers.Digits(individual_digits=True),
                pre_tokenizers.ByteLevel(add_prefix_space=False),
            ]
        )
    else:
        tokenizer.pre_tokenizer = pre_tokenizers.ByteLevel(add_prefix_space=False)
    tokenizer.decoder = decoders.ByteLevel()
    tokenizer.post_processor = processors.ByteLevel(trim_offsets=False)

    trainer = trainers.BpeTrainer(
        vocab_size=vocab_size,
        min_frequency=min_frequency,
        special_tokens=list(special_tokens),
        initial_alphabet=pre_tokenizers.ByteLevel.alphabet(),
        show_progress=False,
    )
    tokenizer.train_from_iterator(texts, trainer=trainer)

    parsed = strict_json_loads(tokenizer.to_str())
    frozen_bytes = (json.dumps(parsed, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode(
        "utf-8"
    )
    frozen_sha256 = hashlib.sha256(frozen_bytes).hexdigest()
    return tokenizer, frozen_bytes, frozen_sha256


def _select_vocab_size_for_scale(
    entries: Sequence[TokenizerFertilityEntry],
    *,
    model_scale_billions: float,
    explicit_vocab_size: int | None,
) -> int:
    if explicit_vocab_size is not None:
        return explicit_vocab_size
    min_vocab, max_vocab = (
        PRETRAINING_SUB_1B_VOCAB_RANGE
        if model_scale_billions < 1.0
        else PRETRAINING_1B_PLUS_VOCAB_RANGE
    )
    eligible = [entry for entry in entries if min_vocab <= entry.vocab_size <= max_vocab]
    if not eligible:
        raise ExperimentContractError(
            f"Nenhum tamanho de vocabulário avaliado está na faixa [{min_vocab}, {max_vocab}] "
            f"para escala {model_scale_billions}B.",
            reason="vocab_size_out_of_scale_band",
            invariant="F0-I03",
        )
    best = min(
        eligible,
        key=lambda item: (item.pt_br_fertility, item.code_fertility, item.vocab_size),
    )
    return best.vocab_size


def run_bpe_fertility_benchmark(
    *,
    shard_paths: Sequence[Path],
    output_dir: Path,
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    corpus_id: str = DEFAULT_CORPUS_ID,
    vocab_sizes: Sequence[int] = DEFAULT_BENCHMARK_VOCAB_SIZES,
    model_scale_billions: float = 3.0,
    selected_vocab_size: int | None = None,
    max_pt_br_fertility: float = DEFAULT_MAX_PT_BR_FERTILITY,
    min_frequency: int = 2,
    require_single_digit_split: bool = True,
) -> tuple[TokenizerFertilityBenchmarkReport, FrozenBpeTokenizerSpec, dict[str, Path]]:
    """Executa o benchmark comparativo 32k/64k/128k e grava artefatos congelados em disco."""
    if not vocab_sizes:
        raise ExperimentContractError(
            "Informe ao menos um tamanho de vocabulário para o benchmark.",
            reason="empty_fertility_results",
            invariant="F0-I03",
        )

    _, _, corpus_sha256 = load_fertility_corpus(corpus_path)
    training_texts, shard_entries = load_f1_shard_texts(shard_paths)

    output_dir.mkdir(parents=True, exist_ok=True)

    results: list[TokenizerFertilityEntry] = []
    frozen_bytes_by_vocab: dict[int, bytes] = {}
    measured_reports_by_vocab: dict[int, Any] = {}
    artifact_paths: dict[str, Path] = {}

    for vocab_size in vocab_sizes:
        label = vocab_label_for_size(vocab_size)
        tokenizer, frozen_bytes, frozen_sha256 = train_byte_level_bpe_tokenizer(
            training_texts,
            vocab_size=vocab_size,
            min_frequency=min_frequency,
            split_digits=require_single_digit_split,
        )
        tokenizer_file = output_dir / f"tokenizer_{label}.json"
        tokenizer_file.write_bytes(frozen_bytes)
        artifact_paths[label] = tokenizer_file
        frozen_bytes_by_vocab[vocab_size] = frozen_bytes

        def _encode_tokens(text: str, _tok: Any = tokenizer) -> list[str]:
            return list(_tok.encode(text).tokens)

        measured_report = measure_bpe_tokenizer_fertility(
            _encode_tokens,
            corpus_path=corpus_path,
            expected_corpus_sha256=corpus_sha256,
            vocab_size=vocab_size,
        )
        measured_reports_by_vocab[vocab_size] = measured_report
        results.append(
            TokenizerFertilityEntry(
                vocab_label=label,
                vocab_size=vocab_size,
                actual_vocab_size=tokenizer.get_vocab_size(),
                pt_br_fertility=measured_report.pt_br_fertility,
                code_fertility=measured_report.code_fertility,
                frozen_sha256=frozen_sha256,
                tokenizer_path=str(tokenizer_file),
                supported_domains=("pt-BR", "code"),
                max_pt_br_fertility=max_pt_br_fertility,
                fertility_report_digest=measured_report.report_digest,
                corpus_sha256=measured_report.corpus_sha256,
                single_digit_split_rate=measured_report.single_digit_split_rate,
            )
        )

    chosen_vocab = _select_vocab_size_for_scale(
        results,
        model_scale_billions=model_scale_billions,
        explicit_vocab_size=selected_vocab_size,
    )
    report = TokenizerFertilityBenchmarkReport(
        corpus_id=corpus_id,
        corpus_sha256=corpus_sha256,
        shards=shard_entries,
        results=tuple(results),
        selected_vocab_size=chosen_vocab,
        model_scale_billions=model_scale_billions,
    )
    winner_measured_report = measured_reports_by_vocab[chosen_vocab]
    spec = report.selected_tokenizer_spec(
        max_pt_br_fertility=max_pt_br_fertility,
        require_measured=True,
        require_single_digit_split=require_single_digit_split,
    )
    canonical_report = report.to_canonical_dict()
    canonical_report["selected_tokenizer_spec"] = spec.to_canonical_dict()
    canonical_report["measured_fertility_report"] = winner_measured_report.to_canonical_dict()

    selected_tokenizer_path = output_dir / "tokenizer.json"
    selected_tokenizer_path.write_bytes(frozen_bytes_by_vocab[chosen_vocab])
    artifact_paths["selected_tokenizer"] = selected_tokenizer_path

    report_path = output_dir / "fertility_report.json"
    report_path.write_text(
        json.dumps(canonical_report, sort_keys=True, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    artifact_paths["report"] = report_path
    return report, spec, artifact_paths


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói parser CLI para o benchmark comparativo de fertilidade BPE."""
    parser = argparse.ArgumentParser(
        description=(
            "Treina e compara tokenizers BPE byte-level (32k/64k/128k) sobre shards F1 "
            "e emite relatório JSON de fertilidade pt-BR/code com FrozenBpeTokenizerSpec."
        )
    )
    parser.add_argument(
        "--shards",
        type=Path,
        nargs="+",
        default=[DEFAULT_CORPUS_PATH],
        help="Caminhos dos shards F1 (.txt ou .jsonl) usados para treinar o BPE.",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=DEFAULT_CORPUS_PATH,
        help="Caminho do corpus JSONL congelado para medição de fertilidade pt-BR e code.",
    )
    parser.add_argument(
        "--corpus-id",
        default=DEFAULT_CORPUS_ID,
        help="Identificador lógico do corpus congelado.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Diretório de saída para tokenizer.json congelado e fertility_report.json.",
    )
    parser.add_argument(
        "--ci-check",
        action="store_true",
        help=(
            "Executa verificação autocontida de CI em diretório temporário (quando --output-dir "
            "não é informado) e valida o FrozenBpeTokenizerSpec medido fail-closed."
        ),
    )
    parser.add_argument(
        "--vocab-sizes",
        type=int,
        nargs="+",
        default=None,
        help="Tamanhos de vocabulário comparados (padrão: 32000 64000 128000).",
    )
    parser.add_argument(
        "--model-scale-billions",
        type=float,
        default=3.0,
        help="Escala do modelo em bilhões de parâmetros para validar a faixa de vocabulário F1.",
    )
    parser.add_argument(
        "--selected-vocab-size",
        type=int,
        default=None,
        help="Tamanho de vocabulário selecionado explicitamente para gerar tokenizer.json.",
    )
    parser.add_argument(
        "--max-pt-br-fertility",
        type=float,
        default=DEFAULT_MAX_PT_BR_FERTILITY,
        help="Teto máximo permitido de fertilidade pt-BR no FrozenBpeTokenizerSpec.",
    )
    parser.add_argument(
        "--min-frequency",
        type=int,
        default=None,
        help="Frequência mínima de fusão BPE passada ao BpeTrainer (padrão: 2; em --ci-check: 1).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do benchmark comparativo de fertilidade BPE."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.output_dir is None and not args.ci_check:
        parser.error("--output-dir é obrigatório quando --ci-check não é informado.")

    vocab_sizes = (
        tuple(args.vocab_sizes)
        if args.vocab_sizes is not None
        else ((32_000, 64_000) if args.ci_check else DEFAULT_BENCHMARK_VOCAB_SIZES)
    )
    resolved_min_frequency = (
        args.min_frequency if args.min_frequency is not None else (1 if args.ci_check else 2)
    )

    def _run_with_dir(target_dir: Path) -> TokenizerFertilityBenchmarkReport:
        report, spec, _artifacts = run_bpe_fertility_benchmark(
            shard_paths=args.shards,
            output_dir=target_dir,
            corpus_path=args.corpus,
            corpus_id=args.corpus_id,
            vocab_sizes=vocab_sizes,
            model_scale_billions=args.model_scale_billions,
            selected_vocab_size=args.selected_vocab_size,
            max_pt_br_fertility=args.max_pt_br_fertility,
            min_frequency=resolved_min_frequency,
        )
        if not spec.measured_from_report or spec.fertility_report_digest is None:
            raise ExperimentContractError(
                "Spec emitido pelo benchmark deve conter relatório medido íntegro.",
                reason="unmeasured_tokenizer_fertility",
                invariant="F0-I03",
            )
        return report

    if args.output_dir is None:
        with tempfile.TemporaryDirectory(prefix="arkhe-bpe-fertility-ci-") as tmp_dir:
            report = _run_with_dir(Path(tmp_dir))
    else:
        report = _run_with_dir(args.output_dir)
    print(json.dumps(report.to_canonical_dict(), sort_keys=True, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
