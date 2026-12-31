"""Roda o pipeline inteiro, em ordem, com manifesto de linhagem encadeado.

    python -I pipeline/run_all.py /caminho/para/memory.md out

Ou definindo `CORVO_CORPUS_PATH=/caminho/para/memory.md`.

Cada passagem e independente e pode rodar sozinha; esta garante a ordem,
emite `out/lineage_manifest.json` encadeando os 6 estágios e imprime o resumo.
Tudo e deterministico: mesma entrada, mesmos hashes.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import atoms  # noqa: E402
import attest  # noqa: E402
import lexicon  # noqa: E402
import normalize  # noqa: E402
import persona  # noqa: E402
import reasoning  # noqa: E402

import contracts as C  # noqa: E402

CORPUS_ENV_VAR = "CORVO_CORPUS_PATH"

STAGES = [
    ("normalize", lambda c, o: normalize.run(c, o)),
    ("atoms", lambda c, o: atoms.run(o)),
    ("lexicon", lambda c, o: lexicon.run(o)),
    ("reasoning", lambda c, o: reasoning.run(o)),
    ("persona", lambda c, o: persona.run(o)),
    ("attest", lambda c, o: attest.run(o)),
]


def _stage_artifacts(stage: str, corpus_path: str, out_dir: str) -> tuple[list[str], list[str]]:
    """Retorna `(entradas, saidas)` determinísticas de cada estágio."""
    if stage == "normalize":
        return (
            [corpus_path],
            [
                os.path.join(out_dir, "corpus", "normalized.jsonl"),
                os.path.join(out_dir, "corpus", "stats.json"),
            ],
        )
    if stage == "atoms":
        return (
            [os.path.join(out_dir, "corpus", "normalized.jsonl")],
            [
                os.path.join(out_dir, "memory", "atoms.jsonl"),
                os.path.join(out_dir, "memory", "atoms.restricted.jsonl"),
                os.path.join(out_dir, "memory", "topics.json"),
                os.path.join(out_dir, "memory", "index.json"),
            ],
        )
    if stage == "lexicon":
        return (
            [
                os.path.join(out_dir, "corpus", "normalized.jsonl"),
                os.path.join(out_dir, "corpus", "stats.json"),
            ],
            [os.path.join(out_dir, "persona", "lexicon.json")],
        )
    if stage == "reasoning":
        return (
            [
                os.path.join(out_dir, "corpus", "normalized.jsonl"),
                os.path.join(out_dir, "corpus", "stats.json"),
            ],
            [
                os.path.join(out_dir, "reasoning", "profile.json"),
                os.path.join(out_dir, "reasoning", "profile.md"),
            ],
        )
    if stage == "persona":
        return (
            [
                os.path.join(out_dir, "memory", "atoms.jsonl"),
                os.path.join(out_dir, "memory", "atoms.restricted.jsonl"),
                os.path.join(out_dir, "persona", "lexicon.json"),
                os.path.join(out_dir, "reasoning", "profile.json"),
                os.path.join(out_dir, "corpus", "normalized.jsonl"),
            ],
            [
                os.path.join(out_dir, "persona", "core.json"),
                os.path.join(out_dir, "persona", "exemplars.jsonl"),
                os.path.join(out_dir, "persona", "mode-mirror.md"),
                os.path.join(out_dir, "persona", "mode-advisor.md"),
            ],
        )
    if stage == "attest":
        return (
            [
                os.path.join(out_dir, "memory", "atoms.jsonl"),
                os.path.join(out_dir, "memory", "atoms.restricted.jsonl"),
            ],
            [
                os.path.join(out_dir, "attest", "wormgraph.jsonl"),
                os.path.join(out_dir, "attest", "ovb.json"),
                os.path.join(out_dir, "attest", "identity.json"),
                os.path.join(out_dir, "attest", "MANIFEST.sha256"),
            ],
        )
    raise ValueError(f"estágio desconhecido: {stage}")


def _stage_counts(stage: str, result: dict) -> tuple[int, int]:
    """Extrai `(row_count, pii_redacted_count)` do resultado do estágio."""
    if stage == "normalize":
        return int(result["kept_lines"]), int(result.get("pii_redacted_count", 0))
    if stage == "atoms":
        return int(result["public"]) + int(result["restricted"]), 0
    if stage == "lexicon":
        return int(result["base"]["signal_lines"]), 0
    if stage == "reasoning":
        return int(result["base"]["signal_lines"]), 0
    if stage == "persona":
        fonte = result["fonte"]
        return (
            int(fonte["atomos_admitidos_publico"]) + int(fonte["atomos_admitidos_restrito"]),
            0,
        )
    if stage == "attest":
        return int(result["nodes"]), 0
    raise ValueError(f"estágio desconhecido: {stage}")


def resolve_corpus_path(argv: Sequence[str] | None = None) -> str:
    """Resolve o caminho do corpus via CLI ou `CORVO_CORPUS_PATH` (fail-closed)."""
    args = list(sys.argv[1:] if argv is None else argv)
    corpus = args[0].strip() if args and isinstance(args[0], str) else ""
    if not corpus:
        corpus = os.environ.get(CORPUS_ENV_VAR, "").strip()
    if not corpus:
        raise ValueError(
            f"caminho do corpus obrigatório: informe via argumento CLI ou variável {CORPUS_ENV_VAR}"
        )
    if not os.path.isfile(corpus):
        raise FileNotFoundError(f"corpus não encontrado: {corpus}")
    return corpus


def validate_serialized_lineage_manifest(
    manifest_path: str,
    expected_manifest: C.PipelineLineageManifest | None = None,
) -> C.PipelineLineageManifest:
    """Valida roundtrip fail-closed de `lineage_manifest.json` (JSON estrito + anti-placeholder)."""
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            raw = fh.read()
    except UnicodeDecodeError as exc:
        raise C.SchemaValidationError(
            f"UTF-8 inválido em {os.path.basename(manifest_path)}: {exc}"
        ) from exc
    parsed_data = C.loads_strict_json(raw)
    parsed_manifest = C.PipelineLineageManifest.from_dict(parsed_data)
    roundtrip_sha256 = C._require_sha256(
        parsed_manifest.manifest_sha256(), "roundtrip_manifest_sha256"
    )
    if expected_manifest is not None:
        expected_sha256 = C._require_sha256(expected_manifest.manifest_sha256(), "manifest_sha256")
        if (
            parsed_manifest.to_dict() != expected_manifest.to_dict()
            or roundtrip_sha256 != expected_sha256
        ):
            raise C.SchemaValidationError(
                "falha na validação roundtrip de lineage_manifest.json: manifesto divergente"
            )
    return parsed_manifest


def run_pipeline(corpus_path: str, out_dir: str) -> C.PipelineLineageManifest:
    """Executa os 6 estágios do pipeline e grava `out/lineage_manifest.json`."""
    if not os.path.isfile(corpus_path):
        raise FileNotFoundError(f"corpus não encontrado: {corpus_path}")
    os.makedirs(out_dir, exist_ok=True)

    print(f"corpus: {os.path.abspath(corpus_path)}")
    print(f"saida : {os.path.abspath(out_dir)}")
    print()
    t_all = time.time()
    results: dict[str, dict] = {}
    entries: list[C.StageLineageEntry] = []
    parent_sha256: str | None = None

    for name, fn in STAGES:
        t = time.time()
        in_paths, out_paths = _stage_artifacts(name, corpus_path, out_dir)
        input_sha256 = C.hash_artifacts(in_paths)
        result = fn(corpus_path, out_dir)
        results[name] = result
        output_sha256 = C.hash_artifacts(out_paths)
        row_count, pii_redacted_count = _stage_counts(name, result)
        entry = C.StageLineageEntry(
            stage=name,
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            parent_stage_sha256=parent_sha256,
            row_count=row_count,
            pii_redacted_count=pii_redacted_count,
        )
        entries.append(entry)
        parent_sha256 = output_sha256
        print(f"  -> {name} em {time.time() - t:.1f}s")
        print()

    manifest = C.PipelineLineageManifest(stages=tuple(entries))
    manifest_path = os.path.join(out_dir, "lineage_manifest.json")
    manifest_sha256 = C._require_sha256(manifest.manifest_sha256(), "manifest_sha256")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        fh.write(manifest.to_canonical_json())
    validate_serialized_lineage_manifest(manifest_path, manifest)

    ident = results["attest"]
    print("=" * 66)
    print(f"agent_identity : {ident['agent_identity']}")
    print(f"mmr_root       : {ident['mmr_root']}")
    print(f"trust_root_id  : {ident['trust_root_id']}")
    print(
        f"nos            : {ident['nodes']} (Allow {ident['allows']} / Reject {ident['rejects']})"
    )
    print(f"verificacao    : {'OK' if ident['verification']['ok'] else 'FALHOU'}")
    print(f"linhagem       : {manifest_path} ({len(manifest.stages)} estagios)")
    print(f"manifest_sha256: {manifest_sha256}")
    print(f"total          : {time.time() - t_all:.1f}s")
    print("=" * 66)
    return manifest


def main(argv: Sequence[str] | None = None):
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        corpus = resolve_corpus_path(args)
    except (ValueError, FileNotFoundError) as exc:
        sys.exit(str(exc))

    out = (
        args[1]
        if len(args) > 1
        else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "out")
    )
    return run_pipeline(corpus, out)


if __name__ == "__main__":
    main()
