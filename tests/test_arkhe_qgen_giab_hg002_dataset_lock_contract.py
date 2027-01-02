"""Testes consumidores fail-closed para o contrato ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.

Guardrail mecânico:
  - Qualquer remoção, movimentação ou adulteração de
    `docs/contracts/ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md` ou do schema
    `docs/contracts/ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-001.schema.json` (alteração de qualquer uma
    das 38 flags de estado final, injeção de digest SHA-256 fora da allowlist estrita de
    evidência documental/secundária, omissão de níveis epistêmicos, campos FASTQ, estados de
    integridade, portões DL-G01..G08, testes QGEN-DL-AT-001..022 ou bloqueadores DL-B01..B17,
    ou mistura entre `GIAB_V4.2.1` e `GIAB_V5.0Q`) falha esta suíte imediatamente.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md"
SCHEMA_PATH = (
    REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-001.schema.json"
)
DRAFT_2020_12_META_SCHEMA = "https://json-schema.org/draft/2020-12/schema"

DEEPVARIANT_DOCUMENTARY_DIGEST_HEX = (
    "962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6"
)
GATK_REGISTRY_API_DIGEST_HEX = "7da5cf586e1c463f0c72908f9ac7dec8c29e37912c82d6e7b3c250f27fcb3891"
BWA_MEM2_REGISTRY_API_DIGEST_HEX = (
    "374f4b910b4b04d32772fccd4cab1cdcd0758356856a960cfa8b1edebfd38c9f"
)
SAMTOOLS_REGISTRY_API_DIGEST_HEX = (
    "d9652375d1cccafca56738b2c7c4fe6c5234dd798af3c3874f96f5f49f92c8a1"
)
BCFTOOLS_REGISTRY_API_DIGEST_HEX = (
    "8c35865074cbcbeb59217e9cf1f7819ccc12301811bf0c086d57b364f3fa175b"
)
HTSLIB_REGISTRY_API_DIGEST_HEX = "23684fce065fca67fbfd8bba5c0cb8a8efa21cdb2035d6d13c1097bd94be55f7"
HAPPY_REGISTRY_API_DIGEST_HEX = "d63b963a6cb01b4830393b22369e7b91d298e4156dde353739e74e4cfa4f96d0"
TRIO_SEQUENCE_INDEX_SHA256_HEX = "217cc110c3e1fe5170c8af4c69523fffc75c6745603a717776cba290fe71aee2"
HG002_SEQUENCE_INDEX_SHA256_HEX = "347040966e16a6c29b07336a8caefd43584fe24c1cee39459bbc9302769d1585"
TRUTH_VCF_SECONDARY_MD5_HEX = "dc750b3807d4af1f7ffec852e9c2f771"

ALLOWED_SHA256_HEX: frozenset[str] = frozenset(
    {
        DEEPVARIANT_DOCUMENTARY_DIGEST_HEX,
        GATK_REGISTRY_API_DIGEST_HEX,
        BWA_MEM2_REGISTRY_API_DIGEST_HEX,
        SAMTOOLS_REGISTRY_API_DIGEST_HEX,
        BCFTOOLS_REGISTRY_API_DIGEST_HEX,
        HTSLIB_REGISTRY_API_DIGEST_HEX,
        HAPPY_REGISTRY_API_DIGEST_HEX,
        TRIO_SEQUENCE_INDEX_SHA256_HEX,
        HG002_SEQUENCE_INDEX_SHA256_HEX,
    }
)
ALLOWED_SHA256_PREFIXED: frozenset[str] = frozenset(
    {
        f"sha256:{DEEPVARIANT_DOCUMENTARY_DIGEST_HEX}",
        f"sha256:{GATK_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{BWA_MEM2_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{SAMTOOLS_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{BCFTOOLS_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{HTSLIB_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{HAPPY_REGISTRY_API_DIGEST_HEX}",
        f"sha256:{TRIO_SEQUENCE_INDEX_SHA256_HEX}",
        f"sha256:{HG002_SEQUENCE_INDEX_SHA256_HEX}",
    }
)
ALLOWED_MD5_HEX: frozenset[str] = frozenset({TRUTH_VCF_SECONDARY_MD5_HEX})

FINAL_STATE_FLAGS: dict[str, str] = {
    "DOCUMENT": "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1",
    "DOCUMENT_STATUS": "SPECIFIED_DRAFT",
    "DOCUMENT_AUTHORIZATION": "AUTHORIZED",
    "SAMPLE": "HG002_NA24385",
    "READ_DATASET": "ILLUMINA_WGS_2X250",
    "EXPECTED_READ_PAIRS": "34",
    "EXPECTED_FASTQ_FILES": "68",
    "FASTQ_INVENTORY": "MULTI_CHANNEL_COUNT_REPRODUCED",
    "FASTQ_SIZES": "NOT_OBSERVED",
    "FASTQ_SHA256": "NOT_COMPUTED",
    "REFERENCE": "GRCH38",
    "REFERENCE_ACCESSION": "GCA_000001405.15",
    "REFERENCE_PROFILE": "NO_ALT_ANALYSIS_SET",
    "REFERENCE_SHA256": "NOT_COMPUTED",
    "TRUTH_SET": "GIAB_V4.2.1",
    "TRUTH_SET_ROLE": "LEGACY_COMPATIBILITY_TRACK",
    "TRUTH_VCF_SHA256": "NOT_COMPUTED",
    "TRUTH_TBI_SHA256": "NOT_COMPUTED",
    "TRUTH_BED_SHA256": "NOT_COMPUTED",
    "DEEPVARIANT_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "GATK_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "BWA_MEM2_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "SAMTOOLS_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "BCFTOOLS_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "HTSLIB_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "MODEL_SHA256": "NOT_COMPUTED",
    "DATASET_ACQUISITION": "NOT_AUTHORIZED",
    "DATASET_INTEGRITY": "NOT_VERIFIED",
    "ASSEMBLY_COMPATIBILITY": "NOT_VERIFIED",
    "FORMAT_COMPATIBILITY": "NOT_TESTED",
    "DATASET_LOCK": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXECUTION": "NOT_AUTHORIZED",
    "CPU_GPU_ALLOCATION": "NONE",
    "TESTS": "NOT_RUN",
    "RESULTS": "NONE",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_VEREDITO = (
    "SPECIFICATION_PARTIALLY_COMPLETE | DOCUMENTARY_IDENTITIES_PARTIALLY_FIXED | "
    "CRYPTOGRAPHIC_LOCK_NOT_ESTABLISHED | EXECUTION_NOT_AUTHORIZED"
)

EPISTEMIC_LEVEL_TOKENS: tuple[str, ...] = (
    "Identidade selecionada",
    "Integridade publicada / evidência documental",
    "Integridade verificada localmente",
    "Lock criptográfico",
)

EXPECTED_EPISTEMIC_LEVEL_CODES: tuple[str, ...] = (
    "IDENTIDADE_SELECIONADA",
    "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
    "INTEGRIDADE_VERIFICADA_LOCALMENTE",
    "LOCK_CRIPTOGRAFICO",
)

MANDATORY_DOCUMENTARY_TOKENS: tuple[str, ...] = (
    "QGEN-SRQ-001",
    "sequence.index.AJtrio_Illumina_2x250bps_06012016_updated",
    "sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002",
    TRIO_SEQUENCE_INDEX_SHA256_HEX,
    HG002_SEQUENCE_INDEX_SHA256_HEX,
    "004to016corrected.md5sum",
    "md5_orig",
    "csv.DictReader",
    "Thu, 06 Apr 2023 19:08:29 GMT",
    "Thu, 06 Apr 2023 19:10:19 GMT",
    "NIST_Illumina_2x250bps/reads/",
    "GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz",
    "ALT_CONTIGS=EXCLUDED",
    "HS38D1_DECOYS=EXCLUDED",
    "HLA_DECOY_SEQUENCES=NOT_INCLUDED",
    "GRCh38_full_analysis_set_plus_decoy_hla.fa",
    f"TRUTH_VCF_SOURCE_MD5_REPORTED={TRUTH_VCF_SECONDARY_MD5_HEX}",
    "GIAB_V5.0Q",
    "T2T_HG002_V1.1",
    "google/deepvariant:1.10.0",
    "linux/amd64",
    f"OCI_MANIFEST_DIGEST=sha256:{DEEPVARIANT_DOCUMENTARY_DIGEST_HEX}",
    "REGISTRY_SOURCE=DOCKER_HUB",
    "https://hub.docker.com/v2/repositories/google/deepvariant/tags/1.10.0",
    "https://registry-1.docker.io/v2/google/deepvariant/manifests/1.10.0",
    "full_size=2105718981",
    "Content-Length: 3056",
    "LOCAL_PULL=NOT_PERFORMED",
    "LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED",
    "broadinstitute/gatk:4.7.0.0",
    f"OCI_DIGEST=sha256:{GATK_REGISTRY_API_DIGEST_HEX}",
    "DIGEST_EVIDENCE=DOCKER_HUB_REGISTRY_API_DIRECT",
    "DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_DOCKER_HUB_API",
    "https://hub.docker.com/v2/repositories/broadinstitute/gatk/tags/4.7.0.0",
    "https://registry-1.docker.io/v2/broadinstitute/gatk/manifests/4.7.0.0",
    "full_size=2490266320",
    "Content-Length: 2618",
    "HTSJDK 5.0.0",
    "Picard 3.5.0",
    "BWA-MEM2 2.3",
    "bwa-mem2/bwa-mem2",
    "Bwa-mem2-v2.3",
    "2025-06-30T08:18:36Z",
    "https://github.com/bwa-mem2/bwa-mem2/releases/tag/v2.3",
    "bwa-mem2-2.3_x64-linux.tar.bz2",
    "3707862",
    "quay.io/biocontainers/bwa-mem2:2.3--he70b90d_0",
    f"OCI_DIGEST=sha256:{BWA_MEM2_REGISTRY_API_DIGEST_HEX}",
    "https://quay.io/api/v1/repository/biocontainers/bwa-mem2/tag/?specificTag=2.3--he70b90d_0",
    "https://quay.io/v2/biocontainers/bwa-mem2/manifests/2.3--he70b90d_0",
    "size=14778650",
    "EXECUTABLE_SHA256=NOT_COMPUTED",
    "CANDIDATE_IMAGE=quay.io/biocontainers/samtools:1.25--h9dcdb79_0",
    f"CANDIDATE_DIGEST=sha256:{SAMTOOLS_REGISTRY_API_DIGEST_HEX}",
    "DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT",
    "DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API",
    "https://quay.io/api/v1/repository/biocontainers/samtools/tag/?specificTag=1.25--h9dcdb79_0",
    "https://quay.io/v2/biocontainers/samtools/manifests/1.25--h9dcdb79_0",
    "application/vnd.docker.distribution.manifest.v2+json",
    "size=50790766",
    "Content-Length: 752",
    "BCFtools 1.25",
    "quay.io/biocontainers/bcftools:1.25--h118bc1c_1",
    f"OCI_DIGEST=sha256:{BCFTOOLS_REGISTRY_API_DIGEST_HEX}",
    "https://quay.io/api/v1/repository/biocontainers/bcftools/tag/?specificTag=1.25--h118bc1c_1",
    "https://quay.io/v2/biocontainers/bcftools/manifests/1.25--h118bc1c_1",
    "size=89101012",
    "HTSlib 1.25",
    "quay.io/biocontainers/htslib:1.25--ha79157c_0",
    f"OCI_DIGEST=sha256:{HTSLIB_REGISTRY_API_DIGEST_HEX}",
    "https://quay.io/api/v1/repository/biocontainers/htslib/tag/?specificTag=1.25--ha79157c_0",
    "https://quay.io/v2/biocontainers/htslib/manifests/1.25--ha79157c_0",
    "size=50109908",
    "hap.py 0.3.15",
    "quay.io/biocontainers/hap.py:0.3.15--py27hcb73b3d_0",
    f"OCI_DIGEST=sha256:{HAPPY_REGISTRY_API_DIGEST_HEX}",
    "https://quay.io/api/v1/repository/biocontainers/hap.py/tag/?specificTag=0.3.15--py27hcb73b3d_0",
    "https://quay.io/v2/biocontainers/hap.py/manifests/0.3.15--py27hcb73b3d_0",
    "size=233568516",
    "Content-Length: 947",
    "SOM_PY=OUT_OF_SCOPE",
    "DOCUMENTARY_COMPATIBILITY_PARTIALLY_SUPPORTED",
    "PIPELINE_A",
    "PIPELINE_B",
    "Threat Model",
)

EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"QGEN-DL-I{idx:02d}" for idx in range(1, 11))
MANDATORY_INVARIANT_PHRASES: tuple[str, ...] = (
    "MD5 ≠ SHA-256",
    "no silent substitution",
    "epistemic separation",
)

EXPECTED_ARTIFACT_IDS: tuple[str, ...] = tuple(f"DL-{idx:03d}" for idx in range(1, 14))

EXPECTED_FASTQ_FIELDS: tuple[str, ...] = (
    "file_id",
    "sample_id",
    "lane",
    "chunk",
    "read_direction",
    "source_url",
    "file_name",
    "file_size_bytes",
    "source_md5",
    "computed_md5",
    "computed_sha256",
    "acquisition_timestamp_utc",
    "integrity_status",
)

EXPECTED_INTEGRITY_STATES: tuple[str, ...] = (
    "NOT_ACQUIRED",
    "ACQUIRED",
    "SOURCE_MD5_MATCH",
    "SOURCE_MD5_MISMATCH",
    "SHA256_COMPUTED",
    "SHA256_VERIFIED",
    "QUARANTINED",
)

EXPECTED_PROMOTION_GATES: tuple[str, ...] = tuple(f"DL-G{idx:02d}" for idx in range(1, 9))
EXPECTED_ACCEPTANCE_TEST_IDS: tuple[str, ...] = tuple(
    f"QGEN-DL-AT-{idx:03d}" for idx in range(1, 23)
)
EXPECTED_BLOCKER_IDS: tuple[str, ...] = tuple(f"DL-B{idx:02d}" for idx in range(1, 18))

HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
HEX32_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
SHA256_PREFIXED_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")
JSON_FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)


def _load_contract_text(path: Path = CONTRACT_DOC_PATH) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"Contrato normativo obrigatório ausente: {path}")
    return path.read_text(encoding="utf-8")


def _load_schema(path: Path = SCHEMA_PATH) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Schema Draft 2020-12 obrigatório ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _build_def_validator(schema: dict[str, Any], def_name: str) -> Draft202012Validator:
    subschema = {
        "$schema": DRAFT_2020_12_META_SCHEMA,
        "$defs": schema["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    Draft202012Validator.check_schema(subschema)
    return Draft202012Validator(subschema)


def _validate_manifest_against_schema(manifest: dict[str, Any], schema: dict[str, Any]) -> None:
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(manifest), key=lambda err: list(err.path))
    if errors:
        details = "; ".join(
            f"{'.'.join(str(p) for p in err.path) or '$'} ({err.validator}): {err.message}"
            for err in errors
        )
        raise ValueError(f"Manifesto falhou na validação Draft 2020-12: {details}")


def _build_valid_fastq_entry(integrity_status: str) -> dict[str, Any]:
    """Constrói uma entrada FASTQ canônica de 13 campos válida para o estado informado."""
    base: dict[str, Any] = {
        "file_id": "HG002_L001_001_R1",
        "sample_id": "HG002_NA24385",
        "lane": "L001",
        "chunk": "001",
        "read_direction": "R1",
        "source_url": (
            "https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data/AshkenazimTrio/"
            "HG002_NA24385_son/NIST_Illumina_2x250bps/reads/D1_S1_L001_R1_001.fastq.gz"
        ),
        "file_name": "D1_S1_L001_R1_001.fastq.gz",
        "file_size_bytes": "NOT_OBSERVED",
        "source_md5": "NOT_OBSERVED",
        "computed_md5": "NOT_COMPUTED",
        "computed_sha256": "NOT_COMPUTED",
        "acquisition_timestamp_utc": "NOT_ACQUIRED",
        "integrity_status": integrity_status,
    }
    if integrity_status == "NOT_ACQUIRED":
        return base

    base["file_size_bytes"] = 1048576
    base["acquisition_timestamp_utc"] = "2026-12-31T12:00:00Z"
    if integrity_status == "ACQUIRED":
        return base

    base["source_md5"] = "0123456789abcdef0123456789abcdef"
    if integrity_status == "SOURCE_MD5_MATCH":
        base["computed_md5"] = "0123456789abcdef0123456789abcdef"
        return base
    if integrity_status == "SOURCE_MD5_MISMATCH":
        base["computed_md5"] = "fedcba9876543210fedcba9876543210"
        return base
    if integrity_status == "QUARANTINED":
        base["computed_md5"] = "fedcba9876543210fedcba9876543210"
        return base

    base["computed_md5"] = "0123456789abcdef0123456789abcdef"
    base["computed_sha256"] = "0123456789abcdef" * 4
    return base


def _extract_manifest_json(content: str) -> dict[str, Any]:
    matches = JSON_FENCE_RE.findall(content)
    if not matches:
        raise ValueError("Bloco JSON ilustrativo de qgen_hg002_dataset_lock.json ausente.")
    for raw_block in matches:
        parsed = json.loads(raw_block)
        if isinstance(parsed, dict) and parsed.get("manifest_name") == (
            "qgen_hg002_dataset_lock.json"
        ):
            return parsed
    raise ValueError("Bloco JSON com manifest_name='qgen_hg002_dataset_lock.json' não encontrado.")


def _assert_only_allowlisted_digests(text: str, context: str) -> None:
    for prefixed in SHA256_PREFIXED_RE.findall(text):
        if prefixed.lower() not in ALLOWED_SHA256_PREFIXED:
            raise ValueError(f"Digest SHA-256 fora da allowlist detectado em {context}: {prefixed}")
    for hex64 in HEX64_RE.findall(text):
        if hex64.lower() not in ALLOWED_SHA256_HEX:
            raise ValueError(
                f"Hash SHA-256 de 64 hex fora da allowlist detectado em {context}: {hex64}"
            )
    for hex32 in HEX32_RE.findall(text):
        if hex32.lower() not in ALLOWED_MD5_HEX:
            raise ValueError(
                f"Hash MD5 de 32 hex fora da allowlist detectado em {context}: {hex32}"
            )


def _validate_manifest_payload(manifest: dict[str, Any]) -> None:
    serialized = json.dumps(manifest, ensure_ascii=False)
    _assert_only_allowlisted_digests(serialized, "qgen_hg002_dataset_lock.json")

    if manifest.get("contract_id") != "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1":
        raise ValueError("contract_id divergente no manifesto JSON.")
    if manifest.get("srq_id") != "QGEN-SRQ-001":
        raise ValueError("srq_id divergente no manifesto JSON.")
    if manifest.get("veredito") != EXPECTED_VEREDITO:
        raise ValueError("Veredito divergente no manifesto JSON.")

    epistemic_levels = manifest.get("epistemic_levels")
    if not isinstance(epistemic_levels, list) or len(epistemic_levels) != 4:
        raise ValueError("epistemic_levels deve declarar exatamente os 4 níveis epistêmicos.")

    flags = manifest.get("final_state_flags")
    if not isinstance(flags, dict):
        raise ValueError("Seção final_state_flags ausente ou inválida no manifesto JSON.")
    if set(flags.keys()) != set(FINAL_STATE_FLAGS.keys()):
        raise ValueError("Conjunto de chaves em final_state_flags diverge das 38 flags exatas.")
    for key, expected_value in FINAL_STATE_FLAGS.items():
        actual = flags.get(key)
        if actual != expected_value:
            raise ValueError(
                f"Trava epistêmica violada no manifesto JSON: {key}={actual!r} "
                f"(esperado {expected_value!r})."
            )

    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        raise ValueError("Seção scope ausente ou inválida no manifesto JSON.")
    if scope.get("expected_read_pairs") != 34 or scope.get("expected_fastq_files") != 68:
        raise ValueError("Cardinalidade paired-end deve ser 34 pares e 68 arquivos FASTQ.")

    doc_idx = scope.get("documentary_index_verification")
    if not isinstance(doc_idx, dict):
        raise ValueError("Seção scope.documentary_index_verification ausente no manifesto JSON.")
    if doc_idx.get("verification_date_utc") != "2026-12-31":
        raise ValueError("Data de verificação documental multi-canal deve ser 2026-12-31.")
    if doc_idx.get("epistemic_level") != "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL":
        raise ValueError("Verificação documental multi-canal deve permanecer no Nível 2.")
    if (
        doc_idx.get("reads_directory_flat_files") != 70
        or doc_idx.get("reads_directory_fastq_files") != 68
    ):
        raise ValueError("Listing de reads/ deve declarar 70 arquivos planos e 68 FASTQs.")
    if doc_idx.get("reads_directory_auxiliary_files") != ["004to016corrected.md5sum", "md5_orig"]:
        raise ValueError("Arquivos auxiliares de reads/ divergem da verificação multi-canal.")
    trio_idx = doc_idx.get("trio_index", {})
    hg002_idx = doc_idx.get("hg002_index", {})
    if (
        trio_idx.get("size_bytes") != 32571
        or trio_idx.get("sha256") != TRIO_SEQUENCE_INDEX_SHA256_HEX
        or trio_idx.get("total_pairs") != 87
        or trio_idx.get("hg002_pairs") != 34
        or trio_idx.get("hg003_pairs") != 18
        or trio_idx.get("hg004_pairs") != 35
    ):
        raise ValueError(
            "Metadados do sequence.index do trio divergem da verificação de 2026-12-31."
        )
    if (
        hg002_idx.get("size_bytes") != 12643
        or hg002_idx.get("sha256") != HG002_SEQUENCE_INDEX_SHA256_HEX
        or hg002_idx.get("read_pairs") != 34
        or hg002_idx.get("fastq_files") != 68
        or hg002_idx.get("published_valid_md5_count") != 68
    ):
        raise ValueError("Metadados do sequence.index HG002 divergem da verificação de 2026-12-31.")
    if (
        doc_idx.get("independent_dual_parse_match") is not True
        or doc_idx.get("trio_hg002_subset_exact_match") is not True
        or doc_idx.get("reads_vs_index_symmetric_diff_count") != 0
    ):
        raise ValueError("Reconciliação multi-canal do índice HG002 deve ter 0 divergências.")

    ref = scope.get("reference")
    truth = scope.get("truth_set")
    if not isinstance(ref, dict) or not isinstance(truth, dict):
        raise ValueError("Seções scope.reference e scope.truth_set são obrigatórias.")

    assembly = ref.get("assembly")
    truth_version = truth.get("version")
    if assembly == "GRCH38" and truth_version != "GIAB_V4.2.1":
        raise ValueError(
            f"Mistura proibida de trilha detectada: assembly={assembly!r} com "
            f"truth_set={truth_version!r}."
        )
    if assembly == "T2T_HG002_V1.1" and truth_version != "GIAB_V5.0Q":
        raise ValueError(
            f"Mistura proibida de trilha detectada: assembly={assembly!r} com "
            f"truth_set={truth_version!r}."
        )
    if assembly != "GRCH38" or truth_version != "GIAB_V4.2.1":
        raise ValueError(
            f"Trilha principal inválida para este contrato: assembly={assembly!r}, "
            f"truth_set={truth_version!r}."
        )

    if ref.get("file_name") != "GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz":
        raise ValueError("Arquivo de referência GRCh38 divergente do perfil NO_ALT_ANALYSIS_SET.")
    if ref.get("local_sha256") != "NOT_COMPUTED":
        raise ValueError("scope.reference.local_sha256 deve permanecer NOT_COMPUTED.")
    if "GRCh38_full_analysis_set_plus_decoy_hla.fa" not in ref.get("prohibited_substitutions", []):
        raise ValueError(
            "Substituição proibida GRCh38_full_analysis_set_plus_decoy_hla.fa deve ser declarada."
        )

    for truth_sha_field in ("truth_vcf_sha256", "truth_tbi_sha256", "truth_bed_sha256"):
        if truth.get(truth_sha_field) != "NOT_COMPUTED":
            raise ValueError(f"scope.truth_set.{truth_sha_field} deve permanecer NOT_COMPUTED.")
    if truth.get("truth_vcf_source_md5_reported") != TRUTH_VCF_SECONDARY_MD5_HEX:
        raise ValueError("MD5 secundário de truth VCF diverge da evidência documentada.")

    alt_track = scope.get("isolated_alternate_track")
    if not isinstance(alt_track, dict):
        raise ValueError("isolated_alternate_track ausente no manifesto JSON.")
    if alt_track.get("truth_set") != "GIAB_V5.0Q":
        raise ValueError("Trilha alternativa isolada deve declarar GIAB_V5.0Q.")
    if alt_track.get("assembly") != "T2T_HG002_V1.1":
        raise ValueError("Trilha alternativa isolada deve declarar T2T_HG002_V1.1.")
    if alt_track.get("cross_track_mixing_allowed") is not False:
        raise ValueError("Mistura entre trilhas v4.2.1 e v5.0q deve ser explicitamente false.")

    compat = manifest.get("compatibility")
    if not isinstance(compat, dict):
        raise ValueError("Seção compatibility ausente no manifesto JSON.")
    if compat.get("status") != "DOCUMENTARY_COMPATIBILITY_PARTIALLY_SUPPORTED":
        raise ValueError(
            "compatibility.status deve ser DOCUMENTARY_COMPATIBILITY_PARTIALLY_SUPPORTED."
        )
    pipelines = compat.get("pipelines", {})
    if "PIPELINE_A" not in pipelines or "PIPELINE_B" not in pipelines:
        raise ValueError("Separação explícita PIPELINE_A vs PIPELINE_B ausente no manifesto JSON.")

    containers = manifest.get("containers")
    if not isinstance(containers, dict):
        raise ValueError("Seção containers ausente no manifesto JSON.")
    deepvariant = containers.get("deepvariant", {})
    if deepvariant.get("oci_manifest_digest") != f"sha256:{DEEPVARIANT_DOCUMENTARY_DIGEST_HEX}":
        raise ValueError("Digest OCI de DeepVariant 1.10.0 divergente no manifesto JSON.")
    if (
        deepvariant.get("platform") != "linux/amd64"
        or deepvariant.get("registry_source") != "DOCKER_HUB"
        or deepvariant.get("digest_evidence") != "DOCKER_HUB_REGISTRY_API_DIRECT"
        or deepvariant.get("direct_registry_verification") != "VERIFIED_VIA_DOCKER_HUB_API"
        or deepvariant.get("docker_hub_api_full_size_bytes") != 2105718981
        or deepvariant.get("oci_manifest_media_type")
        != "application/vnd.docker.distribution.manifest.v2+json"
        or deepvariant.get("oci_manifest_content_length") != 3056
    ):
        raise ValueError(
            "Metadados de verificação via API direta do Docker Hub para DeepVariant 1.10.0 divergentes."
        )
    if (
        deepvariant.get("local_pull") != "NOT_PERFORMED"
        or deepvariant.get("local_digest_verification") != "NOT_PERFORMED"
    ):
        raise ValueError(
            "DeepVariant 1.10.0 deve manter local_pull e local_digest_verification como NOT_PERFORMED."
        )
    if deepvariant.get("model_sha256") != "NOT_COMPUTED":
        raise ValueError("containers.deepvariant.model_sha256 deve permanecer NOT_COMPUTED.")
    gatk = containers.get("gatk", {})
    if gatk.get("oci_digest") != f"sha256:{GATK_REGISTRY_API_DIGEST_HEX}":
        raise ValueError("Digest OCI de GATK 4.7.0.0 divergente no manifesto.")
    if (
        gatk.get("platform") != "linux/amd64"
        or gatk.get("registry_source") != "DOCKER_HUB"
        or gatk.get("digest_evidence") != "DOCKER_HUB_REGISTRY_API_DIRECT"
        or gatk.get("direct_registry_verification") != "VERIFIED_VIA_DOCKER_HUB_API"
        or gatk.get("docker_hub_api_full_size_bytes") != 2490266320
        or gatk.get("oci_manifest_media_type")
        != "application/vnd.docker.distribution.manifest.v2+json"
        or gatk.get("oci_manifest_content_length") != 2618
    ):
        raise ValueError(
            "Metadados de verificação via API direta do Docker Hub para GATK 4.7.0.0 divergentes."
        )
    if (
        gatk.get("local_pull") != "NOT_PERFORMED"
        or gatk.get("local_digest_verification") != "NOT_PERFORMED"
    ):
        raise ValueError(
            "GATK 4.7.0.0 deve manter local_pull e local_digest_verification como NOT_PERFORMED."
        )

    bwa_mem2 = containers.get("bwa_mem2", {})
    if bwa_mem2.get("oci_image") != "quay.io/biocontainers/bwa-mem2:2.3--he70b90d_0":
        raise ValueError("Imagem OCI de BWA-MEM2 2.3 divergente no manifesto.")
    if bwa_mem2.get("oci_digest") != f"sha256:{BWA_MEM2_REGISTRY_API_DIGEST_HEX}":
        raise ValueError("Digest OCI de BWA-MEM2 2.3 divergente no manifesto.")
    if bwa_mem2.get("executable_sha256") != "NOT_COMPUTED":
        raise ValueError("containers.bwa_mem2.executable_sha256 deve permanecer NOT_COMPUTED.")
    if (
        bwa_mem2.get("release_tag") != "v2.3"
        or bwa_mem2.get("release_name") != "Bwa-mem2-v2.3"
        or bwa_mem2.get("release_published_utc") != "2025-06-30T08:18:36Z"
        or bwa_mem2.get("release_asset") != "bwa-mem2-2.3_x64-linux.tar.bz2"
        or bwa_mem2.get("release_asset_size_bytes") != 3707862
    ):
        raise ValueError("Metadados documentais de release bwa-mem2/bwa-mem2 v2.3 divergentes.")
    if (
        bwa_mem2.get("registry_source") != "QUAY_IO"
        or bwa_mem2.get("digest_evidence") != "QUAY_REGISTRY_API_DIRECT"
        or bwa_mem2.get("direct_registry_verification") != "VERIFIED_VIA_QUAY_API"
        or bwa_mem2.get("quay_api_v1_size_bytes") != 14778650
        or bwa_mem2.get("quay_api_v1_is_manifest_list") is not False
        or bwa_mem2.get("oci_manifest_media_type")
        != "application/vnd.docker.distribution.manifest.v2+json"
        or bwa_mem2.get("oci_manifest_content_length") != 752
        or bwa_mem2.get("local_pull") != "NOT_PERFORMED"
        or bwa_mem2.get("local_digest_verification") != "NOT_PERFORMED"
    ):
        raise ValueError(
            "Metadados de verificação via API direta do Quay para BWA-MEM2 2.3 divergentes."
        )

    samtools = containers.get("samtools", {})
    if samtools.get("candidate_digest") != f"sha256:{SAMTOOLS_REGISTRY_API_DIGEST_HEX}":
        raise ValueError("Digest OCI de SAMtools 1.25 divergente no manifesto.")
    if (
        samtools.get("registry_source") != "QUAY_IO"
        or samtools.get("digest_evidence") != "QUAY_REGISTRY_API_DIRECT"
        or samtools.get("direct_registry_verification") != "VERIFIED_VIA_QUAY_API"
        or samtools.get("quay_api_v1_size_bytes") != 50790766
        or samtools.get("quay_api_v1_is_manifest_list") is not False
        or samtools.get("oci_manifest_media_type")
        != "application/vnd.docker.distribution.manifest.v2+json"
        or samtools.get("oci_manifest_content_length") != 752
    ):
        raise ValueError(
            "Metadados de verificação via API direta do Quay para SAMtools 1.25 divergentes."
        )
    if (
        samtools.get("local_pull") != "NOT_PERFORMED"
        or samtools.get("local_digest_verification") != "NOT_PERFORMED"
    ):
        raise ValueError(
            "SAMtools 1.25 deve manter local_pull e local_digest_verification como NOT_PERFORMED."
        )

    expected_quay_tools: dict[str, tuple[str, str, int, int]] = {
        "bcftools": (
            "quay.io/biocontainers/bcftools:1.25--h118bc1c_1",
            BCFTOOLS_REGISTRY_API_DIGEST_HEX,
            89101012,
            752,
        ),
        "htslib": (
            "quay.io/biocontainers/htslib:1.25--ha79157c_0",
            HTSLIB_REGISTRY_API_DIGEST_HEX,
            50109908,
            752,
        ),
        "happy": (
            "quay.io/biocontainers/hap.py:0.3.15--py27hcb73b3d_0",
            HAPPY_REGISTRY_API_DIGEST_HEX,
            233568516,
            947,
        ),
    }
    for tool_name, (exp_img, exp_hex, exp_size, exp_len) in expected_quay_tools.items():
        tool_obj = containers.get(tool_name, {})
        if tool_obj.get("oci_image") != exp_img:
            raise ValueError(f"containers.{tool_name}.oci_image divergente no manifesto.")
        if tool_obj.get("oci_digest") != f"sha256:{exp_hex}":
            raise ValueError(f"containers.{tool_name}.oci_digest divergente no manifesto.")
        if (
            tool_obj.get("registry_source") != "QUAY_IO"
            or tool_obj.get("digest_evidence") != "QUAY_REGISTRY_API_DIRECT"
            or tool_obj.get("direct_registry_verification") != "VERIFIED_VIA_QUAY_API"
            or tool_obj.get("quay_api_v1_size_bytes") != exp_size
            or tool_obj.get("quay_api_v1_is_manifest_list") is not False
            or tool_obj.get("oci_manifest_media_type")
            != "application/vnd.docker.distribution.manifest.v2+json"
            or tool_obj.get("oci_manifest_content_length") != exp_len
            or tool_obj.get("local_pull") != "NOT_PERFORMED"
            or tool_obj.get("local_digest_verification") != "NOT_PERFORMED"
        ):
            raise ValueError(
                f"Metadados de verificação via API direta do Quay para {tool_name} divergentes."
            )

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError("Seção artifacts ausente no manifesto JSON.")
    missing_artifacts = [aid for aid in EXPECTED_ARTIFACT_IDS if aid not in artifacts]
    if missing_artifacts:
        raise ValueError(f"Artefatos ausentes no manifesto JSON: {missing_artifacts}")
    for aid in EXPECTED_ARTIFACT_IDS:
        artifact = artifacts[aid]
        if "sha256" in artifact and artifact["sha256"] != "NOT_COMPUTED":
            raise ValueError(f"Artefato {aid} não pode declarar sha256 local antes da aquisição.")

    fields = manifest.get("fastq_entry_schema_fields")
    if fields != list(EXPECTED_FASTQ_FIELDS):
        raise ValueError("Lista fastq_entry_schema_fields diverge dos 13 campos obrigatórios.")

    states = manifest.get("fastq_integrity_states")
    if states != list(EXPECTED_INTEGRITY_STATES):
        raise ValueError("Lista fastq_integrity_states diverge dos 7 estados obrigatórios.")

    entries = manifest.get("fastq_entries_example")
    if not isinstance(entries, list) or not entries:
        raise ValueError("fastq_entries_example deve conter ao menos uma entrada ilustrativa.")
    for entry in entries:
        if list(entry.keys()) != list(EXPECTED_FASTQ_FIELDS):
            raise ValueError("Entrada FASTQ ilustrativa deve conter exatamente os 13 campos.")
        if entry.get("computed_sha256") != "NOT_COMPUTED":
            raise ValueError(
                "Entrada FASTQ ilustrativa deve manter computed_sha256='NOT_COMPUTED'."
            )
        if entry.get("integrity_status") != "NOT_ACQUIRED":
            raise ValueError(
                "Entrada FASTQ ilustrativa deve manter integrity_status='NOT_ACQUIRED'."
            )


def validate_contract_document(content: str) -> dict[str, Any]:
    """Valida em modo fail-closed o documento normativo e seu manifesto JSON embutido."""
    _assert_only_allowlisted_digests(content, "documento normativo")

    # 1. Verificar os 4 níveis epistêmicos
    for level_token in EPISTEMIC_LEVEL_TOKENS:
        if level_token not in content:
            raise ValueError(f"Nível epistêmico obrigatório ausente: {level_token}")

    # 2. Verificar todas as 38 flags de estado final literalmente e sem contradição
    for key, expected_value in FINAL_STATE_FLAGS.items():
        literal = f"{key}={expected_value}"
        if literal not in content:
            raise ValueError(f"Trava de estado final obrigatória ausente: {literal}")

        assigned_values = set(
            re.findall(rf"(?<![A-Z0-9_]){re.escape(key)}=([A-Za-z0-9_.-]+)", content)
        )
        unexpected = assigned_values - {expected_value}
        if unexpected:
            raise ValueError(
                f"Contradição de trava de estado final para {key}: valores {sorted(unexpected)} "
                f"contradizem {expected_value}."
            )

    # 3. Verificar Veredito literal exato
    if EXPECTED_VEREDITO not in content:
        raise ValueError(f"Veredito normativo exato ausente: {EXPECTED_VEREDITO}")

    # 4. Verificar tokens documentais, containers, referência GRCh38, separação PIPELINE_A/B e Threat Model
    for token in MANDATORY_DOCUMENTARY_TOKENS:
        if token not in content:
            raise ValueError(f"Token documental obrigatório ausente: {token}")

    # 5. Proibição de mistura de trilha v4.2.1 vs v5.0q no texto
    if re.search(r"REFERENCE=T2T_HG002_V1\.1", content):
        raise ValueError(
            "Contrato da trilha GRCh38/v4.2.1 não pode declarar REFERENCE=T2T_HG002_V1.1."
        )
    if re.search(r"TRUTH_SET=GIAB_V5\.0Q", content):
        raise ValueError("Contrato da trilha GRCh38/v4.2.1 não pode declarar TRUTH_SET=GIAB_V5.0Q.")

    # 6. Verificar invariantes QGEN-DL-I01..I10 e frases obrigatórias
    for inv_id in EXPECTED_INVARIANT_IDS:
        if inv_id not in content:
            raise ValueError(f"Invariante normativo ausente: {inv_id}")
    for phrase in MANDATORY_INVARIANT_PHRASES:
        if phrase not in content:
            raise ValueError(f"Cláusula normativa obrigatória ausente: {phrase}")

    # 7. Verificar matriz de artefatos DL-001..DL-013
    for artifact_id in EXPECTED_ARTIFACT_IDS:
        if artifact_id not in content:
            raise ValueError(f"Artefato obrigatório ausente da matriz: {artifact_id}")

    # 8. Verificar todos os 13 campos FASTQ e 7 estados de integridade (+ regra QUARANTINED)
    for field_name in EXPECTED_FASTQ_FIELDS:
        if f"`{field_name}`" not in content:
            raise ValueError(f"Campo obrigatório do schema FASTQ ausente: {field_name}")
    for state_name in EXPECTED_INTEGRITY_STATES:
        if f"`{state_name}`" not in content:
            raise ValueError(f"Estado obrigatório de integridade FASTQ ausente: {state_name}")
    if not re.search(r"`SOURCE_MD5_MISMATCH`[^\n]*`QUARANTINED`", content):
        raise ValueError(
            "Regra obrigatória de transição SOURCE_MD5_MISMATCH -> QUARANTINED ausente."
        )

    # 9. Verificar os 8 portões de promoção DL-G01..DL-G08 em ordem sequencial
    gate_positions: list[int] = []
    for gate_id in EXPECTED_PROMOTION_GATES:
        match = re.search(rf"^\|\s*`{re.escape(gate_id)}`", content, re.MULTILINE)
        if not match:
            raise ValueError(f"Portão de promoção obrigatório ausente: {gate_id}")
        gate_positions.append(match.start())
    if gate_positions != sorted(gate_positions):
        raise ValueError("Os 8 portões de promoção DL-G01..DL-G08 devem aparecer em ordem.")

    # 10. Verificar todos os 22 testes de aceitação QGEN-DL-AT-001..022 marcados como NOT_RUN
    for test_id in EXPECTED_ACCEPTANCE_TEST_IDS:
        row_match = re.search(rf"^\|\s*`{re.escape(test_id)}`.*$", content, re.MULTILINE)
        if not row_match:
            raise ValueError(f"Linha da matriz de aceitação ausente para {test_id}.")
        row_text = row_match.group(0)
        if "`NOT_RUN`" not in row_text:
            raise ValueError(f"Teste de aceitação {test_id} deve estar marcado como `NOT_RUN`.")
        if test_id == "QGEN-DL-AT-021" and "HASH_MISMATCH_REJECTION" not in row_text:
            raise ValueError("QGEN-DL-AT-021 deve declarar HASH_MISMATCH_REJECTION.")
        if test_id == "QGEN-DL-AT-022" and "BENCHMARK_VERSION_SEPARATION" not in row_text:
            raise ValueError("QGEN-DL-AT-022 deve declarar BENCHMARK_VERSION_SEPARATION.")

    # 11. Verificar todos os 17 bloqueadores formais DL-B01..DL-B17
    for blocker_id in EXPECTED_BLOCKER_IDS:
        if not re.search(rf"^\|\s*`{re.escape(blocker_id)}`", content, re.MULTILINE):
            raise ValueError(f"Bloqueador formal ausente da tabela: {blocker_id}")

    # 12. Extrair e validar o JSON ilustrativo de qgen_hg002_dataset_lock.json
    manifest = _extract_manifest_json(content)
    _validate_manifest_payload(manifest)
    return manifest


def test_contract_document_exists_and_passes_full_fail_closed_validation() -> None:
    content = _load_contract_text()
    manifest = validate_contract_document(content)
    schema = _load_schema()
    assert schema.get("$schema") == DRAFT_2020_12_META_SCHEMA
    Draft202012Validator.check_schema(schema)
    object_nodes = _iter_object_schemas(schema)
    assert object_nodes, "Schema deve modelar objetos fechados."
    for node_path, node in object_nodes:
        assert node.get("additionalProperties") is False, (
            f"{SCHEMA_PATH.name}:{node_path} deve declarar `additionalProperties: false`."
        )
    _validate_manifest_against_schema(manifest, schema)
    assert manifest["manifest_name"] == "qgen_hg002_dataset_lock.json"
    assert len(ALLOWED_SHA256_HEX) == 9
    assert len(ALLOWED_MD5_HEX) == 1
    assert len(FINAL_STATE_FLAGS) == 38
    assert len(EPISTEMIC_LEVEL_TOKENS) == 4
    assert len(EXPECTED_EPISTEMIC_LEVEL_CODES) == 4
    assert len(EXPECTED_INVARIANT_IDS) == 10
    assert len(EXPECTED_ARTIFACT_IDS) == 13
    assert len(EXPECTED_FASTQ_FIELDS) == 13
    assert len(EXPECTED_INTEGRITY_STATES) == 7
    assert len(EXPECTED_PROMOTION_GATES) == 8
    assert len(EXPECTED_ACCEPTANCE_TEST_IDS) == 22
    assert len(EXPECTED_BLOCKER_IDS) == 17


def test_missing_contract_file_fails_immediately(tmp_path: Path) -> None:
    missing_path = tmp_path / "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md"
    with pytest.raises(FileNotFoundError, match="Contrato normativo obrigatório ausente"):
        _load_contract_text(missing_path)


@pytest.mark.parametrize(
    ("flag_key", "tampered_value"),
    [
        ("FREEZE", "AUTHORIZED"),
        ("DATASET_ACQUISITION", "AUTHORIZED"),
        ("EXECUTION", "AUTHORIZED"),
        ("DATASET_LOCK", "ESTABLISHED"),
        ("HOMOLOGATION", "ESTABLISHED"),
        ("FASTQ_INVENTORY", "COMPLETE_LOCAL"),
        ("SAMTOOLS_OCI_DIGEST", "LOCAL_VERIFIED"),
        ("BWA_MEM2_OCI_DIGEST", "LOCAL_VERIFIED"),
        ("GATK_OCI_DIGEST", "LOCAL_VERIFIED"),
        ("BCFTOOLS_OCI_DIGEST", "LOCAL_VERIFIED"),
        ("HTSLIB_OCI_DIGEST", "LOCAL_VERIFIED"),
        ("CPU_GPU_ALLOCATION", "ALLOCATED"),
        ("TESTS", "PASSED"),
    ],
)
def test_adversarial_tampered_lock_flag_fails_closed(flag_key: str, tampered_value: str) -> None:
    content = _load_contract_text()
    tampered = content.replace(
        f"{flag_key}={FINAL_STATE_FLAGS[flag_key]}",
        f"{flag_key}={tampered_value}",
        1,
    )
    with pytest.raises(
        ValueError,
        match="Trava de estado final|Contradição de trava de estado final",
    ):
        validate_contract_document(tampered)


@pytest.mark.parametrize(
    "injected_digest",
    [
        "a" * 64,
        f"sha256:{'0123456789abcdef' * 4}",
        "1234567890abcdef1234567890abcdef",
    ],
)
def test_adversarial_unallowlisted_digest_in_document_fails_closed(injected_digest: str) -> None:
    content = _load_contract_text()
    tampered = f"{content}\n<!-- injected: {injected_digest} -->\n"
    with pytest.raises(ValueError, match="fora da allowlist detectado"):
        validate_contract_document(tampered)


@pytest.mark.parametrize(
    ("target_kind", "fake_digest"),
    [
        ("fastq", "b" * 64),
        ("fasta", "c" * 64),
        ("truth_vcf", "d" * 64),
        ("model", "e" * 64),
        ("gatk", f"sha256:{'f' * 64}"),
        ("bwa_mem2", f"sha256:{'1' * 64}"),
        ("bcftools", f"sha256:{'2' * 64}"),
        ("htslib", f"sha256:{'3' * 64}"),
    ],
)
def test_adversarial_unallowlisted_sha256_in_manifest_fails_closed(
    target_kind: str,
    fake_digest: str,
) -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    if target_kind == "fastq":
        manifest["fastq_entries_example"][0]["computed_sha256"] = fake_digest
    elif target_kind == "fasta":
        manifest["scope"]["reference"]["local_sha256"] = fake_digest
    elif target_kind == "truth_vcf":
        manifest["scope"]["truth_set"]["truth_vcf_sha256"] = fake_digest
    elif target_kind == "model":
        manifest["containers"]["deepvariant"]["model_sha256"] = fake_digest
    else:
        manifest["containers"][target_kind]["oci_digest"] = fake_digest

    with pytest.raises(ValueError, match="fora da allowlist detectado"):
        _validate_manifest_payload(manifest)


def test_adversarial_allowlisted_digest_reused_for_local_fasta_fails_closed() -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    manifest["scope"]["reference"]["local_sha256"] = DEEPVARIANT_DOCUMENTARY_DIGEST_HEX
    with pytest.raises(ValueError, match="local_sha256 deve permanecer NOT_COMPUTED"):
        _validate_manifest_payload(manifest)


@pytest.mark.parametrize(
    ("assembly", "truth_version"),
    [
        ("GRCH38", "GIAB_V5.0Q"),
        ("T2T_HG002_V1.1", "GIAB_V4.2.1"),
    ],
)
def test_adversarial_v421_v50q_track_mixing_in_manifest_fails_closed(
    assembly: str,
    truth_version: str,
) -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    manifest["scope"]["reference"]["assembly"] = assembly
    manifest["scope"]["truth_set"]["version"] = truth_version
    with pytest.raises(ValueError, match="Mistura proibida de trilha"):
        _validate_manifest_payload(manifest)


def test_adversarial_enabling_cross_track_mixing_fails_closed() -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    manifest["scope"]["isolated_alternate_track"]["cross_track_mixing_allowed"] = True
    with pytest.raises(ValueError, match="Mistura entre trilhas"):
        _validate_manifest_payload(manifest)


def test_adversarial_v421_v50q_track_mixing_in_document_fails_closed() -> None:
    content = _load_contract_text()
    tampered = content.replace("TRUTH_SET=GIAB_V4.2.1", "TRUTH_SET=GIAB_V5.0Q", 1)
    with pytest.raises(
        ValueError,
        match="Contradição de trava de estado final|não pode declarar TRUTH_SET",
    ):
        validate_contract_document(tampered)


@pytest.mark.parametrize("test_id", ["QGEN-DL-AT-001", "QGEN-DL-AT-021", "QGEN-DL-AT-022"])
def test_adversarial_acceptance_test_marked_passed_fails_closed(test_id: str) -> None:
    content = _load_contract_text()
    tampered = re.sub(
        rf"(\|\s*`{re.escape(test_id)}`[^\n]*?)`NOT_RUN`",
        r"\1`PASSED`",
        content,
        count=1,
    )
    with pytest.raises(ValueError, match=f"{test_id} deve estar marcado como `NOT_RUN`"):
        validate_contract_document(tampered)


def test_missing_schema_file_fails_closed(tmp_path: Path) -> None:
    """Simula remoção do schema de qgen_hg002_dataset_lock.json e confirma falha imediata."""
    missing_schema = tmp_path / SCHEMA_PATH.name
    with pytest.raises(FileNotFoundError, match="Schema Draft 2020-12 obrigatório ausente"):
        _load_schema(missing_schema)


def test_schema_is_valid_draft_2020_12_and_strictly_closed() -> None:
    """Valida meta-schema Draft 2020-12, 38 flags, 13 campos FASTQ, 7 estados e allowlist."""
    schema = _load_schema()
    assert schema.get("$schema") == DRAFT_2020_12_META_SCHEMA
    assert schema.get("title") == "QgenHg002DatasetLockManifest"
    Draft202012Validator.check_schema(schema)

    assert set(schema["properties"]["final_state_flags"]["required"]) == set(
        FINAL_STATE_FLAGS.keys()
    )
    assert len(schema["properties"]["final_state_flags"]["required"]) == 38
    assert tuple(schema["$defs"]["epistemic_level"]["enum"]) == EXPECTED_EPISTEMIC_LEVEL_CODES
    assert tuple(schema["$defs"]["fastq_integrity_state"]["enum"]) == EXPECTED_INTEGRITY_STATES
    assert "QUARANTINED" in schema["$defs"]["fastq_integrity_state"]["enum"]
    assert tuple(schema["$defs"]["fastq_entry"]["required"]) == EXPECTED_FASTQ_FIELDS

    object_nodes = _iter_object_schemas(schema)
    assert len(object_nodes) >= 28, "Schema deve modelar todos os blocos e artefatos fechados."
    for node_path, node in object_nodes:
        assert node.get("additionalProperties") is False, (
            f"{SCHEMA_PATH.name}:{node_path} deve declarar `additionalProperties: false`."
        )

    raw_schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
    _assert_only_allowlisted_digests(raw_schema_text, SCHEMA_PATH.name)


def test_embedded_dataset_lock_manifest_passes_draft_2020_12_schema() -> None:
    """O manifesto qgen_hg002_dataset_lock.json embutido no contrato passa sem erros no schema."""
    validator = Draft202012Validator(_load_schema())
    manifest = _extract_manifest_json(_load_contract_text())
    errors = list(validator.iter_errors(manifest))
    assert not errors, f"Manifesto canônico deveria passar validação de schema: {errors}"


@pytest.mark.parametrize(
    "nested_path",
    [
        (),
        ("final_state_flags",),
        ("scope",),
        ("scope", "documentary_index_verification"),
        ("scope", "documentary_index_verification", "trio_index"),
        ("scope", "documentary_index_verification", "hg002_index"),
        ("scope", "reference"),
        ("scope", "truth_set"),
        ("scope", "isolated_alternate_track"),
        ("compatibility",),
        ("compatibility", "pipelines"),
        ("compatibility", "pipelines", "PIPELINE_A"),
        ("compatibility", "pipelines", "PIPELINE_B"),
        ("containers",),
        ("containers", "deepvariant"),
        ("containers", "gatk"),
        ("containers", "bwa_mem2"),
        ("containers", "samtools"),
        ("containers", "bcftools"),
        ("containers", "htslib"),
        ("containers", "happy"),
        ("artifacts",),
        ("artifacts", "DL-001"),
        ("artifacts", "DL-011"),
        ("artifacts", "DL-013"),
        ("fastq_entries_example", 0),
    ],
)
def test_schema_rejects_additional_properties_at_every_object_level(
    nested_path: tuple[str | int, ...],
) -> None:
    """Propriedades extras são rejeitadas em modo fail-closed em todos os subobjetos."""
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    manifest = copy.deepcopy(_extract_manifest_json(_load_contract_text()))
    target: Any = manifest
    for key in nested_path:
        target = target[key]
    target["unexpected_extra_field"] = "injected"

    errors = list(validator.iter_errors(manifest))
    assert any(err.validator == "additionalProperties" for err in errors), (
        f"Propriedade extra em {nested_path or '$'} deveria ser bloqueada pelo schema."
    )


@pytest.mark.parametrize("level_code", EXPECTED_EPISTEMIC_LEVEL_CODES)
def test_schema_accepts_all_4_epistemic_levels(level_code: str) -> None:
    schema = _load_schema()
    level_validator = _build_def_validator(schema, "epistemic_level")
    errors = list(level_validator.iter_errors(level_code))
    assert not errors, f"Nível epistêmico válido {level_code!r} rejeitado: {errors}"


@pytest.mark.parametrize(
    "mutated_levels",
    [
        list(EXPECTED_EPISTEMIC_LEVEL_CODES[:3]),
        [*EXPECTED_EPISTEMIC_LEVEL_CODES, "NIVEL_INVENTADO"],
        [
            "LOCK_CRIPTOGRAFICO",
            "INTEGRIDADE_VERIFICADA_LOCALMENTE",
            "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
            "IDENTIDADE_SELECIONADA",
        ],
        [
            "IDENTIDADE_SELECIONADA",
            "IDENTIDADE_SELECIONADA",
            "INTEGRIDADE_VERIFICADA_LOCALMENTE",
            "LOCK_CRIPTOGRAFICO",
        ],
        [
            "IDENTIDADE_SELECIONADA",
            "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
            "INTEGRIDADE_VERIFICADA_LOCALMENTE",
            "HOMOLOGADO_EM_PRODUCAO",
        ],
    ],
)
def test_schema_rejects_invalid_epistemic_levels_in_manifest(mutated_levels: list[str]) -> None:
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    manifest = copy.deepcopy(_extract_manifest_json(_load_contract_text()))
    manifest["epistemic_levels"] = mutated_levels

    errors = list(validator.iter_errors(manifest))
    assert errors, f"epistemic_levels inválido {mutated_levels!r} deveria ser rejeitado."


@pytest.mark.parametrize("integrity_state", EXPECTED_INTEGRITY_STATES)
def test_schema_accepts_all_7_fastq_integrity_states_with_13_fields(
    integrity_state: str,
) -> None:
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")
    entry = _build_valid_fastq_entry(integrity_state)
    assert tuple(entry.keys()) == EXPECTED_FASTQ_FIELDS

    errors = list(entry_validator.iter_errors(entry))
    assert not errors, (
        f"Entrada FASTQ de 13 campos para estado {integrity_state!r} deveria passar: {errors}"
    )


@pytest.mark.parametrize("bad_state", ["VERIFIED", "PASSED", "PENDING", ""])
def test_schema_rejects_unknown_fastq_integrity_state(bad_state: str) -> None:
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")
    entry = _build_valid_fastq_entry("NOT_ACQUIRED")
    entry["integrity_status"] = bad_state

    errors = list(entry_validator.iter_errors(entry))
    assert errors, f"Estado de integridade desconhecido {bad_state!r} deveria falhar."


@pytest.mark.parametrize("missing_field", EXPECTED_FASTQ_FIELDS)
def test_schema_rejects_fastq_entry_missing_any_of_13_fields(missing_field: str) -> None:
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")
    entry = _build_valid_fastq_entry("SHA256_VERIFIED")
    del entry[missing_field]

    errors = list(entry_validator.iter_errors(entry))
    assert any(err.validator == "required" for err in errors), (
        f"Omissão do campo obrigatório FASTQ {missing_field!r} deveria falhar."
    )


def test_schema_rejects_fastq_entry_with_extra_field() -> None:
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")
    entry = _build_valid_fastq_entry("SHA256_VERIFIED")
    entry["extra_field"] = "unexpected"

    errors = list(entry_validator.iter_errors(entry))
    assert any(err.validator == "additionalProperties" for err in errors)


@pytest.mark.parametrize(
    ("case_name", "base_state", "mutations"),
    [
        ("invalid_sample_id", "NOT_ACQUIRED", {"sample_id": "HG003_NA24149"}),
        ("invalid_lane", "NOT_ACQUIRED", {"lane": "L003"}),
        ("invalid_chunk_zero", "NOT_ACQUIRED", {"chunk": "000"}),
        ("invalid_chunk_out_of_range", "NOT_ACQUIRED", {"chunk": "018"}),
        ("invalid_read_direction", "NOT_ACQUIRED", {"read_direction": "R3"}),
        (
            "not_acquired_with_fabricated_sha256",
            "NOT_ACQUIRED",
            {"computed_sha256": "a" * 64},
        ),
        (
            "not_acquired_with_observed_size",
            "NOT_ACQUIRED",
            {"file_size_bytes": 1024},
        ),
        (
            "md5_match_without_source_md5",
            "SOURCE_MD5_MATCH",
            {"source_md5": "NOT_OBSERVED"},
        ),
        (
            "sha256_computed_without_sha256_qgen_dl_i01",
            "SHA256_COMPUTED",
            {"computed_sha256": "NOT_COMPUTED"},
        ),
        (
            "sha256_verified_without_sha256_qgen_dl_i01",
            "SHA256_VERIFIED",
            {"computed_sha256": "NOT_COMPUTED"},
        ),
        (
            "acquired_without_timestamp",
            "ACQUIRED",
            {"acquisition_timestamp_utc": "NOT_ACQUIRED"},
        ),
    ],
)
def test_schema_rejects_fastq_entry_invariant_violations(
    case_name: str,
    base_state: str,
    mutations: dict[str, Any],
) -> None:
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")
    entry = _build_valid_fastq_entry(base_state)
    entry.update(mutations)

    errors = list(entry_validator.iter_errors(entry))
    assert errors, f"Mutação inválida FASTQ `{case_name}` deveria falhar em Draft 2020-12."


@pytest.mark.parametrize(
    ("path_keys", "bad_value"),
    [
        (("final_state_flags", "DATASET_ACQUISITION"), "AUTHORIZED"),
        (("final_state_flags", "DATASET_LOCK"), "ESTABLISHED"),
        (("final_state_flags", "IMPLEMENTATION"), "AUTHORIZED"),
        (("final_state_flags", "EXECUTION"), "AUTHORIZED"),
        (("final_state_flags", "FREEZE"), "AUTHORIZED"),
        (("final_state_flags", "HOMOLOGATION"), "ESTABLISHED"),
        (("final_state_flags", "FASTQ_INVENTORY"), "COMPLETE_LOCAL"),
        (("final_state_flags", "SAMTOOLS_OCI_DIGEST"), "LOCAL_VERIFIED"),
        (("scope", "documentary_index_verification", "reads_vs_index_symmetric_diff_count"), 1),
        (("scope", "documentary_index_verification", "hg002_index", "sha256"), "7" * 64),
        (("scope", "reference", "assembly"), "T2T_HG002_V1.1"),
        (("scope", "reference", "local_sha256"), "a" * 64),
        (("scope", "truth_set", "version"), "GIAB_V5.0Q"),
        (("scope", "truth_set", "truth_vcf_sha256"), "b" * 64),
        (("scope", "truth_set", "truth_vcf_source_md5_reported"), "0" * 32),
        (("scope", "isolated_alternate_track", "cross_track_mixing_allowed"), True),
        (("containers", "deepvariant", "oci_manifest_digest"), f"sha256:{'1' * 64}"),
        (("containers", "deepvariant", "model_sha256"), "2" * 64),
        (("containers", "samtools", "candidate_digest"), f"sha256:{'3' * 64}"),
        (("containers", "samtools", "local_pull"), "PERFORMED"),
        (("containers", "samtools", "local_digest_verification"), "VERIFIED"),
        (("containers", "gatk", "oci_digest"), f"sha256:{'4' * 64}"),
        (("artifacts", "DL-004", "sha256"), "5" * 64),
        (("fastq_entries_example", 0, "computed_sha256"), "6" * 64),
        (("fastq_entries_example", 0, "integrity_status"), "SHA256_VERIFIED"),
        (("fastq_entries_example", 0, "integrity_status"), "QUARANTINED"),
        (("fastq_entries_example", 0), _build_valid_fastq_entry("SHA256_VERIFIED")),
        (
            ("epistemic_levels",),
            [
                "IDENTIDADE_SELECIONADA",
                "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
                "INTEGRIDADE_VERIFICADA_LOCALMENTE",
            ],
        ),
        (
            ("fastq_integrity_states",),
            [state for state in EXPECTED_INTEGRITY_STATES if state != "QUARANTINED"],
        ),
    ],
)
def test_dataset_lock_schema_rejects_adversarial_mutations(
    path_keys: tuple[str | int, ...],
    bad_value: Any,
) -> None:
    """Schema rejeita promoção prematura, digests fora da allowlist, mistura e omissão de estados."""
    validator = Draft202012Validator(_load_schema())
    manifest = copy.deepcopy(_extract_manifest_json(_load_contract_text()))
    target: Any = manifest
    for key in path_keys[:-1]:
        target = target[key]
    target[path_keys[-1]] = bad_value

    errors = list(validator.iter_errors(manifest))
    assert errors, f"Mutação {path_keys}={bad_value!r} deveria falhar validação Draft 2020-12."


@pytest.mark.parametrize(
    ("case_name", "base_state", "field_name", "valid_value"),
    [
        ("file_id", "SHA256_VERIFIED", "file_id", "HG002_L001_001_R1"),
        ("chunk", "SHA256_VERIFIED", "chunk", "001"),
        (
            "source_url_https",
            "SHA256_VERIFIED",
            "source_url",
            (
                "https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data/AshkenazimTrio/"
                "HG002_NA24385_son/NIST_Illumina_2x250bps/reads/D1_S1_L001_R1_001.fastq.gz"
            ),
        ),
        (
            "source_url_pending",
            "NOT_ACQUIRED",
            "source_url",
            "PENDING_FROM_SEQUENCE_INDEX",
        ),
        ("file_name_fastq", "SHA256_VERIFIED", "file_name", "D1_S1_L001_R1_001.fastq.gz"),
        (
            "file_name_pending",
            "NOT_ACQUIRED",
            "file_name",
            "PENDING_FROM_SEQUENCE_INDEX",
        ),
        (
            "source_md5",
            "SOURCE_MD5_MATCH",
            "source_md5",
            "0123456789abcdef0123456789abcdef",
        ),
        (
            "computed_md5",
            "SOURCE_MD5_MATCH",
            "computed_md5",
            "0123456789abcdef0123456789abcdef",
        ),
        (
            "computed_sha256",
            "SHA256_VERIFIED",
            "computed_sha256",
            "0123456789abcdef" * 4,
        ),
        (
            "acquisition_timestamp_utc",
            "ACQUIRED",
            "acquisition_timestamp_utc",
            "2026-12-31T12:00:00Z",
        ),
    ],
)
@pytest.mark.parametrize("newline_suffix", ["\n", "\r\n"])
def test_schema_rejects_fastq_entry_trailing_newline_bypass(
    case_name: str,
    base_state: str,
    field_name: str,
    valid_value: str,
    newline_suffix: str,
) -> None:
    """Schema bloqueia bypass por quebra de linha final (\\n / \\r\\n) nos 8 campos com pattern."""
    schema = _load_schema()
    entry_validator = _build_def_validator(schema, "fastq_entry")

    clean_entry = _build_valid_fastq_entry(base_state)
    clean_entry[field_name] = valid_value
    assert not list(entry_validator.iter_errors(clean_entry)), (
        f"Entrada limpa para `{case_name}` deveria passar validação Draft 2020-12."
    )

    bypass_entry = copy.deepcopy(clean_entry)
    bypass_entry[field_name] = f"{valid_value}{newline_suffix}"
    errors = list(entry_validator.iter_errors(bypass_entry))
    assert errors, (
        f"Sufixo {newline_suffix!r} em `{case_name}` ({field_name}) deveria falhar validação."
    )
