"""Testes consumidores fail-closed para o contrato ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.

Guardrail mecânico:
  - Qualquer remoção, movimentação ou adulteração de
    `docs/contracts/ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md` (alteração de travas
    epistêmicas, injeção de SHA-256 fabricado, omissão de artefatos/invariantes/testes/
    bloqueadores ou mistura entre `GIAB_V4.2.1` e `GIAB_V5.0Q`) falha esta suíte imediatamente.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DOC_PATH = REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md"

MANDATORY_LOCK_FLAGS: dict[str, str] = {
    "ESTADO": "DATASET_LOCK_SPECIFIED_DRAFT",
    "INTEGRIDADE_CRIPTOGRAFICA": "SHA256_PENDING_ACQUISITION",
    "COMPATIBILIDADE_ASSEMBLY": "REQUIRES_LOCAL_VALIDATION",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DOWNLOAD": "NOT_PERFORMED",
    "EXECUTION": "NOT_PERFORMED",
    "TESTS": "NOT_RUN",
    "FREEZE": "NOT_AUTHORIZED",
    "READ_INDEX": "IDENTIFIED",
    "READ_INDEX_SHA256": "NOT_COMPUTED",
    "FASTQ_ACQUISITION": "NOT_PERFORMED",
    "FASTQ_SHA256": "NOT_COMPUTED",
    "REFERENCE_SHA256": "NOT_COMPUTED",
    "TRUTH_VCF_SHA256": "NOT_COMPUTED",
    "TRUTH_TBI_SHA256": "NOT_COMPUTED",
    "TRUTH_BED_SHA256": "NOT_COMPUTED",
    "OCI_DIGESTS": "NOT_PINNED",
    "MODEL_SHA256": "NOT_COMPUTED",
    "SBOM": "NOT_GENERATED",
    "DATASET_ACQUISITION": "NOT_PERFORMED",
    "DATASET_INTEGRITY": "NOT_VERIFIED",
    "ASSEMBLY_COMPATIBILITY": "NOT_VERIFIED",
    "DATASET_LOCK": "NOT_ESTABLISHED",
    "SCIENTIFIC_RESULTS": "NONE",
    "HOMOLOGATION": "NOT_ESTABLISHED",
}

MANDATORY_SCOPE_TOKENS: tuple[str, ...] = (
    "QGEN-SRQ-001",
    "SAMPLE=HG002",
    "SAMPLE_ACCESSION=NA24385",
    "SEQUENCING=ILLUMINA_WGS",
    "PAIRED_END",
    "2X250_BP",
    "EXPECTED_READ_PAIRS=34",
    "EXPECTED_FASTQ_FILES=68",
    "L001",
    "L002",
    "001..017",
    "AJtrio_Illumina_2x250bps_06012016_updated",
    "ASSEMBLY=GRCh38",
    "REFERENCE_ACCESSION=GCA_000001405.15",
    "REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET",
    "TRUTH_BENCHMARK=GIAB_V4.2.1",
    "LEGACY_COMPATIBILITY_TRACK",
    "DEPRECATED_FOR_HG002",
    "GIAB_V5.0Q",
    "T2T_HG002_V1.1",
)

EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"QGEN-DL-I{idx:02d}" for idx in range(1, 11))
MANDATORY_INVARIANT_PHRASES: tuple[str, ...] = (
    "MD5 ≠ SHA-256",
    "no silent substitution",
    "epistemic separation",
)

CANDIDATE_TOOL_TOKENS: tuple[str, ...] = (
    "BWA-MEM2 2.3",
    "DeepVariant 1.10.0",
    "GATK 4.7.0.0",
    "SAMtools/BCFtools/HTSlib 1.25",
    "hap.py 0.3.15",
    "SOM_PY=OUT_OF_SCOPE",
)

EXPECTED_ARTIFACT_IDS: tuple[str, ...] = tuple(f"DL-{idx:03d}" for idx in range(1, 14))

EXPECTED_FASTQ_FIELDS: tuple[str, ...] = (
    "artifact_id",
    "sample_id",
    "sample_accession",
    "collection_id",
    "lane_id",
    "chunk_id",
    "read_end",
    "pair_id",
    "filename",
    "source_uri",
    "upstream_md5_declared",
    "local_sha256",
    "byte_size",
    "acquisition_status",
)

EXPECTED_PROMOTION_STAGES: tuple[str, ...] = (
    "DATASET_LOCK_CANDIDATE",
    "DATASET_ACQUIRED_UNVERIFIED",
    "DATASET_INTEGRITY_VERIFIED",
    "DATASET_ASSEMBLY_AND_TOOLCHAIN_VERIFIED",
    "DATASET_LOCKED",
)

EXPECTED_ACCEPTANCE_TEST_IDS: tuple[str, ...] = tuple(
    f"QGEN-DL-AT-{idx:03d}" for idx in range(1, 21)
)
EXPECTED_BLOCKER_IDS: tuple[str, ...] = tuple(f"DL-B{idx:02d}" for idx in range(1, 17))

HEX64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
SHA256_PREFIXED_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")
JSON_FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL)


def _load_contract_text(path: Path = CONTRACT_DOC_PATH) -> str:
    assert path.is_file(), f"Contrato normativo obrigatório ausente: {path}"
    return path.read_text(encoding="utf-8")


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


def _assert_no_fabricated_digests(text: str, context: str) -> None:
    prefixed = SHA256_PREFIXED_RE.findall(text)
    if prefixed:
        raise ValueError(f"Digest OCI/SHA-256 fabricado detectado em {context}: {prefixed[0]}")
    hex64 = HEX64_RE.findall(text)
    if hex64:
        raise ValueError(f"Hash SHA-256 de 64 hex fabricado detectado em {context}: {hex64[0]}")


def _validate_manifest_payload(manifest: dict[str, Any]) -> None:
    serialized = json.dumps(manifest, ensure_ascii=False)
    _assert_no_fabricated_digests(serialized, "qgen_hg002_dataset_lock.json")

    if manifest.get("contract_id") != "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1":
        raise ValueError("contract_id divergente no manifesto JSON.")
    if manifest.get("srq_id") != "QGEN-SRQ-001":
        raise ValueError("srq_id divergente no manifesto JSON.")

    locks = manifest.get("epistemic_locks")
    if not isinstance(locks, dict):
        raise ValueError("Seção epistemic_locks ausente ou inválida no manifesto JSON.")
    for key, expected_value in MANDATORY_LOCK_FLAGS.items():
        actual = locks.get(key)
        if actual != expected_value:
            raise ValueError(
                f"Trava epistêmica violada no manifesto JSON: {key}={actual!r} "
                f"(esperado {expected_value!r})."
            )

    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        raise ValueError("Seção scope ausente ou inválida no manifesto JSON.")

    assembly = scope.get("assembly")
    truth_benchmark = scope.get("truth_benchmark")
    if assembly == "GRCh38" and truth_benchmark != "GIAB_V4.2.1":
        raise ValueError(
            f"Mistura proibida de trilha detectada: assembly={assembly!r} com "
            f"truth_benchmark={truth_benchmark!r}."
        )
    if assembly == "T2T_HG002_V1.1" and truth_benchmark != "GIAB_V5.0Q":
        raise ValueError(
            f"Mistura proibida de trilha detectada: assembly={assembly!r} com "
            f"truth_benchmark={truth_benchmark!r}."
        )
    if assembly != "GRCh38" or truth_benchmark != "GIAB_V4.2.1":
        raise ValueError(
            f"Trilha principal inválida para este contrato: assembly={assembly!r}, "
            f"truth_benchmark={truth_benchmark!r}."
        )

    alt_track = scope.get("isolated_alternate_track")
    if not isinstance(alt_track, dict):
        raise ValueError("isolated_alternate_track ausente no manifesto JSON.")
    if alt_track.get("truth_benchmark") != "GIAB_V5.0Q":
        raise ValueError("Trilha alternativa isolada deve declarar GIAB_V5.0Q.")
    if alt_track.get("assembly") != "T2T_HG002_V1.1":
        raise ValueError("Trilha alternativa isolada deve declarar T2T_HG002_V1.1.")
    if alt_track.get("cross_track_mixing_allowed") is not False:
        raise ValueError("Mistura entre trilhas v4.2.1 e v5.0q deve ser explicitamente false.")

    if scope.get("expected_read_pairs") != 34 or scope.get("expected_fastq_files") != 68:
        raise ValueError("Cardinalidade paired-end deve ser 34 pares e 68 arquivos FASTQ.")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError("Seção artifacts ausente no manifesto JSON.")
    missing_artifacts = [aid for aid in EXPECTED_ARTIFACT_IDS if aid not in artifacts]
    if missing_artifacts:
        raise ValueError(f"Artefatos ausentes no manifesto JSON: {missing_artifacts}")

    fields = manifest.get("fastq_entry_schema_fields")
    if fields != list(EXPECTED_FASTQ_FIELDS):
        raise ValueError("Lista fastq_entry_schema_fields diverge dos 14 campos obrigatórios.")

    entries = manifest.get("fastq_entries_example")
    if not isinstance(entries, list) or not entries:
        raise ValueError("fastq_entries_example deve conter ao menos uma entrada ilustrativa.")
    for entry in entries:
        if list(entry.keys()) != list(EXPECTED_FASTQ_FIELDS):
            raise ValueError("Entrada FASTQ ilustrativa deve conter exatamente os 14 campos.")
        if entry.get("local_sha256") != "NOT_COMPUTED":
            raise ValueError("Entrada FASTQ ilustrativa deve manter local_sha256='NOT_COMPUTED'.")
        if entry.get("acquisition_status") != "NOT_PERFORMED":
            raise ValueError(
                "Entrada FASTQ ilustrativa deve manter acquisition_status='NOT_PERFORMED'."
            )


def validate_contract_document(content: str) -> dict[str, Any]:
    """Valida em modo fail-closed o documento normativo e seu manifesto JSON embutido."""
    _assert_no_fabricated_digests(content, "documento normativo")

    # 1. Verificar todas as 25 travas epistêmicas literalmente e sem contradição
    for key, expected_value in MANDATORY_LOCK_FLAGS.items():
        literal = f"{key}={expected_value}"
        if literal not in content:
            raise ValueError(f"Trava epistêmica obrigatória ausente: {literal}")

        assigned_values = set(re.findall(rf"(?<![A-Z0-9_]){re.escape(key)}=([A-Z0-9_]+)", content))
        unexpected = assigned_values - {expected_value}
        if unexpected:
            raise ValueError(
                f"Contradição de trava epistêmica para {key}: valores {sorted(unexpected)} "
                f"contradizem {expected_value}."
            )

    # 2. Verificar tokens de escopo e separação v4.2.1 vs v5.0q
    for token in MANDATORY_SCOPE_TOKENS:
        if token not in content:
            raise ValueError(f"Token de escopo obrigatório ausente: {token}")

    if re.search(r"ASSEMBLY=T2T_HG002_V1\.1", content):
        raise ValueError(
            "Contrato da trilha GRCh38/v4.2.1 não pode declarar ASSEMBLY=T2T_HG002_V1.1."
        )
    if re.search(r"TRUTH_BENCHMARK=GIAB_V5\.0Q", content):
        raise ValueError(
            "Contrato da trilha GRCh38/v4.2.1 não pode declarar TRUTH_BENCHMARK=GIAB_V5.0Q."
        )

    # 3. Verificar invariantes QGEN-DL-I01..I10 e frases obrigatórias
    for inv_id in EXPECTED_INVARIANT_IDS:
        if inv_id not in content:
            raise ValueError(f"Invariante normativo ausente: {inv_id}")
    for phrase in MANDATORY_INVARIANT_PHRASES:
        if phrase not in content:
            raise ValueError(f"Cláusula normativa obrigatória ausente: {phrase}")

    # 4. Verificar ferramentas candidatas
    for tool_token in CANDIDATE_TOOL_TOKENS:
        if tool_token not in content:
            raise ValueError(f"Ferramenta candidata ou restrição ausente: {tool_token}")

    # 5. Verificar matriz de artefatos DL-001..DL-013
    for artifact_id in EXPECTED_ARTIFACT_IDS:
        if artifact_id not in content:
            raise ValueError(f"Artefato obrigatório ausente da matriz: {artifact_id}")

    # 6. Verificar todos os 14 campos FASTQ
    for field_name in EXPECTED_FASTQ_FIELDS:
        if f"`{field_name}`" not in content:
            raise ValueError(f"Campo obrigatório do schema FASTQ ausente: {field_name}")

    # 7. Verificar 5 estágios de promoção em ordem
    stage_positions: list[int] = []
    for stage in EXPECTED_PROMOTION_STAGES:
        pos = content.find(f"`{stage}`")
        if pos == -1:
            raise ValueError(f"Estágio de promoção obrigatório ausente: {stage}")
        stage_positions.append(pos)
    if stage_positions != sorted(stage_positions):
        raise ValueError("Os 5 estágios de promoção devem aparecer em ordem sequencial.")

    # 8. Verificar todos os 20 testes de aceitação QGEN-DL-AT-001..020 marcados como NOT_RUN
    for test_id in EXPECTED_ACCEPTANCE_TEST_IDS:
        row_match = re.search(rf"^\|\s*`{re.escape(test_id)}`.*$", content, re.MULTILINE)
        if not row_match:
            raise ValueError(f"Linha da matriz de aceitação ausente para {test_id}.")
        row_text = row_match.group(0)
        if "`NOT_RUN`" not in row_text:
            raise ValueError(f"Teste de aceitação {test_id} deve estar marcado como `NOT_RUN`.")

    # 9. Verificar todos os 16 bloqueadores formais DL-B01..DL-B16 e decisão v4.2.1 vs v5.0q
    for blocker_id in EXPECTED_BLOCKER_IDS:
        if f"`{blocker_id}`" not in content:
            raise ValueError(f"Bloqueador formal ausente: {blocker_id}")

    blocker_b01_match = re.search(r"^\|\s*`DL-B01`.*$", content, re.MULTILINE)
    if not blocker_b01_match:
        raise ValueError("Bloqueador DL-B01 ausente da tabela de bloqueadores.")
    blocker_b01_row = blocker_b01_match.group(0)
    for required_term in (
        "GIAB_V4.2.1",
        "LEGACY_COMPATIBILITY_TRACK",
        "DEPRECATED_FOR_HG002",
        "GIAB_V5.0Q",
        "T2T_HG002_V1.1",
    ):
        if required_term not in blocker_b01_row:
            raise ValueError(
                f"Bloqueador DL-B01 deve registrar decisão formal cobrindo {required_term}."
            )

    # 10. Extrair e validar o JSON ilustrativo de qgen_hg002_dataset_lock.json
    manifest = _extract_manifest_json(content)
    _validate_manifest_payload(manifest)
    return manifest


def test_contract_document_exists_and_passes_full_fail_closed_validation() -> None:
    content = _load_contract_text()
    manifest = validate_contract_document(content)
    assert manifest["manifest_name"] == "qgen_hg002_dataset_lock.json"
    assert len(MANDATORY_LOCK_FLAGS) == 25
    assert len(EXPECTED_INVARIANT_IDS) == 10
    assert len(EXPECTED_ARTIFACT_IDS) == 13
    assert len(EXPECTED_FASTQ_FIELDS) == 14
    assert len(EXPECTED_PROMOTION_STAGES) == 5
    assert len(EXPECTED_ACCEPTANCE_TEST_IDS) == 20
    assert len(EXPECTED_BLOCKER_IDS) == 16


def test_missing_contract_file_fails_immediately(tmp_path: Path) -> None:
    missing_path = tmp_path / "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md"
    with pytest.raises(AssertionError, match="Contrato normativo obrigatório ausente"):
        _load_contract_text(missing_path)


@pytest.mark.parametrize(
    ("flag_key", "tampered_value"),
    [
        ("FREEZE", "AUTHORIZED"),
        ("DOWNLOAD", "PERFORMED"),
        ("EXECUTION", "PERFORMED"),
        ("DATASET_LOCK", "ESTABLISHED"),
        ("HOMOLOGATION", "ESTABLISHED"),
        ("OCI_DIGESTS", "PINNED"),
    ],
)
def test_adversarial_tampered_lock_flag_fails_closed(flag_key: str, tampered_value: str) -> None:
    content = _load_contract_text()
    tampered = content.replace(
        f"{flag_key}={MANDATORY_LOCK_FLAGS[flag_key]}",
        f"{flag_key}={tampered_value}",
        1,
    )
    with pytest.raises(ValueError, match="Trava epistêmica|Contradição de trava epistêmica"):
        validate_contract_document(tampered)


@pytest.mark.parametrize(
    "injected_digest",
    [
        "a" * 64,
        f"sha256:{'0123456789abcdef' * 4}",
    ],
)
def test_adversarial_fabricated_sha256_in_document_fails_closed(injected_digest: str) -> None:
    content = _load_contract_text()
    tampered = f"{content}\n<!-- injected: {injected_digest} -->\n"
    with pytest.raises(ValueError, match="fabricado detectado"):
        validate_contract_document(tampered)


def test_adversarial_fabricated_sha256_in_manifest_json_fails_closed() -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    manifest["artifacts"]["DL-004"]["sha256"] = "b" * 64
    with pytest.raises(ValueError, match="fabricado detectado"):
        _validate_manifest_payload(manifest)


@pytest.mark.parametrize(
    ("assembly", "truth_benchmark"),
    [
        ("GRCh38", "GIAB_V5.0Q"),
        ("T2T_HG002_V1.1", "GIAB_V4.2.1"),
    ],
)
def test_adversarial_v421_v50q_track_mixing_in_manifest_fails_closed(
    assembly: str,
    truth_benchmark: str,
) -> None:
    content = _load_contract_text()
    manifest = copy.deepcopy(_extract_manifest_json(content))
    manifest["scope"]["assembly"] = assembly
    manifest["scope"]["truth_benchmark"] = truth_benchmark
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
    tampered = content.replace("TRUTH_BENCHMARK=GIAB_V4.2.1", "TRUTH_BENCHMARK=GIAB_V5.0Q", 1)
    with pytest.raises(ValueError, match="Token de escopo|não pode declarar TRUTH_BENCHMARK"):
        validate_contract_document(tampered)


def test_adversarial_acceptance_test_marked_passed_fails_closed() -> None:
    content = _load_contract_text()
    tampered = re.sub(
        r"(\|\s*`QGEN-DL-AT-001`[^\n]*?)`NOT_RUN`",
        r"\1`PASSED`",
        content,
        count=1,
    )
    with pytest.raises(ValueError, match="QGEN-DL-AT-001 deve estar marcado como `NOT_RUN`"):
        validate_contract_document(tampered)
