"""Testes consumidores fail-closed para `verification/scripts/verify-vectors.py` (contrato AKG-MMR-v2 e C2PA)."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFICATION_DIR = REPO_ROOT / "verification"
VERIFY_SCRIPT = VERIFICATION_DIR / "scripts" / "verify-vectors.py"
GOLDEN_VECTORS_PATH = VERIFICATION_DIR / "tests" / "golden_vectors.json"
C2PA_MINIMAL_PATH = VERIFICATION_DIR / "vectors" / "c2pa" / "valid-minimal.json"
SPECS_MMR_DIR = REPO_ROOT / "specs" / "mmr"
SPECS_MMR_MANIFEST_PATH = SPECS_MMR_DIR / "MANIFEST.sha256"
SPECS_MMR_GENERATOR_SCRIPT = SPECS_MMR_DIR / "scripts" / "generate_vectors.py"
SPECS_MMR_VERIFY_SCRIPT = SPECS_MMR_DIR / "tests" / "verify_mmr_vectors.py"
SPECS_MMR_GOLDEN_VECTORS_PATH = SPECS_MMR_DIR / "tests" / "golden_vectors.json"
RBB_REFERENCE_VECTORS_PATH = (
    REPO_ROOT / "integration" / "arkhe-rbb" / "python" / "reference_vectors.py"
)
POLYGLOT_CBOR_CORPUS_DIR = (
    REPO_ROOT / "docs" / "contracts" / "vectors" / "arkhe-polyglot-cbor-corpus-v0.1"
)
POLYGLOT_CBOR_SSOT_REPO = "rafael-arkhe/arkhe-os"
POLYGLOT_CBOR_SSOT_REF = "rafael-arkhe/arkhe-os#654@075fb299bf93a41eaa43e971ebcebeb29b73f0a0"
POLYGLOT_CBOR_AOS_VECTORS_PATH = (
    "rafael-arkhe/arkhe-os:docs/contracts/vectors/aos-cp-vectors-v0.1.json"
)
POLYGLOT_CBOR_AOS_VECTORS_SHA256 = (
    "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5"
)
POLYGLOT_CBOR_AOS_CDDL_PATH = "rafael-arkhe/arkhe-os:docs/contracts/aos-core-v0.1.cddl"
POLYGLOT_CBOR_AOS_CDDL_SHA256 = "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a"
POLYGLOT_CBOR_GOVERNANCE_LOCKS = (
    "PARSERS_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)

# Tabela canônica SSOT (15 positivas + 19 negativas = 34 fixtures) para verificação byte-a-byte.
# Tupla: (rel_path, classification, hex, byte_length, sha256, expected_result, expected_error_code, error_layer)
POLYGLOT_CBOR_CANONICAL_FIXTURES: dict[
    str, tuple[str, str, str, int, str, str, str | None, str | None]
] = {
    "CBOR-V001": (
        "fixtures/positive/CBOR-V001.cbor",
        "positive",
        "a4010002170318180418ff",
        11,
        "baf952194ce5a1f53e2a2fa769196290a3ca23aeaa3f0f89ffe18da430b9e79d",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V002": (
        "fixtures/positive/CBOR-V002.cbor",
        "positive",
        "a4011901000219ffff031a00010000041affffffff",
        21,
        "adeb8f03d3ba37dbb871e172fc37c046e6187cd04d9d101aa072caf8b973be99",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V003": (
        "fixtures/positive/CBOR-V003.cbor",
        "positive",
        "a2011b0000000100000000021bffffffffffffffff",
        21,
        "3de3db1ac8c5092116db3bf33844ff34a710e8d0aa5651d197679945d2e367f7",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V004": (
        "fixtures/positive/CBOR-V004.cbor",
        "positive",
        "a601200227033704381805387f06397fff",
        17,
        "8428fa79bf0a259e9be762d1ed945961067b0ee4656ff74c758c3e44b4689e1a",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V005": (
        "fixtures/positive/CBOR-V005.cbor",
        "positive",
        "a2013a7fffffff023b7fffffffffffffff",
        17,
        "8910e18fb89b959fd9d63e065eb4e67b228a8f860ee5eb61c63232891d9f7e16",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V006": (
        "fixtures/positive/CBOR-V006.cbor",
        "positive",
        "a301f402f503f6",
        7,
        "1b6c122009daf15ec73d7f4d92ae0674041dd35611e6b1aa2c20c2beb007a8d4",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V007": (
        "fixtures/positive/CBOR-V007.cbor",
        "positive",
        "a2016002781f6170706c69636174696f6e2f616f732d6361706162696c6974792b63626f72",
        37,
        "e54a97c947454a29b8993486bec9006200bf566ae354a3767c030b91b3e7b2a5",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V008": (
        "fixtures/positive/CBOR-V008.cbor",
        "positive",
        "a1017361c3a7c3a36f2d63616ec3b46e6963612dc3a9",
        22,
        "8a696deff259668e3403af124fb4991e14efe9675497a6462b3b79de01e2f7e7",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V009": (
        "fixtures/positive/CBOR-V009.cbor",
        "positive",
        "a101500194b1a0000170008000000000000001",
        19,
        "ca48ef829d16a9266ef5931e161d11da52a95d2783c34328cce760fe3324816a",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V010": (
        "fixtures/positive/CBOR-V010.cbor",
        "positive",
        "a1015820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        36,
        "f718881bf15d2d89053939ece9a10607a7412098d10ccbb01685fe9da24cc67a",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V011": (
        "fixtures/positive/CBOR-V011.cbor",
        "positive",
        "a50001010218180320042705",
        12,
        "00f07f42e6f9156b7b48291f800dafeff018c001e95f1966553a002d4573fbcb",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V012": (
        "fixtures/positive/CBOR-V012.cbor",
        "positive",
        "a301800284000118181901000382647265616466766572696679",
        26,
        "6be3a792d5eea7f1ab9457439a062c6b7db8c4113b4bc3c68791b245567957d4",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V013": (
        "fixtures/positive/CBOR-V013.cbor",
        "positive",
        "a3011b0000019b69684600021b0000019b69684600031b0000019b699f3480",
        31,
        "4488f8e5a89a356a068ecc1fa16d4eef5ef656c6b5725ed3287a17d2e6806dfc",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V014": (
        "fixtures/positive/CBOR-V014.cbor",
        "positive",
        "a3012703781f6170706c69636174696f6e2f616f732d6361706162696c6974792b63626f720446616f732d6b31",
        45,
        "e971540cf7e8b96642d772a89ea09a18b63be36e59f1a2bc0cef347bc3a0503a",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-V015": (
        "fixtures/positive/CBOR-V015.cbor",
        "positive",
        "a6016943424f522d56303131027141524b48452d43424f522d4331344e2d31037763616e6f6e6963616c2d696e742d6b65792d6f726465720466414343455054054ca5000101021818032004270506582000f07f42e6f9156b7b48291f800dafeff018c001e95f1966553a002d4573fbcb",
        113,
        "c006f38c81068d3777d91c2ff28bd8c0b92f2d9ac1c0a8dd7d0d59293d6c2bf6",
        "ACCEPT",
        None,
        None,
    ),
    "CBOR-N001": (
        "fixtures/negative/CBOR-N001.cbor",
        "negative",
        "9f0102ff",
        4,
        "10042c3edefb97db7a72f24c6b7ea96c062e35a8b7c03b0185ff991ef98772b2",
        "REJECT",
        "ERR_CBOR_INDEFINITE_LENGTH",
        "cbor_parser_syntax",
    ),
    "CBOR-N002": (
        "fixtures/negative/CBOR-N002.cbor",
        "negative",
        "a1616101",
        4,
        "eb989b4a620fd259ae02181bdab4fc3eb6dc6b45eb7322999bb1416bce318926",
        "REJECT",
        "ERR_CBOR_NON_INTEGER_MAP_KEY",
        "cbor_parser_syntax",
    ),
    "CBOR-N003": (
        "fixtures/negative/CBOR-N003.cbor",
        "negative",
        "1800",
        2,
        "78a23af8da46b1b37e8767921a2d3f528fdc8eca37cea8aea775fd2b283d3776",
        "REJECT",
        "ERR_CBOR_NON_MINIMAL_INT",
        "cbor_parser_syntax",
    ),
    "CBOR-N004": (
        "fixtures/negative/CBOR-N004.cbor",
        "negative",
        "7800",
        2,
        "14f825b2bbc32dd8d196367fa8776873069c12a8954d8da7513aa7704ddd09eb",
        "REJECT",
        "ERR_CBOR_NON_MINIMAL_LENGTH",
        "cbor_parser_syntax",
    ),
    "CBOR-N005": (
        "fixtures/negative/CBOR-N005.cbor",
        "negative",
        "fb3ff0000000000000",
        9,
        "f3bffba2b0bbc80a1c4ba39c789bb8e1eef08dc2792e4beb0fbaff1369b7a035",
        "REJECT",
        "ERR_CBOR_FLOAT_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    "CBOR-N006": (
        "fixtures/negative/CBOR-N006.cbor",
        "negative",
        "82f97e00f97c00",
        7,
        "2831ef6b77a7561f1aa753d4346e377ac8b2db6aedf3b07426720eecc8382867",
        "REJECT",
        "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    "CBOR-N007": (
        "fixtures/negative/CBOR-N007.cbor",
        "negative",
        "f7",
        1,
        "50868f20258bbc9cce0da2719e8654c108733dd2f663b8737c574ec0ead93eb3",
        "REJECT",
        "ERR_CBOR_SIMPLE_VALUE_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    "CBOR-N008": (
        "fixtures/negative/CBOR-N008.cbor",
        "negative",
        "62fffe",
        3,
        "a1e572db6f261cf955f50e5f238ff2b1d1499b9be33ef6afa9dfcbe2042f9383",
        "REJECT",
        "ERR_CBOR_INVALID_UTF8",
        "cbor_parser_syntax",
    ),
    "CBOR-N009": (
        "fixtures/negative/CBOR-N009.cbor",
        "negative",
        "6365cc81",
        4,
        "daf8719f463a8018c94c6e70fdef01d6358ca282c10e781a52be5923beaa8a8a",
        "REJECT",
        "ERR_CBOR_NON_NFC_UTF8",
        "cbor_parser_syntax",
    ),
    "CBOR-N010": (
        "fixtures/negative/CBOR-N010.cbor",
        "negative",
        "a201010102",
        5,
        "c54bc636361c1c2b3c5ae000daaff6ed420ec5d31fc4e54af4426b0ba8da0191",
        "REJECT",
        "ERR_CBOR_DUPLICATE_MAP_KEY",
        "cbor_parser_syntax",
    ),
    "CBOR-N011": (
        "fixtures/negative/CBOR-N011.cbor",
        "negative",
        "a202010102",
        5,
        "47a131922938021285077511c54a9a4c5627d7d7d101df42b53528a23cdedff7",
        "REJECT",
        "ERR_CBOR_UNSORTED_MAP_KEYS",
        "cbor_parser_syntax",
    ),
    "CBOR-N012": (
        "fixtures/negative/CBOR-N012.cbor",
        "negative",
        "d28440a04040",
        6,
        "4b4254586399c38b45cb8558093253433fd1136be2447c75fa914fa99383a549",
        "REJECT",
        "ERR_CBOR_TAG_FORBIDDEN",
        "cbor_parser_syntax",
    ),
    "CBOR-N013": (
        "fixtures/negative/CBOR-N013.cbor",
        "negative",
        "0102",
        2,
        "a12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222",
        "REJECT",
        "ERR_CBOR_TRAILING_BYTES",
        "cbor_parser_syntax",
    ),
    "CBOR-N014": (
        "fixtures/negative/CBOR-N014.cbor",
        "negative",
        "440102",
        3,
        "f2db57d50599cc76a078bc76e707dad0e4c271d77143a0e26dba041368c1f993",
        "REJECT",
        "ERR_CBOR_TRUNCATED_INPUT",
        "cbor_parser_syntax",
    ),
    "CBOR-N015": (
        "fixtures/negative/CBOR-N015.cbor",
        "negative",
        "a101f5",
        3,
        "93aa01564560af8f8342363476740734e97c7d523d17e1b4f8cf616b38ebe466",
        "REJECT",
        "ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT",
        "schema_profile_validation",
    ),
    "CBOR-N016": (
        "fixtures/negative/CBOR-N016.cbor",
        "negative",
        "a2010118636a756e6578706563746564",
        16,
        "76ce6608def1ecf5280ba1e27c031b3b72aada0488f82cd1ce8da8e274ef6cfe",
        "REJECT",
        "ERR_SCHEMA_UNKNOWN_FIELD",
        "schema_profile_validation",
    ),
    "CBOR-N017": (
        "fixtures/negative/CBOR-N017.cbor",
        "negative",
        "81818181818181818181818181818181818181818181818181818181818181818100",
        34,
        "fd042da871e00a808667891ad5249c631acd89c5490d06c9ca8065a1bd3314f4",
        "REJECT",
        "ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED",
        "schema_profile_validation",
    ),
    "CBOR-N018": (
        "fixtures/negative/CBOR-N018.cbor",
        "negative",
        "a101190100",
        5,
        "e5d91d2e8865d6dc22f3b3905831d5611146e2c4d53721c7f87599296a5d37cc",
        "REJECT",
        "ERR_SCHEMA_INT_OUT_OF_RANGE",
        "schema_profile_validation",
    ),
    "CBOR-N019": (
        "fixtures/negative/CBOR-N019.cbor",
        "negative",
        "a1011bffffffffffffffff",
        11,
        "b738efd5f6364dcdf4b684643932d98281c08c07750396aebd5bab5516cc7566",
        "REJECT",
        "ERR_SCHEMA_TIMESTAMP_OUT_OF_RANGE",
        "schema_profile_validation",
    ),
}


def _strict_json_load(path: Path) -> dict:
    """Carrega JSON em modo estrito (rejeita chaves duplicadas e NaN/Infinity)."""
    if not path.is_file():
        raise ValueError(f"Arquivo obrigatório ausente: {path}")

    def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Chave JSON duplicada em {path.name}: {k!r}")
            obj[k] = v
        return obj

    def _reject_non_finite(token: str) -> object:
        raise ValueError(f"Constante JSON não-finita proibida em {path.name}: {token!r}")

    data = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_non_finite,
    )
    if not isinstance(data, dict):
        raise ValueError(f"Raiz JSON deve ser objeto em {path.name}")
    return data


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _validate_arkhe_polyglot_cbor_corpus(corpus_dir: Path) -> None:
    """Valida integridade byte-a-byte e governança do espelho ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1.

    Não implementa nenhum parser CBOR operacional (PARSERS_NOT_AUTHORIZED).
    """
    manifest = _strict_json_load(corpus_dir / "manifest.json")
    error_registry = _strict_json_load(corpus_dir / "error-registry.json")
    traceability = _strict_json_load(corpus_dir / "traceability.json")
    generation_report = _strict_json_load(corpus_dir / "generation-report.json")

    # 1. Identidade, SSOT e travas de não-autorização.
    for doc_name, doc in (
        ("manifest.json", manifest),
        ("error-registry.json", error_registry),
        ("traceability.json", traceability),
        ("generation-report.json", generation_report),
    ):
        _require(
            doc.get("package_id") == "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1",
            f"{doc_name}: package_id inválido",
        )
        _require(
            doc.get("status") == "FIXTURE_PACKAGE_DRAFT",
            f"{doc_name}: status deve ser FIXTURE_PACKAGE_DRAFT",
        )
        _require(
            doc.get("ssot_repository") == POLYGLOT_CBOR_SSOT_REPO,
            f"{doc_name}: ssot_repository deve ser {POLYGLOT_CBOR_SSOT_REPO}",
        )
        _require(
            doc.get("ssot_reference") == POLYGLOT_CBOR_SSOT_REF,
            f"{doc_name}: ssot_reference deve ser {POLYGLOT_CBOR_SSOT_REF}",
        )

    gov_locks = manifest.get("governance_locks")
    _require(isinstance(gov_locks, dict), "manifest.json: governance_locks ausente")
    for lock in POLYGLOT_CBOR_GOVERNANCE_LOCKS:
        _require(
            gov_locks.get(lock) is True,
            f"manifest.json: trava obrigatória {lock} deve ser true",
        )

    # 2. Reconciliação com AOS-CBOR-C14N-1 em rafael-arkhe/arkhe-os sem criar padrão concorrente.
    rec = manifest.get("reconciliation")
    _require(isinstance(rec, dict), "manifest.json: reconciliation ausente")
    _require(
        rec.get("canonical_aos_cbor_profile") == "AOS-CBOR-C14N-1",
        "manifest.json: canonical_aos_cbor_profile inválido",
    )
    _require(
        rec.get("aos_cp_vectors_path") == POLYGLOT_CBOR_AOS_VECTORS_PATH,
        "manifest.json: aos_cp_vectors_path divergente do SSOT",
    )
    _require(
        rec.get("aos_cp_vectors_sha256") == POLYGLOT_CBOR_AOS_VECTORS_SHA256,
        "manifest.json: aos_cp_vectors_sha256 divergente do SSOT",
    )
    _require(
        rec.get("aos_core_cddl_path") == POLYGLOT_CBOR_AOS_CDDL_PATH,
        "manifest.json: aos_core_cddl_path divergente do SSOT",
    )
    _require(
        rec.get("aos_core_cddl_sha256") == POLYGLOT_CBOR_AOS_CDDL_SHA256,
        "manifest.json: aos_core_cddl_sha256 divergente do SSOT",
    )
    _require(
        rec.get("competing_standard_created") is False,
        "manifest.json: competing_standard_created deve ser false",
    )
    _require(
        rec.get("existing_vectors_modified") is False,
        "manifest.json: existing_vectors_modified deve ser false",
    )

    tr_rec = traceability.get("aos_cbor_c14n_1_reconciliation")
    _require(isinstance(tr_rec, dict), "traceability.json: aos_cbor_c14n_1_reconciliation ausente")
    _require(
        tr_rec.get("aos_cp_vectors_path") == POLYGLOT_CBOR_AOS_VECTORS_PATH
        and tr_rec.get("aos_cp_vectors_sha256") == POLYGLOT_CBOR_AOS_VECTORS_SHA256
        and tr_rec.get("aos_core_cddl_path") == POLYGLOT_CBOR_AOS_CDDL_PATH
        and tr_rec.get("aos_core_cddl_sha256") == POLYGLOT_CBOR_AOS_CDDL_SHA256,
        "traceability.json: reconciliação AOS-CBOR-C14N-1 divergente do SSOT",
    )

    # 3. Contagem 15 + 19 = 34 e integridade byte-a-byte (hex, byte_length, sha256) das 34 .cbor.
    counts = manifest.get("counts")
    _require(
        isinstance(counts, dict)
        and counts.get("positive") == 15
        and counts.get("negative") == 19
        and counts.get("total") == 34,
        "manifest.json: counts deve ser positive=15, negative=19, total=34",
    )

    fixtures = manifest.get("fixtures")
    _require(
        isinstance(fixtures, list) and len(fixtures) == 34, "manifest.json: 34 fixtures esperadas"
    )

    seen_ids: set[str] = set()
    manifest_rel_paths: set[str] = set()
    manifest_neg_layers: dict[str, tuple[str, str]] = {}

    for fx in fixtures:
        _require(isinstance(fx, dict), "manifest.json: entrada de fixture deve ser objeto")
        fx_id = fx.get("id")
        _require(
            isinstance(fx_id, str) and fx_id in POLYGLOT_CBOR_CANONICAL_FIXTURES,
            f"manifest.json: fixture desconhecida {fx_id!r}",
        )
        _require(fx_id not in seen_ids, f"manifest.json: fixture duplicada {fx_id}")
        seen_ids.add(fx_id)

        (
            exp_rel,
            exp_cls,
            exp_hex,
            exp_len,
            exp_sha,
            exp_res,
            exp_err,
            exp_layer,
        ) = POLYGLOT_CBOR_CANONICAL_FIXTURES[fx_id]

        _require(fx.get("path") == exp_rel, f"{fx_id}: path divergente")
        _require(fx.get("classification") == exp_cls, f"{fx_id}: classification divergente")
        _require(fx.get("hex") == exp_hex, f"{fx_id}: hex divergente no manifesto")
        _require(fx.get("byte_length") == exp_len, f"{fx_id}: byte_length divergente no manifesto")
        _require(fx.get("sha256") == exp_sha, f"{fx_id}: sha256 divergente no manifesto")
        _require(fx.get("expected_result") == exp_res, f"{fx_id}: expected_result divergente")
        _require(
            fx.get("expected_error_code") == exp_err,
            f"{fx_id}: expected_error_code divergente",
        )
        _require(fx.get("error_layer") == exp_layer, f"{fx_id}: error_layer divergente")

        manifest_rel_paths.add(exp_rel)
        if exp_cls == "negative":
            _require(
                isinstance(exp_err, str) and isinstance(exp_layer, str),
                f"{fx_id}: metadados inválidos",
            )
            manifest_neg_layers[fx_id] = (exp_err, exp_layer)

        cbor_path = corpus_dir / exp_rel
        _require(cbor_path.is_file(), f"{fx_id}: arquivo .cbor ausente em {cbor_path}")
        raw_bytes = cbor_path.read_bytes()
        _require(len(raw_bytes) == exp_len, f"{fx_id}: byte_length em disco divergente")
        _require(raw_bytes.hex() == exp_hex, f"{fx_id}: conteúdo hex em disco divergente")
        _require(
            hashlib.sha256(raw_bytes).hexdigest() == exp_sha,
            f"{fx_id}: sha256 em disco divergente",
        )

    _require(
        seen_ids == set(POLYGLOT_CBOR_CANONICAL_FIXTURES.keys()),
        "manifest.json: conjunto de IDs das 34 fixtures incompleto",
    )

    disk_rel_paths: set[str] = set()
    for subdir in ("fixtures/positive", "fixtures/negative"):
        target_dir = corpus_dir / subdir
        _require(target_dir.is_dir(), f"Diretório ausente: {target_dir}")
        for entry in target_dir.iterdir():
            disk_rel_paths.add(f"{subdir}/{entry.name}")
    _require(
        disk_rel_paths == manifest_rel_paths,
        "Conjunto de arquivos .cbor em disco diverge de manifest.json (órfãos ou faltantes)",
    )

    # 4. Emendas normativas obrigatórias CBOR-N002 (AOS-CBOR-C14N-1 int_only) e CBOR-N018 (schema_profile_validation).
    n002_amend = (manifest.get("normative_amendments") or {}).get("CBOR-N002")
    _require(isinstance(n002_amend, dict), "manifest.json: normative_amendments.CBOR-N002 ausente")
    _require(
        n002_amend.get("subprofile") == "AOS-CBOR-C14N-1"
        and n002_amend.get("map_key_policy") == "int_only"
        and n002_amend.get("superset_profile") == "ARKHE-CBOR-C14N-1"
        and n002_amend.get("superset_map_key_policy") == "int_or_tstr"
        and n002_amend.get("expected_error_code") == "ERR_CBOR_NON_INTEGER_MAP_KEY"
        and n002_amend.get("error_layer") == "cbor_parser_syntax",
        "manifest.json: emenda normativa CBOR-N002 inválida",
    )
    n002_fx = next((fx for fx in fixtures if fx.get("id") == "CBOR-N002"), None)
    _require(
        isinstance(n002_fx, dict)
        and n002_fx.get("subprofile") == "AOS-CBOR-C14N-1"
        and n002_fx.get("map_key_policy") == "int_only",
        "manifest.json: fixture CBOR-N002 deve declarar subprofile=AOS-CBOR-C14N-1 e map_key_policy=int_only",
    )
    n002_rule = next(
        (
            r
            for r in (error_registry.get("normative_rules") or [])
            if r.get("rule_id") == "CBOR-N002-AOS-SUBPROFILE-BOUNDARY"
        ),
        None,
    )
    _require(
        isinstance(n002_rule, dict)
        and n002_rule.get("required_subprofile") == "AOS-CBOR-C14N-1"
        and n002_rule.get("map_key_policy") == "int_only",
        "error-registry.json: regra normativa CBOR-N002-AOS-SUBPROFILE-BOUNDARY inválida ou ausente",
    )

    n018_amend = (manifest.get("normative_amendments") or {}).get("CBOR-N018")
    _require(isinstance(n018_amend, dict), "manifest.json: normative_amendments.CBOR-N018 ausente")
    _require(
        n018_amend.get("expected_error_code") == "ERR_SCHEMA_INT_OUT_OF_RANGE"
        and n018_amend.get("error_layer") == "schema_profile_validation"
        and n018_amend.get("forbidden_error_layer") == "cbor_parser_syntax",
        "manifest.json: emenda normativa CBOR-N018 inválida",
    )

    layers = error_registry.get("layers")
    _require(isinstance(layers, dict), "error-registry.json: layers ausente")
    syntax_ids = set((layers.get("cbor_parser_syntax") or {}).get("fixture_ids") or [])
    schema_ids = set((layers.get("schema_profile_validation") or {}).get("fixture_ids") or [])
    _require(
        "CBOR-N018" not in syntax_ids,
        "error-registry.json: CBOR-N018 proibido em cbor_parser_syntax",
    )
    _require(
        "CBOR-N018" in schema_ids,
        "error-registry.json: CBOR-N018 obrigatório em schema_profile_validation",
    )
    _require(
        syntax_ids.isdisjoint(schema_ids)
        and (syntax_ids | schema_ids) == set(manifest_neg_layers.keys()),
        "error-registry.json: camadas devem particionar exatamente CBOR-N001..N019",
    )

    registry_code_layers: dict[str, str] = {}
    for entry in error_registry.get("error_codes") or []:
        code = entry.get("code")
        layer = entry.get("error_layer")
        _require(
            isinstance(code, str) and isinstance(layer, str),
            "error-registry.json: error_codes inválido",
        )
        registry_code_layers[code] = layer
    for fx_id, (code, layer) in manifest_neg_layers.items():
        _require(
            registry_code_layers.get(code) == layer,
            f"error-registry.json: error_layer divergente para {fx_id} ({code})",
        )

    # 5. Rastreabilidade completa das 34 fixtures e cobertura de invariantes.
    trace_rows = traceability.get("fixture_traceability")
    _require(
        isinstance(trace_rows, list) and len(trace_rows) == 34,
        "traceability.json: fixture_traceability deve conter exatamente 34 entradas",
    )
    traced_n002 = False
    traced_n018 = False
    for row in trace_rows:
        if row.get("fixture_id") == "CBOR-N002":
            traced_n002 = True
            _require(
                row.get("subprofile") == "AOS-CBOR-C14N-1"
                and row.get("map_key_policy") == "int_only",
                "traceability.json: classificação normativa de CBOR-N002 violada",
            )
        if row.get("fixture_id") == "CBOR-N018":
            traced_n018 = True
            _require(
                row.get("error_layer") == "schema_profile_validation"
                and row.get("forbidden_layer_classification") == "cbor_parser_syntax",
                "traceability.json: classificação normativa de CBOR-N018 violada",
            )
    _require(traced_n002, "traceability.json: CBOR-N002 ausente")
    _require(traced_n018, "traceability.json: CBOR-N018 ausente")

    cov = traceability.get("coverage_summary") or {}
    _require(
        set(cov.get("corpus_invariants") or []) == {f"CORPUS-I{i:02d}" for i in range(1, 8)},
        "traceability.json: cobertura incompleta de CORPUS-I01..I07",
    )
    _require(
        set(cov.get("cbor_invariants") or []) == {f"CBOR-I{i:02d}" for i in range(1, 13)},
        "traceability.json: cobertura incompleta de CBOR-I01..I12",
    )
    _require(
        set(cov.get("cbor_blockers") or []) == {f"CBOR-B{i:02d}" for i in range(1, 13)},
        "traceability.json: cobertura incompleta de CBOR-B01..B12",
    )
    _require(
        set(cov.get("language_invariants") or []) == {"LANG-I02"},
        "traceability.json: cobertura incompleta de LANG-I02",
    )

    # 6. Estado epistêmico honesto / vazio / NOT_RUN em generation-report.json.
    _require(
        generation_report.get("execution_status") == "NOT_RUN",
        "generation-report.json: execution_status deve ser NOT_RUN",
    )
    _require(
        generation_report.get("parsers_authorized") is False,
        "generation-report.json: parsers_authorized deve ser false",
    )
    _require(
        generation_report.get("implementation_authorized") is False,
        "generation-report.json: implementation_authorized deve ser false",
    )
    _require(
        generation_report.get("freeze_authorized") is False,
        "generation-report.json: freeze_authorized deve ser false",
    )
    _require(
        generation_report.get("homologation_status") == "NOT_ESTABLISHED",
        "generation-report.json: homologation_status deve ser NOT_ESTABLISHED",
    )
    _require(
        generation_report.get("governance_locks") == list(POLYGLOT_CBOR_GOVERNANCE_LOCKS),
        "generation-report.json: governance_locks divergente",
    )
    _require(
        generation_report.get("fixture_counts") == {"positive": 15, "negative": 19, "total": 34},
        "generation-report.json: fixture_counts divergente",
    )
    _require(
        generation_report.get("parser_runs") == [],
        "generation-report.json: parser_runs deve permanecer vazio (CORPUS-I04/I07)",
    )
    _require(
        generation_report.get("interop_results") == [],
        "generation-report.json: interop_results deve permanecer vazio (CORPUS-I04/I07)",
    )


def _run_verify_vectors(
    script_path: Path, *, optimize: bool = False
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable]
    if optimize:
        cmd.append("-O")
    cmd.append(str(script_path))
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _prepare_fixture_workspace(
    tmp_dir: Path, golden_data: dict, *, c2pa_data: dict | None = None
) -> Path:
    """Cria uma árvore temporária espelhando `verification/` com `golden_vectors.json` customizado."""
    script_dst = tmp_dir / "scripts" / "verify-vectors.py"
    golden_dst = tmp_dir / "tests" / "golden_vectors.json"
    c2pa_dst = tmp_dir / "vectors" / "c2pa" / "valid-minimal.json"

    script_dst.parent.mkdir(parents=True, exist_ok=True)
    golden_dst.parent.mkdir(parents=True, exist_ok=True)
    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)

    shutil.copy2(VERIFY_SCRIPT, script_dst)
    if c2pa_data is None:
        shutil.copy2(C2PA_MINIMAL_PATH, c2pa_dst)
    else:
        c2pa_dst.write_text(json.dumps(c2pa_data, indent=2), encoding="utf-8")
    golden_dst.write_text(json.dumps(golden_data, indent=2), encoding="utf-8")
    return script_dst


class VerifyVectorsContractTests(unittest.TestCase):
    """Valida que `verify-vectors.py` aceita o contrato AKG-MMR-v2 e falha fechado sob adulteração."""

    def test_verify_vectors_passes_repo_golden_vectors_and_rejects_tampered_c2pa_and_mmr(
        self,
    ) -> None:
        # 1. Execução real nos vetores dourados do repositório deve passar integralmente.
        repo_proc = _run_verify_vectors(VERIFY_SCRIPT)
        self.assertEqual(
            repo_proc.returncode,
            0,
            f"verify-vectors.py deveria passar nos vetores do repositório.\n"
            f"stdout:\n{repo_proc.stdout}\nstderr:\n{repo_proc.stderr}",
        )
        self.assertIn("PASS: static golden-vector contract", repo_proc.stdout)

        base_golden = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))

        # 2. Adulteração em C2PA-001 (expected_authority=True) deve falhar fechado.
        for polarity in ("positive", "negative"):
            with self.subTest(case=f"c2pa_authority_true_{polarity}"):
                tampered = copy.deepcopy(base_golden)
                c2pa_vec = next(v for v in tampered["vectors"] if v["id"] == "C2PA-001")
                c2pa_vec["standard_cose_sign1"][polarity]["expected_authority"] = True
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"C2PA-001 com expected_authority=true ({polarity}) deveria falhar fechado",
                )

        # 3. Direção desconhecida em inclusion_proof_directions deve falhar fechado.
        for bad_direction in ("bag", "up", "bag_peak_", "bag_peak_abc"):
            with self.subTest(case=f"mmr_invalid_direction_{bad_direction}"):
                tampered = copy.deepcopy(base_golden)
                mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-3LEAF-001")
                mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"][-1] = (
                    bad_direction
                )
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Direção inválida {bad_direction!r} deveria falhar fechado",
                )

        # 4. Divergência de tamanho entre inclusion_proof_hashes e inclusion_proof_directions deve falhar fechado.
        with self.subTest(case="mmr_hashes_directions_length_mismatch"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"].pop()
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Divergência de tamanho entre hashes e directions deveria falhar fechado",
            )

        # 5. Campo legado inclusion_proof_kinds em prova AKG-MMR-v2 deve falhar fechado.
        with self.subTest(case="mmr_legacy_inclusion_proof_kinds_rejected"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            proof = mmr_vec["expected_output"]["proofs"][0]
            proof["inclusion_proof_kinds"] = ["node"] * len(proof["inclusion_proof_hashes"])
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Campo legado inclusion_proof_kinds deveria ser rejeitado em modo fail-closed",
            )

    def test_verify_vectors_rejects_duplicate_keys_and_non_finite_json(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão pós-NFC e NaN/Infinity/-Infinity em golden_vectors.json e C2PA."""
        raw_golden = GOLDEN_VECTORS_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_golden.endswith("}"))
        raw_c2pa = C2PA_MINIMAL_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_c2pa.endswith("}"))

        malicious_suffixes = (
            ("duplicate_key", ', "schema_version": "dup-1", "schema_version": "dup-2"}'),
            ("nfc_collision", ', "caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", ', "bad_metric": NaN}'),
            ("infinity_constant", ', "bad_metric": Infinity}'),
            ("neg_infinity_constant", ', "bad_metric": -Infinity}'),
        )

        for label, suffix in malicious_suffixes:
            with self.subTest(target="golden_vectors.json", case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    script_dst = tmp_path / "scripts" / "verify-vectors.py"
                    golden_dst = tmp_path / "tests" / "golden_vectors.json"
                    c2pa_dst = tmp_path / "vectors" / "c2pa" / "valid-minimal.json"
                    script_dst.parent.mkdir(parents=True, exist_ok=True)
                    golden_dst.parent.mkdir(parents=True, exist_ok=True)
                    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(VERIFY_SCRIPT, script_dst)
                    shutil.copy2(C2PA_MINIMAL_PATH, c2pa_dst)
                    golden_dst.write_text(raw_golden[:-1] + suffix + "\n", encoding="utf-8")
                    proc = _run_verify_vectors(script_dst)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"golden_vectors.json com {label} deveria falhar fechado",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        for label, suffix in malicious_suffixes:
            with self.subTest(target="valid-minimal.json", case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    script_dst = tmp_path / "scripts" / "verify-vectors.py"
                    golden_dst = tmp_path / "tests" / "golden_vectors.json"
                    c2pa_dst = tmp_path / "vectors" / "c2pa" / "valid-minimal.json"
                    script_dst.parent.mkdir(parents=True, exist_ok=True)
                    golden_dst.parent.mkdir(parents=True, exist_ok=True)
                    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(VERIFY_SCRIPT, script_dst)
                    shutil.copy2(GOLDEN_VECTORS_PATH, golden_dst)
                    c2pa_dst.write_text(raw_c2pa[:-1] + suffix + "\n", encoding="utf-8")
                    proc = _run_verify_vectors(script_dst)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"valid-minimal.json com {label} deveria falhar fechado",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_verify_vectors_forbids_assert_and_runs_under_python_O_in_ci(self) -> None:
        """Bloqueia via AST qualquer `assert` em `verify-vectors.py` e exige `python -O` no gate `artifact-vectors` do `ci.yml`."""
        source = VERIFY_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(VERIFY_SCRIPT))
        assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(
            assert_lines,
            [],
            f"Uso de `assert` proibido (removido sob python3 -O) em {VERIFY_SCRIPT}: linhas {assert_lines}",
        )

        ci_workflow_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_workflow_path.is_file(), f"Workflow ausente: {ci_workflow_path}")
        ci_text = ci_workflow_path.read_text(encoding="utf-8")
        expected_gate_cmd = (
            "python scripts/record_gate.py artifact-vectors -- "
            "python -O verification/scripts/verify-vectors.py"
        )
        self.assertIn(
            expected_gate_cmd,
            ci_text,
            "O gate `artifact-vectors` em `.github/workflows/ci.yml` deve invocar "
            "`python -O verification/scripts/verify-vectors.py`.",
        )

    def test_verify_vectors_fail_closed_under_python_O(self) -> None:
        """Valida que `verify-vectors.py` permanece estritamente fail-closed sob `python3 -O`."""
        repo_proc = _run_verify_vectors(VERIFY_SCRIPT, optimize=True)
        self.assertEqual(
            repo_proc.returncode,
            0,
            f"verify-vectors.py sob -O deveria passar nos vetores do repositório.\n"
            f"stdout:\n{repo_proc.stdout}\nstderr:\n{repo_proc.stderr}",
        )
        self.assertIn("PASS: static golden-vector contract", repo_proc.stdout)

        base_golden = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))
        base_c2pa = json.loads(C2PA_MINIMAL_PATH.read_text(encoding="utf-8"))

        # 1. IDs duplicados devem falhar fechado sob -O.
        with self.subTest(case="duplicate_vector_id_under_O"):
            tampered = copy.deepcopy(base_golden)
            tampered["vectors"].append(copy.deepcopy(tampered["vectors"][0]))
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(proc.returncode, 0, "IDs duplicados deveriam falhar fechado sob -O")
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 2. Vetor obrigatório ausente deve falhar fechado sob -O.
        with self.subTest(case="missing_required_vector_under_O"):
            tampered = copy.deepcopy(base_golden)
            tampered["vectors"] = [v for v in tampered["vectors"] if v["id"] != "BLAKE3-001"]
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode, 0, "Vetor obrigatório ausente deveria falhar fechado sob -O"
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 3. Adulteração em C2PA-001 (expected_authority=True) deve falhar fechado sob -O.
        for polarity in ("positive", "negative"):
            with self.subTest(case=f"c2pa_authority_true_{polarity}_under_O"):
                tampered = copy.deepcopy(base_golden)
                c2pa_vec = next(v for v in tampered["vectors"] if v["id"] == "C2PA-001")
                c2pa_vec["standard_cose_sign1"][polarity]["expected_authority"] = True
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path, optimize=True)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"C2PA-001 com expected_authority=true ({polarity}) deveria falhar fechado sob -O",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        # 4. Direção desconhecida em inclusion_proof_directions deve falhar fechado sob -O.
        for bad_direction in ("bag", "up", "bag_peak_", "bag_peak_abc"):
            with self.subTest(case=f"mmr_invalid_direction_{bad_direction}_under_O"):
                tampered = copy.deepcopy(base_golden)
                mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-3LEAF-001")
                mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"][-1] = (
                    bad_direction
                )
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path, optimize=True)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Direção inválida {bad_direction!r} deveria falhar fechado sob -O",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        # 5. Divergência de tamanho entre hashes e directions deve falhar fechado sob -O.
        with self.subTest(case="mmr_hashes_directions_length_mismatch_under_O"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"].pop()
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Divergência de tamanho entre hashes e directions deveria falhar fechado sob -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 6. Hash malformado em inclusion_proof_hashes deve falhar fechado sob -O.
        with self.subTest(case="mmr_malformed_hash_under_O"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_hashes"][0] = "deadbeef"
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Hash malformado em inclusion_proof_hashes deveria falhar fechado sob -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 7. Campo legado inclusion_proof_kinds deve falhar fechado sob -O.
        with self.subTest(case="mmr_legacy_inclusion_proof_kinds_rejected_under_O"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            proof = mmr_vec["expected_output"]["proofs"][0]
            proof["inclusion_proof_kinds"] = ["node"] * len(proof["inclusion_proof_hashes"])
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Campo legado inclusion_proof_kinds deveria ser rejeitado sob -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 8. valid-minimal.json adulterado (status != READY ou sem standard_cose_sign1) falha sob -O.
        with self.subTest(case="c2pa_minimal_not_ready_under_O"):
            tampered_c2pa = copy.deepcopy(base_c2pa)
            tampered_c2pa["status"] = "PENDING"
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(
                    Path(tmp), base_golden, c2pa_data=tampered_c2pa
                )
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode,
                0,
                "valid-minimal.json com status != READY deveria falhar fechado sob -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        with self.subTest(case="c2pa_minimal_missing_cose_under_O"):
            tampered_c2pa = copy.deepcopy(base_c2pa)
            tampered_c2pa.pop("standard_cose_sign1", None)
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(
                    Path(tmp), base_golden, c2pa_data=tampered_c2pa
                )
                proc = _run_verify_vectors(script_path, optimize=True)
            self.assertNotEqual(
                proc.returncode,
                0,
                "valid-minimal.json sem standard_cose_sign1 deveria falhar fechado sob -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_verify_vectors_enforces_fail_closed_under_python_O(self) -> None:
        """Garante que `verify-vectors.py` rejeita adulterações mesmo sob `python3 -O`."""
        # 1. Vetores canônicos do repositório devem passar sob `python3 -O`.
        repo_proc = _run_verify_vectors(VERIFY_SCRIPT, optimize=True)
        self.assertEqual(
            repo_proc.returncode,
            0,
            f"verify-vectors.py sob python3 -O deveria passar nos vetores canônicos.\n"
            f"stdout:\n{repo_proc.stdout}\nstderr:\n{repo_proc.stderr}",
        )
        self.assertIn("PASS: static golden-vector contract", repo_proc.stdout)

        base_golden = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))

        def _tamper_duplicate_id(doc: dict) -> None:
            doc["vectors"].append(copy.deepcopy(doc["vectors"][0]))

        def _tamper_c2pa_authority_positive(doc: dict) -> None:
            c2pa_vec = next(v for v in doc["vectors"] if v["id"] == "C2PA-001")
            c2pa_vec["standard_cose_sign1"]["positive"]["expected_authority"] = True

        def _tamper_c2pa_authority_negative(doc: dict) -> None:
            c2pa_vec = next(v for v in doc["vectors"] if v["id"] == "C2PA-001")
            c2pa_vec["standard_cose_sign1"]["negative"]["expected_authority"] = True

        def _tamper_c2pa_status_broken(doc: dict) -> None:
            c2pa_vec = next(v for v in doc["vectors"] if v["id"] == "C2PA-001")
            c2pa_vec["status"] = "BROKEN"

        def _tamper_mmr_status_broken(doc: dict) -> None:
            mmr_vec = next(v for v in doc["vectors"] if v["id"] == "MMR-001")
            mmr_vec["status"] = "BROKEN"

        def _tamper_legacy_kinds_expected_output(doc: dict) -> None:
            mmr_vec = next(v for v in doc["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["inclusion_proof_kinds"] = ["node"]

        def _tamper_legacy_kinds_proof(doc: dict) -> None:
            mmr_vec = next(v for v in doc["vectors"] if v["id"] == "MMR-001")
            proof = mmr_vec["expected_output"]["proofs"][0]
            proof["inclusion_proof_kinds"] = ["node"] * len(proof["inclusion_proof_hashes"])

        tamper_cases = (
            ("duplicate_vector_id", _tamper_duplicate_id),
            ("c2pa_expected_authority_true_positive", _tamper_c2pa_authority_positive),
            ("c2pa_expected_authority_true_negative", _tamper_c2pa_authority_negative),
            ("c2pa_status_broken", _tamper_c2pa_status_broken),
            ("mmr_status_broken", _tamper_mmr_status_broken),
            ("legacy_inclusion_proof_kinds_expected_output", _tamper_legacy_kinds_expected_output),
            ("legacy_inclusion_proof_kinds_proof", _tamper_legacy_kinds_proof),
        )

        for label, mutator in tamper_cases:
            with self.subTest(case=label):
                tampered = copy.deepcopy(base_golden)
                mutator(tampered)
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path, optimize=True)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"verify-vectors.py sob python3 -O deveria falhar fechado em {label}",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_verify_vectors_forbids_assert_and_bare_json_loads(self) -> None:
        """Bloqueia via AST qualquer `assert`, `json.loads` nu ou `json.dumps` sem `allow_nan=False` em `verify-vectors.py`."""
        source = VERIFY_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(VERIFY_SCRIPT))

        json_module_aliases: set[str] = {"json"}
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name in {"loads", "load"}:
                        loads_aliases.add(alias.asname or alias.name)
                    elif alias.name in {"dumps", "dump"}:
                        dumps_aliases.add(alias.asname or alias.name)

        violations: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(
                    f"linha {node.lineno}: ast.Assert proibido em {VERIFY_SCRIPT.name} (ignorado sob python3 -O)"
                )
            elif isinstance(node, ast.Call):
                is_json_loads = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"loads", "load"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in loads_aliases)

                if is_json_loads:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    for required_kw in ("object_pairs_hook", "parse_constant"):
                        val = kw_map.get(required_kw)
                        if val is None or (isinstance(val, ast.Constant) and val.value is None):
                            violations.append(
                                f"linha {node.lineno}: chamada nua a json.loads/load sem {required_kw} estrito"
                            )

                is_json_dumps = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"dumps", "dump"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in dumps_aliases)

                if is_json_dumps:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    allow_nan = kw_map.get("allow_nan")
                    if not (isinstance(allow_nan, ast.Constant) and allow_nan.value is False):
                        violations.append(
                            f"linha {node.lineno}: chamada a json.dumps/dump sem allow_nan=False"
                        )

        self.assertEqual(
            violations,
            [],
            "Violações fail-closed detectadas via AST em verification/scripts/verify-vectors.py:\n"
            + "\n".join(violations),
        )

    def test_specs_mmr_manifest_and_verifier_pass_under_python_O(self) -> None:
        """Valida manifesto selado specs/mmr e o verificador fail-closed sob `python3 -O`."""
        # (a) Todos os digests em specs/mmr/MANIFEST.sha256 devem existir e conferir em disco.
        self.assertTrue(
            SPECS_MMR_MANIFEST_PATH.is_file(),
            f"Manifesto ausente: {SPECS_MMR_MANIFEST_PATH}",
        )
        manifest_lines = [
            line.strip()
            for line in SPECS_MMR_MANIFEST_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 9)
        recorded_paths: set[str] = set()
        for line in manifest_lines:
            expected_digest, rel_path = line.split(maxsplit=1)
            recorded_paths.add(rel_path)
            target = SPECS_MMR_DIR / rel_path
            self.assertTrue(
                target.is_file(),
                f"Entrada do MANIFEST.sha256 inexistente em disco: {rel_path}",
            )
            actual_digest = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(
                actual_digest,
                expected_digest,
                f"Digest SHA-256 divergente para specs/mmr/{rel_path}",
            )
        self.assertIn("scripts/generate_vectors.py", recorded_paths)
        self.assertIn("tests/verify_mmr_vectors.py", recorded_paths)

        # (b) Guarda AST: nem generate_vectors.py nem verify_mmr_vectors.py podem usar assert ou json.loads nu.
        for script_path in (SPECS_MMR_GENERATOR_SCRIPT, SPECS_MMR_VERIFY_SCRIPT):
            source = script_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(script_path))
            assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                assert_lines,
                [],
                f"Uso de `assert` proibido (removido sob python3 -O) em {script_path}: linhas {assert_lines}",
            )
            bare_json_lines: list[int] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    is_json_loads = (
                        isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id == "json"
                        and func.attr in ("loads", "load")
                    ) or (isinstance(func, ast.Name) and func.id in ("loads", "load"))
                    if is_json_loads:
                        kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                        if not {"object_pairs_hook", "parse_constant"}.issubset(kw_names):
                            bare_json_lines.append(node.lineno)
            self.assertEqual(
                bare_json_lines,
                [],
                f"Chamada a json.loads/load nu proibida em {script_path}: linhas {bare_json_lines}",
            )

        # (c) `python3 -O specs/mmr/tests/verify_mmr_vectors.py` retorna 0 no fixture canônico.
        canonical_proc = subprocess.run(
            [sys.executable, "-O", str(SPECS_MMR_VERIFY_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            canonical_proc.returncode,
            0,
            f"verify_mmr_vectors.py sob -O deveria passar no fixture canônico.\n"
            f"stdout:\n{canonical_proc.stdout}\nstderr:\n{canonical_proc.stderr}",
        )
        self.assertIn(
            "PASS: committed MMR vectors are structurally complete for sizes",
            canonical_proc.stdout,
        )

        # (d) Contrato programático `verify_mmr_vectors(golden_path: Path)` exportado pelo módulo.
        spec = importlib.util.spec_from_file_location(
            "specs_mmr_verify_mmr_vectors", SPECS_MMR_VERIFY_SCRIPT
        )
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(
            hasattr(module, "verify_mmr_vectors"),
            "verify_mmr_vectors.py deve expor a função verify_mmr_vectors(golden_path: Path)",
        )
        verified_sizes = module.verify_mmr_vectors(SPECS_MMR_GOLDEN_VECTORS_PATH)
        self.assertEqual(verified_sizes, [4, 1, 3, 5, 7])

        # (e) `python3 -O ... --vectors <tmp>` rejeita fail-closed corrupção estrutural, JSON F0.1 e provas truncadas.
        raw_mmr = SPECS_MMR_GOLDEN_VECTORS_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_mmr.endswith("}"))
        base_mmr = json.loads(raw_mmr)

        def _run_specs_mmr_verifier_with_text(golden_text: str) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as tmp:
                bad_json = Path(tmp) / "golden_vectors.json"
                bad_json.write_text(golden_text, encoding="utf-8")
                return subprocess.run(
                    [
                        sys.executable,
                        "-O",
                        str(SPECS_MMR_VERIFY_SCRIPT),
                        "--vectors",
                        str(bad_json),
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )

        def _mut_status(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["status"] = "PENDING"

        def _mut_proof_count(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"].pop()

        def _mut_bad_direction(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_directions"][0] = "up"

        def _mut_bad_kind(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_kinds"][0] = "leaf"

        def _mut_bad_hash(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_hashes"][0] = "deadbeef"

        for label, mutator in (
            ("status_not_ready", _mut_status),
            ("proof_count_mismatch", _mut_proof_count),
            ("invalid_direction", _mut_bad_direction),
            ("invalid_kind", _mut_bad_kind),
            ("malformed_hash", _mut_bad_hash),
        ):
            with self.subTest(target="specs/mmr", case=label):
                tampered = copy.deepcopy(base_mmr)
                mutator(tampered)
                proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"verify_mmr_vectors.py sob python3 -O deveria rejeitar {label}",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        for label, suffix in (
            ("duplicate_key", ', "version": "dup-1", "version": "dup-2"}'),
            ("nfc_collision", ', "caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", ', "bad_metric": NaN}'),
            ("infinity_constant", ', "bad_metric": Infinity}'),
            ("neg_infinity_constant", ', "bad_metric": -Infinity}'),
        ):
            with self.subTest(target="specs/mmr_strict_json", case=label):
                proc = _run_specs_mmr_verifier_with_text(raw_mmr[:-1] + suffix + "\n")
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Fixture specs/mmr com {label} deveria falhar fechado sob python3 -O",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        with self.subTest(case="specs_mmr_truncated_proof_length_mismatch"):
            tampered = copy.deepcopy(base_mmr)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_hashes"].pop()
            proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
            self.assertNotEqual(
                proc.returncode,
                0,
                "Prova truncada (divergência de tamanho) deveria falhar fechado sob python3 -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        with self.subTest(case="specs_mmr_truncated_proof_synchronized_step"):
            tampered = copy.deepcopy(base_mmr)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-3LEAF-001")
            proof0 = mmr_vec["expected_output"]["proofs"][0]
            proof0["inclusion_proof_hashes"].pop()
            proof0["inclusion_proof_directions"].pop()
            proof0["inclusion_proof_kinds"].pop()
            proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
            self.assertNotEqual(
                proc.returncode,
                0,
                "Prova truncada sincronizadamente deveria falhar fechado sob python3 -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_rbb_reference_vectors_forbids_assert_and_bare_json_loads(self) -> None:
        """Bloqueia via AST qualquer `assert`, `json.loads` nu ou `json.dumps` sem `allow_nan=False` no oráculo RBB."""
        source = RBB_REFERENCE_VECTORS_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(RBB_REFERENCE_VECTORS_PATH))

        json_module_aliases: set[str] = {"json"}
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name in {"loads", "load"}:
                        loads_aliases.add(alias.asname or alias.name)
                    elif alias.name in {"dumps", "dump"}:
                        dumps_aliases.add(alias.asname or alias.name)

        violations: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(
                    f"linha {node.lineno}: ast.Assert proibido em {RBB_REFERENCE_VECTORS_PATH.name} (ignorado sob python -O)"
                )
            elif isinstance(node, ast.Call):
                is_json_loads = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"loads", "load"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in loads_aliases)

                if is_json_loads:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    for required_kw in ("object_pairs_hook", "parse_constant"):
                        val = kw_map.get(required_kw)
                        if val is None or (isinstance(val, ast.Constant) and val.value is None):
                            violations.append(
                                f"linha {node.lineno}: chamada nua a json.loads/load sem {required_kw} estrito"
                            )

                is_json_dumps = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"dumps", "dump"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in dumps_aliases)

                if is_json_dumps:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    allow_nan = kw_map.get("allow_nan")
                    if not (isinstance(allow_nan, ast.Constant) and allow_nan.value is False):
                        violations.append(
                            f"linha {node.lineno}: chamada a json.dumps/dump sem allow_nan=False"
                        )

        self.assertEqual(
            violations,
            [],
            "Violações fail-closed detectadas via AST em integration/arkhe-rbb/python/reference_vectors.py:\n"
            + "\n".join(violations),
        )

    def test_arkhe_polyglot_cbor_corpus_v0_1_mirror_integrity_and_governance(self) -> None:
        """Valida integridade byte-a-byte, CBOR-N018 e travas de governança do espelho CBOR poliglota v0.1."""
        # 1. Espelho canônico no repositório deve passar integralmente.
        _validate_arkhe_polyglot_cbor_corpus(POLYGLOT_CBOR_CORPUS_DIR)

        # 2. Cenários negativos fail-closed em cópia temporária (remoção, corrupção, CBOR-N018, travas e NOT_RUN).
        def _tamper_missing_fixture(corpus_copy: Path) -> None:
            (corpus_copy / "fixtures" / "positive" / "CBOR-V001.cbor").unlink()

        def _tamper_corrupted_bytes(corpus_copy: Path) -> None:
            target = corpus_copy / "fixtures" / "negative" / "CBOR-N018.cbor"
            target.write_bytes(b"\xa1\x01\x19\x01\x01")

        def _tamper_n002_subprofile(corpus_copy: Path) -> None:
            manifest_path = corpus_copy / "manifest.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["normative_amendments"].pop("CBOR-N002", None)
            manifest_path.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

        def _tamper_n018_syntax_layer(corpus_copy: Path) -> None:
            manifest_path = corpus_copy / "manifest.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            for fx in data["fixtures"]:
                if fx["id"] == "CBOR-N018":
                    fx["error_layer"] = "cbor_parser_syntax"
            manifest_path.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

        def _tamper_unlock_parsers(corpus_copy: Path) -> None:
            manifest_path = corpus_copy / "manifest.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["governance_locks"]["PARSERS_NOT_AUTHORIZED"] = False
            manifest_path.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

        def _tamper_simulated_parser_run(corpus_copy: Path) -> None:
            report_path = corpus_copy / "generation-report.json"
            data = json.loads(report_path.read_text(encoding="utf-8"))
            data["execution_status"] = "PASSED"
            data["parser_runs"] = [{"language": "python", "status": "PASSED"}]
            report_path.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )

        for label, mutator in (
            ("missing_fixture_cbor", _tamper_missing_fixture),
            ("corrupted_fixture_bytes", _tamper_corrupted_bytes),
            ("cbor_n002_missing_amendment", _tamper_n002_subprofile),
            ("cbor_n018_wrong_layer", _tamper_n018_syntax_layer),
            ("parsers_lock_disabled", _tamper_unlock_parsers),
            ("simulated_parser_run", _tamper_simulated_parser_run),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    corpus_copy = Path(tmp) / "arkhe-polyglot-cbor-corpus-v0.1"
                    shutil.copytree(POLYGLOT_CBOR_CORPUS_DIR, corpus_copy)
                    mutator(corpus_copy)
                    with self.assertRaises(ValueError):
                        _validate_arkhe_polyglot_cbor_corpus(corpus_copy)


if __name__ == "__main__":
    unittest.main()
