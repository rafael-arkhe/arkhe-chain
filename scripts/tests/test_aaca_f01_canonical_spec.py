"""Suíte consumidora executável para a especificação única consolidada `AACA-F0.1 v2.2.16-R5`.

Verifica de forma fail-closed:
- Unicidade do documento canônico (`docs/specs/AACA-F0.1-CANONICAL.md`), falhando fechado
  se houver qualquer adendo duplicado (`docs/specs/AACA-F0.1-ADDENDUM*.md`).
- Integridade normativa dos 9 blocos (`B22–B28`, tabelas `Q/R`, disciplina epistêmica `τ`)
  e alinhamento 1-para-1 com `schemas/aaca/aaca-f0.v1.schema.json`:
  - `B22`: matriz unificada `P1–P13` em bijeção exata com `exit_status` (`ERR_B22_P01..P13_*`).
  - `B23`: SQLite WAL + `synchronous=FULL` + idempotência antes de `RESERVED`.
  - `B24`: `CauseResolutionEvent` imutável (`resolved_index > introduced_index`, `TC-236`).
  - `B25`: Merkle RFC 9162 iterativo (`MTH`, inclusão §2.1.3.2, consistência §2.1.4.2, vetores 1..9).
  - `B26`: Bootstrap Ed25519 + estados de disponibilidade (`BootstrapManifest`) e framing binário
    único `B26.2` (`LP32_BE`, sem gramática conflitante).
  - `B27`: ambas as âncoras verificadas (`ucd15_projection_sha256` sobre 286.719 codepoints,
    `τ: LEMMA`, e `NormalizationTest.txt` Unicode 15.0.0) sem conflito.
  - `B28`: deduplicação em 5 fases sem perda de atestação + disciplina
    `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
import unicodedata
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_SPECS_DIR = REPO_ROOT / "docs" / "specs"
SPEC_PATH = DOCS_SPECS_DIR / "AACA-F0.1-CANONICAL.md"
LEGACY_ADDENDUM_R5_PATH = DOCS_SPECS_DIR / "AACA-F0.1-ADDENDUM-v2.2.16-R5.md"
SCHEMA_PATH = REPO_ROOT / "schemas" / "aaca" / "aaca-f0.v1.schema.json"

UNICODE_15_0_0_NORMALIZATION_TEST_SHA256 = (
    "fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326"
)
EMPTY_MERKLE_ROOT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

EXPECTED_UNICODE_VERSION = "15.0.0"
EXPECTED_UNICODE_ASSIGNED_COUNT = 286719
EXPECTED_UNICODE_15_SHA256 = "4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d"

MERKLE_VECTORS_RE = re.compile(
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:START -->\s*```json\s*(\{.*?\})\s*```\s*"
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:END -->",
    re.DOTALL,
)

PLACEHOLDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("legacy_unicode_placeholder", re.compile(r"f2e5f7c", re.IGNORECASE)),
    ("truncated_hex_digest", re.compile(r"\b[0-9a-f]{6,}\.\.\.", re.IGNORECASE)),
    ("todo_tbd_fixme_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256_placeholder", re.compile(r"\b0{64}\b")),
)


class SpecContractViolationError(ValueError):
    """Erro fail-closed emitido quando um invariante normativo da especificação é violado."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# B25 — RFC 9162 estritamente iterativo (zero recursão)
# ---------------------------------------------------------------------------


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_leaf(leaf_bytes: bytes) -> bytes:
    return _sha256(b"\x00" + leaf_bytes)


def _hash_node(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise SpecContractViolationError("REJECTED_RFC9162_MTH", "nós internos exigem 32 bytes")
    return _sha256(b"\x01" + left + right)


def _largest_pow2_lt(n: int) -> int:
    if n <= 1:
        raise ValueError("n deve ser > 1")
    return 1 << ((n - 1).bit_length() - 1)


def mth_iterative(leaves: list[bytes]) -> bytes:
    """Calcula MTH conforme RFC 9162 §2.1.1 usando pilha explícita O(log n), sem recursão."""
    if not leaves:
        return _sha256(b"")

    stack: list[tuple[int, bytes]] = []
    for leaf in leaves:
        digest = _hash_leaf(leaf)
        height = 0
        while stack and stack[-1][0] == height:
            _, left = stack.pop()
            digest = _hash_node(left, digest)
            height += 1
        stack.append((height, digest))

    while len(stack) > 1:
        _, right = stack.pop()
        _, left = stack.pop()
        stack.append((0, _hash_node(left, right)))

    return stack[0][1]


def generate_inclusion_proof_iterative(leaves: list[bytes], leaf_index: int) -> list[bytes]:
    """Gera prova de inclusão RFC 9162 §2.1.3.1 de forma estritamente iterativa."""
    n = len(leaves)
    if n == 0 or leaf_index < 0 or leaf_index >= n:
        raise SpecContractViolationError(
            "REJECTED_RFC9162_INCLUSION", "índice de folha fora dos limites"
        )

    siblings: list[bytes] = []
    lo = 0
    hi = n
    while hi - lo > 1:
        k = _largest_pow2_lt(hi - lo)
        if leaf_index - lo < k:
            siblings.append(mth_iterative(leaves[lo + k : hi]))
            hi = lo + k
        else:
            siblings.append(mth_iterative(leaves[lo : lo + k]))
            lo = lo + k
    siblings.reverse()
    return siblings


def reconstruct_rfc9162_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.3.2."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError("ERR_B25_INVALID_INDEX")
    if len(leaf_hash) != 32:
        raise ValueError("ERR_B25_INVALID_LEAF_HASH")

    fn = leaf_index
    sn = tree_size - 1
    current = leaf_hash

    for sibling in audit_path:
        if len(sibling) != 32:
            raise ValueError("ERR_B25_INVALID_PATH_NODE")
        if sn == 0:
            raise ValueError("ERR_B25_EXTRA_PATH_NODES")
        if (fn & 1) == 1 or fn == sn:
            current = _hash_node(sibling, current)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            current = _hash_node(current, sibling)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise ValueError("ERR_B25_INCOMPLETE_PATH")
    return current


def verify_inclusion_proof_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
    root_hash: bytes,
) -> bool:
    """Verifica prova de inclusão RFC 9162 §2.1.3.2 em modo iterativo fail-closed."""
    if len(root_hash) != 32:
        return False
    try:
        reconstructed = reconstruct_rfc9162_iterative(leaf_hash, leaf_index, tree_size, audit_path)
    except (ValueError, SpecContractViolationError):
        return False
    return hmac.compare_digest(reconstructed, root_hash)


def generate_consistency_proof_iterative(
    leaves: list[bytes],
    first: int,
    second: int,
) -> list[bytes]:
    """Gera prova de consistência RFC 9162 §2.1.4.1 de forma estritamente iterativa."""
    if first <= 0 or first > second or second > len(leaves):
        raise SpecContractViolationError(
            "REJECTED_RFC9162_CONSISTENCY", "par (first, second) inválido"
        )
    if first == second:
        return []

    nodes: list[bytes] = []
    m = first
    lo = 0
    hi = second
    start_from_old = True

    while True:
        span = hi - lo
        if m == span:
            if not start_from_old:
                nodes.append(mth_iterative(leaves[lo:hi]))
            break
        k = _largest_pow2_lt(span)
        if m <= k:
            nodes.append(mth_iterative(leaves[lo + k : hi]))
            hi = lo + k
        else:
            nodes.append(mth_iterative(leaves[lo : lo + k]))
            lo = lo + k
            m -= k
            start_from_old = False

    nodes.reverse()
    return nodes


def verify_consistency_proof_iterative(
    first: int,
    second: int,
    first_hash: bytes,
    second_hash: bytes,
    proof: list[bytes],
) -> bool:
    """Verifica prova de consistência RFC 9162 §2.1.4.2 em modo iterativo fail-closed."""
    if first <= 0 or first > second:
        return False
    if len(first_hash) != 32 or len(second_hash) != 32:
        return False
    if first == second:
        return len(proof) == 0 and hmac.compare_digest(first_hash, second_hash)
    if not proof or any(len(node) != 32 for node in proof):
        return False

    path = [first_hash, *proof] if (first & (first - 1)) == 0 else list(proof)
    fn = first - 1
    sn = second - 1

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]

    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _hash_node(c, fr)
            sr = _hash_node(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _hash_node(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(fr, first_hash) and hmac.compare_digest(sr, second_hash)


def _mth_reference(leaves: list[bytes]) -> bytes:
    """Referência RFC 9162 §2.1.1 usada para validação cruzada dos vetores 1..9."""
    n = len(leaves)
    if n == 0:
        return _sha256(b"")
    if n == 1:
        return _hash_leaf(leaves[0])
    k = 1
    while (k << 1) < n:
        k <<= 1
    return _hash_node(_mth_reference(leaves[:k]), _mth_reference(leaves[k:]))


# ---------------------------------------------------------------------------
# B23 / B26.2 / B24 / B27 — Referências executáveis dos contratos consolidados
# ---------------------------------------------------------------------------


def lp32(data: bytes) -> bytes:
    """Codifica campo variável segundo a gramática única B26.2 (`LP32_BE`)."""
    return struct.pack(">I", len(data)) + data


def frame_lp32_preimage(domain_tag: str, fields: list[bytes]) -> bytes:
    """Enquadra preimage na gramática única B26.2: `domain_tag || 0x00 || LP32(f_0) || ...`."""
    if not re.fullmatch(r"AACA-F0\.1:[A-Z0-9_]+:v[0-9]+", domain_tag):
        raise SpecContractViolationError(
            "REJECTED_AMBIGUOUS_PREIMAGE", f"domain_tag inválido: {domain_tag!r}"
        )
    parts = [domain_tag.encode("ascii") + b"\x00"]
    for item in fields:
        parts.append(lp32(item))
    return b"".join(parts)


@dataclass(frozen=True)
class IdempotencyRecord:
    payload_digest: bytes
    receipt_id: str


@dataclass(frozen=True)
class ReservationOutcome:
    verdict: str
    receipt_id: str
    idempotent_replay: bool


class ReservationStore:
    """Implementação de referência de B23 (`IDEMP-BEFORE-RESERVED-01`)."""

    def __init__(self) -> None:
        self._idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        self._states: dict[str, str] = {}

    def reserve(
        self,
        *,
        scope: str,
        idempotency_key: str,
        resource_id: str,
        payload_digest: bytes,
    ) -> ReservationOutcome:
        if len(payload_digest) != 32:
            raise SpecContractViolationError(
                "REJECTED_AMBIGUOUS_PREIMAGE", "payload_digest deve ter 32 bytes"
            )

        # Etapa 1: Consulta de idempotência ANTES da guarda RESERVED.
        composite_key = (scope, idempotency_key)
        existing = self._idempotency.get(composite_key)
        if existing is not None:
            if hmac.compare_digest(existing.payload_digest, payload_digest):
                return ReservationOutcome(
                    verdict="OK_IDEMPOTENT_REPLAY",
                    receipt_id=existing.receipt_id,
                    idempotent_replay=True,
                )
            raise SpecContractViolationError(
                "ERR_IDEMPOTENCY_CONFLICT",
                "chave de idempotência reutilizada com payload_digest divergente",
            )

        # Etapa 2: Guarda RESERVED (somente para chave inédita).
        if self._states.get(resource_id, "UNRESERVED") == "RESERVED":
            raise SpecContractViolationError(
                "REJECTED_RESERVED",
                f"recurso {resource_id!r} já está no estado RESERVED",
            )

        # Etapa 3: Transição e persistência atômica.
        receipt_id = hashlib.sha256(
            frame_lp32_preimage(
                "AACA-F0.1:RESERVATION_RECEIPT:v1",
                [
                    scope.encode("utf-8"),
                    idempotency_key.encode("utf-8"),
                    resource_id.encode("utf-8"),
                    payload_digest,
                ],
            )
        ).hexdigest()
        self._states[resource_id] = "RESERVED"
        self._idempotency[composite_key] = IdempotencyRecord(
            payload_digest=payload_digest,
            receipt_id=receipt_id,
        )
        return ReservationOutcome(
            verdict="OK_RESERVED",
            receipt_id=receipt_id,
            idempotent_replay=False,
        )


def validate_causal_index_order(
    *,
    introduced_index: int,
    resolved_index: int | None,
    tree_size: int,
) -> None:
    """Enforça B24 (`CAUSAL-INDEX-01`): `0 <= introduced_index < resolved_index < tree_size`."""
    if tree_size <= 0 or introduced_index < 0 or introduced_index >= tree_size:
        raise SpecContractViolationError(
            "ERR_CAUSE_RESOLUTION_ORDER",
            f"introduced_index={introduced_index} fora dos limites para tree_size={tree_size}",
        )
    if resolved_index is None:
        return
    if resolved_index <= introduced_index or resolved_index >= tree_size:
        raise SpecContractViolationError(
            "ERR_CAUSE_RESOLUTION_ORDER",
            f"esperado introduced_index ({introduced_index}) < resolved_index ({resolved_index}) < tree_size ({tree_size})",
        )


def compute_unicode_15_projection_sha256() -> tuple[str, int, str]:
    """Computa ao vivo o SHA-256 canônico da projeção UCD do Unicode 15.0.0 (`τ: LEMMA`)."""
    version = unicodedata.unidata_version
    hasher = hashlib.sha256()
    assigned = 0
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        cat = unicodedata.category(ch)
        if cat == "Cn":
            continue
        ccc = unicodedata.combining(ch)
        bidi = unicodedata.bidirectional(ch)
        decomp = unicodedata.decomposition(ch)
        nfc = " ".join(f"{ord(c):04X}" for c in unicodedata.normalize("NFC", ch))
        hasher.update(f"{cp:04X};{cat};{ccc};{bidi};{decomp};{nfc}\n".encode())
        assigned += 1
    return version, assigned, hasher.hexdigest()


# ---------------------------------------------------------------------------
# Validador consolidado do documento único + alinhamento contra aaca-f0.v1.schema.json
# ---------------------------------------------------------------------------


def extract_merkle_vectors_payload(spec_text: str) -> dict[str, Any]:
    match = MERKLE_VECTORS_RE.search(spec_text)
    if not match:
        raise ValueError("Bloco JSON de vetores Merkle 1..9 ausente na especificação.")
    return json.loads(match.group(1))


def load_canonical_f0_schema() -> dict[str, Any]:
    if not SCHEMA_PATH.is_file():
        raise FileNotFoundError(f"Schema canônico ausente: {SCHEMA_PATH}")
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def extract_schema_b22_bijection(schema_bundle: dict[str, Any]) -> dict[str, str]:
    """Extrai a bijeção P1..P13 -> ERR_B22_P01..P13_* diretamente de `exit_status` no schema."""
    exit_status_def = schema_bundle["$defs"]["exit_status"]
    rejected_branch = exit_status_def["oneOf"][1]
    mapping: dict[str, str] = {}
    for rule in rejected_branch.get("allOf", []):
        pred = rule["if"]["properties"]["failed_predicate"]["const"]
        code = rule["then"]["properties"]["rejection_code"]["const"]
        mapping[pred] = code
    return mapping


def validate_no_duplicate_aaca_f01_specs(specs_dir: Path = DOCS_SPECS_DIR) -> list[str]:
    """Falha fechado se existir qualquer adendo separado ou especificação duplicada de AACA-F0.1."""
    violations: list[str] = []
    if not SPEC_PATH.is_file():
        violations.append(f"especificação canônica única ausente: {SPEC_PATH}")
    if LEGACY_ADDENDUM_R5_PATH.exists():
        violations.append(
            f"duplicidade de spec proibida: {LEGACY_ADDENDUM_R5_PATH.name} deve permanecer deletado após fusão"
        )
    if specs_dir.is_dir():
        for path in sorted(specs_dir.glob("AACA-F0.1*.md")):
            if path.name != SPEC_PATH.name:
                violations.append(
                    f"documento AACA-F0.1 paralelo/duplicado proibido em docs/specs/: {path.name}"
                )
    return violations


def validate_aaca_f01_canonical_spec(
    spec_text: str,
    schema_bundle: dict[str, Any] | None = None,
) -> list[str]:
    """Valida a integridade normativa completa de `AACA-F0.1-CANONICAL.md` (`v2.2.16-R5`)
    e seu alinhamento 1-para-1 com `schemas/aaca/aaca-f0.v1.schema.json`.
    """
    violations: list[str] = []
    bundle = schema_bundle if schema_bundle is not None else load_canonical_f0_schema()

    # 1. Ausência absoluta de placeholders
    for name, pattern in PLACEHOLDER_PATTERNS:
        if pattern.search(spec_text):
            violations.append(f"placeholder proibido detectado: {name}")

    # 2. Prontidão, versão consolidada v2.2.16-R5 e separação epistêmica
    required_epistemic = (
        "READY_FOR_IMPLEMENTATION",
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "AACA-F0.1",
        "v2.2.16-R5",
        "schemas/aaca/aaca-f0.v1.schema.json",
    )
    for token in required_epistemic:
        if token not in spec_text:
            violations.append(f"marcador epistêmico/versão ausente: {token}")

    # 3. Numeração única e não-sobreposta das 9 seções (## 1. .. ## 9.)
    h2_numbers = [int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", spec_text, re.MULTILINE)]
    if h2_numbers != list(range(1, 10)):
        violations.append(
            f"numeração de seções de nível 2 deve ser exatamente 1..9 sem sobreposição, encontrado: {h2_numbers}"
        )

    # 4. Tabelas de estados Q/R
    for state in (
        "UNRESERVED",
        "RESERVED",
        "CONFIRMED",
        "ABANDONED",
        "PENDING",
        "RESOLVED",
        "REJECTED",
        "RECONCILED",
    ):
        if f"`{state}`" not in spec_text:
            violations.append(f"estado normativo Q/R ausente: {state}")

    # 5. Cobertura integral dos blocos B22..B28 (cada bloco aparece exatamente uma vez como título)
    for block_num in range(22, 29):
        block_id = f"B{block_num}"
        headings = re.findall(rf"^## \d+\. Bloco {block_id}\b", spec_text, re.MULTILINE)
        if len(headings) != 1:
            violations.append(
                f"Bloco {block_id} deve aparecer exatamente uma vez como título principal, encontrado: {len(headings)}"
            )

    # 6. B22: matriz única P1..P13 em bijeção 1-para-1 com exit_status no schema
    schema_b22 = extract_schema_b22_bijection(bundle)
    if len(schema_b22) != 13:
        violations.append(
            f"schema exit_status deve declarar 13 predicados B22, encontrado: {len(schema_b22)}"
        )
    for idx in range(1, 14):
        pred = f"P{idx}"
        expected_code = schema_b22.get(pred)
        if not expected_code:
            violations.append(f"predicado B22 {pred} ausente no schema exit_status")
            continue
        row_matches = re.findall(
            rf"^\|\s*`{pred}`\s*\|.+\|\s*`{re.escape(expected_code)}`\s*\|\s*`CLOSED`\s*\|$",
            spec_text,
            re.MULTILINE,
        )
        if len(row_matches) != 1:
            violations.append(
                f"matriz B22 divergente para {pred} -> {expected_code}: esperado 1 linha CLOSED, encontrado {len(row_matches)}"
            )

    for token in (
        "binary64",
        "RFC 8785",
        "-0.0",
        "1e16..1e20",
        "9007199254740993",
        "MAX_PAYLOAD_BYTES",
        "MAX_JSON_DEPTH",
        "MAX_OBJECT_KEYS",
        "MAX_ARRAY_ELEMENTS",
        "MAX_STRING_BYTES",
        "MAX_TOTAL_NODES",
    ):
        if token not in spec_text:
            violations.append(f"requisito numérico/limite B22 ausente: {token}")

    # 7. B23: SQLite WAL + synchronous=FULL + idempotency_key antes de RESERVED
    for token in (
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = FULL;",
        "BEGIN IMMEDIATE",
        "IDEMP-BEFORE-RESERVED-01",
        "Confirm(",
        "Abandon(",
        "ERR_IDEMPOTENCY_CONFLICT",
        "ERR_INVALID_STATE_TRANSITION",
    ):
        if token not in spec_text:
            violations.append(f"requisito B23 ausente: {token}")

    confirm_idx = spec_text.find("FUNC Confirm(")
    if confirm_idx == -1:
        violations.append("pseudocódigo normativo FUNC Confirm() ausente em B23")
    else:
        confirm_slice = spec_text[confirm_idx : confirm_idx + 1400]
        idem_pos = confirm_slice.find("FROM idempotency_log")
        reserved_pos = confirm_slice.find("row.state != 'RESERVED'")
        if idem_pos == -1 or reserved_pos == -1 or idem_pos >= reserved_pos:
            violations.append(
                "B23 violado: consulta a idempotency_log deve preceder checagem de estado RESERVED"
            )

    # 8. B24: CauseResolutionEvent imutável / TC-236 alinhado a x-semantic-invariants do schema
    cause_def = bundle["$defs"]["CauseResolutionEvent"]
    for invariant in cause_def.get("x-semantic-invariants", []):
        if invariant not in spec_text:
            violations.append(
                f"B24 divergente do schema CauseResolutionEvent: invariante ausente {invariant!r}"
            )
    for token in (
        "CauseResolutionEvent",
        "immutable: true",
        "CAUSAL-INDEX-01",
        "TC-236",
        "resolved_index > introduced_index",
        "resolved_index == introduced_index",
        "ERR_CAUSE_RESOLUTION_ORDER",
    ):
        if token not in spec_text:
            violations.append(f"requisito B24 ausente: {token}")

    # 9. B25: Merkle RFC 9162 iterativo (§2.1.3.2 inclusão + §2.1.4.2 consistência + vetores 1..9)
    for token in (
        "RFC9162-ITER-01",
        "RFC 9162 §2.1.3.2",
        "RFC 9162 §2.1.4.2",
        "0x00",
        "0x01",
        "def reconstruct_iterative(",
        "REJECTED_RFC9162_INCLUSION",
        "REJECTED_RFC9162_CONSISTENCY",
        EMPTY_MERKLE_ROOT_SHA256,
    ):
        if token not in spec_text:
            violations.append(f"requisito B25 ausente: {token}")

    rec_fn_start = spec_text.find("def reconstruct_iterative(")
    if rec_fn_start != -1:
        rec_fn_body = spec_text[
            rec_fn_start + len("def reconstruct_iterative(") : rec_fn_start + 900
        ]
        rec_fn_end = rec_fn_body.find("```")
        if rec_fn_end != -1:
            rec_fn_body = rec_fn_body[:rec_fn_end]
        if "reconstruct_iterative(" in rec_fn_body:
            violations.append("B25 violado: reconstruct_iterative não pode ser recursivo")

    try:
        payload = extract_merkle_vectors_payload(spec_text)
        vectors = payload.get("vectors", [])
        if [v.get("id") for v in vectors] != list(range(1, 10)):
            violations.append("B25 violado: vetores Merkle devem cobrir exatamente ids 1..9")
        if [v.get("tree_size") for v in vectors] != list(range(1, 10)):
            violations.append("B25 violado: vetores Merkle devem cobrir tree_size 1..9")
        for vec in vectors:
            leaf_bytes = vec["leaf_utf8"].encode("utf-8")
            computed_leaf = _hash_leaf(leaf_bytes)
            if computed_leaf.hex() != vec["leaf_hash"]:
                violations.append(f"B25 vetor {vec['id']}: leaf_hash divergente")
            reconstructed = reconstruct_rfc9162_iterative(
                bytes.fromhex(vec["leaf_hash"]),
                vec["leaf_index"],
                vec["tree_size"],
                [bytes.fromhex(node) for node in vec["audit_path"]],
            )
            if reconstructed.hex() != vec["expected_root"]:
                violations.append(f"B25 vetor {vec['id']}: raiz reconstruída divergente")
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        violations.append(f"B25 falha ao validar vetores Merkle 1..9: {exc}")

    # 10. B26: Bootstrap Ed25519 + estados de disponibilidade (alinhado a BootstrapManifest) + B26.2 framing único
    bootstrap_def = bundle["$defs"]["BootstrapManifest"]
    avail_statuses = bootstrap_def["properties"]["availability"]["properties"]["status"]["enum"]
    for status in avail_statuses:
        if f"`{status}`" not in spec_text:
            violations.append(
                f"B26 divergente de BootstrapManifest: estado de disponibilidade ausente {status!r}"
            )
    for token in (
        "B26.1",
        "BootstrapManifest",
        "Ed25519",
        "min_quorum",
        "reachable_mirrors",
        "B26.2",
        "LP32_BE",
        "ResultDigestInput",
        "TransitionDigestInput",
        "BootstrapManifestInput",
        "AACA-F0.1:RESULT_DIGEST:v1\\x00",
        "AACA-F0.1:TRANSITION_DIGEST:v1\\x00",
        "AACA-F0.1:BOOTSTRAP_MANIFEST:v1\\x00",
        "LP32(",
        "u32_be(",
        "u64_be(",
        "REJECTED_AMBIGUOUS_PREIMAGE",
    ):
        if token not in spec_text:
            violations.append(f"requisito B26 ausente: {token}")

    # Gramática conflitante do addendum legado não pode coexistir com LP32_BE
    if "PREIMAGE-FRAME-01" in spec_text or "u16_be(len(domain))" in spec_text:
        violations.append(
            "B26 violado: gramática binária conflitante (PREIMAGE-FRAME-01 / u16_be) não pode coexistir com LP32_BE"
        )

    # 11. B27: ambas as âncoras verificadas Unicode 15.0.0 sem conflito
    for token in (
        "Unicode 15.0.0",
        "AACA-UCD15-PROJECTION-V1",
        str(EXPECTED_UNICODE_ASSIGNED_COUNT),
        EXPECTED_UNICODE_15_SHA256,
        "τ: LEMMA",
        "NormalizationTest.txt",
        UNICODE_15_0_0_NORMALIZATION_TEST_SHA256,
    ):
        if token not in spec_text:
            violations.append(f"requisito B27 ausente: {token}")

    # 12. B28: deduplicação em 5 fases sem perda de atestação + disciplina epistêmica AACA
    for token in (
        "Deduplicação em 5 Fases sem Perda de Atestação",
        "Fase 1",
        "Fase 2",
        "Fase 3",
        "Fase 4",
        "Fase 5",
        "Zero perda de atestação",
        "AACA-I9",
        "AACA-I12",
        "REJECTED_GATE_INFERENCE",
    ):
        if token not in spec_text:
            violations.append(f"requisito B28 ausente: {token}")

    return violations


def test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28() -> None:
    """Teste consumidor obrigatório: falha fechado se houver duplicidade de spec,
    placeholder, remoção de bloco B22–B28 ou divergência contra `aaca-f0.v1.schema.json`.
    """
    dup_violations = validate_no_duplicate_aaca_f01_specs()
    assert dup_violations == [], "Duplicidade de especificação AACA-F0.1 detectada:\n" + "\n".join(
        dup_violations
    )

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    schema_bundle = load_canonical_f0_schema()

    # Confirma presença dos 5 contratos no bundle de schema
    assert {
        "P_v1",
        "exit_status",
        "BootstrapManifest",
        "CauseResolutionEvent",
        "AlgorithmCardV1",
    }.issubset(set(schema_bundle["$defs"].keys()))

    violations = validate_aaca_f01_canonical_spec(spec_text, schema_bundle)
    assert violations == [], "Violações normativas em AACA-F0.1-CANONICAL.md:\n" + "\n".join(
        violations
    )

    # Recomputação ao vivo da âncora UCD 15.0.0 offline (τ: LEMMA) quando runtime é Unicode 15.0.0
    if unicodedata.unidata_version == EXPECTED_UNICODE_VERSION:
        version, assigned, digest_hex = compute_unicode_15_projection_sha256()
        assert version == EXPECTED_UNICODE_VERSION
        assert assigned == EXPECTED_UNICODE_ASSIGNED_COUNT
        assert digest_hex == EXPECTED_UNICODE_15_SHA256


def test_aaca_f01_consolidated_executable_contracts() -> None:
    """Valida de forma executável os contratos consolidados B23, B24, B25 e B26.2."""
    # 1. B25: RFC 9162 iterativo (MTH, inclusão §2.1.3.2 e consistência §2.1.4.2 + vetores negativos)
    leaves = [f"evento-aaca-{i}".encode() for i in range(9)]
    root_9 = mth_iterative(leaves)
    for idx in range(len(leaves)):
        proof = generate_inclusion_proof_iterative(leaves, idx)
        assert verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx]), idx, len(leaves), proof, root_9
        )
        assert not verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx] + b"!"), idx, len(leaves), proof, root_9
        )
        assert not verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx]), idx, len(leaves), [*proof, b"\xaa" * 32], root_9
        )

    for first, second in ((2, 5), (4, 7), (3, 5), (3, 9), (5, 5)):
        first_root = mth_iterative(leaves[:first])
        second_root = mth_iterative(leaves[:second])
        c_proof = generate_consistency_proof_iterative(leaves[:second], first, second)
        assert verify_consistency_proof_iterative(first, second, first_root, second_root, c_proof)
        if first < second:
            forged = list(leaves[:second])
            forged[0] = b"prefixo-reescrito"
            forged_second_root = mth_iterative(forged)
            assert not verify_consistency_proof_iterative(
                first, second, first_root, forged_second_root, c_proof
            )
            assert not verify_consistency_proof_iterative(
                first, second, first_root, second_root, c_proof[:-1]
            )

    assert not verify_consistency_proof_iterative(0, 5, _sha256(b""), mth_iterative(leaves[:5]), [])
    assert not verify_consistency_proof_iterative(
        5, 3, mth_iterative(leaves[:5]), mth_iterative(leaves[:3]), []
    )

    # 2. B23: Idempotência antes de RESERVED
    store = ReservationStore()
    digest_a = _sha256(b"payload-a")
    digest_b = _sha256(b"payload-b")

    first_res = store.reserve(
        scope="aaca-f01",
        idempotency_key="req-001",
        resource_id="slot-42",
        payload_digest=digest_a,
    )
    assert first_res.verdict == "OK_RESERVED"
    assert not first_res.idempotent_replay

    replay_res = store.reserve(
        scope="aaca-f01",
        idempotency_key="req-001",
        resource_id="slot-42",
        payload_digest=digest_a,
    )
    assert replay_res.verdict == "OK_IDEMPOTENT_REPLAY"
    assert replay_res.idempotent_replay
    assert replay_res.receipt_id == first_res.receipt_id

    try:
        store.reserve(
            scope="aaca-f01",
            idempotency_key="req-001",
            resource_id="slot-42",
            payload_digest=digest_b,
        )
    except SpecContractViolationError as exc:
        assert exc.code == "ERR_IDEMPOTENCY_CONFLICT"
    else:
        raise AssertionError("Esperado ERR_IDEMPOTENCY_CONFLICT para digest divergente")

    try:
        store.reserve(
            scope="aaca-f01",
            idempotency_key="req-002",
            resource_id="slot-42",
            payload_digest=digest_b,
        )
    except SpecContractViolationError as exc:
        assert exc.code == "REJECTED_RESERVED"
    else:
        raise AssertionError("Esperado REJECTED_RESERVED para chave inédita em slot RESERVED")

    # 3. B26.2: Framing injetivo único LP32_BE
    assert frame_lp32_preimage("AACA-F0.1:RESULT_DIGEST:v1", [b"ab", b"c"]) != frame_lp32_preimage(
        "AACA-F0.1:RESULT_DIGEST:v1", [b"a", b"bc"]
    )
    assert frame_lp32_preimage("AACA-F0.1:RESULT_DIGEST:v1", [b"x"]) != frame_lp32_preimage(
        "AACA-F0.1:BOOTSTRAP_MANIFEST:v1", [b"x"]
    )

    # 4. B24: Ordem causal estrita resolved_index > introduced_index
    validate_causal_index_order(introduced_index=2, resolved_index=None, tree_size=9)
    validate_causal_index_order(introduced_index=2, resolved_index=5, tree_size=9)
    for bad_resolved in (2, 1, -1, 9):
        try:
            validate_causal_index_order(
                introduced_index=2, resolved_index=bad_resolved, tree_size=9
            )
        except SpecContractViolationError as exc:
            assert exc.code == "ERR_CAUSE_RESOLUTION_ORDER"
        else:
            raise AssertionError(
                f"Esperado ERR_CAUSE_RESOLUTION_ORDER para resolved_index={bad_resolved}"
            )


MUTATION_CASES: tuple[tuple[str, str], ...] = (
    ("Bloco B22", "Bloco REMOVIDO"),
    ("Bloco B23", "Bloco REMOVIDO"),
    ("Bloco B24", "Bloco REMOVIDO"),
    ("Bloco B25", "Bloco REMOVIDO"),
    ("Bloco B26", "Bloco REMOVIDO"),
    ("Bloco B27", "Bloco REMOVIDO"),
    ("Bloco B28", "Bloco REMOVIDO"),
    ("| `P13` |", "| `REMOVIDO` |"),
    ("ERR_B22_P02_NFC_REQUIRED", "ERR_B22_P02_MISMATCH"),
    ("1e16..1e20", "FAIXA_REMOVIDA"),
    ("9007199254740993", "UNSAFE_INT_REMOVIDO"),
    ("resolved_index > introduced_index", "resolved_index >= introduced_index"),
    ("def reconstruct_iterative(", "def reconstruct_recursive("),
    ("BootstrapManifest", "BootstrapRemovido"),
    ("Deduplicação em 5 Fases sem Perda de Atestação", "Secao Removida"),
    (UNICODE_15_0_0_NORMALIZATION_TEST_SHA256, "f2e5f7c..."),
    (EXPECTED_UNICODE_15_SHA256, "0" * 64),
)


def _assert_raises_value_error(pattern: str, fn: Any, *args: Any) -> None:
    try:
        fn(*args)
    except ValueError as exc:
        if pattern not in str(exc):
            raise AssertionError(
                f"ValueError esperado contendo {pattern!r}, recebido: {exc}"
            ) from exc
        return
    raise AssertionError(f"Era esperado ValueError({pattern!r}), mas nenhuma exceção ocorreu.")


def test_b25_merkle_vectors_1_to_9_verify_cryptographically_and_reject_tampering() -> None:
    """Valida cruzadamente todos os 9 vetores RFC 9162 e casos negativos fail-closed."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    payload = extract_merkle_vectors_payload(spec_text)
    assert payload["empty_root"] == EMPTY_MERKLE_ROOT_SHA256
    assert payload["leaf_prefix_hex"] == "00"
    assert payload["node_prefix_hex"] == "01"

    all_leaves = [f"aaca-f01-leaf-{i}".encode("ascii") for i in range(9)]
    for vec in payload["vectors"]:
        tree_size = vec["tree_size"]
        expected_mth = _mth_reference(all_leaves[:tree_size]).hex()
        assert vec["expected_root"] == expected_mth
        reconstructed = reconstruct_rfc9162_iterative(
            bytes.fromhex(vec["leaf_hash"]),
            vec["leaf_index"],
            tree_size,
            [bytes.fromhex(node) for node in vec["audit_path"]],
        )
        assert reconstructed.hex() == expected_mth

    vec8 = payload["vectors"][7]
    leaf8 = bytes.fromhex(vec8["leaf_hash"])
    path8 = [bytes.fromhex(node) for node in vec8["audit_path"]]

    _assert_raises_value_error(
        "ERR_B25_INVALID_INDEX", reconstruct_rfc9162_iterative, leaf8, 8, 8, path8
    )
    _assert_raises_value_error(
        "ERR_B25_INCOMPLETE_PATH",
        reconstruct_rfc9162_iterative,
        leaf8,
        vec8["leaf_index"],
        8,
        path8[:-1],
    )
    _assert_raises_value_error(
        "ERR_B25_EXTRA_PATH_NODES",
        reconstruct_rfc9162_iterative,
        leaf8,
        vec8["leaf_index"],
        8,
        [*path8, b"\xaa" * 32],
    )

    tampered_path = [bytes([path8[0][0] ^ 0xFF]) + path8[0][1:], *path8[1:]]
    tampered_root = reconstruct_rfc9162_iterative(leaf8, vec8["leaf_index"], 8, tampered_path)
    assert tampered_root.hex() != vec8["expected_root"]


def test_validator_fails_closed_when_normative_requirement_mutated() -> None:
    """Garante que o validador falha imediatamente sob remoção, injeção de placeholder ou conflito."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    schema_bundle = load_canonical_f0_schema()
    for target, replacement in MUTATION_CASES:
        assert target in spec_text, f"Alvo de mutação ausente: {target!r}"
        mutated = spec_text.replace(target, replacement)
        violations = validate_aaca_f01_canonical_spec(mutated, schema_bundle)
        assert violations, f"Validador deveria falhar ao substituir {target!r} por {replacement!r}"

    # Reintrodução de gramática conflitante PREIMAGE-FRAME-01 deve falhar fechado
    conflicting = spec_text + "\nPREIMAGE-FRAME-01 u16_be(len(domain))\n"
    assert validate_aaca_f01_canonical_spec(conflicting, schema_bundle)


class TestAacaF01CanonicalSpec(unittest.TestCase):
    """Compatibilidade com descoberta padrão `python3 -m unittest discover -s scripts/tests`."""

    def test_canonical_spec_integrity(self) -> None:
        test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28()

    def test_consolidated_executable_contracts(self) -> None:
        test_aaca_f01_consolidated_executable_contracts()

    def test_merkle_vectors_1_to_9(self) -> None:
        test_b25_merkle_vectors_1_to_9_verify_cryptographically_and_reject_tampering()

    def test_mutation_fail_closed(self) -> None:
        test_validator_fails_closed_when_normative_requirement_mutated()


if __name__ == "__main__":
    unittest.main()
