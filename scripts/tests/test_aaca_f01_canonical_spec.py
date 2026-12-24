"""Suíte consumidora executável para AACA-F0.1 (CANONICAL e Addendum v2.2.16-R5).

Verifica de forma fail-closed:
- Integridade normativa de `docs/specs/AACA-F0.1-CANONICAL.md` (tabelas Q/R, blocos B22–B28 e vetores Merkle 1..9).
- Fechamento estrito dos 5 achados bloqueadores da auditoria R4 em `docs/specs/AACA-F0.1-ADDENDUM-v2.2.16-R5.md`:
  1. R4-01: RFC 9162 estritamente iterativo (MTH, inclusão §2.1.3.2 e consistência §2.1.4.2).
  2. R4-02: Precedência normativa de idempotência antes da guarda `RESERVED`.
  3. R4-03: Framing injetivo de preimages com prefixo de comprimento e domínio.
  4. R4-04: Ordem causal estrita `resolved_index > introduced_index`.
  5. R4-05: Matriz B22 completa (`P1`–`P13`) + SHA-256 real e reproduzível do Unicode 15.0.0.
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

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = REPO_ROOT / "docs" / "specs" / "AACA-F0.1-CANONICAL.md"
ADDENDUM_R5_PATH = REPO_ROOT / "docs" / "specs" / "AACA-F0.1-ADDENDUM-v2.2.16-R5.md"

UNICODE_15_0_0_NORMALIZATION_TEST_SHA256 = (
    "fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326"
)
EMPTY_MERKLE_ROOT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

MERKLE_VECTORS_RE = re.compile(
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:START -->\s*```json\s*(\{.*?\})\s*```\s*"
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:END -->",
    re.DOTALL,
)

PLACEHOLDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("legacy_unicode_placeholder", re.compile(r"f2e5f7c", re.IGNORECASE)),
    ("truncated_hex_digest", re.compile(r"\b[0-9a-f]{6,}\.\.\.", re.IGNORECASE)),
    ("todo_tbd_fixme_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
)

EXPECTED_UNICODE_VERSION = "15.0.0"
EXPECTED_UNICODE_ASSIGNED_COUNT = 286719
EXPECTED_UNICODE_15_SHA256 = "4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d"

PREIMAGE_MAGIC = b"AACA-F0.1"
TAG_UTF8_NFC_STRING = 0x01
TAG_RAW_BYTES = 0x02
TAG_DIGEST_32B = 0x03
TAG_UINT64_BE = 0x04
VALID_PREIMAGE_TAGS = frozenset({TAG_UTF8_NFC_STRING, TAG_RAW_BYTES, TAG_DIGEST_32B, TAG_UINT64_BE})

B22_PROPERTY_IDS: tuple[str, ...] = tuple(f"P{i}" for i in range(1, 14))
PLACEHOLDER_RE = re.compile(
    r"\b(?:TBD|TODO|FIXME|PLACEHOLDER)\b|0{64}|(?i:<sha-?256>)",
)


class SpecContractViolationError(ValueError):
    """Erro fail-closed emitido quando o contrato R5 ou um invariante é violado."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# R4-01 — RFC 9162 estritamente iterativo (zero recursão)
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


def verify_inclusion_proof_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
    root_hash: bytes,
) -> bool:
    """Verifica prova de inclusão RFC 9162 §2.1.3.2 em modo iterativo fail-closed."""
    if tree_size < 1 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if len(leaf_hash) != 32 or len(root_hash) != 32:
        return False

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash

    for p in audit_path:
        if len(p) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _hash_node(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _hash_node(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(r, root_hash)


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


# ---------------------------------------------------------------------------
# R4-02 — Precedência: idempotência antes de RESERVED
# ---------------------------------------------------------------------------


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
    """Implementação de referência de IDEMP-BEFORE-RESERVED-01."""

    def __init__(self) -> None:
        self._idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        self._states: dict[str, str] = {}

    def mark_reserved(self, resource_id: str) -> None:
        self._states[resource_id] = "RESERVED"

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
                "REJECTED_IDEMPOTENCY_CONFLICT",
                "chave de idempotência reutilizada com payload_digest divergente",
            )

        # Etapa 2: Guarda RESERVED (somente para chave inédita).
        if self._states.get(resource_id, "FREE") == "RESERVED":
            raise SpecContractViolationError(
                "REJECTED_RESERVED",
                f"recurso {resource_id!r} já está no estado RESERVED",
            )

        # Etapa 3: Transição e persistência atômica.
        receipt_id = hashlib.sha256(
            frame_preimage(
                "aaca.f01.reservation.receipt",
                [
                    (TAG_UTF8_NFC_STRING, scope.encode("utf-8")),
                    (TAG_UTF8_NFC_STRING, idempotency_key.encode("utf-8")),
                    (TAG_UTF8_NFC_STRING, resource_id.encode("utf-8")),
                    (TAG_DIGEST_32B, payload_digest),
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


# ---------------------------------------------------------------------------
# R4-03 — Framing injetivo de preimages
# ---------------------------------------------------------------------------


def frame_preimage(domain: str, fields: list[tuple[int, bytes]]) -> bytes:
    """Codifica preimage conforme PREIMAGE-FRAME-01 (injetivo, big-endian, tipado)."""
    if not domain:
        raise SpecContractViolationError(
            "REJECTED_AMBIGUOUS_PREIMAGE", "domínio não pode ser vazio"
        )
    if unicodedata.normalize("NFC", domain) != domain:
        raise SpecContractViolationError(
            "REJECTED_UNICODE_VERSION_OR_NFC", "domínio deve estar em Unicode NFC"
        )
    domain_bytes = domain.encode("utf-8")
    if len(domain_bytes) > 0xFFFF:
        raise SpecContractViolationError(
            "REJECTED_AMBIGUOUS_PREIMAGE", "domínio excede 65535 bytes"
        )

    parts = [
        PREIMAGE_MAGIC,
        b"\x00",
        struct.pack(">H", len(domain_bytes)),
        domain_bytes,
        struct.pack(">I", len(fields)),
    ]

    for tag, payload in fields:
        if tag not in VALID_PREIMAGE_TAGS:
            raise SpecContractViolationError(
                "REJECTED_AMBIGUOUS_PREIMAGE", f"type_tag inválido: {tag:#x}"
            )
        if tag == TAG_UTF8_NFC_STRING:
            try:
                decoded = payload.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SpecContractViolationError(
                    "REJECTED_UNICODE_VERSION_OR_NFC", "UTF-8 inválido em campo 0x01"
                ) from exc
            if unicodedata.normalize("NFC", decoded) != decoded:
                raise SpecContractViolationError(
                    "REJECTED_UNICODE_VERSION_OR_NFC",
                    "string em campo 0x01 não está normalizada em NFC",
                )
        elif tag == TAG_DIGEST_32B and len(payload) != 32:
            raise SpecContractViolationError(
                "REJECTED_AMBIGUOUS_PREIMAGE", "campo DIGEST_32B exige exatamente 32 bytes"
            )
        elif tag == TAG_UINT64_BE and len(payload) != 8:
            raise SpecContractViolationError(
                "REJECTED_AMBIGUOUS_PREIMAGE", "campo UINT64_BE exige exatamente 8 bytes"
            )

        parts.append(struct.pack(">BQ", tag, len(payload)))
        parts.append(payload)

    return b"".join(parts)


# ---------------------------------------------------------------------------
# R4-04 — Ordem causal estrita resolved_index > introduced_index
# ---------------------------------------------------------------------------


def validate_causal_index_order(
    *,
    introduced_index: int,
    resolved_index: int | None,
    tree_size: int,
) -> None:
    """Enforça CAUSAL-INDEX-01: 0 <= introduced_index < resolved_index < tree_size."""
    if tree_size <= 0 or introduced_index < 0 or introduced_index >= tree_size:
        raise SpecContractViolationError(
            "REJECTED_CAUSAL_INDEX_ORDER",
            f"introduced_index={introduced_index} fora dos limites para tree_size={tree_size}",
        )
    if resolved_index is None:
        return
    if resolved_index <= introduced_index or resolved_index >= tree_size:
        raise SpecContractViolationError(
            "REJECTED_CAUSAL_INDEX_ORDER",
            f"esperado introduced_index ({introduced_index}) < resolved_index ({resolved_index}) < tree_size ({tree_size})",
        )


# ---------------------------------------------------------------------------
# R4-05 — Projeção SHA-256 real do Unicode 15.0.0 e validação do documento R5
# ---------------------------------------------------------------------------


def compute_unicode_15_projection_sha256() -> tuple[str, int, str]:
    """Computa ao vivo o SHA-256 canônico da projeção UCD do Unicode 15.0.0."""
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


def validate_addendum_r5_document(doc_text: str) -> None:
    """Valida que o addendum R5 fecha todos os 5 bloqueadores R4 sem placeholders."""
    placeholder = PLACEHOLDER_RE.search(doc_text)
    if placeholder is not None:
        raise SpecContractViolationError(
            "REJECTED_PLACEHOLDER_IN_SPEC",
            f"marcador provisório proibido encontrado no addendum: {placeholder.group(0)!r}",
        )

    required_tokens = (
        "AACA-F0.1-ADDENDUM-v2.2.16-R5",
        "v2.2.0",
        "segunda revisão",
        "R4-01",
        "RFC9162-ITER-01",
        "RFC 9162 §2.1.3.2",
        "RFC 9162 §2.1.4.2",
        "REJECTED_RFC9162_INCLUSION",
        "REJECTED_RFC9162_CONSISTENCY",
        "R4-02",
        "IDEMP-BEFORE-RESERVED-01",
        "REJECTED_IDEMPOTENCY_CONFLICT",
        "REJECTED_RESERVED",
        "R4-03",
        "PREIMAGE-FRAME-01",
        "REJECTED_AMBIGUOUS_PREIMAGE",
        "R4-04",
        "CAUSAL-INDEX-01",
        "resolved_index > introduced_index",
        "REJECTED_CAUSAL_INDEX_ORDER",
        "R4-05",
        "AACA-UCD15-PROJECTION-V1",
        EXPECTED_UNICODE_VERSION,
        str(EXPECTED_UNICODE_ASSIGNED_COUNT),
        EXPECTED_UNICODE_15_SHA256,
        "test_aaca_f01_addendum_r5_closes_five_r4_blockers",
    )
    for token in required_tokens:
        if token not in doc_text:
            raise SpecContractViolationError(
                "REJECTED_INCOMPLETE_R5_ADDENDUM",
                f"cláusula ou identificador normativo ausente no addendum R5: {token!r}",
            )

    # Validar fechamento integral da matriz B22 (P1..P13), cada linha marcada CLOSED.
    for prop_id in B22_PROPERTY_IDS:
        row_re = re.compile(rf"^\|\s*`{prop_id}`\s*\|.+\|\s*`CLOSED`\s*\|$", re.MULTILINE)
        if row_re.search(doc_text) is None:
            raise SpecContractViolationError(
                "REJECTED_INCOMPLETE_B22_MATRIX",
                f"propriedade B22 {prop_id} ausente ou não fechada (`CLOSED`) na matriz",
            )


def test_aaca_f01_addendum_r5_closes_five_r4_blockers() -> None:
    """Teste consumidor obrigatório que falha fechado se o addendum R5 ou qualquer fecho R4 for removido."""
    assert ADDENDUM_R5_PATH.is_file(), f"Addendum R5 ausente: {ADDENDUM_R5_PATH}"
    doc_text = ADDENDUM_R5_PATH.read_text(encoding="utf-8")

    # 0. Validação normativa do documento e da matriz B22 P1–P13.
    validate_addendum_r5_document(doc_text)

    # 1. R4-01: RFC 9162 iterativo (MTH, inclusão e consistência + vetores negativos).
    leaves = [f"evento-aaca-{i}".encode() for i in range(9)]
    root_9 = mth_iterative(leaves)
    for idx in range(len(leaves)):
        proof = generate_inclusion_proof_iterative(leaves, idx)
        assert verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx]), idx, len(leaves), proof, root_9
        )
        # Folha adulterada deve falhar fechado.
        assert not verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx] + b"!"), idx, len(leaves), proof, root_9
        )
        # Elemento excedente na prova deve falhar fechado.
        assert not verify_inclusion_proof_iterative(
            _hash_leaf(leaves[idx]), idx, len(leaves), [*proof, b"\xaa" * 32], root_9
        )

    # Consistência RFC 9162 §2.1.4.2: potência de 2 (2->5, 4->7), não potência de 2 (3->5, 3->9) e igualdade (5->5).
    for first, second in ((2, 5), (4, 7), (3, 5), (3, 9), (5, 5)):
        first_root = mth_iterative(leaves[:first])
        second_root = mth_iterative(leaves[:second])
        c_proof = generate_consistency_proof_iterative(leaves[:second], first, second)
        assert verify_consistency_proof_iterative(first, second, first_root, second_root, c_proof)
        if first < second:
            # Prefixo reescrito não pode passar por extensão append-only.
            forged = list(leaves[:second])
            forged[0] = b"prefixo-reescrito"
            forged_second_root = mth_iterative(forged)
            assert not verify_consistency_proof_iterative(
                first, second, first_root, forged_second_root, c_proof
            )
            # Prova truncada falha fechado.
            assert not verify_consistency_proof_iterative(
                first, second, first_root, second_root, c_proof[:-1]
            )

    # Limites inválidos de consistência (first == 0 ou first > second) falham fechado.
    assert not verify_consistency_proof_iterative(0, 5, _sha256(b""), mth_iterative(leaves[:5]), [])
    assert not verify_consistency_proof_iterative(
        5, 3, mth_iterative(leaves[:5]), mth_iterative(leaves[:3]), []
    )

    # 2. R4-02: Idempotência antes de RESERVED.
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

    # Retry idempotente sobre recurso já RESERVED DEVE retornar o mesmo recibo.
    replay_res = store.reserve(
        scope="aaca-f01",
        idempotency_key="req-001",
        resource_id="slot-42",
        payload_digest=digest_a,
    )
    assert replay_res.verdict == "OK_IDEMPOTENT_REPLAY"
    assert replay_res.idempotent_replay
    assert replay_res.receipt_id == first_res.receipt_id

    # Mesma chave com digest divergente falha fechado com REJECTED_IDEMPOTENCY_CONFLICT.
    try:
        store.reserve(
            scope="aaca-f01",
            idempotency_key="req-001",
            resource_id="slot-42",
            payload_digest=digest_b,
        )
    except SpecContractViolationError as exc:
        assert exc.code == "REJECTED_IDEMPOTENCY_CONFLICT"
    else:
        raise AssertionError("Esperado REJECTED_IDEMPOTENCY_CONFLICT para digest divergente")

    # Chave inédita em recurso RESERVED falha fechado com REJECTED_RESERVED.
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

    # 3. R4-03: Framing injetivo de preimages.
    p_ab_c = frame_preimage("aaca.f01.test", [(TAG_RAW_BYTES, b"ab"), (TAG_RAW_BYTES, b"c")])
    p_a_bc = frame_preimage("aaca.f01.test", [(TAG_RAW_BYTES, b"a"), (TAG_RAW_BYTES, b"bc")])
    assert p_ab_c != p_a_bc

    p_delim_1 = frame_preimage("aaca.f01.test", [(TAG_RAW_BYTES, b"a:b"), (TAG_RAW_BYTES, b"c")])
    p_delim_2 = frame_preimage("aaca.f01.test", [(TAG_RAW_BYTES, b"a"), (TAG_RAW_BYTES, b"b:c")])
    assert p_delim_1 != p_delim_2

    p_dom_1 = frame_preimage("aaca.f01.dom1", [(TAG_RAW_BYTES, b"x")])
    p_dom_2 = frame_preimage("aaca.f01.dom2", [(TAG_RAW_BYTES, b"x")])
    assert p_dom_1 != p_dom_2

    # String não-NFC (NFD "e\u0301" em vez de "\u00e9") falha fechado no campo 0x01.
    try:
        frame_preimage("aaca.f01.test", [(TAG_UTF8_NFC_STRING, "e\u0301".encode("utf-8"))])
    except SpecContractViolationError as exc:
        assert exc.code == "REJECTED_UNICODE_VERSION_OR_NFC"
    else:
        raise AssertionError("Esperado REJECTED_UNICODE_VERSION_OR_NFC para string NFD")

    # 4. R4-04: Ordem causal estrita resolved_index > introduced_index.
    validate_causal_index_order(introduced_index=2, resolved_index=None, tree_size=9)
    validate_causal_index_order(introduced_index=2, resolved_index=5, tree_size=9)

    for bad_resolved in (2, 1, -1, 9):
        try:
            validate_causal_index_order(
                introduced_index=2, resolved_index=bad_resolved, tree_size=9
            )
        except SpecContractViolationError as exc:
            assert exc.code == "REJECTED_CAUSAL_INDEX_ORDER"
        else:
            raise AssertionError(
                f"Esperado REJECTED_CAUSAL_INDEX_ORDER para resolved_index={bad_resolved}"
            )

    # 5. R4-05: SHA-256 real do Unicode 15.0.0 recomputado ao vivo quando runtime é Unicode 15.0.0.
    if unicodedata.unidata_version == EXPECTED_UNICODE_VERSION:
        version, assigned, digest_hex = compute_unicode_15_projection_sha256()
        assert version == EXPECTED_UNICODE_VERSION
        assert assigned == EXPECTED_UNICODE_ASSIGNED_COUNT
        assert digest_hex == EXPECTED_UNICODE_15_SHA256
    assert EXPECTED_UNICODE_15_SHA256 in doc_text


class AacaF01AddendumR5Tests(unittest.TestCase):
    """Integração com `python3 -m unittest discover -s scripts/tests` e testes negativos de mutação."""

    def test_addendum_r5_closes_five_r4_blockers(self) -> None:
        test_aaca_f01_addendum_r5_closes_five_r4_blockers()

    def test_fails_closed_if_any_r4_closure_or_b22_row_is_removed(self) -> None:
        doc_text = ADDENDUM_R5_PATH.read_text(encoding="utf-8")

        for removed_token in (
            "RFC9162-ITER-01",
            "IDEMP-BEFORE-RESERVED-01",
            "PREIMAGE-FRAME-01",
            "resolved_index > introduced_index",
            EXPECTED_UNICODE_15_SHA256,
            "`P13`",
        ):
            mutated = doc_text.replace(removed_token, "")
            with self.assertRaises(SpecContractViolationError):
                validate_addendum_r5_document(mutated)

    def test_fails_closed_if_placeholder_reintroduced(self) -> None:
        doc_text = ADDENDUM_R5_PATH.read_text(encoding="utf-8")
        mutated = doc_text.replace(EXPECTED_UNICODE_15_SHA256, "0" * 64)
        with self.assertRaises(SpecContractViolationError) as ctx:
            validate_addendum_r5_document(mutated)
        self.assertEqual(ctx.exception.code, "REJECTED_PLACEHOLDER_IN_SPEC")


# ---------------------------------------------------------------------------
# AACA-F0.1-CANONICAL.md — Integridade normativa (tabelas Q/R, B22..B28, vetores 1..9)
# ---------------------------------------------------------------------------


def reconstruct_rfc9162_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.4.2."""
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


def extract_merkle_vectors_payload(spec_text: str) -> dict:
    match = MERKLE_VECTORS_RE.search(spec_text)
    if not match:
        raise ValueError("Bloco JSON de vetores Merkle 1..9 ausente na especificação.")
    return json.loads(match.group(1))


def validate_aaca_f01_canonical_spec(spec_text: str) -> list[str]:
    """Valida a integridade normativa completa de AACA-F0.1-CANONICAL.md."""
    violations: list[str] = []

    # 1. Ausência absoluta de placeholders
    for name, pattern in PLACEHOLDER_PATTERNS:
        if pattern.search(spec_text):
            violations.append(f"placeholder proibido detectado: {name}")

    # 2. Prontidão e separação epistêmica
    required_epistemic = (
        "READY_FOR_IMPLEMENTATION",
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "AACA-F0.1",
        "v2.2.16-R4",
    )
    for token in required_epistemic:
        if token not in spec_text:
            violations.append(f"marcador epistêmico/versão ausente: {token}")

    # 3. Tabelas de estados Q/R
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

    # 4. Cobertura integral dos blocos B22..B28
    for block_num in range(22, 29):
        block_id = f"B{block_num}"
        if f"Bloco {block_id}" not in spec_text:
            violations.append(f"seção normativa ausente: Bloco {block_id}")

    # 5. B22: matriz exaustiva P1..P13, fechamento decimal->binary64 e limites agregados
    for idx in range(1, 14):
        if f"| `P{idx}` |" not in spec_text:
            violations.append(f"predicado B22 ausente na matriz: P{idx}")
    for token in (
        "binary64",
        "RFC 8785",
        "-0.0",
        "MAX_PAYLOAD_BYTES",
        "MAX_JSON_DEPTH",
        "MAX_OBJECT_KEYS",
        "MAX_ARRAY_ELEMENTS",
        "MAX_STRING_BYTES",
        "MAX_TOTAL_NODES",
    ):
        if token not in spec_text:
            violations.append(f"requisito numérico/limite B22 ausente: {token}")

    # 6. B23: SQLite WAL + synchronous=FULL + idempotency_key antes de RESERVED
    for token in (
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = FULL;",
        "BEGIN IMMEDIATE",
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

    # 7. B24: CauseResolutionEvent / TC-236 com resolved_index > introduced_index estrito
    for token in (
        "CauseResolutionEvent",
        "TC-236",
        "resolved_index > introduced_index",
        "resolved_index == introduced_index",
        "ERR_CAUSE_RESOLUTION_ORDER",
    ):
        if token not in spec_text:
            violations.append(f"requisito B24 ausente: {token}")

    # 8. B25: algoritmo iterativo RFC 9162 §2.1.4.2 + domain separation 0x00/0x01 + vetores 1..9
    for token in (
        "RFC 9162 §2.1.4.2",
        "0x00",
        "0x01",
        "def reconstruct_iterative(",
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

    # 9. B26: framing binário inequívoco de ResultDigestInput e TransitionDigestInput
    for token in (
        "ResultDigestInput",
        "TransitionDigestInput",
        "AACA-F0.1:RESULT_DIGEST:v1\\x00",
        "AACA-F0.1:TRANSITION_DIGEST:v1\\x00",
        "LP32(",
        "u32_be(",
        "u64_be(",
    ):
        if token not in spec_text:
            violations.append(f"requisito B26 ausente: {token}")

    # 10. B27: Unicode 15.0.0 NFC -> JCS e SHA-256 verificado de NormalizationTest.txt
    for token in (
        "Unicode 15.0.0",
        "NormalizationTest.txt",
        UNICODE_15_0_0_NORMALIZATION_TEST_SHA256,
    ):
        if token not in spec_text:
            violations.append(f"requisito B27 ausente: {token}")

    # 11. B28: disciplina epistêmica AACA
    for token in ("AACA-I9", "AACA-I12"):
        if token not in spec_text:
            violations.append(f"requisito B28 ausente: {token}")

    return violations


def test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28() -> None:
    """Teste consumidor obrigatório: falha se qualquer bloco B22–B28 ou digest for removido."""
    assert SPEC_PATH.is_file(), f"Especificação canônica ausente: {SPEC_PATH}"
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_aaca_f01_canonical_spec(spec_text)
    assert violations == [], "Violações normativas em AACA-F0.1-CANONICAL.md:\n" + "\n".join(
        violations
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
    ("resolved_index > introduced_index", "resolved_index >= introduced_index"),
    ("def reconstruct_iterative(", "def reconstruct_recursive("),
    (UNICODE_15_0_0_NORMALIZATION_TEST_SHA256, "f2e5f7c..."),
)


def _assert_raises_value_error(pattern: str, fn, *args) -> None:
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
    """Valida cruzadamente todos os 9 vetores RFC 9162 §2.1.4.2 e casos negativos fail-closed."""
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

    # Casos negativos fail-closed do algoritmo iterativo RFC 9162 §2.1.4.2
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
    """Garante que o validador falha imediatamente sob remoção ou injeção de placeholder."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    for target, replacement in MUTATION_CASES:
        assert target in spec_text, f"Alvo de mutação ausente: {target!r}"
        mutated = spec_text.replace(target, replacement)
        violations = validate_aaca_f01_canonical_spec(mutated)
        assert violations, f"Validador deveria falhar ao substituir {target!r} por {replacement!r}"


class TestAacaF01CanonicalSpec(unittest.TestCase):
    """Compatibilidade com descoberta padrão `python3 -m unittest discover -s scripts/tests`."""

    def test_canonical_spec_integrity(self) -> None:
        test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28()

    def test_merkle_vectors_1_to_9(self) -> None:
        test_b25_merkle_vectors_1_to_9_verify_cryptographically_and_reject_tampering()

    def test_mutation_fail_closed(self) -> None:
        test_validator_fails_closed_when_normative_requirement_mutated()


if __name__ == "__main__":
    unittest.main()
