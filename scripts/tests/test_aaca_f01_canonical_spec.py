"""Suíte consumidora executável do addendum AACA-F0.1 v2.2.16-R5.

Verifica de forma fail-closed que `docs/specs/AACA-F0.1-ADDENDUM-v2.2.16-R5.md`
fecha estritamente os 5 achados bloqueadores remanescentes da auditoria R4:
1. R4-01: RFC 9162 estritamente iterativo (MTH, inclusão §2.1.3.2 e consistência §2.1.4.2).
2. R4-02: Precedência normativa de idempotência antes da guarda `RESERVED`.
3. R4-03: Framing injetivo de preimages com prefixo de comprimento e domínio.
4. R4-04: Ordem causal estrita `resolved_index > introduced_index`.
5. R4-05: Matriz B22 completa (`P1`–`P13`) + SHA-256 real e reproduzível do Unicode 15.0.0.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import struct
import unicodedata
import unittest
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ADDENDUM_R5_PATH = REPO_ROOT / "docs" / "specs" / "AACA-F0.1-ADDENDUM-v2.2.16-R5.md"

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


if __name__ == "__main__":
    unittest.main()
