"""Stage 1/2: Hybrid SOP & Policy Retriever (BM25 + Dense hashed n-grams + RRF)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from .schemas import EvidenceItem

_WORD_RE = re.compile(r"[a-zA-ZÀ-ÿ0-9_]+")


def _words(text: str) -> list[str]:
    return [w for w in _WORD_RE.findall(text.lower()) if len(w) >= 2]


def _dense_embed(text: str, dims: int = 128) -> list[float]:
    """Deterministic local character-trigram + word-hash dense embedding (unit-normalized)."""
    vec = [0.0] * dims
    normalized = f" {text.lower().strip()} "
    grams = [normalized[i : i + 3] for i in range(max(0, len(normalized) - 2))]
    grams.extend(_words(text))
    if not grams:
        return vec
    for gram in grams:
        digest = hashlib.sha256(gram.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "little") % dims
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [v / norm for v in vec]
    return vec


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


@dataclass(frozen=True)
class SOPDocument:
    source_id: str
    source_version: str
    title: str
    content: str
    excerpt: str
    intents: tuple[str, ...] = ()
    error_codes: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()

    @property
    def searchable_text(self) -> str:
        return " ".join(
            [
                self.title,
                self.content,
                " ".join(self.intents),
                " ".join(self.error_codes),
                " ".join(self.keywords),
            ]
        )


def default_sop_corpus(source_version: str = "2026.1") -> list[SOPDocument]:
    """Default versioned SOP corpus matching N1 customer-support intents."""
    return [
        SOPDocument(
            source_id="sop-atendimento-atraso",
            source_version=source_version,
            title="Atraso na Entrega e Cancelamento Elegível",
            content=(
                "Pedidos com is_promise_breached=true e delay_days >= 3 sao elegiveis "
                "para cancelamento com reembolso integral ou reenvio prioritario sem custo."
            ),
            excerpt="Elegivel para cancelamento ou reenvio prioritario quando atraso >= 3 dias.",
            intents=("DELIVERY_DELAY", "ORDER_STATUS"),
            error_codes=("OMS_DELAY_03",),
            keywords=("atraso", "entrega", "prazo", "reenvio", "cancelamento", "pedido"),
        ),
        SOPDocument(
            source_id="sop-reembolso-aprovado",
            source_version=source_version,
            title="Fluxo Supervisionado de Reembolso e Ticket",
            content=(
                "Solicitacoes de reembolso ou estorno dentro do prazo de 7 dias exigem "
                "plano supervisionado ou ferramenta create_refund_ticket com risco < 0.3 e aprovacao humana."
            ),
            excerpt="Reembolso requer plano supervisionado e aprovacao explicita do atendente.",
            intents=("REFUND_REQUEST", "BILLING_DISPUTE"),
            error_codes=("PAY_REFUND_01",),
            keywords=("reembolso", "estorno", "pagamento", "fatura", "cobranca", "cartao"),
        ),
        SOPDocument(
            source_id="sop-fraude-escalonamento",
            source_version=source_version,
            title="Protocolo de Risco Alto, Fraude e KYC",
            content=(
                "Alertas de fraude, chargeback, disputa judicial ou KYC divergente exigem "
                "bloqueio de envio automatico e escalonamento imediato para especialista humano."
            ),
            excerpt="Risco alto ou fraude: bloquear envio direto e escalar para especialista humano.",
            intents=("FRAUD_ALERT", "KYC_REVIEW", "ACCOUNT_TAKEOVER"),
            error_codes=("SEC_FRAUD_99",),
            keywords=("fraude", "chargeback", "invasao", "suspeita", "kyc", "bloqueio"),
        ),
        SOPDocument(
            source_id="sop-geral-n1",
            source_version=source_version,
            title="Procedimento Padrao de Atendimento N1",
            content=(
                "Procedimento padrao de atendimento N1 com revisao humana obrigatoria, "
                "continuidade de historico sem repetir demanda e transparencia fora do horario 08h-20h."
            ),
            excerpt="Seguir fluxo padrao N1 com evidencia obrigatoria e opcao humana visivel.",
            intents=("GENERAL_INQUIRY", "ACCOUNT_INFO"),
            error_codes=(),
            keywords=("atendimento", "duvida", "horario", "cadastro", "suporte", "n1"),
        ),
    ]


class HybridSOPRetriever:
    """Hybrid retriever combining BM25 + dense trigram vector cosine via Reciprocal Rank Fusion."""

    def __init__(
        self,
        documents: list[SOPDocument] | None = None,
        *,
        k1: float = 1.5,
        b: float = 0.75,
        rrf_k: int = 60,
    ) -> None:
        self.documents = list(documents) if documents is not None else default_sop_corpus()
        self.k1 = k1
        self.b = b
        self.rrf_k = rrf_k
        self._doc_words = [_words(doc.searchable_text) for doc in self.documents]
        self._avg_len = (
            sum(len(w) for w in self._doc_words) / len(self._doc_words)
            if self._doc_words
            else 1.0
        )
        self._df: Counter[str] = Counter()
        for words in self._doc_words:
            for tok in set(words):
                self._df[tok] += 1
        self._dense_vecs = [_dense_embed(doc.searchable_text) for doc in self.documents]

    def _bm25_score(self, query_words: list[str], doc_idx: int) -> float:
        doc_words = self._doc_words[doc_idx]
        if not doc_words or not query_words:
            return 0.0
        tf = Counter(doc_words)
        n_docs = len(self.documents)
        dl = len(doc_words)
        score = 0.0
        for term in query_words:
            f = tf.get(term, 0)
            if f == 0:
                continue
            df = self._df.get(term, 0)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            denom = f + self.k1 * (1.0 - self.b + self.b * (dl / self._avg_len))
            score += idf * ((f * (self.k1 + 1.0)) / denom)
        return score

    def retrieve(
        self,
        query: str,
        *,
        intent: str | None = None,
        top_k: int = 2,
        min_relevance: float = 0.22,
    ) -> list[EvidenceItem]:
        if not self.documents:
            return []
        enriched_query = f"{intent or ''} {query}".strip()
        q_words = _words(enriched_query)
        q_dense = _dense_embed(enriched_query)

        bm25_scores: list[tuple[int, float]] = []
        dense_scores: list[tuple[int, float]] = []
        for idx, doc in enumerate(self.documents):
            bm = self._bm25_score(q_words, idx)
            dn = max(0.0, _cosine(q_dense, self._dense_vecs[idx]))
            if intent and intent in doc.intents:
                bm += 1.5
                dn = min(1.0, dn + 0.25)
            bm25_scores.append((idx, bm))
            dense_scores.append((idx, dn))

        bm25_rank = {
            idx: rank
            for rank, (idx, score) in enumerate(
                sorted(bm25_scores, key=lambda x: -x[1]), start=1
            )
            if score > 0.0
        }
        dense_rank = {
            idx: rank
            for rank, (idx, score) in enumerate(
                sorted(dense_scores, key=lambda x: -x[1]), start=1
            )
            if score > 0.0
        }

        bm25_map = dict(bm25_scores)
        dense_map = dict(dense_scores)
        max_bm = max(bm25_map.values(), default=1.0) or 1.0

        fused: list[tuple[int, float, str]] = []
        for idx in range(len(self.documents)):
            rrf = 0.0
            in_bm = idx in bm25_rank
            in_dn = idx in dense_rank
            if in_bm:
                rrf += 1.0 / (self.rrf_k + bm25_rank[idx])
            if in_dn:
                rrf += 1.0 / (self.rrf_k + dense_rank[idx])
            if rrf == 0.0:
                continue
            norm_bm = bm25_map[idx] / max_bm if max_bm > 0 else 0.0
            raw_dn = dense_map[idx]
            combined_rel = min(1.0, round(0.55 * norm_bm + 0.45 * raw_dn, 4))
            if combined_rel < min_relevance:
                continue
            if in_bm and in_dn:
                channel = "HYBRID"
            elif in_dn:
                channel = "DENSE"
            else:
                channel = "BM25"
            fused.append((idx, combined_rel, channel))

        fused.sort(key=lambda item: -item[1])
        results: list[EvidenceItem] = []
        for idx, rel, channel in fused[:top_k]:
            doc = self.documents[idx]
            results.append(
                EvidenceItem(
                    content=doc.content,
                    source_id=doc.source_id,
                    source_version=doc.source_version,
                    retrieval_channel=channel,
                    relevance_score=rel,
                    excerpt=doc.excerpt,
                )
            )
        return results


def has_sufficient_evidence(items: list[EvidenceItem], *, min_score: float = 0.25) -> bool:
    """Return True iff retrieved evidence covers the query above threshold."""
    return bool(items) and max(item.relevance_score for item in items) >= min_score
