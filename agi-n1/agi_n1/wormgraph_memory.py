"""Stage 1: Append-only Episodic WormGraph memory with similarity search and Decreto 13.135/2026 retention."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .crypto import canonical_json_bytes, sha256_hex, utc_now_iso

_TOKEN_RE = re.compile(r"[a-zA-ZÀ-ÿ0-9_]+")
GENESIS_TURN_HASH = "0" * 64


def _tokenize(text: str) -> list[str]:
    return [tok for tok in _TOKEN_RE.findall(text.lower()) if len(tok) >= 2]


@dataclass(frozen=True)
class EpisodicTurn:
    """Single hash-chained turn stored in EpisodicWormGraph."""

    conversation_id: str
    turn_index: int
    timestamp: str
    customer_message: str
    intent: str
    context_hash: str
    proposal_id: str
    receipt_hash: str
    gate_status: str
    action_type: str
    human_decision: str | None
    summary: str
    evidence_refs: list[str] = field(default_factory=list)
    retention_category: str = "RECORD"  # "RECORD" (>=180d) | "RECORDING" (>=90d)
    prev_turn_hash: str = GENESIS_TURN_HASH
    turn_hash: str = ""

    def body_for_hash(self) -> dict[str, Any]:
        return {
            "conversation_id": self.conversation_id,
            "turn_index": self.turn_index,
            "timestamp": self.timestamp,
            "customer_message": self.customer_message,
            "intent": self.intent,
            "context_hash": self.context_hash,
            "proposal_id": self.proposal_id,
            "receipt_hash": self.receipt_hash,
            "gate_status": self.gate_status,
            "action_type": self.action_type,
            "human_decision": self.human_decision,
            "summary": self.summary,
            "evidence_refs": list(self.evidence_refs),
            "retention_category": self.retention_category,
            "prev_turn_hash": self.prev_turn_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.body_for_hash()
        data["turn_hash"] = self.turn_hash
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EpisodicTurn":
        return cls(
            conversation_id=str(data["conversation_id"]),
            turn_index=int(data["turn_index"]),
            timestamp=str(data["timestamp"]),
            customer_message=str(data["customer_message"]),
            intent=str(data["intent"]),
            context_hash=str(data["context_hash"]),
            proposal_id=str(data["proposal_id"]),
            receipt_hash=str(data["receipt_hash"]),
            gate_status=str(data["gate_status"]),
            action_type=str(data["action_type"]),
            human_decision=data.get("human_decision"),
            summary=str(data["summary"]),
            evidence_refs=list(data.get("evidence_refs", [])),
            retention_category=str(data.get("retention_category", "RECORD")),
            prev_turn_hash=str(data.get("prev_turn_hash", GENESIS_TURN_HASH)),
            turn_hash=str(data.get("turn_hash", "")),
        )


@dataclass(frozen=True)
class EpisodicMatch:
    turn: EpisodicTurn
    similarity: float


class EpisodicWormGraph:
    """Append-only episodic WormGraph linking conversation history, receipts, and similarity search."""

    MIN_RECORD_RETENTION_DAYS = 180  # Decreto 13.135/2026: registros >= 6 meses
    MIN_RECORDING_RETENTION_DAYS = 90  # Decreto 13.135/2026: gravações >= 90 dias

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        sqlite_path: str | Path | None = None,
        record_retention_days: int = 180,
        recording_retention_days: int = 90,
    ) -> None:
        if record_retention_days < self.MIN_RECORD_RETENTION_DAYS:
            raise ValueError(
                f"record_retention_days must be >= {self.MIN_RECORD_RETENTION_DAYS} (Decreto 13.135/2026)"
            )
        if recording_retention_days < self.MIN_RECORDING_RETENTION_DAYS:
            raise ValueError(
                f"recording_retention_days must be >= {self.MIN_RECORDING_RETENTION_DAYS} (Decreto 13.135/2026)"
            )
        self.jsonl_path = Path(jsonl_path)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = Path(sqlite_path) if sqlite_path is not None else None
        self.record_retention_days = record_retention_days
        self.recording_retention_days = recording_retention_days
        self._turns: list[EpisodicTurn] = []
        if self.sqlite_path is not None:
            self._init_sqlite()
        self._load_existing()

    def _init_sqlite(self) -> None:
        assert self.sqlite_path is not None
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS episodic_turns (
                    turn_hash TEXT PRIMARY KEY,
                    prev_turn_hash TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    turn_index INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    gate_status TEXT NOT NULL,
                    human_decision TEXT,
                    retention_category TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_conv ON episodic_turns (conversation_id, turn_index)"
            )
            conn.commit()

    def _load_existing(self) -> None:
        if not self.jsonl_path.exists():
            return
        for raw in self.jsonl_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            turn = EpisodicTurn.from_dict(json.loads(line))
            self._turns.append(turn)

    @property
    def turns(self) -> list[EpisodicTurn]:
        return list(self._turns)

    def append_turn(
        self,
        *,
        conversation_id: str,
        customer_message: str,
        intent: str,
        context_hash: str,
        proposal_id: str,
        receipt_hash: str,
        gate_status: str,
        action_type: str,
        summary: str,
        evidence_refs: list[str] | None = None,
        human_decision: str | None = None,
        retention_category: str = "RECORD",
        timestamp: str | None = None,
    ) -> EpisodicTurn:
        if retention_category not in ("RECORD", "RECORDING"):
            raise ValueError(f"Unsupported retention_category: {retention_category!r}")
        conv_turns = [t for t in self._turns if t.conversation_id == conversation_id]
        prev_hash = self._turns[-1].turn_hash if self._turns else GENESIS_TURN_HASH
        turn = EpisodicTurn(
            conversation_id=conversation_id,
            turn_index=len(conv_turns),
            timestamp=timestamp or utc_now_iso(),
            customer_message=customer_message,
            intent=intent,
            context_hash=context_hash,
            proposal_id=proposal_id,
            receipt_hash=receipt_hash,
            gate_status=gate_status,
            action_type=action_type,
            human_decision=human_decision,
            summary=summary,
            evidence_refs=list(evidence_refs or []),
            retention_category=retention_category,
            prev_turn_hash=prev_hash,
            turn_hash="",
        )
        computed_hash = sha256_hex(canonical_json_bytes(turn.body_for_hash()))
        sealed = EpisodicTurn(**{**turn.body_for_hash(), "turn_hash": computed_hash})
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(sealed.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
        if self.sqlite_path is not None:
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO episodic_turns (
                        turn_hash, prev_turn_hash, conversation_id, turn_index,
                        timestamp, intent, receipt_hash, gate_status,
                        human_decision, retention_category, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sealed.turn_hash,
                        sealed.prev_turn_hash,
                        sealed.conversation_id,
                        sealed.turn_index,
                        sealed.timestamp,
                        sealed.intent,
                        sealed.receipt_hash,
                        sealed.gate_status,
                        sealed.human_decision,
                        sealed.retention_category,
                        json.dumps(sealed.to_dict(), sort_keys=True, ensure_ascii=False),
                    ),
                )
                conn.commit()
        self._turns.append(sealed)
        return sealed

    def get_conversation_history(self, conversation_id: str) -> list[EpisodicTurn]:
        """Return chronological turn history so agents never require customer repetition."""
        return [t for t in self._turns if t.conversation_id == conversation_id]

    def verify_chain(self) -> bool:
        """Verify full append-only prev_turn_hash and SHA-256 turn_hash integrity."""
        if not self.jsonl_path.exists():
            return len(self._turns) == 0
        expected_prev = GENESIS_TURN_HASH
        count = 0
        for raw in self.jsonl_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                turn = EpisodicTurn.from_dict(json.loads(line))
            except Exception:
                return False
            if turn.prev_turn_hash != expected_prev:
                return False
            expected_hash = sha256_hex(canonical_json_bytes(turn.body_for_hash()))
            if turn.turn_hash != expected_hash:
                return False
            expected_prev = turn.turn_hash
            count += 1
        return count == len(self._turns)

    def retention_deadline(self, turn: EpisodicTurn) -> datetime:
        ts = datetime.fromisoformat(turn.timestamp)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        days = (
            self.record_retention_days
            if turn.retention_category == "RECORD"
            else self.recording_retention_days
        )
        return ts + timedelta(days=days)

    def is_within_retention(self, turn: EpisodicTurn, *, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        return ref <= self.retention_deadline(turn)

    def retrieve_similar_episodes(
        self,
        query: str,
        *,
        intent: str | None = None,
        exclude_conversation_id: str | None = None,
        top_k: int = 3,
        only_resolved: bool = True,
    ) -> list[EpisodicMatch]:
        """Deterministic TF-IDF cosine retrieval over prior episodic turns."""
        candidates = [
            t
            for t in self._turns
            if (exclude_conversation_id is None or t.conversation_id != exclude_conversation_id)
            and (not only_resolved or t.human_decision in ("APPROVED", "EDITED"))
        ]
        if not candidates:
            return []

        docs_tokens = [
            _tokenize(f"{t.intent} {t.customer_message} {t.summary} {' '.join(t.evidence_refs)}")
            for t in candidates
        ]
        query_tokens = _tokenize(f"{intent or ''} {query}")
        if not query_tokens:
            return []

        num_docs = len(candidates)
        df: Counter[str] = Counter()
        for toks in docs_tokens:
            for tok in set(toks):
                df[tok] += 1

        def _tfidf(tokens: list[str]) -> dict[str, float]:
            tf = Counter(tokens)
            vec: dict[str, float] = {}
            for tok, count in tf.items():
                idf = math.log((num_docs + 1.0) / (df.get(tok, 0) + 1.0)) + 1.0
                vec[tok] = (1.0 + math.log(count)) * idf
            return vec

        def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
            norm_a = math.sqrt(sum(v * v for v in a.values()))
            norm_b = math.sqrt(sum(v * v for v in b.values()))
            if norm_a == 0.0 or norm_b == 0.0:
                return 0.0
            dot = sum(v * b[k] for k, v in a.items() if k in b)
            return dot / (norm_a * norm_b)

        q_vec = _tfidf(query_tokens)
        matches: list[EpisodicMatch] = []
        for turn, toks in zip(candidates, docs_tokens):
            sim = _cosine(q_vec, _tfidf(toks))
            if intent and turn.intent == intent:
                sim = min(1.0, sim + 0.15)
            if sim > 0.05:
                matches.append(EpisodicMatch(turn=turn, similarity=round(sim, 6)))

        matches.sort(key=lambda m: (-m.similarity, m.turn.timestamp), reverse=False)
        return matches[:top_k]
