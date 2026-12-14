"""WormGraph immutable ledger shared across Catedral OS v87, v98, and v145 profiles."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time

logger = logging.getLogger(__name__)


class WormGraph:
    """Thread-safe hash-chained ledger with optional JSONL persistence."""

    def __init__(self, db_file: str | None = None, chain_prev_hash: bool | None = None):
        self.db_file = db_file
        self.chain_prev_hash = bool(db_file) if chain_prev_hash is None else chain_prev_hash
        self.ledger: list[dict] = []
        self._lock = threading.Lock()
        if self.db_file:
            self._load()

    def _load(self) -> None:
        if self.db_file and os.path.exists(self.db_file):
            try:
                with open(self.db_file, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                self.ledger.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
            except OSError:
                pass

    def commit(self, block: dict) -> bool:
        with self._lock:
            block["index"] = len(self.ledger)
            block["timestamp"] = time.time()
            if self.chain_prev_hash:
                prev_hash = self.ledger[-1]["hash"] if self.ledger else "0"
                block["prev_hash"] = prev_hash
            block["hash"] = hashlib.sha256(
                json.dumps(block, sort_keys=True, default=str).encode()
            ).hexdigest()
            self.ledger.append(block)
            if self.db_file:
                try:
                    with open(self.db_file, "a", encoding="utf-8") as f:
                        f.write(json.dumps(block, default=str) + "\n")
                except OSError as exc:
                    logger.warning("WormGraph persist falhou: %s", exc)
            logger.info("WormGraph: Bloco #%d commitado", block["index"])
            return True

    def get_ledger(self) -> list[dict]:
        with self._lock:
            return list(self.ledger)
