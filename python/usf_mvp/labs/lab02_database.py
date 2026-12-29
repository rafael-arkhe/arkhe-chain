"""LAB-02: Banco de dados transacional com Write-Ahead Log (WAL) e crash recovery.

Garantias implementadas:
- Formato de registro binário em *little-endian* protegido por CRC32:
  ``[magic:4 ("UWAL")][lsn:8][tx_id:8][op:1][key_len:4][val_len:4][key][val][crc32:4]``
- Durabilidade (``Committed => Recoverable``): ``commit()`` grava o registro
  ``OP_COMMIT`` no WAL, executa ``flush()`` e ``os.fsync(fd)`` antes de confirmar.
- Atomicidade após crash: transações abertas sem ``OP_COMMIT`` são descartadas
  automaticamente na recuperação.
- *Torn tail write*: escrita parcial ou CRC inválido estritamente no último frame
  incompleto no fim do arquivo é truncada de forma segura preservando todos os
  commits anteriores.
- Corrupção intermediária (não-tail): falha fechada com ``WalCorruptionError``.
- Checkpoint atômico: escreve snapshot em arquivo temporário + ``fsync`` +
  ``os.replace()`` e compacta o WAL.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path

from usf_mvp.contracts import ErrorCode, UsfError, strict_json_loads

WAL_MAGIC = b"UWAL"
WAL_HEADER_FMT = "<4sQQBII"
WAL_HEADER_SIZE = struct.calcsize(WAL_HEADER_FMT)
WAL_CRC_FMT = "<I"
WAL_CRC_SIZE = struct.calcsize(WAL_CRC_FMT)


class WalOp(IntEnum):
    BEGIN = 1
    PUT = 2
    DELETE = 3
    COMMIT = 4
    ABORT = 5


class WalCorruptionError(RuntimeError):
    """Erro fail-closed quando corrupção não-tail é detectada no WAL."""


@dataclass(frozen=True)
class RecoveryStats:
    """Estatísticas observáveis da recuperação após reinício/crash."""

    replayed_commits: int
    discarded_uncommitted: int
    truncated_torn_tail: bool
    last_lsn: int


class WalDatabase:
    """Banco chave-valor transacional persistido via WAL + snapshot atômico."""

    def __init__(self, directory: Path | str):
        self._dir = Path(directory)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._wal_path = self._dir / "database.wal"
        self._snapshot_path = self._dir / "snapshot.json"

        self._state: dict[str, bytes] = {}
        self._active_txs: dict[int, list[tuple[WalOp, str, bytes]]] = {}
        self._next_lsn = 1
        self._next_tx_id = 1
        self._wal_file = None

        self.recovery_stats = self._recover()
        self._wal_file = self._wal_path.open("ab")

    def _load_snapshot(self) -> int:
        if not self._snapshot_path.exists():
            return 0
        raw = strict_json_loads(self._snapshot_path.read_text(encoding="utf-8"))
        if (
            not isinstance(raw, dict)
            or "base_lsn" not in raw
            or not isinstance(raw.get("state"), dict)
        ):
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Snapshot LAB-02 inválido em {self._snapshot_path}: objeto com base_lsn e state obrigatório.",
            )
        base_lsn_raw = raw["base_lsn"]
        if isinstance(base_lsn_raw, bool) or not isinstance(base_lsn_raw, int):
            raise ValueError(
                f"base_lsn inválido no snapshot LAB-02 ({self._snapshot_path}): {base_lsn_raw!r}"
            )
        base_lsn = int(base_lsn_raw)
        for k, v_b64 in raw["state"].items():
            self._state[k] = base64.b64decode(v_b64.encode("ascii"))
        return base_lsn

    def _recover(self) -> RecoveryStats:
        base_lsn = self._load_snapshot()
        last_lsn = base_lsn
        max_tx_id = 0
        replayed_commits = 0
        truncated_torn_tail = False

        pending: dict[int, list[tuple[WalOp, str, bytes]]] = {}
        valid_end_offset = 0

        if self._wal_path.exists():
            data = self._wal_path.read_bytes()
            offset = 0
            total = len(data)

            while offset < total:
                remaining = total - offset
                if remaining < WAL_HEADER_SIZE:
                    # Torn tail write no cabeçalho final
                    truncated_torn_tail = True
                    break

                header_bytes = data[offset : offset + WAL_HEADER_SIZE]
                magic, lsn, tx_id, op_raw, key_len, val_len = struct.unpack(
                    WAL_HEADER_FMT, header_bytes
                )
                if magic != WAL_MAGIC:
                    if offset == valid_end_offset and remaining < 64:
                        truncated_torn_tail = True
                        break
                    raise WalCorruptionError(f"Magic inválido no WAL no offset {offset}: {magic!r}")

                frame_size = WAL_HEADER_SIZE + key_len + val_len + WAL_CRC_SIZE
                if offset + frame_size > total:
                    # Torn tail write no payload ou CRC
                    truncated_torn_tail = True
                    break

                payload = data[offset : offset + WAL_HEADER_SIZE + key_len + val_len]
                expected_crc = struct.unpack(
                    WAL_CRC_FMT,
                    data[offset + WAL_HEADER_SIZE + key_len + val_len : offset + frame_size],
                )[0]
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF

                if actual_crc != expected_crc:
                    # Se há dados após este frame, é corrupção intermediária (fail-closed)
                    if offset + frame_size < total:
                        raise WalCorruptionError(
                            f"CRC32 inválido no meio do WAL (offset={offset}, lsn={lsn})"
                        )
                    # Caso contrário, trata-se de escrita parcial corrompida no último frame
                    truncated_torn_tail = True
                    break

                try:
                    op = WalOp(op_raw)
                except ValueError as exc:
                    raise WalCorruptionError(
                        f"Opcode WAL desconhecido no offset {offset}: {op_raw}"
                    ) from exc

                key_start = offset + WAL_HEADER_SIZE
                key_bytes = data[key_start : key_start + key_len]
                val_bytes = data[key_start + key_len : key_start + key_len + val_len]
                key_str = key_bytes.decode("utf-8")

                if lsn > last_lsn:
                    last_lsn = lsn
                if tx_id > max_tx_id:
                    max_tx_id = tx_id

                if op == WalOp.BEGIN:
                    pending[tx_id] = []
                elif op in (WalOp.PUT, WalOp.DELETE):
                    pending.setdefault(tx_id, []).append((op, key_str, val_bytes))
                elif op == WalOp.COMMIT:
                    ops = pending.pop(tx_id, [])
                    for item_op, item_key, item_val in ops:
                        if item_op == WalOp.PUT:
                            self._state[item_key] = item_val
                        elif item_op == WalOp.DELETE:
                            self._state.pop(item_key, None)
                    replayed_commits += 1
                elif op == WalOp.ABORT:
                    pending.pop(tx_id, None)

                offset += frame_size
                valid_end_offset = offset

            if truncated_torn_tail:
                with self._wal_path.open("r+b") as f:
                    f.truncate(valid_end_offset)
                    f.flush()
                    os.fsync(f.fileno())

        self._next_lsn = last_lsn + 1
        self._next_tx_id = max_tx_id + 1
        return RecoveryStats(
            replayed_commits=replayed_commits,
            discarded_uncommitted=len(pending),
            truncated_torn_tail=truncated_torn_tail,
            last_lsn=last_lsn,
        )

    def _append_record(
        self, tx_id: int, op: WalOp, key: str = "", val: bytes = b"", sync: bool = False
    ) -> int:
        if self._wal_file is None:
            raise RuntimeError("WalDatabase está fechado.")
        lsn = self._next_lsn
        self._next_lsn += 1
        key_bytes = key.encode("utf-8")
        header = struct.pack(
            WAL_HEADER_FMT, WAL_MAGIC, lsn, tx_id, int(op), len(key_bytes), len(val)
        )
        body = header + key_bytes + val
        crc = zlib.crc32(body) & 0xFFFFFFFF
        frame = body + struct.pack(WAL_CRC_FMT, crc)
        self._wal_file.write(frame)
        self._wal_file.flush()
        if sync:
            os.fsync(self._wal_file.fileno())
        return lsn

    def begin(self) -> int:
        tx_id = self._next_tx_id
        self._next_tx_id += 1
        self._active_txs[tx_id] = []
        self._append_record(tx_id, WalOp.BEGIN, sync=False)
        return tx_id

    def put(self, tx_id: int, key: str, value: bytes) -> int:
        if tx_id not in self._active_txs:
            raise ValueError(f"Transação inativa: {tx_id}")
        self._active_txs[tx_id].append((WalOp.PUT, key, bytes(value)))
        return self._append_record(tx_id, WalOp.PUT, key=key, val=bytes(value), sync=False)

    def delete(self, tx_id: int, key: str) -> int:
        if tx_id not in self._active_txs:
            raise ValueError(f"Transação inativa: {tx_id}")
        self._active_txs[tx_id].append((WalOp.DELETE, key, b""))
        return self._append_record(tx_id, WalOp.DELETE, key=key, val=b"", sync=False)

    def commit(self, tx_id: int) -> int:
        if tx_id not in self._active_txs:
            raise ValueError(f"Transação inativa: {tx_id}")
        ops = self._active_txs.pop(tx_id)
        lsn = self._append_record(tx_id, WalOp.COMMIT, sync=True)
        for op, key, val in ops:
            if op == WalOp.PUT:
                self._state[key] = val
            elif op == WalOp.DELETE:
                self._state.pop(key, None)
        return lsn

    def abort(self, tx_id: int) -> int:
        if tx_id not in self._active_txs:
            raise ValueError(f"Transação inativa: {tx_id}")
        self._active_txs.pop(tx_id)
        return self._append_record(tx_id, WalOp.ABORT, sync=True)

    def put_committed(self, key: str, value: bytes) -> int:
        tx_id = self.begin()
        self.put(tx_id, key, value)
        return self.commit(tx_id)

    def get(self, key: str) -> bytes | None:
        return self._state.get(key)

    def list_keys(self) -> list[str]:
        return sorted(self._state.keys())

    def checkpoint(self) -> int:
        """Grava snapshot atômico (temp + fsync + os.replace) e compacta o WAL."""
        if self._active_txs:
            raise RuntimeError("Não é permitido fazer checkpoint com transações abertas.")
        base_lsn = self._next_lsn - 1
        snapshot_payload = {
            "base_lsn": base_lsn,
            "state": {
                k: base64.b64encode(v).decode("ascii") for k, v in sorted(self._state.items())
            },
        }
        tmp_path = self._dir / "snapshot.json.tmp"
        with tmp_path.open("w", encoding="utf-8") as f:
            json.dump(snapshot_payload, f, sort_keys=True, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self._snapshot_path)

        # Compacta WAL após snapshot persistido
        if self._wal_file is not None:
            self._wal_file.close()
        with self._wal_path.open("wb") as f:
            f.flush()
            os.fsync(f.fileno())
        self._wal_file = self._wal_path.open("ab")
        return base_lsn

    def simulate_crash_close(self) -> None:
        """Fecha o descritor sem confirmar transações pendentes (simulação de queda)."""
        if self._wal_file is not None:
            self._wal_file.flush()
            self._wal_file.close()
            self._wal_file = None
        self._active_txs.clear()

    def close(self) -> None:
        if self._wal_file is not None:
            self._wal_file.flush()
            os.fsync(self._wal_file.fileno())
            self._wal_file.close()
            self._wal_file = None
