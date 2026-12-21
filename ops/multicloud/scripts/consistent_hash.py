"""Roteamento determinístico por Rendezvous (HRW) e Jump Consistent Hashing.

Fornece mapeamento estável de chaves para shards/workers com validação fail-closed,
evitando rebalanceamento em cascata de mapeamentos módulo-N (`hash(key) % N`).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

_MASK_64 = (1 << 64) - 1
_JUMP_MULT = 2862933555777941757
_JUMP_SCALE = float(1 << 31)


def _key_to_bytes(key: str | bytes) -> bytes:
    if isinstance(key, bytes):
        return key
    if isinstance(key, str):
        return key.encode("utf-8")
    raise TypeError(f"Chave deve ser str ou bytes, recebido: {type(key).__name__}")


def _key_to_u64(key: int | str | bytes) -> int:
    if isinstance(key, bool):
        raise TypeError("Chave booleana não é permitida no consistent hashing")
    if isinstance(key, int):
        return key & _MASK_64
    raw = _key_to_bytes(key)
    digest = hashlib.blake2b(raw, digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def _validate_nodes(nodes: Sequence[str]) -> tuple[str, ...]:
    if not nodes:
        raise ValueError("Lista de nós não pode ser vazia")
    normalized: list[str] = []
    seen: set[str] = set()
    for node in nodes:
        if not isinstance(node, str) or not node.strip():
            raise ValueError("Identificador de nó deve ser uma string não vazia")
        cleaned = node.strip()
        if cleaned in seen:
            raise ValueError(f"Nó duplicado não permitido no anel de roteamento: {cleaned!r}")
        seen.add(cleaned)
        normalized.append(cleaned)
    return tuple(normalized)


def jump_consistent_hash(key: int | str | bytes, num_buckets: int) -> int:
    """Calcula o índice de shard [0, num_buckets) via Jump Consistent Hash (Lamping & Veach).

    Garante monotonicidade estrita: ao escalar de N para N+1 buckets, somente
    ~1/(N+1) das chaves migram e todas vão exclusivamente para o bucket N.
    """
    if isinstance(num_buckets, bool) or not isinstance(num_buckets, int) or num_buckets < 1:
        raise ValueError("num_buckets deve ser inteiro >= 1")

    k = _key_to_u64(key)
    bucket = -1
    next_bucket = 0
    while next_bucket < num_buckets:
        bucket = next_bucket
        k = (k * _JUMP_MULT + 1) & _MASK_64
        next_bucket = int((bucket + 1) * (_JUMP_SCALE / float((k >> 33) + 1)))
    return bucket


def _hrw_score(key_bytes: bytes, node: str) -> int:
    # Separador nulo impede ambiguidade entre fronteiras de identificador de nó e chave.
    payload = node.encode("utf-8") + b"\x00" + key_bytes
    digest = hashlib.blake2b(payload, digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def rendezvous_select(
    key: str | bytes,
    nodes: Sequence[str],
    *,
    count: int = 1,
) -> list[str]:
    """Seleciona os `count` nós de maior peso via Rendezvous Hashing (HRW)."""
    validated = _validate_nodes(nodes)
    if isinstance(count, bool) or not isinstance(count, int) or not (1 <= count <= len(validated)):
        raise ValueError(f"count deve ser inteiro entre 1 e {len(validated)}")

    key_bytes = _key_to_bytes(key)
    ranked = sorted(
        validated,
        key=lambda node: (-_hrw_score(key_bytes, node), node),
    )
    return ranked[:count]


def rendezvous_node(key: str | bytes, nodes: Sequence[str]) -> str:
    """Retorna o nó primário para `key` via Rendezvous Hashing (HRW)."""
    return rendezvous_select(key, nodes, count=1)[0]


class ConsistentHashRouter:
    """Roteador imutável e fail-closed baseado em Rendezvous (HRW) e Jump Hashing."""

    def __init__(self, nodes: Sequence[str]) -> None:
        self._nodes = _validate_nodes(nodes)

    @property
    def nodes(self) -> tuple[str, ...]:
        """Retorna a tupla imutável de nós ativos."""
        return self._nodes

    def route(self, key: str | bytes) -> str:
        """Retorna o nó primário responsável por `key`."""
        return rendezvous_node(key, self._nodes)

    def route_replicas(self, key: str | bytes, replicas: int) -> list[str]:
        """Retorna os `replicas` nós distintos em ordem determinística de prioridade."""
        return rendezvous_select(key, self._nodes, count=replicas)

    def route_shard(self, key: int | str | bytes, num_shards: int) -> int:
        """Retorna o índice de shard estável via Jump Consistent Hashing."""
        return jump_consistent_hash(key, num_shards)

    def add_node(self, node: str) -> ConsistentHashRouter:
        """Retorna novo roteador com `node` adicionado, sem mutar a instância atual."""
        return ConsistentHashRouter((*self._nodes, node))

    def remove_node(self, node: str) -> ConsistentHashRouter:
        """Retorna novo roteador sem `node`; falha fechado se não restar nó ativo."""
        cleaned = node.strip() if isinstance(node, str) else ""
        if cleaned not in self._nodes:
            raise ValueError(f"Nó não encontrado no roteador: {node!r}")
        remaining = tuple(n for n in self._nodes if n != cleaned)
        return ConsistentHashRouter(remaining)
