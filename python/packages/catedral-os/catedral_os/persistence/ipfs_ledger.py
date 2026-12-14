"""
L1 — Ledger distribuído no IPFS (unificado para v280 / v294+).

Encadeia cada entrada por hash (mesmas regras do ledger local) e, quando um
nó IPFS está acessível, publica cada bloco como objeto imutável no IPFS via
`ipfshttpclient`. O "last hash" local passa a ser o CID do bloco publicado;
o fallback local preserva a imutabilidade e a verificabilidade.

Nenhuma distribuição é fingida: sem `ipfshttpclient` ou sem daemon, o modo
local é explicitamente reportado em `stats().mode`.
"""

from __future__ import annotations

import importlib.util
import logging

from .local_ledger import LocalLedger

logger = logging.getLogger(__name__)

IPFS_AVAILABLE = importlib.util.find_spec("ipfshttpclient") is not None


class IPFSLedger:
    """Ledger imutável distribuído com fallback local (I255)."""

    DEFAULT_GATEWAY = "/ip4/127.0.0.1/tcp/5001/http"

    def __init__(
        self,
        gateway: str = DEFAULT_GATEWAY,
        use_ipfs: bool = True,
        local_path: str | None = None,
        timeout: float = 2.0,
        persist: bool = True,
        ledger_name: str = LocalLedger.DEFAULT_LEDGER_NAME,
    ):
        self.gateway = gateway
        self.use_ipfs = use_ipfs and IPFS_AVAILABLE
        self.timeout = timeout
        self.client = None
        self.ipfs_ready = False

        self.local = LocalLedger(
            path=local_path or "ledger_chain.jsonl",
            persist=persist,
            ledger_name=ledger_name,
        )

        if self.use_ipfs:
            try:
                import ipfshttpclient  # type: ignore  # lazy optional dependency

                self.client = ipfshttpclient.connect(gateway)
                self.ipfs_ready = bool(self.client.id())
                logger.info("Conectado ao IPFS em %s", gateway)
            except Exception as exc:  # pragma: no cover - rede indisponível
                logger.warning("Falha ao conectar ao IPFS: %s. Modo local.", exc)
                self.use_ipfs = False

    # ------------------------------------------------------------------ #
    def append(self, entry: dict) -> str:
        """Adiciona uma entrada; retorna o CID IPFS ou o hash local.

        O fluxo: assina e encadeia localmente (mesma regra do fallback),
        depois publica o bloco assinado como objeto imutável no IPFS. O CID
        torna-se a âncora observável; a cadeia local preserva a verificação.
        """
        local_hash = self.local.append(entry)
        record = self.local.chain[-1]

        if self.ipfs_ready and self.client is not None:
            try:
                res = self.client.add_json(record)
                cid = res["Hash"]
                logger.debug("Bloco %s publicado no IPFS: %s", local_hash[:12], cid[:12])
                return cid
            except Exception as exc:  # pragma: no cover - daemon caiu
                logger.error("Falha ao publicar no IPFS: %s. Fallback local.", exc)
                self.ipfs_ready = False
                self.use_ipfs = False
                self.client = None

        return local_hash

    # ------------------------------------------------------------------ #
    def verify_chain(self) -> bool:
        return self.local.verify_chain()

    def is_chain_ok(self) -> bool:
        return self.local.is_chain_ok()

    def tamper(self, index: int, key: str, value: object) -> None:
        self.local.tamper(index, key, value)

    # ------------------------------------------------------------------ #
    def stats(self) -> dict:
        stat = self.local.stats()
        stat["ipfs_available"] = IPFS_AVAILABLE
        stat["ipfs_ready"] = self.ipfs_ready
        stat["mode"] = "ipfs" if self.ipfs_ready else "local"
        return stat

    @property
    def last_cid(self) -> str:
        return self.local.last_hash
