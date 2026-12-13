"""Testes unitários do leitor episódico N1 no WormGraph (Estágio 1)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

RUNTIME_ROOT = Path(__file__).resolve().parents[1]
if str(RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(RUNTIME_ROOT))

WORMGRAPH_CLIENT_PATH = RUNTIME_ROOT / "arkhe_runtime" / "wormgraph_client.py"
_SPEC = importlib.util.spec_from_file_location("arkhe_wormgraph_client", WORMGRAPH_CLIENT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

AnchoredEpisode = _MOD.AnchoredEpisode
HttpWormGraphClient = _MOD.HttpWormGraphClient
HumanDecision = _MOD.HumanDecision
InMemoryWormGraphClient = _MOD.InMemoryWormGraphClient

VALID_TX = "0x" + "ab" * 32
VALID_MMR = "0x" + "cd" * 32


class WormGraphN1EpisodesTest(unittest.TestCase):
    def _make_n1_episode(
        self,
        *,
        record_hash: str = "0x" + "11" * 32,
        proposal_hash: str = "0x" + "22" * 32,
        finalized_onchain: bool = True,
        signature_verified: bool = True,
        decision_type: str = "APPROVE",
        consent_scope: str = "consent-n1-atendimento-v1",
    ) -> AnchoredEpisode:
        return AnchoredEpisode.from_dict(
            {
                "record_hash": record_hash,
                "kind": "N1EpisodeReceipt",
                "goal": "n1:redefinicao_acesso",
                "anchor_state": "ticket_aberto",
                "action": "N1_TICKET_SUGGESTION",
                "outcome": "approved",
                "mmr_root": VALID_MMR if finalized_onchain else None,
                "evm_tx_hash": VALID_TX if finalized_onchain else None,
                "evm_block_number": 12345 if finalized_onchain else None,
                "finalized_onchain": finalized_onchain,
                "proposal_hash": proposal_hash,
                "consent_scope": consent_scope,
                "human_decision": {
                    "proposal_hash": proposal_hash,
                    "decision_type": decision_type,
                    "operator_id_hash": "0x" + "33" * 32,
                    "rationale_hash": "0x" + "44" * 32,
                    "decided_at": 1760000100,
                    "signature_verified": signature_verified,
                },
            }
        )

    def test_query_n1_episodes_returns_only_finalized_with_valid_human_decision(self) -> None:
        valid = self._make_n1_episode()
        unfinalized = self._make_n1_episode(
            record_hash="0x" + "55" * 32,
            finalized_onchain=False,
        )
        unsigned_human = self._make_n1_episode(
            record_hash="0x" + "66" * 32,
            signature_verified=False,
        )
        legacy_generic = AnchoredEpisode(
            record_hash="0x" + "77" * 32,
            goal="n1:redefinicao_acesso",
            mmr_root=VALID_MMR,
            evm_tx_hash=VALID_TX,
            finalized_onchain=True,
        )

        client = InMemoryWormGraphClient([valid, unfinalized, unsigned_human, legacy_generic])
        results = client.query_n1_episodes(
            goal="n1:redefinicao_acesso",
            consent_scope="consent-n1-atendimento-v1",
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].record_hash, valid.record_hash)
        self.assertTrue(results[0].is_n1_finalized)
        assert results[0].human_decision is not None
        self.assertEqual(results[0].human_decision.decision_type, "APPROVE")

    def test_http_client_fails_closed_when_unavailable(self) -> None:
        client = HttpWormGraphClient("http://127.0.0.1:1", timeout_secs=0.1)
        results = client.query_n1_episodes(goal="n1:redefinicao_acesso")
        self.assertEqual(results, [])
        self.assertIsNotNone(client.last_error)


if __name__ == "__main__":
    unittest.main()
