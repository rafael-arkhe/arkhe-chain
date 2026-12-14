"""Tests for canonical LocalLedger, IPFSLedger, and WormGraph persistence."""

from __future__ import annotations

import json

from catedral_os.persistence import IPFSLedger, LocalLedger, WormGraph


def test_local_ledger_header_matches_profile_v280_and_v294(tmp_path):
    for ledger_id in ("catedral-os-v280", "catedral-os-v294"):
        journal = tmp_path / f"{ledger_id}.jsonl"
        ledger = LocalLedger(path=str(journal), persist=True, ledger_name=ledger_id)
        h1 = ledger.append({"event": "boot", "profile": ledger_id})
        h2 = ledger.append({"event": "tick", "step": 1})

        assert len(h1) == 64
        assert len(h2) == 64
        assert ledger.verify_chain() is True

        lines = journal.read_text(encoding="utf-8").splitlines()
        header = json.loads(lines[0])
        assert header["ledger"] == ledger_id
        assert header["version"] == 1
        assert len(lines) == 3

        reloaded = LocalLedger(path=str(journal), persist=True, ledger_name=ledger_id)
        assert len(reloaded.chain) == 2
        assert reloaded.last_hash == h2
        assert reloaded.verify_chain() is True


def test_ipfs_ledger_passes_ledger_name_and_falls_back_locally(tmp_path):
    journal = tmp_path / "ipfs_v294.jsonl"
    ledger = IPFSLedger(
        use_ipfs=False,
        local_path=str(journal),
        persist=True,
        ledger_name="catedral-os-v294",
    )
    cid = ledger.append({"event": "nhse_step", "enhancement": 1.42})
    assert len(cid) == 64
    assert ledger.stats()["mode"] == "local"
    assert ledger.verify_chain() is True

    header = json.loads(journal.read_text(encoding="utf-8").splitlines()[0])
    assert header["ledger"] == "catedral-os-v294"


def test_wormgraph_commit_and_optional_persistence(tmp_path):
    wg = WormGraph(db_file=str(tmp_path / "wg.jsonl"), chain_prev_hash=True)
    assert wg.commit({"event": "init"}) is True
    assert wg.commit({"event": "next"}) is True
    entries = wg.get_ledger()
    assert len(entries) == 2
    assert entries[1]["prev_hash"] == entries[0]["hash"]
