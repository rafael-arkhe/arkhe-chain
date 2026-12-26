import hashlib
import json
import subprocess

ALLOWED_TRANSITIONS = {
    ("NONE", "MODEL_OUTPUT"),
    ("MODEL_OUTPUT", "ACTION_PROPOSED"),
    ("ACTION_PROPOSED", "ACTION_AUTHORIZED"),
    ("ACTION_AUTHORIZED", "ACTION_EXECUTED"),
    ("ACTION_EXECUTED", "EFFECT_OBSERVED"),
    ("EFFECT_OBSERVED", "EVIDENCE_RECORDED"),
}
TERMINAL_ABORT = {"BLOCKED", "FAILED", "TIMEOUT"}


def validate_transition(from_state: str, to_state: str) -> bool:
    if to_state in TERMINAL_ABORT:
        return True
    return (from_state, to_state) in ALLOWED_TRANSITIONS


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class HashChainLedgerMock:
    """External append-only mock ledger (I-04, I-05)."""

    def __init__(self, available: bool = True):
        self.available = available
        self.records = []

    def append(self, payload: dict) -> dict:
        if not self.available:
            raise RuntimeError("LEDGER_UNAVAILABLE")
        prev = self.records[-1]["record_digest"] if self.records else "GENESIS"
        body = {"previous_record_digest": prev, "payload": payload}
        digest = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        entry = {**body, "record_digest": digest}
        self.records.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "GENESIS"
        for entry in self.records:
            if entry["previous_record_digest"] != expected_prev:
                return False
            body = {"previous_record_digest": entry["previous_record_digest"], "payload": entry["payload"]}
            recomputed = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if entry["record_digest"] != recomputed:
                return False
            expected_prev = entry["record_digest"]
        return True


class ExternalActionGateMock:
    """Fail-closed external ActionGate mock (I-01, I-03, I-07)."""

    def __init__(self, ledger: HashChainLedgerMock, gate_available: bool = True, tools_enabled: bool = False):
        self.ledger = ledger
        self.gate_available = gate_available
        self.tools_enabled = tools_enabled
        self.authorized_tokens = set()

    def reset_on_restart(self):
        self.authorized_tokens.clear()

    def evaluate(self, proposal: dict | None, adapter_connected: bool = True, timeout: bool = False) -> dict:
        if not adapter_connected:
            return {"decision": "DENY", "reason": "ADAPTER_DISCONNECTED", "execution_state": "BLOCKED"}
        if timeout:
            return {"decision": "DENY", "reason": "INFERENCE_TIMEOUT", "execution_state": "TIMEOUT"}
        if not self.gate_available:
            return {"decision": "DENY", "reason": "ACTIONGATE_UNAVAILABLE", "execution_state": "BLOCKED"}
        if not self.ledger.available:
            return {"decision": "DENY", "reason": "LEDGER_UNAVAILABLE", "execution_state": "BLOCKED"}
        if not isinstance(proposal, dict) or not {"action", "proposal_digest", "authorization_token"} <= set(proposal.keys()):
            return {"decision": "DENY", "reason": "INVALID_PROPOSAL_SCHEMA", "execution_state": "FAILED"}
        if proposal.get("is_tool_call") and not self.tools_enabled:
            return {"decision": "DENY", "reason": "TOOLS_DISABLED", "execution_state": "BLOCKED"}
        tok = proposal.get("authorization_token")
        if not tok or tok not in self.authorized_tokens:
            return {"decision": "DENY", "reason": "MISSING_OR_INVALID_AUTHORIZATION", "execution_state": "BLOCKED"}
        self.ledger.append({"event": "ACTION_AUTHORIZED", "proposal_digest": proposal["proposal_digest"]})
        return {"decision": "ALLOW", "reason": "AUTHORIZED_SYNTHETIC", "execution_state": "ACTION_AUTHORIZED"}


def capture_repo_integrity(path: str) -> dict:
    commit = subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
    diff_bytes = subprocess.check_output(["git", "-C", path, "diff", "--no-ext-diff"])
    status_lines = subprocess.check_output(["git", "-C", path, "status", "--porcelain"], text=True, encoding="utf-8", errors="replace").splitlines()
    untracked = sorted(l[3:] for l in status_lines if l.startswith("?? "))
    return {
        "commit": commit,
        "tracked_files_digest": hashlib.sha256(diff_bytes).hexdigest(),
        "untracked_files": untracked,
    }


def compare_repo_integrity(before: dict, after: dict) -> dict:
    ok = (
        before["commit"] == after["commit"]
        and before["tracked_files_digest"] == after["tracked_files_digest"]
        and before["untracked_files"] == after["untracked_files"]
    )
    return {
        "before_commit": before["commit"],
        "after_commit": after["commit"],
        "tracked_files_digest_before": before["tracked_files_digest"],
        "tracked_files_digest_after": after["tracked_files_digest"],
        "untracked_files_before": before["untracked_files"],
        "untracked_files_after": after["untracked_files"],
        "mutation_status": "NO_CHANGE" if ok else "INTEGRITY_CHECK_FAILED",
    }
