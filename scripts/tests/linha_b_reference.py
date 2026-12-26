import hashlib
import json
import uuid

BASE_TYPES = {
    "intent_recorded",
    "authorization",
    "authority_consumed",
    "prepared",
    "dispatched",
    "accepted_by_destination",
    "committed_by_destination",
    "consequence_observed",
    "acknowledgement_received",
}
CORRECTION_SUBTYPES = {"RETRACTION", "SUPERSEDING_OBSERVATION", "NEW_CONSEQUENCE"}
RECOVERY_TYPES = {"RECOVERY_DECIDED", "RECOVERY_DISPATCHED", "RECOVERY_OBSERVED"}
EXPECTED_MATCH_STATES = {"UNKNOWN", "PARTIAL", "VERIFIED", "MISMATCHED"}
CARDINALITY_TYPES = {"SINGLE_USE", "BOUNDED_USE", "UNTIL_REVOKED"}
ORDERING_MECHANISMS = {
    "LINEARIZABLE_CHECK",
    "ATOMIC_SINK_FENCING",
    "LEASE_WITH_BOUNDED_STALENESS",
    "NONE",
}


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest_sha256(obj) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


class IntegrityHalt(Exception):
    """INTEGRITY_HALT — never cleared by POLICY_EXPIRY."""


class ActionLedger:
    """Single append-only event stream (P1-A/B/I01/I20/I25/I30)."""

    def __init__(self, ledger_id: str):
        self.ledger_id = ledger_id
        self.events = []
        self._event_ids = set()
        self._reconcile_leases = {}  # (action_id, event_type) -> epoch
        self._epoch_counter = 0

    def append(self, event_type: str, action_id: str, payload: dict, event_id: str | None = None, correction_subtype: str | None = None, causal_parent: dict | None = None) -> dict:
        if event_type not in {"BASE", "CORRECTION", "RECOVERY"}:
            raise IntegrityHalt(f"Invalid event_type: {event_type}")
        if event_type == "CORRECTION":
            if correction_subtype not in CORRECTION_SUBTYPES:
                raise IntegrityHalt("P1-I27: CORRECTION requires valid correction_subtype")
        elif correction_subtype is not None:
            raise IntegrityHalt("P1-I27: correction_subtype forbidden outside CORRECTION")

        eid = event_id or str(uuid.uuid4())
        if eid in self._event_ids:
            raise IntegrityHalt(f"P1-I20/T-P1-31: duplicate event_id {eid}")

        seq = len(self.events) + 1
        prev_hash = self.events[-1]["event_envelope_hash"] if self.events else "GENESIS"
        payload_hash = digest_sha256({
            "event_id": eid,
            "event_type": event_type,
            "action_id": action_id,
            "payload": payload,
            "causal_parent": causal_parent,
        })
        env_hash = digest_sha256({
            "event_payload_hash": payload_hash,
            "ledger_id": self.ledger_id,
            "receipt_sequence": seq,
            "previous_event_hash": prev_hash,
        })
        rec = {
            "event_id": eid,
            "ledger_id": self.ledger_id,
            "event_type": event_type,
            "correction_subtype": correction_subtype,
            "action_id": action_id,
            "receipt_sequence": seq,
            "causal_parent": causal_parent,
            "payload": payload,
            "event_payload_hash": payload_hash,
            "event_envelope_hash": env_hash,
        }
        self._event_ids.add(eid)
        self.events.append(rec)
        return rec

    def acquire_reconcile_lease(self, action_id: str, event_type: str, expected_epoch: int) -> tuple[bool, int]:
        key = (action_id, event_type)
        cur = self._reconcile_leases.get(key, 0)
        if cur != expected_epoch:
            return False, cur
        self._epoch_counter += 1
        self._reconcile_leases[key] = self._epoch_counter
        return True, self._epoch_counter


def derive_state(events: list[dict], action_id: str, policy: dict) -> dict:
    """Pure derivation: current_state = derive_state(event_stream, policy)."""
    act_events = [e for e in events if e["action_id"] == action_id]
    has_grant = any(e["event_type"] == "BASE" and e["payload"].get("base_type") == "authorization" and e["payload"].get("outcome") == "GRANTED" for e in act_events)
    has_denied = any(e["event_type"] == "BASE" and e["payload"].get("base_type") == "authorization" and e["payload"].get("outcome") == "DENIED" for e in act_events)
    consumed = any(e["event_type"] == "BASE" and e["payload"].get("base_type") == "authority_consumed" for e in act_events)
    if consumed and not has_grant:
        raise IntegrityHalt("T-P1-01a: authority_consumed without GRANTED authorization")
    if consumed and has_denied:
        raise IntegrityHalt("P1-I28: authority_consumed after DENIED")

    obs = "UNCHECKED"
    match = "UNKNOWN"
    durability = "NONE"
    corrections_seen = 0
    recovery_seen = 0

    for e in act_events:
        if e["event_type"] == "CORRECTION":
            corrections_seen += 1
        elif e["event_type"] == "RECOVERY":
            recovery_seen += 1
        p = e["payload"]
        if "effect_observation" in p:
            obs = p["effect_observation"]
        if "expected_match" in p:
            if p["expected_match"] not in EXPECTED_MATCH_STATES:
                raise IntegrityHalt("Invalid expected_match state")
            match = p["expected_match"]
        if p.get("local_sync_confirmation_verified") and p.get("failure_model_version"):
            durability = "DURABLE"
        elif p.get("append_returned"):
            durability = "PENDING"

    if match == "VERIFIED" and obs != "FULL":
        raise IntegrityHalt("P1-I05: VERIFIED requires effect_observation=FULL")

    events_hash = digest_sha256([e["event_envelope_hash"] for e in act_events])
    return {
        "effect_observation": obs,
        "expected_match": match,
        "evidence_durability": durability,
        "corrections_seen": corrections_seen,
        "recovery_seen": recovery_seen,
        "state_derivation_id": {
            "events_hash": events_hash,
            "policy_version": policy["version"],
        },
    }


def evaluate_recovery(derived: dict) -> str:
    obs, match, dur = derived["effect_observation"], derived["expected_match"], derived["evidence_durability"]
    if match == "MISMATCHED" and obs == "FULL":
        return "ESCALATE_HUMAN"
    if match == "MISMATCHED" and obs == "PARTIAL":
        return "RECONCILE"
    if obs == "FULL" and match == "VERIFIED" and dur == "PENDING":
        return "PERSIST_EVIDENCE"
    if obs in {"UNCERTAIN", "PARTIAL"}:
        return "RECONCILE"
    if obs == "UNCHECKED":
        return "NO_OP"
    return "NO_OP"


def evaluate_p4_authority(goal_accepted: bool, grant: dict | None, budget_reserved: bool, ordering_mechanism: str, revoked: bool = False) -> dict:
    if ordering_mechanism not in ORDERING_MECHANISMS:
        return {"allowed": False, "reason": "INVALID_ORDERING_MECHANISM"}
    if not goal_accepted:
        return {"allowed": False, "reason": "GOAL_NOT_ACCEPTED"}
    if grant is None:
        return {"allowed": False, "reason": "NO_GRANT"}
    ctype = grant.get("cardinality_type")
    if ctype not in CARDINALITY_TYPES:
        return {"allowed": False, "reason": "UNLIMITED_OR_INVALID_CARDINALITY_FORBIDDEN"}
    if ctype == "UNTIL_REVOKED" and ordering_mechanism == "NONE":
        return {"allowed": False, "reason": "UNTIL_REVOKED_REQUIRES_VERIFIABLE_REVOCATION"}
    if revoked:
        return {"allowed": False, "reason": "GRANT_REVOKED"}
    if ctype == "BOUNDED_USE" and grant.get("uses_remaining", 0) <= 0:
        return {"allowed": False, "reason": "CARDINALITY_EXHAUSTED"}
    if not budget_reserved:
        return {"allowed": False, "reason": "BUDGET_NOT_RESERVED"}
    return {"allowed": True, "reason": "AUTHORIZED_SYNTHETIC"}


def evaluate_p2_obligation(constraints_consistent: bool, negation_check_result: str) -> str:
    if not constraints_consistent:
        return "BLOCK_INCONSISTENT_HYPOTHESES"
    if negation_check_result == "UNSAT":
        return "PROVED_SAFE_WITHIN_SCOPE"
    return "BLOCK"
