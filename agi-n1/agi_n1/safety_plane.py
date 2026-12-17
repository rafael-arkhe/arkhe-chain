"""Independent SafetyPlane contract with signed non-overridable vetoes."""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Callable

from .crypto import SAFETY_DOMAIN, KeyPair, canonical_json_bytes, sha256_hex, sign_bytes, utc_now_iso
from .schemas import ContextState, Policy, Proposal, SafetyDecision


class SafetyPlane:
    """Independent safety barrier enforcing rate limit, write scope, and LGPD PII guard."""

    def __init__(
        self,
        keypair: KeyPair,
        policy_version: str = "safety-v1",
        clock: Callable[[], float] | None = None,
        rate_limit_path: str | Path | None = None,
    ) -> None:
        self._keypair = keypair
        self.policy_version = policy_version
        self._clock = clock or time.monotonic
        self._rate_limit_path = Path(rate_limit_path) if rate_limit_path is not None else None
        self._request_times: deque[float] = deque()
        if self._rate_limit_path is not None:
            self._rate_limit_path.parent.mkdir(parents=True, exist_ok=True)
            self._load_rate_limit_history()
        self.audit_log: list[SafetyDecision] = []

    def _load_rate_limit_history(self) -> None:
        if self._rate_limit_path is None or not self._rate_limit_path.exists():
            return
        with self._rate_limit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    ts = entry.get("ts")
                    if isinstance(ts, (int, float)):
                        self._request_times.append(float(ts))
                except json.JSONDecodeError:
                    continue

    def _append_rate_limit_ts(self, ts: float) -> None:
        if self._rate_limit_path is None:
            return
        with self._rate_limit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": ts}) + "\n")

    @property
    def public_key_hex(self) -> str:
        return self._keypair.public_key_hex

    @property
    def signature_scheme(self) -> str:
        return self._keypair.scheme

    def _sign_decision(
        self,
        proposal_id: str,
        approved: bool,
        reason_code: str,
    ) -> SafetyDecision:
        evaluated_at = utc_now_iso()
        veto_hash: str | None = None
        if not approved:
            veto_hash = sha256_hex(
                canonical_json_bytes(
                    {
                        "proposal_id": proposal_id,
                        "reason_code": reason_code,
                        "policy_version": self.policy_version,
                        "evaluated_at": evaluated_at,
                    }
                )
            )
        payload = {
            "proposal_id": proposal_id,
            "approved": approved,
            "reason_code": reason_code,
            "veto_hash": veto_hash,
            "policy_version": self.policy_version,
            "evaluated_at": evaluated_at,
        }
        signature = sign_bytes(self._keypair, SAFETY_DOMAIN + canonical_json_bytes(payload))
        decision = SafetyDecision(
            proposal_id=proposal_id,
            approved=approved,
            reason_code=reason_code,
            veto_hash=veto_hash,
            signature=signature,
            signature_scheme=self._keypair.scheme,
            policy_version=self.policy_version,
            evaluated_at=evaluated_at,
        )
        self.audit_log.append(decision)
        return decision

    def _check_rate_limit(self, max_requests: int, window_seconds: int) -> bool:
        now = self._clock()
        cutoff = now - window_seconds
        while self._request_times and self._request_times[0] <= cutoff:
            self._request_times.popleft()
        if len(self._request_times) >= max_requests:
            return False
        self._request_times.append(now)
        self._append_rate_limit_ts(now)
        return True

    @staticmethod
    def _proposal_text_surface(proposal: Proposal) -> str:
        parts = [proposal.draft]
        if proposal.tool is not None:
            parts.append(json.dumps(proposal.tool.args, sort_keys=True, ensure_ascii=False))
        for step in proposal.plan:
            parts.append(step.description)
        return "\n".join(parts)

    def evaluate(
        self,
        proposal: Proposal,
        context: ContextState,
        policy: Policy | None,
    ) -> SafetyDecision:
        """Evaluate rate limit, write action scope, and PII consent guard.

        Decreto 13.135/2026 invariant: ESCALATE to a human agent is first-class
        and never blocked by rate-limit or write-scope denials (PII consent guard
        still applies so personal data is not leaked without consent).
        """
        if proposal.action_type != "ESCALATE":
            rate_max = policy.rate_limit_max if policy is not None else 60
            rate_window = policy.rate_limit_window_seconds if policy is not None else 60
            if not self._check_rate_limit(rate_max, rate_window):
                return self._sign_decision(proposal.proposal_id, False, "SAFETY_RATE_LIMIT_EXCEEDED")

            if proposal.action_type == "TOOL_CALL":
                if proposal.tool is None:
                    return self._sign_decision(proposal.proposal_id, False, "SAFETY_WRITE_SCOPE_VIOLATION")
                if proposal.tool.is_write:
                    if (
                        policy is None
                        or proposal.tool.name not in policy.write_allowlist
                        or proposal.risk_score >= policy.max_write_risk_score
                    ):
                        return self._sign_decision(
                            proposal.proposal_id,
                            False,
                            "SAFETY_WRITE_SCOPE_VIOLATION",
                        )

        if context.pii_fields:
            surface = self._proposal_text_surface(proposal)
            consented = set(context.consent_scope)
            for pii_key, pii_value in context.pii_fields.items():
                if pii_value and pii_value in surface and pii_key not in consented:
                    return self._sign_decision(
                        proposal.proposal_id,
                        False,
                        "SAFETY_PII_WITHOUT_CONSENT",
                    )

        return self._sign_decision(proposal.proposal_id, True, "SAFETY_OK")


class SafetyPlaneStub(SafetyPlane):
    """Deterministic SafetyPlane stub supporting forced signed vetoes for Stage 0 tests."""

    def __init__(
        self,
        keypair: KeyPair,
        *,
        force_veto: bool = False,
        veto_reason: str = "SAFETY_MANUAL_VETO",
        policy_version: str = "safety-stub-v1",
        clock: Callable[[], float] | None = None,
    ) -> None:
        super().__init__(keypair=keypair, policy_version=policy_version, clock=clock)
        self.force_veto = force_veto
        self.veto_reason = veto_reason

    def evaluate(
        self,
        proposal: Proposal,
        context: ContextState,
        policy: Policy | None,
    ) -> SafetyDecision:
        if self.force_veto:
            return self._sign_decision(proposal.proposal_id, False, self.veto_reason)
        return super().evaluate(proposal, context, policy)
