"""Stage 3: Loopback-only HTTP API and risk-calibrated N1 Operator Console."""

from __future__ import annotations

import ipaddress
import json
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .action_gate import ActionGate
from .copilot import CopilotModel, MockBackend
from .crypto import generate_keypair
from .model_registry import ModelRegistry
from .orchestrator import AdaptiveOrchestrator, RegulatoryClock
from .receipt_log import ReceiptLog
from .retriever import HybridSOPRetriever
from .safety_plane import SafetyPlane
from .schemas import ContextState, Policy, RiskSignal, ToolCall
from .wormgraph_memory import EpisodicWormGraph

_OPERATOR_HTML = """<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AGI-N1 — Console do Atendente (Verificado pelo ActionGate)</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f6f7f9;
      --card: #ffffff;
      --text: #111827;
      --muted: #4b5563;
      --border: #d1d5db;
      --ok: #047857;
      --warn: #b45309;
      --danger: #b91c1c;
      --accent: #0f172a;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    main { max-width: 960px; margin: 0 auto; display: grid; gap: 16px; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px;
    }
    h1, h2 { margin: 0 0 8px; }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: #e5e7eb;
    }
    .PASSIVE_SUGGESTION { border-left: 5px solid var(--ok); }
    .ACTIVE_PROPOSAL { border-left: 5px solid var(--warn); }
    .BLOCKED_ESCALATE, .GATE_REJECTED { border-left: 5px solid var(--danger); }
    label { display: block; font-size: 13px; font-weight: 600; margin-top: 10px; }
    input, select, textarea {
      width: 100%;
      padding: 8px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      font: inherit;
      margin-top: 4px;
    }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
    button {
      padding: 9px 14px;
      border-radius: 6px;
      border: 1px solid var(--accent);
      background: var(--accent);
      color: #fff;
      font-weight: 600;
      cursor: pointer;
    }
    button.secondary { background: #fff; color: var(--accent); }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    pre {
      background: #f3f4f6;
      padding: 10px;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 12px;
    }
  </style>
</head>
<body>
  <main>
    <section class="card">
      <h1>AGI-N1 — Copiloto Verificado por ActionGate</h1>
      <p id="hours-notice">Carregando status regulatorio (Decreto 13.135/2026)...</p>
      <div class="actions">
        <button type="button" class="secondary" id="btn-escalate-always">
          Escalar para atendente humano (sempre disponivel)
        </button>
      </div>
    </section>

    <section class="card">
      <h2>Nova triagem</h2>
      <label for="conv-id">Conversa</label>
      <input id="conv-id" value="conv-ui-1" />
      <label for="intent">Intencao</label>
      <select id="intent">
        <option value="DELIVERY_DELAY">DELIVERY_DELAY (Atraso)</option>
        <option value="REFUND_REQUEST">REFUND_REQUEST (Reembolso)</option>
        <option value="FRAUD_ALERT">FRAUD_ALERT (Fraude / Alto Risco)</option>
        <option value="GENERAL_INQUIRY">GENERAL_INQUIRY (Geral)</option>
      </select>
      <label for="msg">Mensagem do cliente</label>
      <textarea id="msg" rows="2">Meu pedido esta atrasado ha 4 dias.</textarea>
      <div class="actions">
        <button type="button" id="btn-triage">Propor via ActionGate</button>
      </div>
    </section>

    <section class="card" id="decision-card" hidden>
      <h2>Proposta selada (<span id="ui-mode"></span>)</h2>
      <p id="banner"></p>
      <p><strong>Status ActionGate:</strong> <span id="gate-status"></span> |
         <strong>Risco:</strong> <span id="risk-score"></span> |
         <strong>Evidencias aprovadas:</strong> <span id="evidence-refs"></span></p>
      <label for="draft-box">Rascunho calibrado</label>
      <textarea id="draft-box" rows="3"></textarea>
      <div class="actions">
        <button type="button" id="btn-approve">Aprovar / Enviar</button>
        <button type="button" class="secondary" id="btn-edit">Salvar edicao humana</button>
        <button type="button" class="secondary" id="btn-reject">Rejeitar proposta</button>
      </div>
      <pre id="receipt-preview"></pre>
    </section>
  </main>
  <script>
    let latestReceipt = null;
    async function loadHealth() {
      const res = await fetch('/api/health');
      const data = await res.json();
      document.getElementById('hours-notice').textContent = data.human_hours_notice;
    }
    async function triage(forceEscalate) {
      const body = {
        conversation_id: document.getElementById('conv-id').value,
        intent: document.getElementById('intent').value,
        customer_message: document.getElementById('msg').value,
        order_id: 'ORD-UI-1',
        force_human_escalation: !!forceEscalate
      };
      const res = await fetch('/api/triage', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(body)
      });
      const out = await res.json();
      latestReceipt = out.receipt;
      const card = document.getElementById('decision-card');
      card.hidden = false;
      card.className = 'card ' + out.ui_presentation.mode;
      document.getElementById('ui-mode').textContent = out.ui_presentation.mode;
      document.getElementById('banner').textContent = out.ui_presentation.banner_message;
      document.getElementById('gate-status').textContent = out.receipt.action_gate_decision.status;
      document.getElementById('risk-score').textContent = String(out.receipt.risk_score);
      document.getElementById('evidence-refs').textContent = (out.receipt.approved_evidence_refs || []).join(', ') || 'nenhuma';
      document.getElementById('draft-box').value = out.draft;
      document.getElementById('btn-approve').disabled = !out.ui_presentation.allow_direct_send && out.ui_presentation.mode !== 'ACTIVE_PROPOSAL';
      document.getElementById('receipt-preview').textContent = JSON.stringify({
        receipt_hash: out.receipt.receipt_hash,
        mode: out.mode,
        continuity_turns_count: out.continuity_turns_count
      }, null, 2);
    }
    async function recordHuman(decision) {
      if (!latestReceipt) return;
      await fetch('/api/human-decision', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          receipt_hash: latestReceipt.receipt_hash,
          decision,
          operator_id: 'console-agent-1',
          edited_draft: document.getElementById('draft-box').value,
          time_to_decide_ms: 850
        })
      });
    }
    document.getElementById('btn-triage').addEventListener('click', () => triage(false));
    document.getElementById('btn-escalate-always').addEventListener('click', () => triage(true));
    document.getElementById('btn-approve').addEventListener('click', () => recordHuman('APPROVED'));
    document.getElementById('btn-edit').addEventListener('click', () => recordHuman('EDITED'));
    document.getElementById('btn-reject').addEventListener('click', () => recordHuman('REJECTED'));
    loadHealth();
  </script>
</body>
</html>
"""


def parse_loopback_address(bind: str) -> tuple[str, int]:
    """Ensure server binds strictly to loopback hosts (localhost or loopback IP)."""
    if ":" not in bind:
        raise ValueError("bind must be <host>:<port>, e.g. 127.0.0.1:8792")
    host, port_str = bind.rsplit(":", 1)
    host = host.strip("[]")
    port = int(port_str)
    if host != "localhost":
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback:
            raise ValueError(f"AGI-N1 HTTP server binds to loopback only, got {bind!r}")
    if port < 0 or port > 65535:
        raise ValueError(f"Invalid TCP port: {port}")
    return host, port


class N1AppState:
    """In-process Stage 3 runtime container backing the HTTP console and API."""

    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.gate_kp = generate_keypair("ED25519")
        self.safety_kp = generate_keypair("ED25519")
        self.model_kp = generate_keypair("ED25519")
        self.auditor_kp = generate_keypair("ED25519")

        self.registry = ModelRegistry(admins={"alice", "bob"}, min_quorum=2)
        self.registry.register_model(
            name="n1-copilot",
            version="1.0.0",
            model_pubkey_hex=self.model_kp.public_key_hex,
            model_hash="sha256:n1-copilot-stage3",
            signature_scheme="ED25519",
            registered_by="alice",
        )
        self.registry.promote("n1-copilot", "1.0.0", alias="prod", approvers=["alice", "bob"])

        self.policy = Policy(
            policy_id="n1-stage3",
            policy_version="2026.12",
            max_risk_score=0.7,
            max_write_risk_score=0.3,
            write_allowlist=["create_refund_ticket"],
            min_evidence_refs=1,
            min_evidence_coverage=0.5,
            approved_sources={
                "sop-atendimento-atraso": ["2026.1"],
                "sop-reembolso-aprovado": ["2026.1"],
                "sop-fraude-escalonamento": ["2026.1"],
                "sop-geral-n1": ["2026.1"],
            },
            rate_limit_max=120,
            rate_limit_window_seconds=60,
        )
        self.receipt_log = ReceiptLog(self.state_dir / "receipts.jsonl")
        self.memory = EpisodicWormGraph(
            self.state_dir / "wormgraph.jsonl",
            sqlite_path=self.state_dir / "wormgraph.db",
        )
        self.safety_plane = SafetyPlane(
            self.safety_kp,
            policy_version="safety-stage3-v1",
            rate_limit_path=self.state_dir / "rate_limit.jsonl",
        )
        self.gate = ActionGate(
            gate_keypair=self.gate_kp,
            model_registry=self.registry,
            safety_plane=self.safety_plane,
            policies={(self.policy.policy_id, self.policy.policy_version): self.policy},
            receipt_log=self.receipt_log,
            auditor_keypair=self.auditor_kp,
        )
        self.copilot = CopilotModel("n1-copilot", "1.0.0", self.model_kp)
        self.retriever = HybridSOPRetriever()
        self.backend = MockBackend()
        self.orchestrator = AdaptiveOrchestrator(
            copilot=self.copilot,
            gate=self.gate,
            retriever=self.retriever,
            policy_id=self.policy.policy_id,
            policy_version=self.policy.policy_version,
            memory=self.memory,
            backend=self.backend,
        )
        self._receipts_by_hash: dict[str, Any] = {}

    @property
    def pubkeys(self) -> dict[str, str]:
        return {
            "gate": self.gate.public_key_hex,
            "gate_scheme": self.gate.signature_scheme,
            "safety_plane": self.safety_plane.public_key_hex,
            "safety_scheme": self.safety_plane.signature_scheme,
            "auditor": self.auditor_kp.public_key_hex,
            "auditor_scheme": self.auditor_kp.scheme,
        }

    def handle_triage(self, payload: dict[str, Any]) -> dict[str, Any]:
        conversation_id = str(payload.get("conversation_id") or "conv-default")
        intent = str(payload.get("intent") or "GENERAL_INQUIRY")
        message = str(payload.get("customer_message") or "")
        order_id = payload.get("order_id")
        force_escalate = bool(payload.get("force_human_escalation", False))

        signals: list[RiskSignal] = []
        for raw_sig in payload.get("risk_signals", []):
            signals.append(
                RiskSignal(
                    type=str(raw_sig["type"]),
                    severity=str(raw_sig["severity"]),
                    evidence=str(raw_sig.get("evidence", "client")),
                )
            )
        if not signals and intent in ("FRAUD_ALERT", "KYC_REVIEW", "ACCOUNT_TAKEOVER"):
            signals.append(RiskSignal(type="FRAUD", severity="HIGH", evidence="intent_risk"))
        elif not signals and intent in ("REFUND_REQUEST", "BILLING_DISPUTE"):
            signals.append(RiskSignal(type="DISPUTE", severity="MEDIUM", evidence="refund_intent"))

        tool: ToolCall | None = None
        if isinstance(payload.get("tool"), dict):
            t = payload["tool"]
            tool = ToolCall(
                name=str(t["name"]),
                args=dict(t.get("args", {})),
                is_write=bool(t.get("is_write", False)),
            )

        ctx = ContextState(
            intent=intent,
            risk_signals=signals,
            channel=str(payload.get("channel") or "web"),
            customer_tier=str(payload.get("customer_tier") or "standard"),
            language=str(payload.get("language") or "pt-BR"),
            consent_scope=list(payload.get("consent_scope", [])),
        )
        outcome = self.orchestrator.handle_turn(
            conversation_id=conversation_id,
            customer_message=message,
            context=ctx,
            order_id=str(order_id) if order_id else None,
            requested_tool=tool,
            force_human_escalation=force_escalate,
        )
        self._receipts_by_hash[outcome.receipt.receipt_hash] = outcome.receipt
        return {
            "conversation_id": outcome.conversation_id,
            "mode": outcome.mode.value,
            "proposal_action_type": outcome.proposal_action_type,
            "draft": outcome.draft,
            "reason": outcome.reason,
            "human_hours_active": outcome.human_hours_active,
            "human_hours_notice": outcome.human_hours_notice,
            "continuity_turns_count": outcome.continuity_turns_count,
            "ui_presentation": {
                "mode": outcome.ui_presentation.mode,
                "allow_direct_send": outcome.ui_presentation.allow_direct_send,
                "requires_explicit_approval": outcome.ui_presentation.requires_explicit_approval,
                "show_evidence": outcome.ui_presentation.show_evidence,
                "recommend_escalation": outcome.ui_presentation.recommend_escalation,
                "banner_message": outcome.ui_presentation.banner_message,
            },
            "receipt": outcome.receipt.to_dict(),
        }

    def handle_human_decision(self, payload: dict[str, Any]) -> dict[str, Any]:
        receipt_hash = str(payload.get("receipt_hash", ""))
        receipt = self._receipts_by_hash.get(receipt_hash)
        if receipt is None:
            raise KeyError(f"Unknown receipt_hash: {receipt_hash}")
        hd = self.gate.record_human_decision(
            receipt,
            decision=str(payload["decision"]),
            operator_id=str(payload["operator_id"]),
            edited_draft=payload.get("edited_draft"),
            time_to_decide_ms=int(payload.get("time_to_decide_ms", 0)),
        )
        return hd.to_dict()

    def handle_verify(self, payload: dict[str, Any]) -> dict[str, Any]:
        repo_root = str(Path(__file__).resolve().parent.parent)
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from verify_proposal_receipt import verify_proposal_receipt  # noqa: PLC0415

        receipt_data = payload["receipt"]
        human_data = payload.get("human_decision")
        res = verify_proposal_receipt(
            receipt_data,
            self.pubkeys,
            self.registry.export_snapshot(),
            human_decision=human_data,
        )
        return res.to_dict()


def make_handler(app_state: N1AppState) -> type[BaseHTTPRequestHandler]:
    class N1RequestHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str) -> None:
            raw = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 64 * 1024:
                raise ValueError("Invalid request body length")
            data = self.rfile.read(length)
            parsed = json.loads(data.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_html(_OPERATOR_HTML)
                return
            if path == "/api/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "stage": "stage-3",
                        "human_hours_active": RegulatoryClock.is_human_hours(),
                        "human_hours_notice": RegulatoryClock.availability_notice(),
                        "wormgraph_chain_valid": app_state.memory.verify_chain(),
                        "turns_logged": len(app_state.memory.turns),
                        "pubkeys": app_state.pubkeys,
                    },
                )
                return
            if path == "/api/receipts":
                self._send_json(
                    200,
                    {
                        "count": len(app_state._receipts_by_hash),
                        "receipts": [r.to_dict() for r in app_state._receipts_by_hash.values()],
                        "log_chain_valid": ReceiptLog.verify_chain(app_state.receipt_log.path)
                        if app_state.receipt_log.path.exists()
                        else True,
                    },
                )
                return
            if path.startswith("/api/history/"):
                conv_id = path.removeprefix("/api/history/")
                turns = app_state.memory.get_conversation_history(conv_id)
                self._send_json(
                    200,
                    {
                        "conversation_id": conv_id,
                        "turns": [t.to_dict() for t in turns],
                    },
                )
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json()
                if path == "/api/triage":
                    self._send_json(200, app_state.handle_triage(body))
                    return
                if path == "/api/human-decision":
                    self._send_json(200, app_state.handle_human_decision(body))
                    return
                if path == "/api/verify":
                    self._send_json(200, app_state.handle_verify(body))
                    return
                self._send_json(404, {"error": "not found"})
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

    return N1RequestHandler


def create_http_server(bind: str = "127.0.0.1:0", state_dir: str | Path = ".agi_n1_state") -> tuple[ThreadingHTTPServer, N1AppState]:
    """Create a loopback-bound ThreadingHTTPServer ready for serving or testing."""
    host, port = parse_loopback_address(bind)
    state = N1AppState(state_dir)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    return server, state
