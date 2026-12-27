"""Failure-oriented delivery/reconciliation tests, using an in-memory REST double."""

import ast
import io
import runpy
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import deliver_write
import promote
import sandbox_tools
import validation_report
from deliver_write import deliver
from sandbox_tools import Sandbox

SCRIPTS_DIR = Path(__file__).resolve().parent


class Org:
    def __init__(self):
        self.approvals = []
        self.lead = {
            "Id": "00Q000000000001AAA",
            "SystemModstamp": "2026-10-25T12:00:00.123Z",
            "LeadSource": None,
        }
        self.posts = self.patches = 0
        self.reject = False
        self.lose_post = self.lose_patch = False

    def query(self, query):
        return deepcopy(self.approvals if "FROM Arkhe_Write_Approval__c" in query else [self.lead])

    def request(self, method, resource, payload):
        if method == "POST":
            self.posts += 1
            self.approvals = [dict(payload, Id="a00000000000001AAA", Consumed_At__c=None)]
            if self.lose_post:
                self.lose_post = False
                raise TimeoutError("response lost after insert")
            return 201, {"id": "a00000000000001AAA"}
        self.patches += 1
        if self.reject:
            return 400, [{"errorCode": "FIELD_CUSTOM_VALIDATION_EXCEPTION"}]
        self.lead.update(payload)
        self.approvals[0]["Consumed_At__c"] = "2026-10-25T12:01:00.000Z"
        if self.lose_patch:
            self.lose_patch = False
            raise TimeoutError("response lost after commit")
        return 204, None


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.org = Org()
        self.payload = {
            "Event_Id__c": "evt-1",
            "Org_Id__c": "00D000000000001AAA",
            "Target_Lead__c": self.org.lead["Id"],
            "Field_API_Name__c": "LeadSource",
            "New_Value__c": "Web",
            "Is_Null__c": False,
            "Expected_Version__c": self.org.lead["SystemModstamp"],
            "Expires_At__c": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
            "Checkpoint_Hash__c": "a" * 64,
            "Request_Hash__c": "b" * 64,
            "Producer_Id__c": "producer",
        }

    def test_commit_then_retry_never_writes_again(self):
        self.assertEqual(deliver(self.org, self.payload), "consumed_value_observed")
        self.assertEqual(deliver(self.org, self.payload), "consumed_value_observed")
        self.assertEqual((self.org.posts, self.org.patches), (1, 1))

    def test_lost_issuance_response_recovers_without_duplicate(self):
        self.org.lose_post = True
        with self.assertRaises(TimeoutError):
            deliver(self.org, self.payload)
        self.assertEqual(deliver(self.org, self.payload), "consumed_value_observed")
        self.assertEqual(self.org.posts, 1)

    def test_lost_commit_response_reconciles_without_second_patch(self):
        self.org.lose_patch = True
        with self.assertRaises(TimeoutError):
            deliver(self.org, self.payload)
        self.assertEqual(deliver(self.org, self.payload), "consumed_value_observed")
        self.assertEqual(self.org.patches, 1)

    def test_consumed_then_changed_value_is_never_reapplied(self):
        deliver(self.org, self.payload)
        self.org.lead["LeadSource"] = "Other"
        self.assertEqual(deliver(self.org, self.payload), "consumed_value_changed")
        self.assertEqual(self.org.patches, 1)

    def test_event_conflict_fails_without_writing(self):
        self.org.approvals = [
            dict(self.payload, Id="fixture", Consumed_At__c=None, Producer_Id__c="other")
        ]
        with self.assertRaises(RuntimeError):
            deliver(self.org, self.payload)
        self.assertEqual((self.org.posts, self.org.patches), (0, 0))

    def test_stale_version_is_not_rebound(self):
        self.org.lead["SystemModstamp"] = "2026-10-25T12:00:01.123Z"
        self.assertEqual(deliver(self.org, self.payload), "stale_requires_new_signed_intent")
        self.assertEqual(self.org.posts, 0)

    def test_expired_does_not_issue(self):
        self.payload["Expires_At__c"] = "2000-01-01T00:00:00.000Z"
        self.assertEqual(deliver(self.org, self.payload), "expired_requires_new_signed_intent")
        self.assertEqual(self.org.posts, 0)

    def test_noop_does_not_claim_consumption(self):
        self.org.lead["LeadSource"] = "Web"
        self.assertEqual(deliver(self.org, self.payload), "noop_unconsumed")
        self.assertEqual(self.org.posts, 0)

    def test_rejected_write_keeps_approval_for_reconciliation(self):
        self.org.reject = True
        self.assertEqual(deliver(self.org, self.payload), "write_rejected_pending_approval")
        self.assertIsNone(self.org.approvals[0]["Consumed_At__c"])

    def test_reconciliation_is_read_only(self):
        self.assertEqual(deliver(self.org, self.payload, True), "not_issued")
        self.assertEqual((self.org.posts, self.org.patches), (0, 0))

    def test_salesforce_scripts_enforce_f01_strict_json(self):
        test_salesforce_scripts_enforce_f01_strict_json()

    def test_sandbox_and_rust_enforce_10s_sla_timeout(self):
        """Garante SLA canônico de 10s (timeout_ms=10000) em Sandbox e deliver_write.rust."""
        blueprint_path = (
            SCRIPTS_DIR.parents[3] / "docs" / "architecture" / "connectors-blueprints.json"
        )
        blueprint = sandbox_tools.strict_json_loads(blueprint_path.read_text(encoding="utf-8"))
        sla_timeout_s = blueprint["connectors"]["salesforce-crm-bridge"]["sla"]["timeout_ms"] / 1000
        self.assertEqual(sandbox_tools.DEFAULT_CONNECTOR_TIMEOUT_S, sla_timeout_s)
        self.assertEqual(sandbox_tools.DEFAULT_CONNECTOR_TIMEOUT_S, 10.0)

        # 1. Rejeição fail-closed de timeouts inválidos ou acima do SLA de 10s.
        invalid_timeouts = (0, -1.0, 10.1, 45.0, float("nan"), float("inf"), True)
        sandbox = Sandbox.__new__(Sandbox)
        sandbox.url = "https://fixture.invalid"
        sandbox.token = "private-token"

        for bad_timeout in invalid_timeouts:
            with self.assertRaises(
                ValueError, msg=f"Sandbox.__init__ deve rejeitar {bad_timeout!r}"
            ):
                Sandbox("qa-sandbox", timeout_seconds=bad_timeout)
            with (
                patch.object(sandbox_tools.urllib.request, "urlopen") as mock_urlopen,
                self.assertRaises(ValueError, msg=f"Sandbox.request deve rejeitar {bad_timeout!r}"),
            ):
                sandbox.request("GET", "query?q=SELECT+Id+FROM+Lead", timeout_seconds=bad_timeout)
            mock_urlopen.assert_not_called()
            with (
                patch.object(deliver_write.subprocess, "run") as mock_run,
                self.assertRaises(ValueError, msg=f"rust() deve rejeitar {bad_timeout!r}"),
            ):
                deliver_write.rust(
                    Path("/bin/true"),
                    Path("intent.json"),
                    Path("policy.json"),
                    "00D000000000001AAA",
                    timeout_seconds=bad_timeout,
                )
            mock_run.assert_not_called()

        # 2. Sandbox.__init__ propaga timeout <= 10.0 ao subprocess.run do CLI `sf`.
        ok_display = SimpleNamespace(
            returncode=0,
            stdout='{"result": {"instanceUrl": "https://fixture.invalid", "accessToken": "tok"}}',
        )
        with (
            patch.object(sandbox_tools.shutil, "which", return_value="/usr/bin/sf"),
            patch.object(sandbox_tools.subprocess, "run", return_value=ok_display) as mock_sf_run,
            patch.object(
                Sandbox,
                "query",
                return_value=[{"Id": "00D000000000001AAA", "IsSandbox": True}],
            ),
        ):
            initialized = Sandbox("qa-sandbox", timeout_seconds=7.5)
        self.assertEqual(initialized.timeout_seconds, 7.5)
        self.assertEqual(mock_sf_run.call_args.kwargs.get("timeout"), 7.5)

        # 3. Sandbox.request propaga timeout <= 10.0 ao urllib.request.urlopen (nunca 45s).
        with patch.object(
            sandbox_tools.urllib.request,
            "urlopen",
            return_value=_FakeResponse(b'{"done": true, "records": []}'),
        ) as mock_urlopen:
            initialized.request("GET", "query?q=SELECT+Id+FROM+Lead")
            self.assertEqual(mock_urlopen.call_args.kwargs.get("timeout"), 7.5)

            sandbox.request("GET", "query?q=SELECT+Id+FROM+Lead")
            self.assertEqual(mock_urlopen.call_args.kwargs.get("timeout"), 10.0)

            sandbox.request("GET", "query?q=SELECT+Id+FROM+Lead", timeout_seconds=3.25)
            self.assertEqual(mock_urlopen.call_args.kwargs.get("timeout"), 3.25)

        # 4. deliver_write.rust propaga timeout <= 10.0 ao subprocess.run.
        ok_rust = subprocess.CompletedProcess(
            args=["bridge-bin"], returncode=0, stdout='{"Event_Id__c": "evt-1"}', stderr=""
        )
        with patch.object(deliver_write.subprocess, "run", return_value=ok_rust) as mock_rust_run:
            deliver_write.rust(
                Path("/bin/true"),
                Path("intent.json"),
                Path("policy.json"),
                "00D000000000001AAA",
            )
            self.assertEqual(mock_rust_run.call_args.kwargs.get("timeout"), 10.0)

            deliver_write.rust(
                Path("/bin/true"),
                Path("intent.json"),
                Path("policy.json"),
                "00D000000000001AAA",
                timeout_seconds=4.5,
            )
            self.assertEqual(mock_rust_run.call_args.kwargs.get("timeout"), 4.5)


def _find_permissive_json_calls(script_path: Path, allowed_functions: set[str]) -> list[str]:
    """Retorna chamadas `json.loads`/`json.dumps`/`json.load`/`json.dump` fora das funções permitidas."""
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    violations: list[str] = []

    def _visit(node: ast.AST, current_fn: str | None) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                _visit(child, node.name)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
                and node.func.attr in {"loads", "dumps", "load", "dump"}
                and current_fn not in allowed_functions
            ):
                violations.append(
                    f"{script_path.name}:{node.lineno} json.{node.func.attr} in {current_fn or '<module>'}"
                )
        for child in ast.iter_child_nodes(node):
            _visit(child, current_fn)

    _visit(tree, None)
    return violations


def test_salesforce_scripts_enforce_f01_strict_json():
    """Garante que os 4 scripts Salesforce aplicam JSON estrito F0.1 em entrega, transporte e evidência."""
    tc = unittest.TestCase()

    # 1. Contrato direto de strict_json_loads / strict_json_dumps
    for bad_raw in (
        '{"a": 1, "a": 2}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"v": NaN}',
        '{"v": Infinity}',
        '{"v": -Infinity}',
        b"\xff",
    ):
        with tc.assertRaises(ValueError):
            sandbox_tools.strict_json_loads(bad_raw)

    for bad_obj in (
        {"v": float("nan")},
        {"v": float("inf")},
        {"v": float("-inf")},
        {"caf\u00e9": 1, "cafe\u0301": 2},
    ):
        with tc.assertRaises(ValueError):
            sandbox_tools.strict_json_dumps(bad_obj)

    tc.assertEqual(sandbox_tools.strict_json_loads(b'{"ok": true}'), {"ok": True})
    tc.assertEqual(sandbox_tools.strict_json_dumps({"ok": True}), '{"ok": true}')

    # 2. Transporte (sandbox_tools.Sandbox)
    bad_display = SimpleNamespace(
        returncode=0,
        stdout='{"result": {"instanceUrl": "https://fixture.invalid", "accessToken": "tok", "accessToken": "tok2"}}',
    )
    with (
        patch.object(sandbox_tools.shutil, "which", return_value="/usr/bin/sf"),
        patch.object(sandbox_tools.subprocess, "run", return_value=bad_display),
        patch.object(
            sandbox_tools.Sandbox,
            "query",
            return_value=[{"Id": "00D000000000001AAA", "IsSandbox": True}],
        ),
    ):
        with tc.assertRaises(ValueError):
            sandbox_tools.Sandbox("qa-sandbox")

    sandbox = sandbox_tools.Sandbox.__new__(sandbox_tools.Sandbox)
    sandbox.url = "https://fixture.invalid"
    sandbox.token = "private-token"

    with patch.object(sandbox_tools.urllib.request, "urlopen") as mock_urlopen:
        with tc.assertRaises(ValueError):
            sandbox.request("POST", "sobjects/Lead", {"score": float("nan")})
        mock_urlopen.assert_not_called()

    class _BadJsonResponse:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self):
            return b'{"done": true, "done": false}'

    with patch.object(sandbox_tools.urllib.request, "urlopen", return_value=_BadJsonResponse()):
        with tc.assertRaises(ValueError):
            sandbox.request("GET", "query?q=SELECT+Id+FROM+Lead")

    err_headers = Message()
    bad_http_error = urllib.error.HTTPError(
        "https://fixture.invalid",
        400,
        "denied",
        err_headers,
        io.BytesIO(b'{"error": NaN}'),
    )
    with patch.object(sandbox_tools.urllib.request, "urlopen", side_effect=bad_http_error):
        with tc.assertRaises(ValueError):
            sandbox.request("PATCH", "sobjects/Lead/fixture", {"LeadSource": "Web"})

    # 3. Entrega (deliver_write.py)
    bad_rust_proc = SimpleNamespace(
        returncode=0,
        stdout='{"Event_Id__c": "evt-1", "Event_Id__c": "evt-2"}',
    )
    with patch.object(deliver_write.subprocess, "run", return_value=bad_rust_proc):
        with tc.assertRaises(ValueError):
            deliver_write.rust(
                Path("/bin/true"),
                Path("intent.json"),
                Path("policy.json"),
                "00D000000000001AAA",
            )

    with tempfile.TemporaryDirectory(prefix="arkhe-sf-strict-") as tmp:
        tmp_path = Path(tmp)
        fake_bin = tmp_path / "bridge"
        fake_bin.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text('{"ok": true}', encoding="utf-8")
        bad_intent = tmp_path / "intent.json"
        bad_intent.write_text('{"event": "a", "event": "b"}', encoding="utf-8")
        journal_file = tmp_path / "journal.sqlite"

        fake_sandbox = SimpleNamespace(org_id="00D000000000001AAA")
        with (
            patch.object(
                sys,
                "argv",
                [
                    "deliver_write.py",
                    "--org",
                    "qa-sandbox",
                    "--intent",
                    str(bad_intent),
                    "--policy",
                    str(policy_file),
                    "--bridge-bin",
                    str(fake_bin),
                    "--journal",
                    str(journal_file),
                ],
            ),
            patch.object(deliver_write, "Sandbox", return_value=fake_sandbox),
            patch.object(deliver_write, "rust", return_value=None),
        ):
            with tc.assertRaises(ValueError):
                deliver_write.main()
        tc.assertFalse(journal_file.exists())

    # 4. Promoção e emissão de evidência (promote.py)
    with tempfile.TemporaryDirectory(prefix="arkhe-sf-promote-") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "force-app").mkdir()
        (tmp_path / "scripts").mkdir()
        fake_promote_file = tmp_path / "scripts" / "promote.py"
        fake_target = SimpleNamespace(sf="/usr/bin/sf", org_id="00D000000000001AAA")

        bad_sf_out = SimpleNamespace(returncode=0, stdout='{"result": {"id": "1", "id": "2"}}')
        with (
            patch.object(promote, "__file__", str(fake_promote_file)),
            patch.object(
                sys,
                "argv",
                ["promote.py", "--org", "qa-sandbox", "--environment", "integration-qa"],
            ),
            patch.object(promote, "Sandbox", return_value=fake_target),
            patch.object(promote.subprocess, "run", return_value=bad_sf_out),
        ):
            with tc.assertRaises(SystemExit) as ctx:
                promote.main()
            tc.assertIn("No JSON for backup", str(ctx.exception))
        tc.assertFalse((tmp_path / "evidence" / "backup.json").exists())

        ok_sf_out = SimpleNamespace(returncode=0, stdout='{"result": {"id": "0Af000000000001"}}')
        with (
            patch.object(promote, "__file__", str(fake_promote_file)),
            patch.object(
                sys,
                "argv",
                ["promote.py", "--org", "qa-sandbox", "--environment", "integration-qa"],
            ),
            patch.object(promote, "Sandbox", return_value=fake_target),
            patch.object(promote.subprocess, "run", return_value=ok_sf_out),
            patch.object(promote, "assess", return_value={"passed": True, "score": float("nan")}),
        ):
            with tc.assertRaises(ValueError):
                promote.main()
        tc.assertFalse((tmp_path / "evidence" / "coverage-assessment.json").exists())

    # 5. Validação de sandbox e emissão de evidência (validate-sandbox.py)
    validate_script = SCRIPTS_DIR / "validate-sandbox.py"
    with tempfile.TemporaryDirectory(prefix="arkhe-sf-validate-") as tmp:
        tmp_path = Path(tmp)
        evidence_path = tmp_path / "evidence" / "validation.json"
        fake_sandbox = SimpleNamespace(sf="/usr/bin/sf", org_id="00D000000000001AAA")

        bad_deploy_out = SimpleNamespace(
            returncode=0, stdout='{"result": {"done": true, "score": NaN}}'
        )
        with (
            patch.object(
                sys,
                "argv",
                [
                    str(validate_script),
                    "--org",
                    "qa-sandbox",
                    "--evidence",
                    str(evidence_path),
                ],
            ),
            patch.object(sandbox_tools, "Sandbox", return_value=fake_sandbox),
            patch("subprocess.run", return_value=bad_deploy_out),
        ):
            with tc.assertRaises(SystemExit) as ctx:
                runpy.run_path(str(validate_script), run_name="__main__")
            tc.assertIn("CLI did not return deployment JSON", str(ctx.exception))
        tc.assertFalse(evidence_path.exists())

        ok_deploy_out = SimpleNamespace(returncode=0, stdout='{"result": {"done": true}}')
        with (
            patch.object(
                sys,
                "argv",
                [
                    str(validate_script),
                    "--org",
                    "qa-sandbox",
                    "--evidence",
                    str(evidence_path),
                ],
            ),
            patch.object(sandbox_tools, "Sandbox", return_value=fake_sandbox),
            patch("subprocess.run", return_value=ok_deploy_out),
            patch.object(
                validation_report,
                "assess",
                return_value={"passed": True, "coverage": float("nan")},
            ),
        ):
            with tc.assertRaises(ValueError):
                runpy.run_path(str(validate_script), run_name="__main__")
        tc.assertFalse(evidence_path.exists())

    # 6. Guarda estrutural AST: zero json.loads/json.dumps permissivos nos 4 scripts
    violations: list[str] = []
    violations.extend(
        _find_permissive_json_calls(
            SCRIPTS_DIR / "sandbox_tools.py", {"strict_json_loads", "strict_json_dumps"}
        )
    )
    for script_name in ("deliver_write.py", "promote.py", "validate-sandbox.py"):
        violations.extend(_find_permissive_json_calls(SCRIPTS_DIR / script_name, set()))
    tc.assertEqual(violations, [], f"Permissive json calls found: {violations}")


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200):
        self.status = status
        self.headers = {}
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def read(self):
        return self._body


def test_deliver_write_and_sandbox_reject_duplicate_nfc_keys_and_nan():
    """Teste consumidor negativo: deliver_write, rust() e Sandbox.request rejeitam chaves duplicadas, colisões NFC e NaN."""
    assertions = unittest.TestCase()

    # (a) deliver_write.main() com intent contendo chave duplicada (Event_Id__c), colisão NFC e NaN.
    bad_intents = [
        '{"Event_Id__c": "evt-1", "Event_Id__c": "evt-2"}',
        '{"caf\\u00e9": "a", "cafe\\u0301": "b"}',
        '{"Event_Id__c": "evt-1", "score": NaN}',
    ]
    with tempfile.TemporaryDirectory(prefix="arkhe-delivery-strict-json-") as tmpdir:
        tmp = Path(tmpdir)
        bridge_bin = tmp / "bridge-bin"
        policy_path = tmp / "policy.json"
        intent_path = tmp / "intent.json"
        journal_path = tmp / "journal.sqlite"
        bridge_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        policy_path.write_text("{}", encoding="utf-8")

        fake_sandbox = Sandbox.__new__(Sandbox)
        fake_sandbox.org_id = "00D000000000001AAA"

        argv = [
            "deliver_write.py",
            "--org",
            "sandbox",
            "--intent",
            str(intent_path),
            "--policy",
            str(policy_path),
            "--bridge-bin",
            str(bridge_bin),
            "--journal",
            str(journal_path),
        ]
        for raw_intent in bad_intents:
            intent_path.write_text(raw_intent, encoding="utf-8")
            with (
                patch.object(sys, "argv", argv),
                patch.object(deliver_write, "Sandbox", return_value=fake_sandbox),
                patch.object(deliver_write, "rust", return_value=None),
                assertions.assertRaises(ValueError),
            ):
                deliver_write.main()

    # (b) deliver_write.rust() com stdout contendo chave duplicada, colisão NFC e NaN.
    bad_rust_outputs = [
        '{"Event_Id__c": "evt-1", "Event_Id__c": "evt-2"}',
        '{"Event_Id__c": "evt-1", "score": NaN}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
    ]
    for stdout in bad_rust_outputs:
        completed = subprocess.CompletedProcess(
            args=["bridge-bin"], returncode=0, stdout=stdout, stderr=""
        )
        with (
            patch.object(deliver_write.subprocess, "run", return_value=completed),
            assertions.assertRaises(ValueError),
        ):
            deliver_write.rust("bridge-bin", "intent.json", "policy.json", "00D000000000001AAA")

    # (c) Sandbox.request rejeitando NaN na serialização e chave duplicada / NFC / NaN na resposta HTTP.
    sandbox = Sandbox.__new__(Sandbox)
    sandbox.url = "https://fixture.invalid"
    sandbox.token = "private-token"

    with (
        patch("urllib.request.urlopen") as mock_urlopen,
        assertions.assertRaises(ValueError),
    ):
        sandbox.request("POST", "sobjects/Lead", {"score": float("nan")})
    mock_urlopen.assert_not_called()

    for bad_body in (
        b'{"id": "1", "id": "2"}',
        b'{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        b'{"score": NaN}',
    ):
        with (
            patch("urllib.request.urlopen", return_value=_FakeResponse(bad_body)),
            assertions.assertRaises(ValueError),
        ):
            sandbox.request("GET", "query?q=SELECT+Id+FROM+Lead")

    headers = Message()
    http_error = urllib.error.HTTPError(
        "https://fixture.invalid",
        400,
        "bad request",
        headers,
        io.BytesIO(b'{"errorCode": "A", "errorCode": "B"}'),
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_error),
        assertions.assertRaises(ValueError),
    ):
        sandbox.request("PATCH", "sobjects/Lead/fixture", {"LeadSource": "Web"})


if __name__ == "__main__":
    unittest.main()
