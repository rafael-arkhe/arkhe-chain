"""Suíte automatizada de simulação Tabletop / Chaos para Resposta a Incidentes (IR).

Cobre alertas reais definidos em ``ops/prometheus/soc-security-rules.yml``:
1. Cenário 1 (``ArkheSocFalcoShellInContainer`` — SEV-1): disparo -> geração de
   ``NetworkPolicy`` de quarentena (``ingress: []``, ``egress: []``) -> coleta forense
   -> verificação SHA-256 -> validação determinística de MTTD/MTTR.
2. Cenário 2 (``ArkheSocFalcoSensitiveSecretRead`` — SEV-1): disparo -> quarentena
   + acionamento de rotação sintética reutilizando ``scripts/security_recovery_drill.py``
   em diretório isolado -> verificação de integridade SHA-256.
3. Cenário 3 (Teste negativo / adulteração): modificar 1 byte em qualquer artefato do
   bundle forense (ou omitir/injetar arquivo) faz ``--verify-bundle`` falhar com código != 0.
4. Sanitização de segredos: garante que nenhum segredo literal persiste no bundle forense.
5. Modo ``runtime`` (``emergency.halt=true`` + revogação de sessão) e estouro de SLA MTTR.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ir_quarantine_forensics as ir  # noqa: E402

SOC_RULES_PATH = ROOT / "ops/prometheus/soc-security-rules.yml"
IR_CLI_PATH = ROOT / "ops/multicloud/scripts/ir_quarantine_forensics.py"


def _load_soc_alert_rules(path: Path) -> dict[str, dict[str, str]]:
    """Extrai regras de alerta de ``soc-security-rules.yml`` usando apenas stdlib."""
    text = path.read_text(encoding="utf-8")
    rules: dict[str, dict[str, str]] = {}
    current_name: str | None = None
    for raw_line in text.splitlines():
        alert_match = re.match(r"^\s*-\s+alert:\s+(\S+)\s*$", raw_line)
        if alert_match:
            current_name = alert_match.group(1).strip()
            rules[current_name] = {"alertname": current_name}
            continue
        if current_name is None:
            continue
        for key in ("severity", "category", "summary", "description"):
            kv_match = re.match(rf"^\s*{key}:\s+(.+?)\s*$", raw_line)
            if kv_match:
                val = kv_match.group(1).strip().strip('"').strip("'")
                rules[current_name][key] = val
    return rules


def _build_alertmanager_webhook(
    rule: dict[str, str],
    *,
    namespace: str,
    pod: str,
    starts_at: str,
    extra_description: str = "",
) -> dict[str, object]:
    description = rule.get("description", "")
    if extra_description:
        description = f"{description} {extra_description}".strip()
    return {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": rule["alertname"],
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "k8s_ns_name": namespace,
                    "k8s_pod_name": pod,
                    "soc": "true",
                    "siem": "falco",
                },
                "annotations": {
                    "summary": rule.get("summary", ""),
                    "description": description,
                },
                "startsAt": starts_at,
            }
        ],
    }


def _run_ir_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(IR_CLI_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class IncidentResponseTabletopChaosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)

    def test_sev1_shell_in_container_tabletop_quarantine_and_mttr(self) -> None:
        """Cenário 1: ArkheSocFalcoShellInContainer (SEV-1) -> quarentena + SHA-256 + MTTD/MTTR."""
        self.assertIn("ArkheSocFalcoShellInContainer", self.soc_rules)
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        self.assertEqual(rule["severity"], "critical")
        self.assertEqual(rule["category"], "runtime-execution")

        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-runtime-7d9f8c6b4-x9k2p",
            starts_at="2026-12-20T18:00:15Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-scen1-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-shell.json"
            bundle_dir = tmp_path / "bundle-scen1"
            alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:00:00Z",
                "--contained-at",
                "2026-12-20T18:00:45Z",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, f"CLI falhou: {proc.stderr}\n{proc.stdout}")

            # Verifica todos os artefatos obrigatórios do bundle
            for filename in (*ir.REQUIRED_BUNDLE_FILES, ir.SHA256SUMS_FILENAME):
                self.assertTrue((bundle_dir / filename).is_file(), f"Arquivo ausente: {filename}")

            # Valida quarentena fail-closed sem destruição de evidência
            plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(plan["mode"], "dry-run")
            self.assertEqual(
                plan["label_patch"]["metadata"]["labels"][ir.QUARANTINE_LABEL_KEY],
                "true",
            )
            netpol = plan["network_policy"]
            self.assertEqual(netpol["kind"], "NetworkPolicy")
            self.assertEqual(netpol["metadata"]["namespace"], "arkhe-prod")
            self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])
            self.assertEqual(netpol["spec"]["ingress"], [])
            self.assertEqual(netpol["spec"]["egress"], [])
            for cmd in plan["commands"]:
                joined = " ".join(cmd).lower()
                self.assertNotIn("kubectl delete pod", joined)

            # Valida MTTD e MTTR determinísticos dentro do teto SEV-1 (300s)
            timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
            self.assertEqual(timeline["detected_at"], "2026-12-20T18:00:00Z")
            self.assertEqual(timeline["alerted_at"], "2026-12-20T18:00:15Z")
            self.assertEqual(timeline["contained_at"], "2026-12-20T18:00:45Z")
            self.assertEqual(timeline["mttd_seconds"], 15.0)
            self.assertEqual(timeline["mttr_containment_seconds"], 30.0)
            self.assertEqual(timeline["playbook_mttr_ceiling_seconds"], 300.0)
            self.assertTrue(timeline["within_mttr_sla"])

            # Verificador embutido --verify-bundle deve aprovar com código 0
            verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
            verify_payload = json.loads(verify_proc.stdout)
            self.assertTrue(verify_payload["ok"])
            self.assertGreaterEqual(verify_payload["verified_files"], len(ir.REQUIRED_BUNDLE_FILES))

    def test_sev1_sensitive_secret_read_tabletop_with_recovery_drill(self) -> None:
        """Cenário 2: ArkheSocFalcoSensitiveSecretRead (SEV-1) + security_recovery_drill.py."""
        self.assertIn("ArkheSocFalcoSensitiveSecretRead", self.soc_rules)
        rule = self.soc_rules["ArkheSocFalcoSensitiveSecretRead"]
        self.assertEqual(rule["severity"], "critical")
        self.assertEqual(rule["category"], "credential-access")

        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-api-gateway-5b4d9c7f8-m2q7r",
            starts_at="2026-12-20T18:10:10Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-scen2-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-secret.json"
            bundle_dir = tmp_path / "bundle-scen2"
            alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:10:00Z",
                "--contained-at",
                "2026-12-20T18:10:50Z",
                "--run-recovery-drill",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, f"CLI falhou: {proc.stderr}\n{proc.stdout}")

            metadata = json.loads(
                (bundle_dir / "incident-metadata.json").read_text(encoding="utf-8")
            )
            drill = metadata.get("recovery_drill")
            self.assertIsInstance(drill, dict)
            self.assertEqual(drill["sqliteBackupRestore"], "PASS")
            self.assertEqual(drill["integrityCheck"], "PASS")
            self.assertEqual(drill["syntheticCredentialReplacement"], "PASS")
            self.assertRegex(drill["backupSha256"], r"^[0-9a-f]{64}$")

            verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir))
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_tampered_forensic_bundle_fails_verification(self) -> None:
        """Cenário 3 (negativo): adulterar 1 byte em qualquer artefato falha --verify-bundle."""
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-worker-6c7d8e9f0-z1a2b",
            starts_at="2026-12-20T18:20:05Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-tamper-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert.json"
            bundle_dir = tmp_path / "bundle"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            gen = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:20:00Z",
                "--contained-at",
                "2026-12-20T18:20:20Z",
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)

            # Adulteração de 1 byte em cada arquivo obrigatório do bundle
            for filename in ir.REQUIRED_BUNDLE_FILES:
                target = bundle_dir / filename
                original = target.read_bytes()
                mutated = bytearray(original)
                mutated[0] = mutated[0] ^ 0x01
                target.write_bytes(bytes(mutated))
                try:
                    verify = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                    self.assertNotEqual(
                        verify.returncode,
                        0,
                        f"Verificador deveria falhar após adulterar 1 byte em {filename}",
                    )
                    payload = json.loads(verify.stdout)
                    codes = {item["code"] for item in payload["findings"]}
                    self.assertIn("SHA256_MISMATCH", codes)
                finally:
                    target.write_bytes(original)

            # Arquivo injetado não rastreado deve falhar
            rogue = bundle_dir / "injected.txt"
            rogue.write_text("conteudo-nao-autorizado\n", encoding="utf-8")
            try:
                verify_rogue = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                self.assertNotEqual(verify_rogue.returncode, 0)
                codes = {item["code"] for item in json.loads(verify_rogue.stdout)["findings"]}
                self.assertIn("UNTRACKED_BUNDLE_FILE", codes)
            finally:
                rogue.unlink()

            # Remoção de arquivo obrigatório deve falhar
            removed_path = bundle_dir / "logs-redacted.log"
            removed_backup = removed_path.read_bytes()
            removed_path.unlink()
            try:
                verify_missing = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                self.assertNotEqual(verify_missing.returncode, 0)
                codes = {item["code"] for item in json.loads(verify_missing.stdout)["findings"]}
                self.assertIn("BUNDLE_FILE_MISSING", codes)
            finally:
                removed_path.write_bytes(removed_backup)

            # Após restauração integral, bundle volta a passar
            self.assertEqual(_run_ir_cli("--verify-bundle", str(bundle_dir)).returncode, 0)

    def test_secret_sanitization_blocks_literal_secrets_in_bundle(self) -> None:
        """Nenhum segredo literal pode persistir em qualquer artefato do bundle forense."""
        rule = self.soc_rules["ArkheSocFalcoSensitiveSecretRead"]
        secret_samples = (
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_0123456789abcdef0123456789abcdefABCD",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "SuperSecretDbPass9876",
            "tok_live_998877665544332211",
        )
        raw_log_content = "\n".join(
            [
                "2026-12-20T18:30:01Z WARN auth Authorization: Bearer tok_live_998877665544332211",
                "2026-12-20T18:30:02Z WARN aws key=AKIAIOSFODNN7EXAMPLE",
                "2026-12-20T18:30:03Z WARN git token=ghp_0123456789abcdef0123456789abcdefABCD",
                (
                    "2026-12-20T18:30:04Z WARN jwt="
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                ),
                "2026-12-20T18:30:05Z WARN db=postgresql://arkhe:SuperSecretDbPass9876@db:5432/prod",
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
            ]
        )
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-vault-proxy-1a2b3c",
            starts_at="2026-12-20T18:30:05Z",
            extra_description="leaked password=SuperSecretDbPass9876",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-secrets-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert.json"
            raw_logs = tmp_path / "raw.log"
            bundle_dir = tmp_path / "bundle"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")
            raw_logs.write_text(raw_log_content, encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--log-source",
                str(raw_logs),
                "--detected-at",
                "2026-12-20T18:30:00Z",
                "--contained-at",
                "2026-12-20T18:30:20Z",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            # Nenhum segredo literal pode existir em qualquer arquivo do bundle
            for artifact in bundle_dir.rglob("*"):
                if not artifact.is_file():
                    continue
                content = artifact.read_text(encoding="utf-8")
                for secret in secret_samples:
                    self.assertNotIn(
                        secret,
                        content,
                        f"Segredo literal '{secret}' vazou em {artifact.name}",
                    )
                self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", content)

            logs_text = (bundle_dir / "logs-redacted.log").read_text(encoding="utf-8")
            self.assertIn("[REDACTED:BEARER_TOKEN]", logs_text)
            self.assertIn("[REDACTED:AWS_ACCESS_KEY]", logs_text)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", logs_text)
            self.assertIn("[REDACTED:JWT_TOKEN]", logs_text)
            self.assertIn("[REDACTED:DB_CREDENTIAL_URI]", logs_text)
            self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", logs_text)

            # Teste negativo: se alguém reescrever segredo e recalcular SHA256SUMS, verificador ainda bloqueia
            (bundle_dir / "logs-redacted.log").write_text(
                "vazamento=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8"
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2), encoding="utf-8"
            )
            verify_leak = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertNotEqual(verify_leak.returncode, 0)
            codes = {item["code"] for item in json.loads(verify_leak.stdout)["findings"]}
            self.assertIn("SECRET_LEAK_DETECTED", codes)

    def test_runtime_mode_writes_emergency_halt_and_revokes_session(self) -> None:
        """Modo runtime grava emergency.halt=true em estado isolado e revoga sessão."""
        rule = self.soc_rules["ArkheSocFalcoPrivilegeEscalation"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-local",
            pod="arkhe-node-local-0",
            starts_at="2026-12-20T18:40:05Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-runtime-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-runtime.json"
            bundle_dir = tmp_path / "bundle-runtime"
            state_dir = tmp_path / "isolated-runtime-state"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "runtime",
                "--output-dir",
                str(bundle_dir),
                "--runtime-state-dir",
                str(state_dir),
                "--detected-at",
                "2026-12-20T18:40:00Z",
                "--contained-at",
                "2026-12-20T18:40:12Z",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
            self.assertIn("emergency.halt=true", props)

            revocations = json.loads(
                (state_dir / "session-revocations.json").read_text(encoding="utf-8")
            )
            self.assertTrue(revocations["fail_closed"])
            self.assertEqual(revocations["alertname"], "ArkheSocFalcoPrivilegeEscalation")
            self.assertEqual(revocations["action"], "revoke_all_active_sessions")

            self.assertEqual(_run_ir_cli("--verify-bundle", str(bundle_dir)).returncode, 0)

    def test_mttr_sla_breach_fails_verification(self) -> None:
        """Estouro do teto MTTR do playbook causa falha determinística em --verify-bundle."""
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-slow-pod-0",
            starts_at="2026-12-20T19:00:00Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-sla-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-sla.json"
            bundle_dir = tmp_path / "bundle-sla"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            # Contenção em 450s excede o teto SEV-1 de 300s -> CLI deve falhar fail-closed
            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:59:50Z",
                "--contained-at",
                "2026-12-20T19:07:30Z",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)

            verify = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertNotEqual(verify.returncode, 0)
            codes = {item["code"] for item in json.loads(verify.stdout)["findings"]}
            self.assertIn("MTTR_SLA_EXCEEDED", codes)

    def test_containment_ceiling_contract_aligned_with_ir_playbooks(self) -> None:
        """PLAYBOOK_CONTAINMENT_CEILING_SECONDS bate com ir-playbooks.md e preserva alias legado."""
        self.assertEqual(
            ir.PLAYBOOK_CONTAINMENT_CEILING_SECONDS,
            {"SEV-1": 300.0, "SEV-2": 900.0, "SEV-3": 1800.0},
        )
        self.assertIs(ir.PLAYBOOK_MTTR_CEILING_SECONDS, ir.PLAYBOOK_CONTAINMENT_CEILING_SECONDS)
        self.assertEqual(ir.validate_playbook_containment_alignment(), [])

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-align-") as tmp:
            drifted = Path(tmp) / "ir-playbooks.md"
            drifted.write_text("# Playbook sem tabela alinhada\n", encoding="utf-8")
            errors = ir.validate_playbook_containment_alignment(drifted)
            self.assertGreaterEqual(len(errors), 3)


if __name__ == "__main__":
    unittest.main()
