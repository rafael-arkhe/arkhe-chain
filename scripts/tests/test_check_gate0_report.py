import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_gate0_report as checker  # noqa: E402

TEMPLATE_PATH = ROOT / "docs/evidence/2026-11-25-gate0-handoff/GATE0-REPORT-TEMPLATE.md"
RESULTS_MD = ROOT / "docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md"

LINUX_ZIP = "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip"
LINUX_SHA = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
WINDOWS_ZIP = "arkhe-verify-gate0-x86_64-pc-windows-msvc.zip"
WINDOWS_SHA = "9e27efdbce823259035b2e2892c3b5c6c27569f4163c19ca43cf13bfcc99f53f"
MACOS_ZIP = "arkhe-verify-gate0-aarch64-apple-darwin.zip"
MACOS_SHA = "314da92617d0f3d5d85a0f8081a2de929eccd64918079714c973cf7231e6d551"


def build_valid_report(
    *,
    auditor: str = "alice-security (Acme Labs)",
    timestamp: str = "2026-12-11T12:30:00Z",
    os_arch: str = "Ubuntu 24.04 x86_64",
    zip_name: str = LINUX_ZIP,
    zip_sha: str = LINUX_SHA,
    sigstore_pass: bool = True,
) -> str:
    sigstore_box = (
        "[x] PASS (exit 0)  [ ] Não executado / FAIL"
        if sigstore_pass
        else "[ ] PASS (exit 0)  [x] Não executado / FAIL"
    )
    return f"""# Arkhe Verify — Relatório de Auditoria Independente (Gate 0 / M1)

---

## 1. Identificação do Auditor e Ambiente Limpo

- **Auditor / Organização (nome ou handle):** `{auditor}`
- **Data e hora UTC da execução:** `{timestamp}`
- **Sistema Operacional e Arquitetura:** `{os_arch}`
- **Confirmação de independência:**
  - [x] Executado fora da máquina e da conta do autor (`rafael-arkhe`)
  - [x] Sem `DATABASE_URL` e sem PostgreSQL configurado
  - [x] Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas

---

## 2. Verificação Pré-Execução (Integridade + Proveniência Sigstore)

- **Release / Tag avaliada:** `arkhe-verify-v0.1.0-alpha.1` (Commit `cebf25e00ac253fb63615bc8073fb97ac382f1a7`, Run CI `45625806852`)
- **Arquivo `.zip` baixado:** `{zip_name}`
- **SHA-256 calculado localmente do `.zip`:** `{zip_sha}`
- **Bate com `RELEASE-SHA256SUMS`?** [x] Sim  [ ] Não
- **`gh attestation verify <arquivo.zip> --bundle attestation.json --repo rafael-arkhe/arkhe-chain`:** {sigstore_box}
- **`python -B verify_release.py --kit . --run-gate0` (após extrair o `.zip`):** [x] PASS (exit 0, 0 segredos privados)  [ ] FAIL

---

## 3. Tabela de Vereditos Observados (Execução Manual)

| # | Comando | `overall` observado | Componente(s) decisivo(s) | Exit code observado | Confere? |
|---|---|---|---|---|---|
| 1 | `admission.json` (`--subject` + `--policy`) | `PASS` | `subject` / `policy` | `0` (esperado `0`) | [x] |
| 2 | `commit.json` (`--admission`) | `PASS` | `recompute` / `binding` | `0` (esperado `0`) | [x] |
| 3 | `anchor.json` (`--commit`) | `INCONCLUSIVE` | `anchor` / `binding` | `2` (esperado `2`) | [x] |
| 4 | `artifact.json` (4 arquivos + Merkle) | `PASS` | `merkle` + 4 vínculos | `0` (esperado `0`) | [x] |
| 5 | `action.json` **sem** `--invariant` | `INCONCLUSIVE` | `llm_output` | `2` (esperado `2`) | [x] |
| 6 | `action.json` **com** `--invariant` + `--expect-invariant invariant.valor-present` | `PASS` | `llm_output` / `produced` | `0` (esperado `0`) | [x] |
| 7 | `verdict.json` (`--output` + `--action`) | `PASS` | `held` / `binding` / `output` | `0` (esperado `0`) | [x] |
| 8 | **R-02 match:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 1.0.0` | `PASS` | `llm_output` | `0` (esperado `0`) | [x] |
| 9 | **R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9` | `FAIL` | `llm_output` + `notes` (`1.0.0` vs `9.9.9`) | `1` (esperado `1`) | [x] |

---

## 4. Observações e Fronteiras Confirmadas

- [x] Confirmado que `PASS` verifica apenas assinatura Ed25519 sob `trust.json` nomeado e hashes SHA-256 dos arquivos locais — **não** autoriza efeito (`{{"effect":"none"}}`) nem prova verdade semântica no mundo real.
- [x] Confirmado que `fixtures/` usa chaves públicas de laboratório (`purpose: gate0-lab`), não raízes de confiança de produção.
"""


class CheckGate0ReportTests(unittest.TestCase):
    def _write_temp(self, content: str) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name) / "report.md"
        path.write_text(content, encoding="utf-8")
        return path

    def test_parses_all_three_platform_checksums_from_results_md(self) -> None:
        checksums = checker.parse_release_checksums(RESULTS_MD)
        self.assertEqual(checksums[LINUX_ZIP], LINUX_SHA)
        self.assertEqual(checksums[WINDOWS_ZIP], WINDOWS_SHA)
        self.assertEqual(checksums[MACOS_ZIP], MACOS_SHA)

    def test_blank_template_fails_closed(self) -> None:
        result = checker.check_gate0_report(TEMPLATE_PATH, RESULTS_MD)
        self.assertFalse(result.ok)
        self.assertEqual(result.commands_verified, 0)
        self.assertGreaterEqual(len(result.errors), 15)

    def test_valid_reports_pass_across_all_three_platforms(self) -> None:
        for os_arch, zip_name, zip_sha in [
            ("Ubuntu 24.04 x86_64", LINUX_ZIP, LINUX_SHA),
            ("Windows 11 x64", WINDOWS_ZIP, WINDOWS_SHA),
            ("macOS 15 arm64", MACOS_ZIP, MACOS_SHA),
        ]:
            with self.subTest(zip_name=zip_name):
                path = self._write_temp(
                    build_valid_report(os_arch=os_arch, zip_name=zip_name, zip_sha=zip_sha)
                )
                result = checker.check_gate0_report(path, RESULTS_MD, require_sigstore=True)
                self.assertTrue(result.ok, msg=result.errors)
                self.assertEqual(result.commands_verified, 9)
                self.assertTrue(result.sigstore_verified)

    def test_rejects_author_self_audit(self) -> None:
        path = self._write_temp(build_valid_report(auditor="rafael-arkhe"))
        result = checker.check_gate0_report(path, RESULTS_MD)
        self.assertFalse(result.ok)
        self.assertIn("GATE0_AUTHOR_SELF_AUDIT", result.error_codes)
        self.assertTrue(
            any(
                d["code"] == "GATE0_AUTHOR_SELF_AUDIT"
                and d["section"] == 1
                and d["field"] == "auditor"
                for d in result.error_details
            )
        )

    def test_rejects_wrong_sha256_digest(self) -> None:
        bad_sha = "0" * 64
        path = self._write_temp(build_valid_report(zip_sha=bad_sha))
        result = checker.check_gate0_report(path, RESULTS_MD)
        self.assertFalse(result.ok)
        self.assertIn("GATE0_SHA256_MISMATCH", result.error_codes)
        self.assertTrue(
            any(
                d["code"] == "GATE0_SHA256_MISMATCH"
                and d["section"] == 2
                and d["expected"] == LINUX_SHA
                and d["actual"] == bad_sha
                for d in result.error_details
            )
        )

    def test_rejects_mismatched_exit_code_or_verdict(self) -> None:
        tampered = build_valid_report().replace(
            "| 9 | **R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9` | `FAIL` | `llm_output` + `notes` (`1.0.0` vs `9.9.9`) | `1` (esperado `1`) | [x] |",
            "| 9 | **R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9` | `PASS` | `llm_output` + `notes` (`1.0.0` vs `9.9.9`) | `0` (esperado `1`) | [x] |",
        )
        path = self._write_temp(tampered)
        result = checker.check_gate0_report(path, RESULTS_MD)
        self.assertFalse(result.ok)
        self.assertEqual(result.commands_verified, 8)
        self.assertIn("GATE0_VERDICT_OVERALL_MISMATCH", result.error_codes)
        self.assertIn("GATE0_VERDICT_EXIT_CODE_MISMATCH", result.error_codes)
        self.assertTrue(
            any(
                d["code"] == "GATE0_VERDICT_OVERALL_MISMATCH"
                and d["row"] == 9
                and d["expected"] == "FAIL"
                for d in result.error_details
            )
        )
        self.assertTrue(
            any(
                d["code"] == "GATE0_VERDICT_EXIT_CODE_MISMATCH"
                and d["row"] == 9
                and d["expected"] == 1
                for d in result.error_details
            )
        )

    def test_rejects_untouched_expected_exit_hint(self) -> None:
        tampered = build_valid_report().replace("`0` (esperado `0`)", "(esperado `0`)", 1)
        path = self._write_temp(tampered)
        result = checker.check_gate0_report(path, RESULTS_MD)
        self.assertFalse(result.ok)
        self.assertEqual(result.commands_verified, 8)
        self.assertIn("GATE0_VERDICT_EXIT_CODE_MISMATCH", result.error_codes)
        self.assertTrue(
            any(
                d["code"] == "GATE0_VERDICT_EXIT_CODE_MISMATCH"
                and d["row"] == 1
                and d["expected"] == 0
                and d["actual"] is None
                for d in result.error_details
            )
        )

    def test_require_sigstore_flag(self) -> None:
        path = self._write_temp(build_valid_report(sigstore_pass=False))
        relaxed = checker.check_gate0_report(path, RESULTS_MD, require_sigstore=False)
        self.assertTrue(relaxed.ok)
        self.assertFalse(relaxed.sigstore_verified)
        self.assertTrue(relaxed.warnings)

        strict = checker.check_gate0_report(path, RESULTS_MD, require_sigstore=True)
        self.assertFalse(strict.ok)
        self.assertIn("GATE0_SIGSTORE_REQUIRED", strict.error_codes)

    def test_cli_json_output(self) -> None:
        path = self._write_temp(build_valid_report())
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_gate0_report.py"), str(path), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], "arkhe-gate0-report-check/v2")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["commands_verified"], 9)
        self.assertEqual(payload["zip_name"], LINUX_ZIP)
        self.assertEqual(payload["error_codes"], [])
        self.assertEqual(payload["error_details"], [])


if __name__ == "__main__":
    unittest.main()
