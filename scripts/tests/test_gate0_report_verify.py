"""Unit tests for packaging/core/scripts/verify_gate0_report.py."""

from __future__ import annotations

import base64
import importlib.util
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "packaging" / "core" / "scripts" / "verify_gate0_report.py"
TEMPLATE_PATH = ROOT / "docs" / "evidence" / "2026-11-25-gate0-handoff" / "GATE0-REPORT-TEMPLATE.md"

SPEC = importlib.util.spec_from_file_location("verify_gate0_report", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

VALID_LINUX_ARCHIVE = "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip"
VALID_LINUX_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"


def make_valid_report(
    *,
    auditor: str = "Independent Security Lab (@ext-auditor)",
    executed_at: str = "2026-12-01T14:30:00Z",
    os_arch: str = "Ubuntu 24.04 x86_64",
    archive: str = VALID_LINUX_ARCHIVE,
    sha256: str = VALID_LINUX_SHA256,
    row9_overall: str = "FAIL",
    row9_exit: str = "1",
    sigstore_pass: bool = True,
    boundary_checked: bool = True,
) -> str:
    sig_line = (
        "- **`gh attestation verify <arquivo.zip> --bundle attestation.json --repo rafael-arkhe/arkhe-chain`:** [x] PASS (exit 0)  [ ] Não executado / FAIL"
        if sigstore_pass
        else "- **`gh attestation verify <arquivo.zip> --bundle attestation.json --repo rafael-arkhe/arkhe-chain`:** [ ] PASS (exit 0)  [x] Não executado / FAIL"
    )
    b_box = "x" if boundary_checked else " "
    return f"""# Arkhe Verify — Relatório de Auditoria Independente (Gate 0 / M1)

## 1. Identificação do Auditor e Ambiente Limpo

- **Auditor / Organização (nome ou handle):** `{auditor}`
- **Data e hora UTC da execução:** `{executed_at}`
- **Sistema Operacional e Arquitetura:** `{os_arch}`
- **Confirmação de independência:**
  - [x] Executado fora da máquina e da conta do autor (`rafael-arkhe`)
  - [x] Sem `DATABASE_URL` e sem PostgreSQL configurado
  - [x] Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas

## 2. Verificação Pré-Execução (Integridade + Proveniência Sigstore)

- **Release / Tag avaliada:** `arkhe-verify-v0.1.0-alpha.1` (Commit `cebf25e00ac253fb63615bc8073fb97ac382f1a7`, Run CI `45625806852`)
- **Arquivo `.zip` baixado:** `{archive}`
- **SHA-256 calculado localmente do `.zip`:** `{sha256}`
- **Bate com `RELEASE-SHA256SUMS`?** [x] Sim  [ ] Não
{sig_line}
- **`python -B verify_release.py --kit . --run-gate0` (após extrair o `.zip`):** [x] PASS (exit 0, 0 segredos privados)  [ ] FAIL

## 3. Tabela de Vereditos Observados (Execução Manual)

| # | Comando | `overall` observado | Componente(s) decisivo(s) | Exit code observado | Confere? |
|---|---|---|---|---|---|
| 1 | `admission.json` (`--subject` + `--policy`) | PASS | `subject` / `policy` | 0 (esperado `0`) | [x] |
| 2 | `commit.json` (`--admission`) | PASS | `recompute` / `binding` | 0 (esperado `0`) | [x] |
| 3 | `anchor.json` (`--commit`) | INCONCLUSIVE | `anchor` / `binding` | 2 (esperado `2`) | [x] |
| 4 | `artifact.json` (4 arquivos + Merkle) | PASS | `merkle` + 4 vínculos | 0 (esperado `0`) | [x] |
| 5 | `action.json` **sem** `--invariant` | INCONCLUSIVE | `llm_output` | 2 (esperado `2`) | [x] |
| 6 | `action.json` **com** `--invariant` + `--expect-invariant invariant.valor-present` | PASS | `llm_output` / `produced` | 0 (esperado `0`) | [x] |
| 7 | `verdict.json` (`--output` + `--action`) | PASS | `held` / `binding` / `output` | 0 (esperado `0`) | [x] |
| 8 | **R-02 match:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 1.0.0` | PASS | `llm_output` | 0 (esperado `0`) | [x] |
| 9 | **R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9` | {row9_overall} | `llm_output` + `notes` (`1.0.0` vs `9.9.9`) | {row9_exit} (esperado `1`) | [x] |

## 4. Observações e Fronteiras Confirmadas

- [{b_box}] Confirmado que `PASS` verifica apenas assinatura Ed25519 sob `trust.json` nomeado e hashes SHA-256 dos arquivos locais — **não** autoriza efeito (`{{"effect":"none"}}`) nem prova verdade semântica no mundo real.
- [{b_box}] Confirmado que `fixtures/` usa chaves públicas de laboratório (`purpose: gate0-lab`), não raízes de confiança de produção.
"""


def make_sigstore_bundle(archive: str, sha256: str) -> dict:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": archive, "digest": {"sha256": sha256}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    payload_b64 = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": payload_b64, "signatures": []},
    }


class Gate0ReportVerifyTests(unittest.TestCase):
    def test_blank_template_is_rejected(self) -> None:
        result = MOD.validate_gate0_report(TEMPLATE_PATH)
        self.assertFalse(result["eligible_to_close_m1"])
        self.assertGreater(len(result["errors"]), 5)

    def test_valid_third_party_report_passes_with_checksums_and_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "GATE0-REPORT-2026-12-01.md"
            checksums = root / "RELEASE-SHA256SUMS"
            attestation = root / "attestation.json"

            report.write_text(make_valid_report(), encoding="utf-8")
            checksums.write_text(f"{VALID_LINUX_SHA256}  {VALID_LINUX_ARCHIVE}\n", encoding="utf-8")
            attestation.write_text(json.dumps(make_sigstore_bundle(VALID_LINUX_ARCHIVE, VALID_LINUX_SHA256)), encoding="utf-8")

            result = MOD.validate_gate0_report(report, checksums_path=checksums, attestation_path=attestation)
            self.assertTrue(result["eligible_to_close_m1"], msg=result["errors"])
            self.assertEqual(result["verdicts_passed"], 9)
            self.assertEqual(result["errors"], [])

    def test_author_self_execution_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(make_valid_report(auditor="rafael-arkhe"), encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                result_pt = MOD.validate_gate0_report(report)
            self.assertFalse(result_pt["eligible_to_close_m1"])
            self.assertTrue(any("proibida" in e for e in result_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                result_en = MOD.validate_gate0_report(report)
            self.assertFalse(result_en["eligible_to_close_m1"])
            self.assertTrue(any("forbidden" in e for e in result_en["errors"]))

    def test_wrong_checksum_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(make_valid_report(sha256="0" * 64), encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                result_pt = MOD.validate_gate0_report(report)
            self.assertFalse(result_pt["eligible_to_close_m1"])
            self.assertTrue(any("Divergência de SHA-256" in e for e in result_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                result_en = MOD.validate_gate0_report(report)
            self.assertFalse(result_en["eligible_to_close_m1"])
            self.assertTrue(any("SHA-256 mismatch" in e for e in result_en["errors"]))

    def test_wrong_verdict_exit_code_or_overall_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(make_valid_report(row9_overall="PASS", row9_exit="0"), encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                result_pt = MOD.validate_gate0_report(report)
            self.assertFalse(result_pt["eligible_to_close_m1"])
            self.assertEqual(result_pt["verdicts_passed"], 8)
            self.assertTrue(any("Linha #9" in e for e in result_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                result_en = MOD.validate_gate0_report(report)
            self.assertTrue(any("Row #9" in e for e in result_en["errors"]))

    def test_missing_sigstore_attestation_or_mismatched_bundle_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report.md"
            report.write_text(make_valid_report(sigstore_pass=False), encoding="utf-8")
            res1 = MOD.validate_gate0_report(report)
            self.assertFalse(res1["eligible_to_close_m1"])
            self.assertTrue(any("gh attestation verify" in e for e in res1["errors"]))

            report.write_text(make_valid_report(sigstore_pass=True), encoding="utf-8")
            bad_bundle = root / "bad-attestation.json"
            bad_bundle.write_text(
                json.dumps(make_sigstore_bundle(VALID_LINUX_ARCHIVE, "f" * 64)), encoding="utf-8"
            )
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                res2_pt = MOD.validate_gate0_report(report, attestation_path=bad_bundle)
            self.assertFalse(res2_pt["eligible_to_close_m1"])
            self.assertTrue(any("não contêm" in e for e in res2_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                res2_en = MOD.validate_gate0_report(report, attestation_path=bad_bundle)
            self.assertTrue(any("subjects do not contain" in e for e in res2_en["errors"]))

    def test_unchecked_boundaries_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(make_valid_report(boundary_checked=False), encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                result_pt = MOD.validate_gate0_report(report)
            self.assertFalse(result_pt["eligible_to_close_m1"])
            self.assertTrue(any("Seção 4" in e for e in result_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                result_en = MOD.validate_gate0_report(report)
            self.assertTrue(any("Section 4" in e for e in result_en["errors"]))

    def test_results_md_checksum_loading_and_metadata_validation(self) -> None:
        results_md = ROOT / "docs" / "evidence" / "2026-11-25-phase-b-alpha-release" / "RESULTS.md"
        checksums = MOD.parse_release_checksums_from_results_md(results_md)
        self.assertEqual(checksums, MOD.KNOWN_RELEASE_CHECKSUMS)

        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.md"
            report.write_text(make_valid_report(), encoding="utf-8")
            res_ok = MOD.validate_gate0_report(report, results_md_path=results_md)
            self.assertTrue(res_ok["eligible_to_close_m1"], msg=res_ok["errors"])

            # Tamper release commit & CI run ID
            tampered_meta = make_valid_report().replace(
                "cebf25e00ac253fb63615bc8073fb97ac382f1a7", "0000000000000000000000000000000000000000"
            )
            report.write_text(tampered_meta, encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                res_bad_meta_pt = MOD.validate_gate0_report(report, results_md_path=results_md)
            self.assertFalse(res_bad_meta_pt["eligible_to_close_m1"])
            self.assertTrue(any("commit esperado" in e for e in res_bad_meta_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                res_bad_meta_en = MOD.validate_gate0_report(report, results_md_path=results_md)
            self.assertFalse(res_bad_meta_en["eligible_to_close_m1"])
            self.assertTrue(any("missing expected commit" in e for e in res_bad_meta_en["errors"]))

            # Tamper row command description token and leave untouched expected exit hint
            tampered_row = make_valid_report().replace("admission.json", "fake.json").replace(
                "| 0 (esperado `0`) |", "| (esperado `0`) |", 1
            )
            report.write_text(tampered_row, encoding="utf-8")
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "pt-BR"}, clear=False):
                res_bad_row_pt = MOD.validate_gate0_report(report, results_md_path=results_md)
            self.assertFalse(res_bad_row_pt["eligible_to_close_m1"])
            self.assertTrue(any("token esperado 'admission.json'" in e for e in res_bad_row_pt["errors"]))
            self.assertTrue(any("Linha #1 esperava exit_code=0" in e for e in res_bad_row_pt["errors"]))
            with unittest.mock.patch.dict("os.environ", {"ARKHE_LANG": "en-US"}, clear=False):
                res_bad_row_en = MOD.validate_gate0_report(report, results_md_path=results_md)
            self.assertFalse(res_bad_row_en["eligible_to_close_m1"])
            self.assertTrue(any("missing expected token 'admission.json'" in e for e in res_bad_row_en["errors"]))
            self.assertTrue(any("Row #1 expected exit_code=0" in e for e in res_bad_row_en["errors"]))


if __name__ == "__main__":
    unittest.main()
