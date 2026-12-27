"""Guardrail mecânico de paridade entre contratos-fonte e a tabela operacional de modos de falha.

Valida automaticamente que:
1. Todos os códigos `REJECTED_*` e `SAFETY_VETO` declarados nos contratos críticos
   (`ActionGate`, `AgiN1GateFacade`, `SafetyPlane`, `AegisPolicyRegistry` / `PinnedSkillRegistry`,
   `ReasonCodes`, `HtnStepVerifier` e `ReceiptAnchor` CosmWasm) estão documentados em `docs/ops/MODOS-DE-FALHA-CONTRATOS.md`.
2. Nenhum código `REJECTED_*` ou `SAFETY_VETO` inexistente nesses contratos foi inventado na tabela.
3. Todos os custom errors Solidity dos contratos críticos (incluindo `WormGraphReceiptAnchor`
   e `WormGraphN1Anchor`) estão documentados na tabela operacional.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = REPO_ROOT / "docs/ops/MODOS-DE-FALHA-CONTRATOS.md"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
PRECOMMIT_PATH = REPO_ROOT / ".pre-commit-config.yaml"
AGIEVM_WORKFLOW_PATH = REPO_ROOT / ".github/workflows/agievm-contracts.yml"
PARITY_TEST_REL = "scripts/tests/test_failure_modes_table_parity.py"

REJECTION_CODE_RE = re.compile(r"\b(?:REJECTED_[A-Z0-9_]+|SAFETY_VETO)\b")
SOL_ERROR_RE = re.compile(r"^\s*error\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*;", re.MULTILINE)

REJECTION_CODE_CONTRACTS: tuple[Path, ...] = (
    REPO_ROOT / "contracts/agievm/src/ActionGate.sol",
    REPO_ROOT / "contracts/agievm/src/AgiN1GateFacade.sol",
    REPO_ROOT / "contracts/agievm/src/SafetyPlane.sol",
    REPO_ROOT / "contracts/agievm/src/AegisPolicyRegistry.sol",
    REPO_ROOT / "contracts/agievm/src/ReasonCodes.sol",
    REPO_ROOT / "contracts/agievm/src/HtnStepVerifier.sol",
    REPO_ROOT / "contracts/cosmwasm/receipt-anchor/src/error.rs",
)

SOLIDITY_ERROR_CONTRACTS: tuple[Path, ...] = (
    REPO_ROOT / "contracts/agievm/src/ActionGate.sol",
    REPO_ROOT / "contracts/agievm/src/AgiN1GateFacade.sol",
    REPO_ROOT / "contracts/agievm/src/SafetyPlane.sol",
    REPO_ROOT / "contracts/agievm/src/AegisPolicyRegistry.sol",
    REPO_ROOT / "contracts/agievm/src/WormGraphReceiptAnchor.sol",
    REPO_ROOT / "contracts/agi-n1/WormGraphN1Anchor.sol",
)


def extract_rejection_codes(text: str) -> set[str]:
    """Extrai o conjunto de códigos literais `REJECTED_*` e `SAFETY_VETO` de um texto."""
    return set(REJECTION_CODE_RE.findall(text))


def extract_solidity_custom_errors(text: str) -> set[str]:
    """Extrai nomes de custom errors declarados via `error Name(...);` em Solidity."""
    return set(SOL_ERROR_RE.findall(text))


def check_rejection_code_parity(
    source_codes: set[str],
    doc_text: str,
) -> tuple[set[str], set[str]]:
    """Retorna `(missing_in_doc, extra_in_doc)` comparando contratos-fonte e tabela operacional."""
    doc_codes = extract_rejection_codes(doc_text)
    missing = source_codes - doc_codes
    extra = doc_codes - source_codes
    return missing, extra


class FailureModesTableParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(DOC_PATH.is_file(), f"Tabela operacional ausente: {DOC_PATH}")
        self.doc_text = DOC_PATH.read_text(encoding="utf-8")

    def _collect_source_rejection_codes(self) -> set[str]:
        codes: set[str] = set()
        for path in REJECTION_CODE_CONTRACTS:
            self.assertTrue(path.is_file(), f"Contrato-fonte ausente: {path}")
            codes.update(extract_rejection_codes(path.read_text(encoding="utf-8")))
        return codes

    def test_rejection_codes_exact_bidirectional_parity(self) -> None:
        source_codes = self._collect_source_rejection_codes()
        self.assertGreater(
            len(source_codes), 0, "Esperava ao menos um código REJECTED_* nos contratos"
        )

        missing, extra = check_rejection_code_parity(source_codes, self.doc_text)
        self.assertEqual(
            missing,
            set(),
            f"Códigos REJECTED_*/SAFETY_VETO presentes nos contratos-fonte mas ausentes em {DOC_PATH.name}: {sorted(missing)}",
        )
        self.assertEqual(
            extra,
            set(),
            f"Códigos REJECTED_*/SAFETY_VETO listados em {DOC_PATH.name} mas inexistentes nos contratos-fonte alvo: {sorted(extra)}",
        )

    def test_solidity_custom_errors_documented(self) -> None:
        missing_by_contract: dict[str, list[str]] = {}
        for path in SOLIDITY_ERROR_CONTRACTS:
            self.assertTrue(path.is_file(), f"Contrato-fonte ausente: {path}")
            errors = extract_solidity_custom_errors(path.read_text(encoding="utf-8"))
            missing = sorted(err for err in errors if f"`{err}(" not in self.doc_text)
            if missing:
                missing_by_contract[str(path.relative_to(REPO_ROOT))] = missing

        self.assertEqual(
            missing_by_contract,
            {},
            f"Custom errors Solidity ausentes em {DOC_PATH.name}: {missing_by_contract}",
        )

    def test_operational_table_structure_present(self) -> None:
        required_headers = (
            "| O que falha (what fails) | O que acontece (what happens) | O que você vê (what you see) | Origem |",
            "`ActionGate`",
            "`AgiN1GateFacade`",
            "`SafetyPlane`",
            "`ReceiptAnchor`",
            "`PinnedSkillRegistry`",
            "`AegisPolicyRegistry`",
        )
        for token in required_headers:
            self.assertIn(
                token, self.doc_text, f"Seção/cabeçalho obrigatório ausente na tabela: {token}"
            )

    def test_parity_guard_detects_missing_and_extra_codes(self) -> None:
        source_codes = self._collect_source_rejection_codes()

        # 1. Remover um código existente deve ser detectado como `missing`.
        sample_code = "REJECTED_HIGH_S_SIGNATURE"
        self.assertIn(sample_code, source_codes)
        mutated_missing = self.doc_text.replace(sample_code, "")
        missing, extra = check_rejection_code_parity(source_codes, mutated_missing)
        self.assertIn(sample_code, missing)
        self.assertEqual(extra, set())

        # 2. Inserir um código inexistente na tabela deve ser detectado como `extra`.
        fabricated_code = "REJECTED_FABRICATED_SPECULATIVE_CODE"
        mutated_extra = (
            f"{self.doc_text}\n| falha fictícia | nada | `{fabricated_code}` | `Falso.sol` |\n"
        )
        missing_after_extra, extra_after_extra = check_rejection_code_parity(
            source_codes, mutated_extra
        )
        self.assertEqual(missing_after_extra, set())
        self.assertEqual(extra_after_extra, {fabricated_code})

    def test_compositional_risk_code_regression(self) -> None:
        code = "REJECTED_COMPOSITIONAL_RISK"
        source_codes = self._collect_source_rejection_codes()
        self.assertIn(
            code,
            source_codes,
            f"Esperava `{code}` nos contratos-fonte monitorados (`ActionGate.sol`).",
        )

        matching_rows = [
            line for line in self.doc_text.splitlines() if line.startswith("|") and code in line
        ]
        self.assertTrue(
            matching_rows,
            f"Entrada operacional para `{code}` ausente na tabela de `{DOC_PATH.name}`.",
        )
        self.assertTrue(
            any("ActionGate.sol" in row and "HtnStepVerifier.sol" in row for row in matching_rows),
            f"Entrada de `{code}` em `{DOC_PATH.name}` deve referenciar `ActionGate.sol` e `HtnStepVerifier.sol`.",
        )

        mutated_missing = self.doc_text.replace(code, "")
        missing, _ = check_rejection_code_parity(source_codes, mutated_missing)
        self.assertIn(code, missing)

    def test_failure_modes_parity_wired_in_contracts_gate(self) -> None:
        # 1. Makefile: alvo `check-contracts:` deve executar o teste de paridade.
        self.assertTrue(MAKEFILE_PATH.is_file(), f"Makefile ausente: {MAKEFILE_PATH}")
        makefile_lines = MAKEFILE_PATH.read_text(encoding="utf-8").splitlines()
        check_contracts_recipe: list[str] = []
        in_target = False
        for line in makefile_lines:
            if line.startswith("check-contracts:"):
                in_target = True
                continue
            if in_target:
                if line.startswith("\t"):
                    check_contracts_recipe.append(line.strip())
                else:
                    break
        self.assertTrue(
            any(PARITY_TEST_REL in cmd for cmd in check_contracts_recipe),
            f"Alvo `check-contracts` em Makefile deve executar `{PARITY_TEST_REL}`.",
        )

        # 2. .pre-commit-config.yaml: deve declarar hook executando o teste de paridade
        # e monitorar `contracts/agievm/src/ReasonCodes.sol` e `contracts/agievm/src/HtnStepVerifier.sol` em `files:`.
        self.assertTrue(PRECOMMIT_PATH.is_file(), f"Pre-commit config ausente: {PRECOMMIT_PATH}")
        precommit_text = PRECOMMIT_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            precommit_text,
            rf"entry:\s*[^\n]*{re.escape(PARITY_TEST_REL)}",
            f"Hook local executando `{PARITY_TEST_REL}` ausente em `.pre-commit-config.yaml`.",
        )
        hook_match = re.search(
            r"-\s+id:\s*failure-modes-table-parity\b.*?(?=\n\s*-\s+(?:id|repo):|\Z)",
            precommit_text,
            re.DOTALL,
        )
        self.assertIsNotNone(
            hook_match,
            "Hook `failure-modes-table-parity` ausente em `.pre-commit-config.yaml`.",
        )
        assert hook_match is not None
        files_match = re.search(
            r"^\s*files:\s*['\"](.+?)['\"]\s*$",
            hook_match.group(0),
            re.MULTILINE,
        )
        self.assertIsNotNone(
            files_match,
            "Atributo `files:` ausente no hook `failure-modes-table-parity` em `.pre-commit-config.yaml`.",
        )
        assert files_match is not None
        self.assertRegex(
            "contracts/agievm/src/ReasonCodes.sol",
            files_match.group(1),
            "Hook `failure-modes-table-parity` em `.pre-commit-config.yaml` deve cobrir `contracts/agievm/src/ReasonCodes.sol` em `files:`.",
        )
        self.assertRegex(
            "contracts/agievm/src/HtnStepVerifier.sol",
            files_match.group(1),
            "Hook `failure-modes-table-parity` em `.pre-commit-config.yaml` deve cobrir `contracts/agievm/src/HtnStepVerifier.sol` em `files:`.",
        )

        # 3. .github/workflows/agievm-contracts.yml: deve executar o teste e monitorar doc + teste em extra-paths.
        self.assertTrue(
            AGIEVM_WORKFLOW_PATH.is_file(),
            f"Workflow ausente: {AGIEVM_WORKFLOW_PATH}",
        )
        workflow_text = AGIEVM_WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "docs/ops/MODOS-DE-FALHA-CONTRATOS.md",
            workflow_text,
            "Workflow `agievm-contracts.yml` deve monitorar `docs/ops/MODOS-DE-FALHA-CONTRATOS.md` em `extra-paths`.",
        )
        self.assertRegex(
            workflow_text,
            rf"unittest\s+{re.escape(PARITY_TEST_REL)}",
            f"Workflow `agievm-contracts.yml` deve executar `unittest {PARITY_TEST_REL}`.",
        )


if __name__ == "__main__":
    unittest.main()
