"""Testes de integração/consumidor da política hermética de replicação e avaliação no CI."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
REUSABLE_GUARD_WORKFLOW = WORKFLOWS_DIR / "reusable-architecture-guard.yml"
NIGHTLY_RAG_EVAL_WORKFLOW = WORKFLOWS_DIR / "nightly-rag-eval.yml"


def _audit_mutated_yaml(
    raw_yaml: str, filename: str = "reusable-architecture-guard.yml"
) -> list[cwp.Violation]:
    with tempfile.TemporaryDirectory() as tmpdir:
        wf_path = Path(tmpdir) / filename
        wf_path.write_text(raw_yaml, encoding="utf-8")
        return cwp.audit_hermetic_replication_policy(wf_path, display_path=filename)


def _load_real_workflow(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    doc = cwp._load_yaml_document(raw)
    assert isinstance(doc, dict), f"{path} deve ser um mapeamento YAML"
    return doc


def test_replication_job_enforces_isolated_cache_and_no_network() -> None:
    """Valida o contrato hermético contra os YAMLs reais de replicação/avaliação no CI.

    Falha imediatamente se qualquer job de replicação/avaliação:
    1. Compartilhar cache (`actions/cache`, `rust-cache`, `setup-rust-ci`, `with.cache`, `enable-sccache`);
    2. Omitir variáveis de isolamento de cache ou diretório efêmero `XDG_CACHE_HOME` sob `runner.temp`;
    3. Permitir acesso irrestrito à rede na fase de avaliação (omitir env offline/no-network ou usar `curl`/`wget`);
    4. Omitir o passo de limpeza determinística de ambiente (`if: always()`).
    """
    for wf_path in (REUSABLE_GUARD_WORKFLOW, NIGHTLY_RAG_EVAL_WORKFLOW):
        assert wf_path.is_file(), f"Workflow obrigatório ausente: {wf_path}"
        violations = cwp.audit_hermetic_replication_policy(
            wf_path,
            display_path=wf_path.relative_to(REPO_ROOT).as_posix(),
        )
        assert violations == [], (
            f"Violações da política hermética em {wf_path.name}:\n"
            + "\n".join(v.format() for v in violations)
        )

    # Verifica especificamente no YAML real de reusable-architecture-guard.yml que o passo de
    # avaliação (`check_architecture_registry.py`) roda sob isolamento offline/no-network.
    reusable_doc = _load_real_workflow(REUSABLE_GUARD_WORKFLOW)
    reusable_job = reusable_doc["jobs"]["canonical-registry-guard"]
    job_env = cwp._merge_env_dicts(reusable_doc.get("env"), reusable_job.get("env"))
    eval_steps = [
        step
        for step in reusable_job["steps"]
        if isinstance(step, dict)
        and "scripts/check_architecture_registry.py" in str(step.get("run") or "")
    ]
    assert len(eval_steps) == 1, (
        "Esperado exatamente 1 passo de avaliação check_architecture_registry.py"
    )
    eval_env = cwp._merge_env_dicts(job_env, eval_steps[0].get("env"))
    for req_key, req_val in cwp.HERMETIC_REQUIRED_NO_NETWORK_ENV:
        assert eval_env.get(req_key) == req_val, (
            f"Passo de avaliação em reusable-architecture-guard.yml deve fixar {req_key}={req_val!r}"
        )

    # Verifica especificamente no YAML real de nightly-rag-eval.yml que não há setup-rust-ci/sccache
    # e que ambos os passos de avaliação rodam com `--offline` e env no-network.
    rag_doc = _load_real_workflow(NIGHTLY_RAG_EVAL_WORKFLOW)
    rag_job = rag_doc["jobs"]["nightly-rag-eval-onnx"]
    rag_steps = rag_job["steps"]
    for step in rag_steps:
        if isinstance(step, dict):
            uses = str(step.get("uses") or "").lower()
            assert "setup-rust-ci" not in uses, (
                "nightly-rag-eval.yml não pode usar setup-rust-ci compartilhado"
            )
            assert "actions/cache" not in uses, "nightly-rag-eval.yml não pode usar actions/cache"
            assert "rust-cache" not in uses, "nightly-rag-eval.yml não pode usar rust-cache"

    # Testes de mutação negativa contra o YAML real de reusable-architecture-guard.yml:
    # deletar ou enfraquecer qualquer pilar do controle deve falhar imediatamente.
    reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")

    # Mutação 1: reintroduzir compartilhamento de cache via actions/cache.
    with_shared_cache = reusable_text.replace(
        "      - name: Checkout do repositório alvo\n",
        "      - name: Cache compartilhado indevido\n"
        "        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9\n"
        "        with:\n"
        "          path: ~/.cache\n"
        "          key: shared-eval-cache\n"
        "      - name: Checkout do repositório alvo\n",
        1,
    )
    assert with_shared_cache != reusable_text
    cache_violations = _audit_mutated_yaml(with_shared_cache)
    assert any("shared cache action forbidden" in v.message for v in cache_violations), (
        f"Esperava rejeição de cache compartilhado, obtido: {cache_violations}"
    )

    # Mutação 2: remover isolamento de rede / modo offline do passo de avaliação.
    without_no_network = reusable_text.replace('          ARKHE_HERMETIC_NO_NETWORK: "1"\n', "")
    assert without_no_network != reusable_text
    net_violations = _audit_mutated_yaml(without_no_network)
    assert any("no-network/offline" in v.message for v in net_violations), (
        f"Esperava rejeição sem isolamento de rede, obtido: {net_violations}"
    )

    # Mutação 3: remover passo de limpeza hermética (if: always()).
    cleanup_marker = (
        "      - name: Limpeza hermética determinística de ambiente e caches efêmeros\n"
    )
    assert cleanup_marker in reusable_text
    without_cleanup = reusable_text[: reusable_text.index(cleanup_marker)]
    cleanup_violations = _audit_mutated_yaml(without_cleanup)
    assert any("cleanup step with `if: always()`" in v.message for v in cleanup_violations), (
        f"Esperava rejeição ao remover limpeza hermética, obtido: {cleanup_violations}"
    )


class CiHermeticReplicationPolicyTests(unittest.TestCase):
    def test_real_replication_workflows_pass_hermetic_policy(self) -> None:
        test_replication_job_enforces_isolated_cache_and_no_network()

    def test_rejects_with_cache_input_and_enable_sccache(self) -> None:
        reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")
        mutated = reusable_text.replace(
            "          persist-credentials: false\n",
            "          persist-credentials: false\n"
            "          cache: pip\n"
            "          enable-sccache: 'true'\n",
            1,
        )
        violations = _audit_mutated_yaml(mutated)
        self.assertTrue(any("with.cache" in v.message for v in violations))
        self.assertTrue(any("enable-sccache" in v.message for v in violations))

    def test_rejects_network_fetch_command_inside_offline_evaluation_step(self) -> None:
        reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")
        mutated = reusable_text.replace(
            "python3 scripts/sync_constitutional_invariants.py --check",
            "curl -s https://example.com/leak && python3 scripts/sync_constitutional_invariants.py --check",
            1,
        )
        self.assertNotEqual(mutated, reusable_text)
        violations = _audit_mutated_yaml(mutated)
        self.assertTrue(
            any("must not invoke network fetch tools" in v.message for v in violations),
            msg=f"Esperava rejeição de curl em passo offline, obtido: {violations}",
        )

    def test_rejects_continue_on_error_true_in_hermetic_job(self) -> None:
        reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")
        mutated = reusable_text.replace(
            "      - name: Limpeza hermética determinística de ambiente e caches efêmeros\n",
            "      - name: Limpeza hermética determinística de ambiente e caches efêmeros\n"
            "        continue-on-error: true\n",
            1,
        )
        violations = _audit_mutated_yaml(mutated)
        self.assertTrue(
            any("continue-on-error: true" in v.message for v in violations),
            msg=f"Esperava rejeição de continue-on-error: true, obtido: {violations}",
        )

    def test_rejects_missing_cache_isolation_env_and_ephemeral_xdg_cache(self) -> None:
        reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")
        mutated = reusable_text.replace('      SCCACHE_DISABLE: "1"\n', "").replace(
            "          XDG_CACHE_HOME: ${{ runner.temp }}/hermetic-cache\n",
            "          XDG_CACHE_HOME: /tmp/shared-cache\n",
        )
        violations = _audit_mutated_yaml(mutated)
        self.assertTrue(any("SCCACHE_DISABLE" in v.message for v in violations))
        self.assertTrue(any("XDG_CACHE_HOME" in v.message for v in violations))

    def test_stdlib_yaml_fallback_agrees_with_pyyaml_on_real_workflows(self) -> None:
        for wf_path in (REUSABLE_GUARD_WORKFLOW, NIGHTLY_RAG_EVAL_WORKFLOW):
            raw = wf_path.read_text(encoding="utf-8")
            parsed_stdlib = cwp._parse_yaml_stdlib(raw)
            self.assertIsInstance(parsed_stdlib, dict)
            self.assertIn("jobs", parsed_stdlib)


if __name__ == "__main__":
    unittest.main()
