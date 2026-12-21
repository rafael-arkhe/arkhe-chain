"""Testes consumidores fail-closed para `scripts/verify_federation_contract.py` (pins cross-repo e `enum OodHoldState`)."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_federation_contract as contract  # noqa: E402

PROTO_REL = Path("integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto")
LIB_RS_REL = Path("integration/arkhe-federation-proto/src/lib.rs")
COMPOSE_REL = Path("deploy/federation/docker-compose.yml")

_OOD_HOLD_MESSAGES = {
    "message CoherenceReport": "message CoherenceReport { OodHoldState ood_hold_state = 14; }",
    "message NetworkQuarantineOrder": "message NetworkQuarantineOrder { OodHoldState ood_hold_state = 14; }",
    "message QuarantineAck": "message QuarantineAck { OodHoldState ood_hold_state = 9; }",
}

CANONICAL_PROTO_FIXTURE = "\n".join(
    [
        "enum OodHoldState {",
        *(f"  {name} = {tag};" for name, tag in contract.REQUIRED_OOD_HOLD_STATE_VARIANTS.items()),
        "}",
        *(_OOD_HOLD_MESSAGES.get(msg, msg) for msg in contract.REQUIRED_MESSAGES),
        *contract.REQUIRED_ACAL_ATTESTATION_FIELDS,
        "AcalEpistemicAttestation acal_attestation = 10;",
        "AcalEpistemicAttestation acal_attestation = 11;",
        "AcalEpistemicAttestation acal_attestation = 12;",
        *contract.REQUIRED_SERVICES,
    ]
)


def _write_file(root: Path, relpath: str, content: str) -> Path:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _prepare_federation_fixture(tmp_root: Path) -> tuple[Path, Path]:
    """Cria um workspace temporário com um `arkhe` mínimo válido e cópia do contrato de `arkhe-chain`."""
    arkhe_dir = tmp_root / "arkhe"
    chain_dir = tmp_root / "arkhe-chain"

    services_cargo = arkhe_dir / "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml"
    services_cargo.parent.mkdir(parents=True, exist_ok=True)
    services_cargo.write_text(
        '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
        "[dependencies]\n"
        f'arkhe-federation-proto = {{ git = "{contract.CANONICAL_CHAIN_REPO_URL}", '
        f'rev = "{contract.DEFAULT_MIN_CANONICAL_PROTO_SHA}" }}\n',
        encoding="utf-8",
    )

    for rel in (PROTO_REL, LIB_RS_REL, COMPOSE_REL):
        src = REPO_ROOT / rel
        dst = chain_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    return arkhe_dir, chain_dir


def _init_chain_fixture(
    chain_dir: Path,
    *,
    with_git_history: bool = False,
) -> dict[str, str]:
    """Cria uma árvore mínima de `arkhe-chain` com proto canônico e docker-compose."""
    _write_file(chain_dir, str(PROTO_REL), CANONICAL_PROTO_FIXTURE + "\n")
    _write_file(chain_dir, str(COMPOSE_REL), "services: {}\n")

    if not with_git_history:
        return {"canonical": contract.DEFAULT_MIN_CANONICAL_PROTO_SHA}

    _git(chain_dir, "init")
    _git(chain_dir, "config", "user.name", "Arkhe Test")
    _git(chain_dir, "config", "user.email", "test@arkhe.local")
    _git(chain_dir, "add", ".")
    _git(chain_dir, "commit", "-m", "chore: initial proto")
    old_sha = _git(chain_dir, "rev-parse", "HEAD")

    _write_file(
        chain_dir,
        "integration/arkhe-federation-proto/Cargo.toml",
        '[package]\nname = "arkhe-federation-proto"\nversion = "0.1.0"\n',
    )
    _git(chain_dir, "add", ".")
    _git(chain_dir, "commit", "-m", "feat: canonical proto update")
    canonical_sha = _git(chain_dir, "rev-parse", "HEAD")

    _write_file(chain_dir, "README.md", "# arkhe-chain\n")
    _git(chain_dir, "add", "README.md")
    _git(chain_dir, "commit", "-m", "docs: update readme after proto commit")
    descendant_sha = _git(chain_dir, "rev-parse", "HEAD")

    return {
        "old": old_sha,
        "canonical": canonical_sha,
        "descendant": descendant_sha,
    }


def _write_consumer_repos(
    workspace: Path,
    *,
    arkhe_rev: str,
    integration_tests_rev: str,
    jules_daemon_rev: str,
    repo_url: str = contract.CANONICAL_CHAIN_REPO_URL,
) -> tuple[Path, Path]:
    arkhe_dir = workspace / "arkhe"
    quadratic_dir = workspace / "quadratic-agi"

    _write_file(
        arkhe_dir,
        "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
        (
            '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
            "[dependencies]\n"
            f'arkhe-federation-proto = {{ git = "{repo_url}", rev = "{arkhe_rev}", '
            'default-features = false, features = ["ring"] }\n'
        ),
    )
    _write_file(
        quadratic_dir,
        "arkhe/crates/integration-tests/Cargo.toml",
        (
            '[package]\nname = "integration-tests"\nversion = "0.1.0"\n\n'
            "[dev-dependencies]\n"
            f'arkhe-federation-proto = {{ git = "{repo_url}", rev = "{integration_tests_rev}", '
            'default-features = false, features = ["ring"] }\n'
        ),
    )
    _write_file(
        quadratic_dir,
        "arkhe-jules/crates/arkhe-jules-daemon/Cargo.toml",
        (
            '[package]\nname = "arkhe-jules-daemon"\nversion = "0.1.0"\n\n'
            "[dependencies]\n"
            f'arkhe-federation-proto = {{ git = "{repo_url}", rev = "{jules_daemon_rev}", '
            'default-features = false, features = ["ring"] }\n'
        ),
    )
    return arkhe_dir, quadratic_dir


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        rc = contract.main(argv)
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


def test_ood_hold_state_enum_consistent_across_federation() -> None:
    """Valida consistência canônica de `enum OodHoldState` e rejeição fail-closed em omissão ou divergência."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        arkhe_dir, chain_dir = _prepare_federation_fixture(tmp_root)
        proto_path = chain_dir / PROTO_REL
        lib_rs_path = chain_dir / LIB_RS_REL
        original_proto = proto_path.read_text(encoding="utf-8")
        original_lib_rs = lib_rs_path.read_text(encoding="utf-8")

        # 1. Contrato canônico real do repositório deve passar e reportar variantes e mensagens de OodHoldState.
        code, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code == 0, (
            f"esperava sucesso no contrato canônico, obtido code={code}, stderr={stderr}"
        )
        payload = json.loads(stdout)
        assert payload["status"] == "ok"
        assert payload["ood_hold_state_variants"] == 4, (
            f"esperava 4 variantes canônicas de OodHoldState, obtido: {payload}"
        )
        assert payload["ood_hold_state_messages"] == 3, (
            f"esperava 3 mensagens de federação com OodHoldState, obtido: {payload}"
        )

        # 2. Omitir `enum OodHoldState` deve falhar em modo fail-closed.
        proto_without_enum = re.sub(
            r"enum\s+OodHoldState\s*\{[^}]*\}",
            "",
            original_proto,
            count=1,
            flags=re.DOTALL,
        )
        assert proto_without_enum != original_proto
        proto_path.write_text(proto_without_enum, encoding="utf-8")
        code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code != 0, "omitir enum OodHoldState deve falhar em modo fail-closed"
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"

        # 3. Divergência de variante ou tag numérico em `enum OodHoldState` deve falhar em modo fail-closed.
        divergent_tag_proto = original_proto.replace(
            "OOD_HOLD_STATE_OOD_HOLD = 2;",
            "OOD_HOLD_STATE_OOD_HOLD = 9;",
        )
        assert divergent_tag_proto != original_proto
        proto_path.write_text(divergent_tag_proto, encoding="utf-8")
        code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code != 0, "tag divergente em OodHoldState deve falhar em modo fail-closed"
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"

        extra_variant_proto = original_proto.replace(
            "OOD_HOLD_STATE_QUARANTINED = 3;",
            "OOD_HOLD_STATE_QUARANTINED = 3;\n  OOD_HOLD_STATE_DRIFT = 4;",
        )
        proto_path.write_text(extra_variant_proto, encoding="utf-8")
        code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code != 0, (
            "variante extra divergente em OodHoldState deve falhar em modo fail-closed"
        )
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"

        # 4. Omitir `OodHoldState ood_hold_state` em qualquer mensagem federada obrigatória deve falhar.
        for field_decl in (
            "OodHoldState ood_hold_state = 14;",
            "OodHoldState ood_hold_state = 9;",
        ):
            missing_field_proto = original_proto.replace(field_decl, "", 1)
            assert missing_field_proto != original_proto
            proto_path.write_text(missing_field_proto, encoding="utf-8")
            code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
            assert code != 0, f"omitir '{field_decl}' deve falhar em modo fail-closed"
            assert "ood_hold_state" in stderr, f"erro deve citar ood_hold_state, obtido: {stderr}"

        # 5. Regressão para string livre de status de hold/saúde deve falhar em modo fail-closed.
        free_string_proto = original_proto.replace(
            "OodHoldState ood_hold_state = 9;",
            "string ood_hold_state = 9;",
        )
        proto_path.write_text(free_string_proto, encoding="utf-8")
        code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code != 0, "string livre ood_hold_state deve falhar em modo fail-closed"
        assert "ood_hold_state" in stderr, f"erro deve citar ood_hold_state, obtido: {stderr}"

        # 6. Remover re-exportação de `OodHoldState` em `arkhe-federation-proto/src/lib.rs` deve falhar.
        proto_path.write_text(original_proto, encoding="utf-8")
        lib_without_export = original_lib_rs.replace("OodHoldState, ", "")
        assert lib_without_export != original_lib_rs
        lib_rs_path.write_text(lib_without_export, encoding="utf-8")
        code, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
        assert code != 0, (
            "remover re-exportação Rust de OodHoldState deve falhar em modo fail-closed"
        )
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"


def test_rejects_divergent_federation_proto_pin_across_consumers() -> None:
    """Rejeita divergência de pin `arkhe-federation-proto` entre `arkhe` e `quadratic-agi`."""
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        chain_dir = workspace / "arkhe-chain"
        shas = _init_chain_fixture(chain_dir, with_git_history=True)

        # Mesmo que ambos os commits incluam o commit canônico do proto, pins divergentes devem falhar.
        arkhe_dir, quadratic_dir = _write_consumer_repos(
            workspace,
            arkhe_rev=shas["canonical"],
            integration_tests_rev=shas["canonical"],
            jules_daemon_rev=shas["descendant"],
        )

        rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
        assert rc == 1, f"expected failure on divergent pins, got rc={rc}, stderr={stderr}"
        assert "divergent arkhe-federation-proto pins across consumers" in stderr, stderr
        assert "arkhe-jules/crates/arkhe-jules-daemon/Cargo.toml" in stderr, stderr


def test_breaking_field_tag_change_rejected() -> None:
    """Renumeração de tag, mudança de tipo, renomeação de campo/enum ou remoção de RPC deve falhar."""
    base_proto = (REPO_ROOT / PROTO_REL).read_text(encoding="utf-8")

    # 1. Renumeração de tag em WorkIntent.prompt (9 -> 99) deve emitir PROTO_FIELD_TAG_CHANGED.
    renumbered_proto = base_proto.replace("string prompt = 9;", "string prompt = 99;", 1)
    assert renumbered_proto != base_proto
    tag_diffs = contract.diff_proto_compatibility(base_proto, renumbered_proto)
    assert any(
        d.code == "PROTO_FIELD_TAG_CHANGED" and d.symbol == "WorkIntent.prompt" for d in tag_diffs
    ), f"esperava PROTO_FIELD_TAG_CHANGED para WorkIntent.prompt, obtido: {tag_diffs}"

    # 2. Alteração de tipo de campo (uint64 -> string) deve emitir PROTO_FIELD_TYPE_CHANGED.
    retyped_proto = base_proto.replace("uint64 lamport = 1;", "string lamport = 1;", 1)
    assert retyped_proto != base_proto
    type_diffs = contract.diff_proto_compatibility(base_proto, retyped_proto)
    assert any(
        d.code == "PROTO_FIELD_TYPE_CHANGED" and d.symbol == "LogicalClock.lamport"
        for d in type_diffs
    ), f"esperava PROTO_FIELD_TYPE_CHANGED para LogicalClock.lamport, obtido: {type_diffs}"

    # 3. Renomeação de campo mantendo o mesmo tag (quebra WIRE_JSON) deve emitir PROTO_FIELD_NAME_CHANGED.
    renamed_proto = base_proto.replace("string tau_label = 1;", "string tau_tag = 1;", 1)
    assert renamed_proto != base_proto
    name_diffs = contract.diff_proto_compatibility(base_proto, renamed_proto)
    assert any(
        d.code == "PROTO_FIELD_NAME_CHANGED" and d.symbol == "AcalEpistemicAttestation.tau_label"
        for d in name_diffs
    ), f"esperava PROTO_FIELD_NAME_CHANGED, obtido: {name_diffs}"

    # 4. Remoção de RPC deve emitir PROTO_RPC_REMOVED.
    removed_rpc_proto = base_proto.replace(
        "  rpc Propose(ProposeRequest) returns (ProposeResponse);\n",
        "",
        1,
    )
    assert removed_rpc_proto != base_proto
    rpc_diffs = contract.diff_proto_compatibility(base_proto, removed_rpc_proto)
    assert any(
        d.code == "PROTO_RPC_REMOVED" and d.symbol == "CognitionService.Propose" for d in rpc_diffs
    ), f"esperava PROTO_RPC_REMOVED para CognitionService.Propose, obtido: {rpc_diffs}"

    # 5. Mudança puramente aditiva (novo campo com tag livre + novo RPC) deve passar.
    additive_proto = base_proto.replace(
        "  LogicalClock logical_clock = 13;\n}",
        "  LogicalClock logical_clock = 13;\n  string trace_id = 14;\n}",
        1,
    ).replace(
        "  rpc Propose(ProposeRequest) returns (ProposeResponse);\n}",
        "  rpc Propose(ProposeRequest) returns (ProposeResponse);\n"
        "  rpc HealthCheck(ProposeRequest) returns (ProposeResponse);\n}",
        1,
    )
    assert additive_proto != base_proto
    additive_diffs = contract.diff_proto_compatibility(base_proto, additive_proto)
    assert additive_diffs == [], (
        f"mudança aditiva em federation.proto deveria passar: {additive_diffs}"
    )


class VerifyFederationContractTest(unittest.TestCase):
    def test_ood_hold_state_enum_consistent_across_federation(self) -> None:
        test_ood_hold_state_enum_consistent_across_federation()

    def test_rejects_divergent_federation_proto_pin_across_consumers(self) -> None:
        test_rejects_divergent_federation_proto_pin_across_consumers()

    def test_breaking_field_tag_change_rejected(self) -> None:
        test_breaking_field_tag_change_rejected()

    def test_cli_check_breaking_git_ref_and_buf_yaml(self) -> None:
        buf_yaml = REPO_ROOT / contract.CANONICAL_BUF_YAML_RELPATH
        self.assertTrue(buf_yaml.is_file(), f"buf.yaml canônico ausente: {buf_yaml}")
        self.assertIn("WIRE_JSON", buf_yaml.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            chain_dir = Path(tmp) / "arkhe-chain"
            shutil.copy2(
                REPO_ROOT / PROTO_REL,
                _write_file(chain_dir, str(PROTO_REL), ""),
            )
            shutil.copy2(
                buf_yaml,
                _write_file(chain_dir, contract.CANONICAL_BUF_YAML_RELPATH, ""),
            )
            _git(chain_dir, "init")
            _git(chain_dir, "config", "user.name", "Arkhe Test")
            _git(chain_dir, "config", "user.email", "test@arkhe.local")
            _git(chain_dir, "add", ".")
            _git(chain_dir, "commit", "-m", "chore: base proto")
            base_sha = _git(chain_dir, "rev-parse", "HEAD")

            # 1. Sem alterações -> exit 0, status ok.
            rc, stdout, stderr = _run_main(
                ["--check-breaking", base_sha, "--chain-dir", str(chain_dir)]
            )
            self.assertEqual(rc, 0, msg=stderr)
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertTrue(payload["buf_yaml_present"])

            # 2. Renumeração de tag -> exit 1 sem --allow-breaking.
            proto_path = chain_dir / PROTO_REL
            original = proto_path.read_text(encoding="utf-8")
            proto_path.write_text(
                original.replace("string prompt = 9;", "string prompt = 99;", 1),
                encoding="utf-8",
            )
            rc, stdout, stderr = _run_main(
                ["--check-breaking", base_sha, "--chain-dir", str(chain_dir)]
            )
            self.assertEqual(rc, 1)
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], "breaking_rejected")
            self.assertTrue(
                any(
                    item["code"] == "PROTO_FIELD_TAG_CHANGED"
                    for item in payload["breaking_changes"]
                )
            )

            # 3. Com --allow-breaking -> exit 0, status breaking_allowed.
            rc_allow, stdout_allow, _stderr_allow = _run_main(
                ["--check-breaking", base_sha, "--allow-breaking", "--chain-dir", str(chain_dir)]
            )
            self.assertEqual(rc_allow, 0)
            self.assertEqual(json.loads(stdout_allow)["status"], "breaking_allowed")

            # 4. base_ref inexistente -> fail-closed (PROTO_INVALID_BASE_REF).
            rc_bad, stdout_bad, _ = _run_main(
                ["--check-breaking", "refs/heads/nonexistent-ref", "--chain-dir", str(chain_dir)]
            )
            self.assertEqual(rc_bad, 1)
            self.assertEqual(
                json.loads(stdout_bad)["breaking_changes"][0]["code"],
                "PROTO_INVALID_BASE_REF",
            )

    def test_rejects_obsolete_pin_relative_to_canonical_proto_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            shas = _init_chain_fixture(chain_dir, with_git_history=True)

            # Todos os consumidores convergem no mesmo SHA, porém anterior ao commit canônico do proto.
            arkhe_dir, quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=shas["old"],
                integration_tests_rev=shas["old"],
                jules_daemon_rev=shas["old"],
            )

            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("obsolete arkhe-federation-proto rev", stderr)
            self.assertIn(shas["canonical"], stderr)

    def test_accepts_converged_pins_at_canonical_and_descendant_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            shas = _init_chain_fixture(chain_dir, with_git_history=True)

            for target_sha in (shas["canonical"], shas["descendant"]):
                arkhe_dir, quadratic_dir = _write_consumer_repos(
                    workspace,
                    arkhe_rev=target_sha,
                    integration_tests_rev=target_sha,
                    jules_daemon_rev=target_sha,
                )

                rc, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
                self.assertEqual(rc, 0, msg=stderr)
                payload = json.loads(stdout)
                self.assertEqual(payload["status"], "ok")
                self.assertEqual(payload["min_canonical_proto_sha"], shas["canonical"])
                self.assertEqual(len(payload["pinned_proto_revs"]), 3)
                self.assertEqual(set(payload["pinned_proto_revs"].values()), {target_sha})

    def test_auto_discovers_sibling_quadratic_agi_repo_with_two_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            shas = _init_chain_fixture(chain_dir, with_git_history=True)

            arkhe_dir, _quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=shas["canonical"],
                integration_tests_rev=shas["canonical"],
                jules_daemon_rev=shas["old"],
            )

            # Invocação legada de 2 argumentos ainda descobre ../quadratic-agi e falha na divergência.
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("divergent arkhe-federation-proto pins across consumers", stderr)
            self.assertIn("obsolete arkhe-federation-proto rev", stderr)

    def test_rejects_wrong_git_repository_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            shas = _init_chain_fixture(chain_dir, with_git_history=False)

            arkhe_dir, quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=shas["canonical"],
                integration_tests_rev=shas["canonical"],
                jules_daemon_rev=shas["canonical"],
                repo_url="https://github.com/example/forked-arkhe-chain",
            )

            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn(contract.CANONICAL_CHAIN_REPO_URL, stderr)


if __name__ == "__main__":
    unittest.main()
