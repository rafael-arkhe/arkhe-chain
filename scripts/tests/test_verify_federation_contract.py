"""Testes de contrato para sincronismo cross-repo de pins em scripts/verify_federation_contract.py."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_federation_contract as contract  # noqa: E402

CANONICAL_PROTO_FIXTURE = "\n".join(
    [
        *contract.REQUIRED_MESSAGES,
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


def _init_chain_fixture(
    chain_dir: Path,
    *,
    with_git_history: bool = False,
) -> dict[str, str]:
    """Cria uma árvore mínima de `arkhe-chain` com proto canônico e docker-compose."""
    proto_rel = "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    _write_file(chain_dir, proto_rel, CANONICAL_PROTO_FIXTURE + "\n")
    _write_file(chain_dir, "deploy/federation/docker-compose.yml", "services: {}\n")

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


class VerifyFederationContractTest(unittest.TestCase):
    def test_rejects_divergent_federation_proto_pin_across_consumers(self) -> None:
        test_rejects_divergent_federation_proto_pin_across_consumers()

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
