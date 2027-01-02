"""Testes consumidores fail-closed para `scripts/verify_federation_contract.py` (pins cross-repo e `enum OodHoldState`)."""

from __future__ import annotations

import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_federation_contract as contract  # noqa: E402
import verify_photonic_receipt_v1_h5 as photonic_wrapper  # noqa: E402

PROTO_REL = Path("integrations/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto")
LIB_RS_REL = Path("integrations/arkhe-federation-proto/src/lib.rs")
COMPOSE_REL = Path("deploy/federation/docker-compose.yml")

_OOD_HOLD_MESSAGES = {
    "message CoherenceReport": "message CoherenceReport { OodHoldState ood_hold_state = 14; }",
    "message NetworkQuarantineOrder": "message NetworkQuarantineOrder { OodHoldState ood_hold_state = 14; }",
    "message QuarantineAck": "message QuarantineAck { OodHoldState ood_hold_state = 9; }",
    "message WorkloadIdentityBinding": (
        "message WorkloadIdentityBinding { "
        + " ".join(contract.REQUIRED_WORKLOAD_IDENTITY_BINDING_FIELDS)
        + " }"
    ),
    "message CommitCertificate": (
        "message CommitCertificate { WorkloadIdentityBinding workload_identity = 10; }"
    ),
    "message CrossValidationAttestation": (
        "message CrossValidationAttestation { WorkloadIdentityBinding workload_identity = 11; }"
    ),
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
        "integrations/arkhe-federation-proto/Cargo.toml",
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


def test_eval_harness_contract_matches_across_repos() -> None:
    """Valida paridade fail-closed do contrato de harness único OOD entre arkhe-chain e quadratic-agi/manifesto federado."""
    rule = contract.HarnessContractParity()
    canonical_manifest = rule.canonical_manifest_payload()
    harness_rel = contract.CANONICAL_OOD_HARNESS_CONTRACT_RELPATH

    # 1. Repositório real arkhe-chain deve conter manifesto canônico alinhado ao código-fonte e ao digest.
    real_errors, real_report = rule.verify(REPO_ROOT)
    assert real_errors == [], (
        f"esperava paridade válida no repositório canônico arkhe-chain, obtido erros: {real_errors}"
    )
    assert real_report["status"] == "ok"
    assert real_report["schema_version"] == contract.HARNESS_CONTRACT_SCHEMA_VERSION
    assert real_report["harness_code_hash"] == canonical_manifest["harness_code_hash"]
    assert real_report["contract_digest"] == canonical_manifest["contract_digest"]

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        chain_dir = workspace / "arkhe-chain"
        shas = _init_chain_fixture(chain_dir, with_git_history=True)
        arkhe_dir, quadratic_dir = _write_consumer_repos(
            workspace,
            arkhe_rev=shas["canonical"],
            integration_tests_rev=shas["canonical"],
            jules_daemon_rev=shas["canonical"],
        )

        # Instala o manifesto canônico em arkhe-chain e quadratic-agi + código-fonte real do harness.
        _write_file(
            chain_dir,
            harness_rel,
            json.dumps(canonical_manifest, indent=2, sort_keys=True) + "\n",
        )
        shutil.copy2(
            REPO_ROOT / contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH,
            _write_file(chain_dir, contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH, ""),
        )
        peer_manifest_path = _write_file(
            quadratic_dir,
            harness_rel,
            json.dumps(canonical_manifest, indent=2, sort_keys=True) + "\n",
        )

        # 2. Execução CLI completa com contratos idênticos entre arkhe-chain e quadratic-agi deve passar.
        rc, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
        assert rc == 0, f"esperava sucesso na paridade cross-repo, obtido rc={rc}, stderr={stderr}"
        payload = json.loads(stdout)
        assert payload["status"] == "ok"
        parity_report = payload["harness_contract_parity"]
        assert parity_report["status"] == "ok"
        assert parity_report["parity_mode"] == "cross_repo"
        assert parity_report["contract_digest"] == canonical_manifest["contract_digest"]
        assert parity_report["harness_code_hash"] == canonical_manifest["harness_code_hash"]

        # 3. Divergência de schema_version em quadratic-agi deve falhar em modo fail-closed.
        divergent_schema = dict(canonical_manifest)
        divergent_schema["schema_version"] = "arkhe.f3.unified-ood-harness.v999"
        divergent_schema["contract_digest"] = rule.compute_contract_digest(divergent_schema)
        peer_manifest_path.write_text(json.dumps(divergent_schema, indent=2), encoding="utf-8")
        rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
        assert rc == 1, "divergência de schema_version entre repositórios deve falhar fail-closed"
        assert "schema_version" in stderr, stderr

        # 4. Omissão de campo obrigatório em required_record_fields deve falhar em modo fail-closed.
        missing_record_field = dict(canonical_manifest)
        missing_record_field["required_record_fields"] = [
            field
            for field in contract.REQUIRED_OOD_HARNESS_RECORD_FIELDS
            if field != "execution_digest"
        ]
        missing_record_field["contract_digest"] = rule.compute_contract_digest(missing_record_field)
        peer_manifest_path.write_text(json.dumps(missing_record_field, indent=2), encoding="utf-8")
        rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
        assert rc == 1, "omissão de campo obrigatório em required_record_fields deve falhar"
        assert "execution_digest" in stderr or "required_record_fields" in stderr, stderr

        # 5. Digest adulterado em manifesto federado explícito (--harness-manifest) deve falhar.
        peer_manifest_path.write_text(json.dumps(canonical_manifest, indent=2), encoding="utf-8")
        tampered_manifest = dict(canonical_manifest)
        tampered_manifest["contract_digest"] = "0" * 64
        federated_manifest = workspace / "federated-harness-manifest.json"
        federated_manifest.write_text(json.dumps(tampered_manifest, indent=2), encoding="utf-8")
        rc, _stdout, stderr = _run_main(
            [
                str(arkhe_dir),
                str(chain_dir),
                str(quadratic_dir),
                "--harness-manifest",
                str(federated_manifest),
            ]
        )
        assert rc == 1, "contract_digest adulterado em manifesto federado deve falhar fail-closed"
        assert "contract_digest" in stderr, stderr

        # 6. Habilitar plugins por domínio no peer deve falhar em modo fail-closed.
        plugins_enabled = dict(canonical_manifest)
        plugins_enabled["domain_specific_plugins_allowed"] = True
        plugins_enabled["contract_digest"] = rule.compute_contract_digest(plugins_enabled)
        peer_manifest_path.write_text(json.dumps(plugins_enabled, indent=2), encoding="utf-8")
        rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
        assert rc == 1, "domain_specific_plugins_allowed=true deve falhar fail-closed"
        assert "domain_specific_plugins_allowed" in stderr, stderr

        # 7. Modo standalone --check-harness-parity deve passar quando restaurado e falhar se ausente.
        peer_manifest_path.write_text(json.dumps(canonical_manifest, indent=2), encoding="utf-8")
        rc, stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
                "--quadratic-agi-dir",
                str(quadratic_dir),
            ]
        )
        assert rc == 0, (
            f"esperava sucesso em --check-harness-parity, obtido rc={rc}, stderr={stderr}"
        )
        standalone_payload = json.loads(stdout)
        assert standalone_payload["status"] == "ok"
        assert standalone_payload["contract_digest"] == canonical_manifest["contract_digest"]

        (chain_dir / harness_rel).unlink()
        rc, _stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
            ]
        )
        assert rc == 1, "ausência do manifesto canônico em --check-harness-parity deve falhar"
        assert harness_rel in stderr, stderr


def test_check_harness_parity_detects_vector_mirror_drift() -> None:
    """Valida guarda SHA-256 fail-closed para espelhos federados acal_conformance e afir_mldsa65."""
    rule = contract.HarnessContractParity()
    canonical_manifest = rule.canonical_manifest_payload()
    harness_rel = contract.CANONICAL_OOD_HARNESS_CONTRACT_RELPATH

    acal_chain_rel = "cognition/conformance/acal_conformance_vectors.v1.json"
    acal_quad_rel = "tests/vectors/acal_conformance_v1.json"
    afir_rel = "tests/vectors/afir_mldsa65_v1.json"

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        chain_dir = workspace / "arkhe-chain"
        quadratic_dir = workspace / "quadratic-agi"

        _write_file(
            chain_dir,
            harness_rel,
            json.dumps(canonical_manifest, indent=2, sort_keys=True) + "\n",
        )
        shutil.copy2(
            REPO_ROOT / contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH,
            _write_file(chain_dir, contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH, ""),
        )
        _write_file(
            quadratic_dir,
            harness_rel,
            json.dumps(canonical_manifest, indent=2, sort_keys=True) + "\n",
        )

        acal_bytes = (REPO_ROOT / acal_chain_rel).read_bytes()
        afir_bytes = (REPO_ROOT / afir_rel).read_bytes()

        chain_acal = chain_dir / acal_chain_rel
        quad_acal = quadratic_dir / acal_quad_rel
        chain_afir = chain_dir / afir_rel
        quad_afir = quadratic_dir / afir_rel

        for path, data in (
            (chain_acal, acal_bytes),
            (quad_acal, acal_bytes),
            (chain_afir, afir_bytes),
            (quad_afir, afir_bytes),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        # 1. Espelhos idênticos byte a byte devem passar e reportar SHA-256 dos dois domínios.
        rc, stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
                "--quadratic-agi-dir",
                str(quadratic_dir),
            ]
        )
        assert rc == 0, f"esperava paridade válida de vetores, obtido rc={rc}, stderr={stderr}"
        payload = json.loads(stdout)
        assert payload["status"] == "ok"
        mirrors = payload.get("vector_mirror_parity")
        assert isinstance(mirrors, dict), f"vector_mirror_parity ausente no relatório: {payload}"
        assert set(mirrors.keys()) >= {"acal_conformance", "afir_mldsa65"}, mirrors
        assert mirrors["acal_conformance"]["match"] is True
        assert mirrors["afir_mldsa65"]["match"] is True
        assert (
            mirrors["acal_conformance"]["chain_sha256"]
            == mirrors["acal_conformance"]["quadratic_sha256"]
        )
        assert (
            mirrors["afir_mldsa65"]["chain_sha256"] == mirrors["afir_mldsa65"]["quadratic_sha256"]
        )

        # 2. Drift em quadratic-agi/tests/vectors/acal_conformance_v1.json deve falhar fail-closed.
        quad_acal.write_bytes(acal_bytes + b"\n")
        rc, _stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
                "--quadratic-agi-dir",
                str(quadratic_dir),
            ]
        )
        assert rc == 1, "drift em acal_conformance_v1.json deve falhar fail-closed"
        assert "acal_conformance" in stderr, stderr
        assert "SHA-256" in stderr, stderr
        quad_acal.write_bytes(acal_bytes)

        # 3. Drift em arkhe-chain/tests/vectors/afir_mldsa65_v1.json deve falhar fail-closed.
        chain_afir.write_bytes(afir_bytes + b" ")
        rc, _stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
                "--quadratic-agi-dir",
                str(quadratic_dir),
            ]
        )
        assert rc == 1, "drift em afir_mldsa65_v1.json deve falhar fail-closed"
        assert "afir_mldsa65" in stderr, stderr
        assert "SHA-256" in stderr, stderr
        chain_afir.write_bytes(afir_bytes)

        # 4. Espelho ausente em um dos repositórios deve falhar fail-closed.
        quad_afir.unlink()
        rc, _stdout, stderr = _run_main(
            [
                "--check-harness-parity",
                "--chain-dir",
                str(chain_dir),
                "--quadratic-agi-dir",
                str(quadratic_dir),
            ]
        )
        assert rc == 1, "espelho afir_mldsa65 ausente em quadratic-agi deve falhar fail-closed"
        assert "afir_mldsa65" in stderr, stderr


class VerifyFederationContractTest(unittest.TestCase):
    def test_ood_hold_state_enum_consistent_across_federation(self) -> None:
        test_ood_hold_state_enum_consistent_across_federation()

    def test_rejects_divergent_federation_proto_pin_across_consumers(self) -> None:
        test_rejects_divergent_federation_proto_pin_across_consumers()

    def test_breaking_field_tag_change_rejected(self) -> None:
        test_breaking_field_tag_change_rejected()

    def test_eval_harness_contract_matches_across_repos(self) -> None:
        test_eval_harness_contract_matches_across_repos()

    def test_check_harness_parity_detects_vector_mirror_drift(self) -> None:
        test_check_harness_parity_detects_vector_mirror_drift()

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

    def test_resolves_workspace_inherited_federation_proto_pin_fail_closed(self) -> None:
        """Valida resolução fail-closed de `workspace = true` em `quadratic-agi` e `arkhe`."""
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            shas = _init_chain_fixture(chain_dir, with_git_history=True)
            repo_url = contract.CANONICAL_CHAIN_REPO_URL

            arkhe_dir = workspace / "arkhe"
            quadratic_dir = workspace / "quadratic-agi"

            # Crates consumidores herdam `arkhe-federation-proto` via `workspace = true`
            # (tanto tabela inline quanto sintaxe pontuada `.workspace = true`).
            _write_file(
                arkhe_dir,
                "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
                (
                    '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    "arkhe-federation-proto = { workspace = true }\n"
                ),
            )
            _write_file(
                quadratic_dir,
                "arkhe/crates/integration-tests/Cargo.toml",
                (
                    '[package]\nname = "integration-tests"\nversion = "0.1.0"\n\n'
                    "[dev-dependencies]\n"
                    "arkhe-federation-proto.workspace = true\n"
                ),
            )
            _write_file(
                quadratic_dir,
                "arkhe-jules/crates/arkhe-jules-daemon/Cargo.toml",
                (
                    '[package]\nname = "arkhe-jules-daemon"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    "arkhe-federation-proto = { workspace = true }\n"
                ),
            )

            def _write_ws(root: Path, relpath: str, rev: str, url: str = repo_url) -> Path:
                return _write_file(
                    root,
                    relpath,
                    (
                        '[workspace]\nresolver = "2"\n\n'
                        "[workspace.dependencies]\n"
                        f'arkhe-federation-proto = {{ git = "{url}", rev = "{rev}", '
                        'default-features = false, features = ["ring"] }\n'
                    ),
                )

            # 1. Convergência com workspace em `arkhe/safe-core-monorepo/Cargo.toml` e `quadratic-agi/Cargo.toml`.
            arkhe_sub_ws = _write_ws(arkhe_dir, "safe-core-monorepo/Cargo.toml", shas["descendant"])
            quad_ws = _write_ws(quadratic_dir, "Cargo.toml", shas["descendant"])

            rc, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 0, msg=stderr)
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(len(payload["pinned_proto_revs"]), 3)
            self.assertEqual(set(payload["pinned_proto_revs"].values()), {shas["descendant"]})

            # 2. Divergência de SHA entre `[workspace.dependencies]` de `arkhe/safe-core-monorepo` e `quadratic-agi` falha.
            _write_ws(arkhe_dir, "safe-core-monorepo/Cargo.toml", shas["canonical"])
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("divergent arkhe-federation-proto pins across consumers", stderr)

            # 3. Também resolve quando o workspace consolidado vive na raiz `arkhe/Cargo.toml`.
            arkhe_sub_ws.unlink()
            arkhe_root_ws = _write_ws(arkhe_dir, "Cargo.toml", shas["descendant"])
            rc, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(
                set(json.loads(stdout)["pinned_proto_revs"].values()),
                {shas["descendant"]},
            )

            # 4. SHA obsoleto em `[workspace.dependencies]` falha fail-closed.
            _write_ws(arkhe_dir, "Cargo.toml", shas["old"])
            _write_ws(quadratic_dir, "Cargo.toml", shas["old"])
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("obsolete arkhe-federation-proto rev", stderr)
            self.assertIn("[workspace.dependencies]", stderr)

            # 5. Ausência de `arkhe-federation-proto` em `[workspace.dependencies]` falha fail-closed.
            _write_ws(arkhe_dir, "Cargo.toml", shas["descendant"])
            quad_ws.write_text(
                '[workspace]\nresolver = "2"\n\n[workspace.dependencies]\n', encoding="utf-8"
            )
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("workspace inheritance failed", stderr)
            self.assertIn("missing from quadratic-agi/Cargo.toml[workspace.dependencies]", stderr)

            # 6. Omissão de `git` ou `rev` em `[workspace.dependencies].arkhe-federation-proto` falha fail-closed.
            quad_ws.write_text(
                (
                    '[workspace]\nresolver = "2"\n\n'
                    "[workspace.dependencies]\n"
                    f'arkhe-federation-proto = {{ rev = "{shas["descendant"]}" }}\n'
                ),
                encoding="utf-8",
            )
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn(f"must point to {repo_url}", stderr)

            quad_ws.write_text(
                (
                    '[workspace]\nresolver = "2"\n\n'
                    "[workspace.dependencies]\n"
                    f'arkhe-federation-proto = {{ git = "{repo_url}" }}\n'
                ),
                encoding="utf-8",
            )
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("must pin an explicit git commit SHA", stderr)

            # 7. Ausência de `Cargo.toml` com `[workspace]` ancestral dentro do repo falha fail-closed.
            _write_ws(quadratic_dir, "Cargo.toml", shas["descendant"])
            arkhe_root_ws.unlink()
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("workspace inheritance failed", stderr)
            self.assertIn("no enclosing workspace Cargo.toml with [workspace]", stderr)

            # 8. `workspace = false` ou combinação conflitante `workspace = true` + `rev` falha fail-closed.
            _write_ws(arkhe_dir, "Cargo.toml", shas["descendant"])
            _write_file(
                arkhe_dir,
                "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
                (
                    '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    "arkhe-federation-proto = { workspace = false }\n"
                ),
            )
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("invalid workspace inheritance", stderr)

            _write_file(
                arkhe_dir,
                "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml",
                (
                    '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    f'arkhe-federation-proto = {{ workspace = true, rev = "{shas["descendant"]}" }}\n'
                ),
            )
            rc, _stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir), str(quadratic_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("cannot combine workspace = true with explicit keys", stderr)

    def test_workload_identity_binding_required_in_l9_proofs(self) -> None:
        """Valida rejeição fail-closed quando WorkloadIdentityBinding ou seu vínculo nas provas L9 é omitido."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            arkhe_dir, chain_dir = _prepare_federation_fixture(tmp_root)
            proto_path = chain_dir / PROTO_REL
            original_proto = proto_path.read_text(encoding="utf-8")

            # 1. Contrato canônico real deve passar reportando as 2 provas L9 vinculadas.
            rc, stdout, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
            self.assertEqual(rc, 0, msg=stderr)
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["workload_identity_binding_messages"], 2)

            # 2. Omitir `message WorkloadIdentityBinding` deve falhar em modo fail-closed.
            without_msg = re.sub(
                r"message\s+WorkloadIdentityBinding\s*\{[^}]*\}",
                "",
                original_proto,
                count=1,
                flags=re.DOTALL,
            )
            self.assertNotEqual(without_msg, original_proto)
            proto_path.write_text(without_msg, encoding="utf-8")
            rc, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
            self.assertNotEqual(rc, 0)
            self.assertIn("WorkloadIdentityBinding", stderr)

            # 3. Omitir qualquer campo obrigatório de `WorkloadIdentityBinding` deve falhar.
            for field_decl in contract.REQUIRED_WORKLOAD_IDENTITY_BINDING_FIELDS:
                missing_field = original_proto.replace(field_decl, "", 1)
                self.assertNotEqual(missing_field, original_proto)
                proto_path.write_text(missing_field, encoding="utf-8")
                rc, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
                self.assertNotEqual(rc, 0)
                self.assertIn(field_decl, stderr)

            # 4. Omitir o campo `workload_identity` em CommitCertificate ou CrossValidationAttestation deve falhar.
            for embed_decl in (
                "WorkloadIdentityBinding workload_identity = 10;",
                "WorkloadIdentityBinding workload_identity = 11;",
            ):
                missing_embed = original_proto.replace(embed_decl, "", 1)
                self.assertNotEqual(missing_embed, original_proto)
                proto_path.write_text(missing_embed, encoding="utf-8")
                rc, _, stderr = _run_main([str(arkhe_dir), str(chain_dir)])
                self.assertNotEqual(rc, 0)
                self.assertIn("WorkloadIdentityBinding workload_identity", stderr)

    def test_aaca_conformance_vector_mirror_fail_closed(self) -> None:
        """Valida registro de `aaca_conformance` em `FEDERATED_VECTOR_MIRRORS` e falha imediata em ausência ou divergência."""
        expected_entry = (
            "aaca_conformance",
            "tests/vectors/aaca_conformance_v1.json",
            "tests/vectors/aaca_conformance_v1.json",
        )
        self.assertIn(expected_entry, contract.FEDERATED_VECTOR_MIRRORS)

        canonical_src = REPO_ROOT / "tests/vectors/aaca_conformance_v1.json"
        self.assertTrue(canonical_src.is_file(), f"catálogo canônico ausente: {canonical_src}")

        parity = contract.HarnessContractParity()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            chain_dir = tmp_root / "arkhe-chain"
            quadratic_dir = tmp_root / "quadratic-agi"
            chain_vec = chain_dir / "tests/vectors/aaca_conformance_v1.json"
            quad_vec = quadratic_dir / "tests/vectors/aaca_conformance_v1.json"
            chain_vec.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(canonical_src, chain_vec)

            # 1. Espelho ausente em quadratic-agi deve falhar em modo fail-closed.
            errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
            self.assertTrue(errors)
            self.assertIn("aaca_conformance", report)
            self.assertFalse(report["aaca_conformance"]["match"])
            self.assertIsNone(report["aaca_conformance"]["quadratic_sha256"])

            # 2. Espelho idêntico byte-a-byte deve passar com match=True e mesmo SHA-256.
            quad_vec.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(canonical_src, quad_vec)
            errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
            self.assertEqual(errors, [])
            self.assertTrue(report["aaca_conformance"]["match"])
            self.assertEqual(
                report["aaca_conformance"]["chain_sha256"],
                report["aaca_conformance"]["quadratic_sha256"],
            )

            # 3. Qualquer divergência de byte no espelho deve falhar em modo fail-closed.
            quad_vec.write_bytes(canonical_src.read_bytes() + b"\n")
            errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
            self.assertTrue(errors)
            self.assertFalse(report["aaca_conformance"]["match"])
            self.assertNotEqual(
                report["aaca_conformance"]["chain_sha256"],
                report["aaca_conformance"]["quadratic_sha256"],
            )


def _find_bare_json_loads_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e retorna violações de `json.loads`/`json.load` sem `object_pairs_hook` e `parse_constant`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_load_fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in ("loads", "load"):
                    json_load_fn_aliases.add(alias.asname or alias.name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_json_load_call = False
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("loads", "load")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            is_json_load_call = True
        elif isinstance(node.func, ast.Name) and node.func.id in json_load_fn_aliases:
            is_json_load_call = True
        if not is_json_load_call:
            continue

        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        has_pairs_hook = "object_pairs_hook" in kw_map and not (
            isinstance(kw_map["object_pairs_hook"], ast.Constant)
            and kw_map["object_pairs_hook"].value is None
        )
        has_parse_constant = "parse_constant" in kw_map and not (
            isinstance(kw_map["parse_constant"], ast.Constant)
            and kw_map["parse_constant"].value is None
        )
        if not (has_pairs_hook and has_parse_constant):
            violations.append(f"{filename}:{node.lineno}")
    return violations


def _find_permissive_json_dumps_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e retorna violações de `json.dumps`/`json.dump` sem `allow_nan=False`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_dump_fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in ("dumps", "dump"):
                    json_dump_fn_aliases.add(alias.asname or alias.name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_json_dump_call = False
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("dumps", "dump")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            is_json_dump_call = True
        elif isinstance(node.func, ast.Name) and node.func.id in json_dump_fn_aliases:
            is_json_dump_call = True
        if not is_json_dump_call:
            continue

        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        has_allow_nan_false = (
            "allow_nan" in kw_map
            and isinstance(kw_map["allow_nan"], ast.Constant)
            and kw_map["allow_nan"].value is False
        )
        if not has_allow_nan_false:
            violations.append(f"{filename}:{node.lineno}")
    return violations


class VerifyFederationContractTests(unittest.TestCase):
    """Guarda AST F0.1, contrato JSON estrito/NFC-JCS e cobertura dos 5 espelhos federados."""

    def test_verify_scripts_ast_forbids_bare_json_loads(self) -> None:
        """Guarda estrutural (AST): proíbe `json.loads`/`json.load` nu em verificadores."""
        # Anti-vacuidade: o próprio detector deve sinalizar `json.loads` / `json.load` nu ou incompleto.
        self.assertEqual(
            _find_bare_json_loads_calls("import json\nx = json.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_bare_json_loads_calls("import json\nx = json.load(fp)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_bare_json_loads_calls(
                "from json import loads as jl\nx = jl(raw, parse_constant=fn)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_bare_json_loads_calls(
                "import json\nx = json.loads(raw, object_pairs_hook=hook)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_bare_json_loads_calls(
                "import json\n"
                "x = json.loads(raw, object_pairs_hook=hook, parse_constant=fn)\n"
                "y = json.load(fp, object_pairs_hook=hook, parse_constant=fn)\n",
                "<synthetic>",
            ),
            [],
        )

        verifier_files = sorted(SCRIPTS_DIR.glob("verify_*.py"))
        verify_vectors_path = REPO_ROOT / "verification" / "scripts" / "verify-vectors.py"
        http_egress_guard_path = REPO_ROOT / "verification" / "http_egress_guard.py"
        arkhe_preflight_path = REPO_ROOT / "verification" / "preflight" / "arkhe_preflight.py"
        self.assertTrue(verifier_files, "Nenhum script `scripts/verify_*.py` encontrado")
        self.assertTrue(verify_vectors_path.is_file(), f"Ausente: {verify_vectors_path}")
        self.assertTrue(http_egress_guard_path.is_file(), f"Ausente: {http_egress_guard_path}")
        self.assertTrue(arkhe_preflight_path.is_file(), f"Ausente: {arkhe_preflight_path}")

        audit_targets = [
            *verifier_files,
            verify_vectors_path,
            http_egress_guard_path,
            arkhe_preflight_path,
        ]
        violations: list[str] = []
        for path in audit_targets:
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(_find_bare_json_loads_calls(path.read_text(encoding="utf-8"), rel))

        self.assertEqual(
            violations,
            [],
            "Chamadas diretas a `json.loads`/`json.load` sem `object_pairs_hook` e `parse_constant` "
            "detectadas em verificadores (use `loads_strict_json` / `loads_strict_json_object` de "
            "`verify_federation_contract` ou `strict_json_loads` de `http_egress_guard`): "
            f"{violations}",
        )

    def test_verify_scripts_ast_forbids_permissive_json_dumps(self) -> None:
        """Guarda estrutural (AST): proíbe `json.dumps`/`json.dump` sem `allow_nan=False` em verificadores."""
        # Anti-vacuidade: o próprio detector deve sinalizar `json.dumps` / `json.dump` sem `allow_nan=False`.
        self.assertEqual(
            _find_permissive_json_dumps_calls("import json\nx = json.dumps(obj)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls("import json\njson.dump(obj, fp)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "from json import dumps as jd\nx = jd(obj, sort_keys=True)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "from json import dump as jdump\njdump(obj, fp, allow_nan=True)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "import json\nx = json.dumps(obj, allow_nan=flag)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "import json\nx = json.dumps(obj, allow_nan=0)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "import json\n"
                "x = json.dumps(obj, allow_nan=False)\n"
                "json.dump(obj, fp, allow_nan=False)\n",
                "<synthetic>",
            ),
            [],
        )
        self.assertEqual(
            _find_permissive_json_dumps_calls(
                "from json import dumps as jd, dump as jdump\n"
                "x = jd(obj, allow_nan=False)\n"
                "jdump(obj, fp, allow_nan=False)\n",
                "<synthetic>",
            ),
            [],
        )

        verifier_files = sorted(SCRIPTS_DIR.glob("verify_*.py"))
        verify_vectors_path = REPO_ROOT / "verification" / "scripts" / "verify-vectors.py"
        http_egress_guard_path = REPO_ROOT / "verification" / "http_egress_guard.py"
        arkhe_preflight_path = REPO_ROOT / "verification" / "preflight" / "arkhe_preflight.py"
        self.assertTrue(verifier_files, "Nenhum script `scripts/verify_*.py` encontrado")
        self.assertTrue(verify_vectors_path.is_file(), f"Ausente: {verify_vectors_path}")
        self.assertTrue(http_egress_guard_path.is_file(), f"Ausente: {http_egress_guard_path}")
        self.assertTrue(arkhe_preflight_path.is_file(), f"Ausente: {arkhe_preflight_path}")

        audit_targets = [
            *verifier_files,
            verify_vectors_path,
            http_egress_guard_path,
            arkhe_preflight_path,
        ]
        violations: list[str] = []
        for path in audit_targets:
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(
                _find_permissive_json_dumps_calls(path.read_text(encoding="utf-8"), rel)
            )

        self.assertEqual(
            violations,
            [],
            "Chamadas a `json.dumps`/`json.dump` sem `allow_nan=False` detectadas em "
            f"verificadores (AACA/F0.1 exige serialização JSON estrita): {violations}",
        )

    def test_photonic_receipt_wrapper_enforces_strict_json_f01(self) -> None:
        """Valida fail-closed F0.1 em `verify_photonic_receipt_v1_h5` para saída e entrada JSON."""
        fake_bin = Path("/fake/photonic-h5-verifier")
        invalid_outputs = (
            ("duplicate_raw_key", '{"status": "PASS", "status": "FAIL_CLOSED"}'),
            ("duplicate_nfc_key", '{"caf\\u00e9": 1, "cafe\\u0301": 2, "status": "PASS"}'),
            ("non_finite_nan", '{"status": "PASS", "score": NaN}'),
            ("non_finite_infinity", '{"status": "PASS", "score": Infinity}'),
            ("non_finite_neg_infinity", '{"status": "PASS", "score": -Infinity}'),
            ("non_object_root", "[1, 2, 3]"),
        )
        for case_name, bad_stdout in invalid_outputs:
            with self.subTest(case=case_name):
                fake_proc = subprocess.CompletedProcess(
                    args=[str(fake_bin)],
                    returncode=0,
                    stdout=bad_stdout.encode("utf-8"),
                    stderr=b"",
                )
                with (
                    mock.patch.object(
                        photonic_wrapper, "resolve_verifier_binary", return_value=fake_bin
                    ) as mock_resolve,
                    mock.patch.object(
                        photonic_wrapper.subprocess, "run", return_value=fake_proc
                    ) as mock_run,
                ):
                    verdict = photonic_wrapper.verify_bundle_json_text('{"schema": "v1"}')
                mock_resolve.assert_called_once_with()
                mock_run.assert_called_once()
                self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)
                self.assertEqual(verdict["rejection_codes"], ["VERIFIER_INVALID_OUTPUT"], verdict)

        # Controle positivo: objeto JSON estrito válido deve ser preservado.
        valid_payload = '{"schema": "arkhe-photonic-h5-verification-verdict/v1", "status": "PASS"}'
        valid_proc = subprocess.CompletedProcess(
            args=[str(fake_bin)],
            returncode=0,
            stdout=valid_payload.encode("utf-8"),
            stderr=b"",
        )
        with (
            mock.patch.object(photonic_wrapper, "resolve_verifier_binary", return_value=fake_bin),
            mock.patch.object(photonic_wrapper.subprocess, "run", return_value=valid_proc),
        ):
            ok_verdict = photonic_wrapper.verify_bundle_json_text('{"schema": "v1"}')
        self.assertEqual(ok_verdict["status"], "PASS", ok_verdict)

        # Entrada não-finita em `verify_bundle_dict` deve falhar fechado antes de invocar o binário.
        for label, bad_value in (
            ("nan", float("nan")),
            ("inf", float("inf")),
            ("neg_inf", float("-inf")),
        ):
            with self.subTest(bundle_value=label):
                with mock.patch.object(photonic_wrapper, "verify_bundle_json_text") as mock_verify:
                    verdict = photonic_wrapper.verify_bundle_dict({"x": bad_value})
                mock_verify.assert_not_called()
                self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)
                self.assertEqual(verdict["rejection_codes"], ["INVALID_BUNDLE_TYPE"], verdict)

    def test_photonic_wrapper_cli_fails_closed_on_missing_file_invalid_utf8_and_nonzero_exit(
        self,
    ) -> None:
        """Valida veredito FAIL_CLOSED estruturado para arquivo ausente, UTF-8 inválido e exit != 0."""
        trusted_pk = photonic_wrapper._SELF_TEST_FIXTURE["public_key_hex"]

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)

            # 1. Arquivo inexistente deve retornar código 2 e emitir veredito JSON FAIL_CLOSED sem traceback.
            missing_path = tmp_root / "nao-existe.json"
            stdout_missing = io.StringIO()
            with redirect_stdout(stdout_missing):
                rc_missing = photonic_wrapper.main(
                    ["--bundle", str(missing_path), "--trusted-pubkey-hex", trusted_pk]
                )
            self.assertEqual(rc_missing, 2)
            verdict_missing = contract.loads_strict_json_object(
                stdout_missing.getvalue().strip(),
                context="veredito CLI arquivo ausente",
            )
            self.assertEqual(verdict_missing["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
            self.assertEqual(verdict_missing["status"], "FAIL_CLOSED")
            self.assertTrue(verdict_missing["errors"], verdict_missing)

            # 1b. Arquivo inexistente com --verdict-json deve persistir FAIL_CLOSED via TCB Rust.
            verdict_missing_out = tmp_root / "verdict_missing.json"
            stdout_missing_file = io.StringIO()
            stderr_missing_file = io.StringIO()
            with redirect_stdout(stdout_missing_file), redirect_stderr(stderr_missing_file):
                rc_missing_file = photonic_wrapper.main(
                    [
                        "--bundle",
                        str(missing_path),
                        "--trusted-pubkey-hex",
                        trusted_pk,
                        "--verdict-json",
                        str(verdict_missing_out),
                    ]
                )
            self.assertEqual(rc_missing_file, 2)
            self.assertTrue(verdict_missing_out.is_file())
            persisted_missing = contract.loads_strict_json_object(
                verdict_missing_out.read_text(encoding="utf-8").strip(),
                context="veredito persistido arquivo ausente",
            )
            self.assertEqual(persisted_missing["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
            self.assertEqual(persisted_missing["status"], "FAIL_CLOSED")

            # 2. Arquivo com bytes UTF-8 inválidos deve emitir FAIL_CLOSED estruturado sem traceback.
            bad_utf8_file = tmp_root / "invalido-utf8.bin"
            bad_utf8_file.write_bytes(b"\xff\xfe\x00\x80")
            stdout_bad_file = io.StringIO()
            with redirect_stdout(stdout_bad_file):
                rc_bad_file = photonic_wrapper.main(
                    ["--bundle", str(bad_utf8_file), "--trusted-pubkey-hex", trusted_pk]
                )
            self.assertEqual(rc_bad_file, 2)
            verdict_bad_file = contract.loads_strict_json_object(
                stdout_bad_file.getvalue().strip(),
                context="veredito CLI arquivo UTF-8 inválido",
            )
            self.assertEqual(verdict_bad_file["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
            self.assertEqual(verdict_bad_file["status"], "FAIL_CLOSED")
            self.assertTrue(verdict_bad_file["errors"], verdict_bad_file)

            # 2b. Arquivo UTF-8 inválido com --verdict-json deve persistir FAIL_CLOSED via TCB Rust.
            verdict_bad_utf8_out = tmp_root / "verdict_bad_utf8.json"
            stdout_bad_file_out = io.StringIO()
            stderr_bad_file_out = io.StringIO()
            with redirect_stdout(stdout_bad_file_out), redirect_stderr(stderr_bad_file_out):
                rc_bad_file_out = photonic_wrapper.main(
                    [
                        "--bundle",
                        str(bad_utf8_file),
                        "--trusted-pubkey-hex",
                        trusted_pk,
                        "--verdict-json",
                        str(verdict_bad_utf8_out),
                    ]
                )
            self.assertEqual(rc_bad_file_out, 2)
            self.assertTrue(verdict_bad_utf8_out.is_file())
            persisted_bad_utf8 = contract.loads_strict_json_object(
                verdict_bad_utf8_out.read_text(encoding="utf-8").strip(),
                context="veredito persistido arquivo UTF-8 inválido",
            )
            self.assertEqual(persisted_bad_utf8["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
            self.assertEqual(persisted_bad_utf8["status"], "FAIL_CLOSED")

        # 3. Stdin com bytes UTF-8 inválidos deve emitir FAIL_CLOSED estruturado sem traceback.
        bad_stdin = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\x00\x80"), encoding="utf-8")
        stdout_bad_stdin = io.StringIO()
        with (
            mock.patch.object(photonic_wrapper.sys, "stdin", bad_stdin),
            redirect_stdout(stdout_bad_stdin),
        ):
            rc_bad_stdin = photonic_wrapper.main(
                ["--bundle", "-", "--trusted-pubkey-hex", trusted_pk]
            )
        self.assertEqual(rc_bad_stdin, 2)
        verdict_bad_stdin = contract.loads_strict_json_object(
            stdout_bad_stdin.getvalue().strip(),
            context="veredito CLI stdin UTF-8 inválido",
        )
        self.assertEqual(verdict_bad_stdin["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
        self.assertEqual(verdict_bad_stdin["status"], "FAIL_CLOSED")
        self.assertTrue(verdict_bad_stdin["errors"], verdict_bad_stdin)

        # 4. OSError ao ler stdin deve emitir FAIL_CLOSED estruturado sem traceback.
        class _BrokenStdin:
            def read(self, _size: int = -1) -> bytes:
                raise OSError("pipe quebrado simulado")

        stdout_broken_stdin = io.StringIO()
        with (
            mock.patch.object(photonic_wrapper.sys, "stdin", _BrokenStdin()),
            redirect_stdout(stdout_broken_stdin),
        ):
            rc_broken_stdin = photonic_wrapper.main(
                ["--bundle", "-", "--trusted-pubkey-hex", trusted_pk]
            )
        self.assertEqual(rc_broken_stdin, 2)
        verdict_broken = contract.loads_strict_json_object(
            stdout_broken_stdin.getvalue().strip(),
            context="veredito CLI stdin OSError",
        )
        self.assertEqual(verdict_broken["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)
        self.assertEqual(verdict_broken["status"], "FAIL_CLOSED")
        self.assertTrue(verdict_broken["errors"], verdict_broken)

        # 5. proc.returncode != 0 com stdout PASS deve ser rejeitado com VERIFIER_NONZERO_EXIT.
        fake_bin = Path("/fake/photonic-h5-verifier")
        pass_payload = b'{"schema": "arkhe-photonic-h5-verification-verdict/v1", "status": "PASS"}'
        for rc in (1, 2, -9):
            with self.subTest(returncode=rc):
                nonzero_pass_proc = subprocess.CompletedProcess(
                    args=[str(fake_bin)],
                    returncode=rc,
                    stdout=pass_payload,
                    stderr=b"falha interna simulada",
                )
                with (
                    mock.patch.object(
                        photonic_wrapper, "resolve_verifier_binary", return_value=fake_bin
                    ),
                    mock.patch.object(
                        photonic_wrapper.subprocess, "run", return_value=nonzero_pass_proc
                    ),
                ):
                    verdict_nonzero = photonic_wrapper.verify_bundle_json_text('{"schema": "v1"}')
                self.assertEqual(verdict_nonzero["status"], "FAIL_CLOSED", verdict_nonzero)
                self.assertEqual(
                    verdict_nonzero["rejection_codes"],
                    ["VERIFIER_NONZERO_EXIT"],
                    verdict_nonzero,
                )

        # 6. Controle: proc.returncode != 0 com status FAIL_CLOSED preserva códigos originais.
        fail_payload = (
            b'{"schema": "arkhe-photonic-h5-verification-verdict/v1", '
            b'"status": "FAIL_CLOSED", "rejection_codes": ["TRUSTED_PUBKEY_MISSING"], "errors": ["x"]}'
        )
        nonzero_fail_proc = subprocess.CompletedProcess(
            args=[str(fake_bin)],
            returncode=1,
            stdout=fail_payload,
            stderr=b"",
        )
        with (
            mock.patch.object(photonic_wrapper, "resolve_verifier_binary", return_value=fake_bin),
            mock.patch.object(photonic_wrapper.subprocess, "run", return_value=nonzero_fail_proc),
        ):
            verdict_legit_fail = photonic_wrapper.verify_bundle_json_text('{"schema": "v1"}')
        self.assertEqual(verdict_legit_fail["status"], "FAIL_CLOSED", verdict_legit_fail)
        self.assertEqual(
            verdict_legit_fail["rejection_codes"],
            ["TRUSTED_PUBKEY_MISSING"],
            verdict_legit_fail,
        )

    def test_photonic_wrapper_verdict_json_rejects_symlink_tmp_and_syncs(self) -> None:
        """Garante remoção de `_write_atomic_text` e delegação segura de `--verdict-json` ao TCB Rust."""
        # 1. Delete-first: helpers Python duplicados não devem mais existir.
        for removed_helper in ("_write_atomic_text", "_atomic_tmp_path", "_sync_parent_dir"):
            self.assertFalse(
                hasattr(photonic_wrapper, removed_helper),
                f"{removed_helper} deve ser removido em favor da delegação direta ao photonic-h5-verifier",
            )

        bundle = photonic_wrapper._SELF_TEST_FIXTURE
        trusted_pk = bundle["public_key_hex"]

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            bundle_path = tmp_root / "bundle.json"
            bundle_path.write_text(
                json.dumps(bundle, separators=(",", ":"), allow_nan=False),
                encoding="utf-8",
            )
            victim_path = tmp_root / "victim.txt"
            victim_path.write_text("SENTINELA_INTACTA\n", encoding="utf-8")

            verdict_path = tmp_root / "verdict.json"
            symlink_tmp = Path(f"{verdict_path}.tmp.{os.getpid()}")
            os.symlink(victim_path, symlink_tmp)

            # 2. Execução E2E real via CLI delegando ao binário Rust: não segue symlink `.tmp.<pid>`
            #    nem sobrescreve `victim.txt`, persistindo `verdict.json` como arquivo regular válido.
            rc = photonic_wrapper.main(
                [
                    "--bundle",
                    str(bundle_path),
                    "--trusted-pubkey-hex",
                    trusted_pk,
                    "--verdict-json",
                    str(verdict_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(victim_path.read_text(encoding="utf-8"), "SENTINELA_INTACTA\n")
            self.assertTrue(verdict_path.is_file())
            self.assertFalse(verdict_path.is_symlink())
            persisted = contract.loads_strict_json_object(
                verdict_path.read_text(encoding="utf-8").strip(),
                context="veredito persistido via TCB Rust",
            )
            self.assertEqual(persisted["status"], "PASS", persisted)
            self.assertEqual(persisted["schema"], photonic_wrapper.VERDICT_SCHEMA_V1)

            # 3. Verifica delegação direta de `--bundle <arquivo>` e `--verdict-json <caminho>` com timeout.
            fake_bin = Path("/fake/photonic-h5-verifier")
            pass_proc = subprocess.CompletedProcess(
                args=[str(fake_bin)],
                returncode=0,
                stdout=b'{"schema":"arkhe-photonic-h5-verification-verdict/v1","status":"PASS"}',
                stderr=b"",
            )
            with (
                mock.patch.object(
                    photonic_wrapper, "resolve_verifier_binary", return_value=fake_bin
                ),
                mock.patch.object(
                    photonic_wrapper.subprocess, "run", return_value=pass_proc
                ) as mock_run,
            ):
                rc_mock = photonic_wrapper.main(
                    [
                        "--bundle",
                        str(bundle_path),
                        "--trusted-pubkey-hex",
                        trusted_pk,
                        "--verdict-json",
                        str(verdict_path),
                    ]
                )
            self.assertEqual(rc_mock, 0)
            mock_run.assert_called_once()
            called_cmd = mock_run.call_args.args[0]
            self.assertIn("--bundle", called_cmd)
            self.assertEqual(called_cmd[called_cmd.index("--bundle") + 1], str(bundle_path))
            self.assertIn("--verdict-json", called_cmd)
            self.assertEqual(
                called_cmd[called_cmd.index("--verdict-json") + 1],
                str(verdict_path),
            )
            self.assertEqual(
                mock_run.call_args.kwargs.get("timeout"),
                photonic_wrapper.VERIFIER_TIMEOUT_SECS,
            )

    def test_strict_json_f01_and_nfc_jcs_contract(self) -> None:
        """Valida o contrato F0.1 (`loads_strict_json`, `loads_strict_json_object`, `sha256_nfc_jcs_json`)."""
        self.assertEqual(contract.loads_strict_json("[1, 2, 3]"), [1, 2, 3])
        self.assertEqual(contract.loads_strict_json_object('{"ok": true}'), {"ok": True})

        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            contract.loads_strict_json_object("[1, 2]", context="manifesto")

        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    contract.loads_strict_json(f'{{"x": {token}}}')
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    contract.loads_strict_json_object(f'{{"x": {token}}}')

        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            contract.loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            contract.loads_strict_json_object('{"caf\\u00e9": 1, "cafe\\u0301": 2}')

        parsed_decimal = contract.loads_strict_json_object(
            '{"safety_floor": 0.85, "step": 0.1}',
            context="agi_params.json",
            parse_float=Decimal,
        )
        self.assertEqual(
            parsed_decimal,
            {"safety_floor": Decimal("0.85"), "step": Decimal("0.1")},
        )
        self.assertIsInstance(parsed_decimal["safety_floor"], Decimal)
        self.assertEqual(
            contract.loads_strict_json("[0.1, 0.2]", parse_float=Decimal),
            [Decimal("0.1"), Decimal("0.2")],
        )
        for bad_payload in (
            '{"safety_floor": NaN}',
            '{"safety_floor": Infinity}',
            '{"safety_floor": -Infinity}',
            '{"safety_floor": 0.8, "safety_floor": 0.9}',
            '{"caf\\u00e9": 0.8, "cafe\\u0301": 0.9}',
        ):
            with self.subTest(parse_float="Decimal", bad_payload=bad_payload):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    contract.loads_strict_json_object(
                        bad_payload,
                        context="agi_params.json",
                        parse_float=Decimal,
                    )

        digest_nfc = contract.sha256_nfc_jcs_json({"caf\u00e9": "a\u00e7\u00e3o", "z": 1})
        digest_nfd = contract.sha256_nfc_jcs_json({"z": 1, "cafe\u0301": "ac\u0327a\u0303o"})
        self.assertEqual(digest_nfc, digest_nfd)
        self.assertEqual(len(digest_nfc), 64)
        self.assertEqual(
            contract.sha256_nfc_jcs_json({"a": 1}, prefix_0x=True),
            f"0x{contract.sha256_nfc_jcs_json({'a': 1})}",
        )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            contract.sha256_nfc_jcs_json({"x": float("nan")})

    def test_strict_json_f01_rejects_float_overflow_and_decoded_surrogates(self) -> None:
        """Teste fail-first (AACA/F0.1): rejeita overflow IEEE-754 (`1e309`), surrogates decodificados e valida contrato `StrictJsonF01Error`."""
        self.assertTrue(issubclass(contract.StrictJsonF01Error, ValueError))

        # 1. Literais numéricos com overflow IEEE-754 -> rejeitados com motivo determinístico
        for literal in ("1e309", "-1e309", "1e1000"):
            with self.subTest(overflow_literal=literal):
                with self.assertRaises(contract.StrictJsonF01Error) as ctx:
                    contract.loads_strict_json_object(f'{{"value": {literal}}}')
                self.assertEqual(ctx.exception.reason, contract.STRICT_JSON_REASON_NON_FINITE)
                self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 2. Surrogates isolados via escape JSON (`\\ud800`, `\\udfff`) em valor, lista e chave
        for label, payload in (
            ("dict_value_high", '{"msg": "\\ud800"}'),
            ("dict_value_low", '{"msg": "\\udfff"}'),
            ("nested_list", '{"items": [{"nested": ["ok", "\\udc00"]}]}'),
            ("dict_key", '{"\\ud800": 1}'),
            ("root_string", '"\\ud800"'),
        ):
            with self.subTest(surrogate_case=label):
                with self.assertRaises(contract.StrictJsonF01Error) as ctx:
                    contract.loads_strict_json(payload)
                self.assertEqual(ctx.exception.reason, contract.STRICT_JSON_REASON_INVALID_UTF8)
                self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 3. Par substituto válido (`\\ud83d\\ude00` -> 😀) deve ser aceito
        parsed_emoji = contract.loads_strict_json_object('{"emoji": "\\ud83d\\ude00"}')
        self.assertEqual(parsed_emoji, {"emoji": "\U0001f600"})

        # 4. Distinção determinística entre chave duplicada exata e colisão NFC
        with self.assertRaises(contract.StrictJsonF01Error) as dup_ctx:
            contract.loads_strict_json_object('{"k": 1, "k": 2}')
        self.assertEqual(dup_ctx.exception.reason, contract.STRICT_JSON_REASON_DUPLICATE_KEY)

        with self.assertRaises(contract.StrictJsonF01Error) as nfc_ctx:
            contract.loads_strict_json_object('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
        self.assertEqual(nfc_ctx.exception.reason, contract.STRICT_JSON_REASON_NFC_KEY_COLLISION)

        # 5. Validação iterativa O(N) em payload aninhado sem RecursionError
        depth = 400
        nested_payload = "[" * depth + '"\\ud800"' + "]" * depth
        with self.assertRaises(contract.StrictJsonF01Error) as deep_ctx:
            contract.loads_strict_json(nested_payload)
        self.assertEqual(deep_ctx.exception.reason, contract.STRICT_JSON_REASON_INVALID_UTF8)

    def test_federated_vector_mirrors_covers_all_five_catalogs(self) -> None:
        """Valida que `FEDERATED_VECTOR_MIRRORS` cobre os 5 espelhos canônicos e falha fechado em divergência."""
        expected_mirrors = {
            (
                "acal_conformance",
                "cognition/conformance/acal_conformance_vectors.v1.json",
                "tests/vectors/acal_conformance_v1.json",
            ),
            (
                "afir_mldsa65",
                "tests/vectors/afir_mldsa65_v1.json",
                "tests/vectors/afir_mldsa65_v1.json",
            ),
            (
                "aaca_conformance",
                "tests/vectors/aaca_conformance_v1.json",
                "tests/vectors/aaca_conformance_v1.json",
            ),
            (
                "akg_federated_conformance",
                "tests/vectors/akg_federated_conformance_v1.json",
                "tests/vectors/akg_federated_conformance_v1.json",
            ),
            (
                "akg_unified",
                "tests/vectors/akg_unified_v1.json",
                "tests/vectors/akg_unified_v1.json",
            ),
        }
        self.assertEqual(len(contract.FEDERATED_VECTOR_MIRRORS), 5)
        self.assertEqual(set(contract.FEDERATED_VECTOR_MIRRORS), expected_mirrors)

        parity = contract.HarnessContractParity()
        for domain, chain_rel, quad_rel in contract.FEDERATED_VECTOR_MIRRORS:
            canonical_src = REPO_ROOT / chain_rel
            self.assertTrue(canonical_src.is_file(), f"catálogo canônico ausente: {canonical_src}")
            if domain not in ("akg_federated_conformance", "akg_unified"):
                continue
            with self.subTest(domain=domain), tempfile.TemporaryDirectory() as tmpdir:
                tmp_root = Path(tmpdir)
                chain_dir = tmp_root / "arkhe-chain"
                quadratic_dir = tmp_root / "quadratic-agi"
                chain_vec = chain_dir / chain_rel
                quad_vec = quadratic_dir / quad_rel
                chain_vec.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(canonical_src, chain_vec)

                errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
                self.assertTrue(errors)
                self.assertFalse(report[domain]["match"])

                quad_vec.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(canonical_src, quad_vec)
                errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
                self.assertEqual(errors, [])
                self.assertTrue(report[domain]["match"])

                quad_vec.write_bytes(canonical_src.read_bytes() + b"\n")
                errors, report = parity.verify_vector_mirrors(chain_dir, quadratic_dir)
                self.assertTrue(errors)
                self.assertFalse(report[domain]["match"])

    def test_verify_federation_contract_rejects_non_strict_json_manifest(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão NFC e NaN/Infinity em manifestos OOD."""
        parity = contract.HarnessContractParity()
        for label, raw_json in (
            ("duplicate_key", '{"runner_id": "a", "runner_id": "b"}'),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", '{"score": NaN}'),
            ("infinity_constant", '{"score": Infinity}'),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmpdir:
                manifest_path = Path(tmpdir) / "ood-manifest.json"
                manifest_path.write_text(raw_json, encoding="utf-8")
                doc, errors = parity._load_manifest_file(manifest_path, label="test-manifest")
                self.assertIsNone(doc)
                self.assertTrue(
                    any("FAIL_CLOSED" in err for err in errors),
                    f"{label}: esperado erro FAIL_CLOSED, obtido {errors}",
                )

    def test_harness_manifest_rejects_duplicate_keys_and_checks_all_5_vector_mirrors(
        self,
    ) -> None:
        """Valida rejeição de chaves duplicadas/não finitas, NFC em _canonical_json_bytes e os 5 espelhos."""
        # 1. FEDERATED_VECTOR_MIRRORS deve registrar os 5 catálogos federados esperados.
        expected_domains = {
            "acal_conformance",
            "afir_mldsa65",
            "aaca_conformance",
            "akg_federated_conformance",
            "akg_unified",
        }
        registered_domains = {
            domain for domain, _chain_rel, _quad_rel in contract.FEDERATED_VECTOR_MIRRORS
        }
        self.assertEqual(len(contract.FEDERATED_VECTOR_MIRRORS), 5)
        self.assertEqual(registered_domains, expected_domains)

        # 2. _canonical_json_bytes deve normalizar recursivamente UTF-8 -> NFC.
        nfd_payload = {"cafe\u0301": ["a\u0301", {"e\u0301": "o\u0302"}]}
        nfc_payload = {"caf\u00e9": ["\u00e1", {"\u00e9": "\u00f4"}]}
        self.assertEqual(
            contract._canonical_json_bytes(nfd_payload),
            contract._canonical_json_bytes(nfc_payload),
        )

        # 3. Manifesto de harness com chaves duplicadas (bruta ou pós-NFC) ou constantes não finitas deve falhar.
        rule = contract.HarnessContractParity()
        canonical_manifest = rule.canonical_manifest_payload()
        canonical_json = json.dumps(canonical_manifest, indent=2, sort_keys=True)
        harness_rel = contract.CANONICAL_OOD_HARNESS_CONTRACT_RELPATH

        with tempfile.TemporaryDirectory() as tmpdir:
            workspace = Path(tmpdir)
            chain_dir = workspace / "arkhe-chain"
            quadratic_dir = workspace / "quadratic-agi"
            shutil.copy2(
                REPO_ROOT / contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH,
                _write_file(chain_dir, contract.CANONICAL_OOD_HARNESS_SOURCE_RELPATH, ""),
            )
            _write_file(quadratic_dir, harness_rel, canonical_json + "\n")

            bad_manifest_cases = {
                "duplicate_raw_key": canonical_json.replace(
                    '"runner_id":',
                    f'"runner_id": "{contract.HARNESS_CONTRACT_RUNNER_ID}", "runner_id":',
                    1,
                ),
                "duplicate_nfc_key": canonical_json.replace(
                    "{", '{"cafe\\u0301": 1, "caf\\u00e9": 2, ', 1
                ),
                "non_finite_nan": canonical_json.replace("{", '{"non_finite": NaN, ', 1),
                "non_finite_infinity": canonical_json.replace("{", '{"non_finite": Infinity, ', 1),
            }
            for case_name, bad_text in bad_manifest_cases.items():
                with self.subTest(target="harness_manifest", case=case_name):
                    _write_file(chain_dir, harness_rel, bad_text + "\n")
                    doc, load_errors = rule._load_manifest_file(
                        chain_dir / harness_rel,
                        label=f"arkhe-chain/{harness_rel}",
                    )
                    self.assertIsNone(
                        doc,
                        f"manifesto adulterado ({case_name}) deveria ser rejeitado em _load_manifest_file",
                    )
                    self.assertTrue(
                        load_errors,
                        f"manifesto adulterado ({case_name}) deveria retornar erros fail-closed",
                    )

            # 4. source-manifest.json com chaves duplicadas ou não finitas deve falhar no CLI main().
            arkhe_dir, proto_chain_dir = _prepare_federation_fixture(workspace / "source-manifest")
            source_manifest_rel = "verification/arkhe-proof-release/source-manifest.json"
            for case_name, bad_manifest in (
                ("duplicate_raw_key", '{"files": [], "files": []}'),
                ("duplicate_nfc_key", '{"cafe\\u0301": 1, "caf\\u00e9": 2, "files": []}'),
                ("non_finite_nan", '{"score": NaN, "files": []}'),
            ):
                with self.subTest(target="source_manifest", case=case_name):
                    _write_file(arkhe_dir, source_manifest_rel, bad_manifest)
                    rc, _stdout, stderr = _run_main([str(arkhe_dir), str(proto_chain_dir)])
                    self.assertEqual(
                        rc,
                        1,
                        f"source-manifest.json ({case_name}) deveria falhar em modo fail-closed",
                    )
                    self.assertIn("invalid source-manifest.json", stderr)

            # 5. Todos os 5 espelhos de vetores devem ser verificados em modo fail-closed.
            _write_file(chain_dir, harness_rel, canonical_json + "\n")
            for _domain, chain_rel, quad_rel in contract.FEDERATED_VECTOR_MIRRORS:
                canonical_bytes = (REPO_ROOT / chain_rel).read_bytes()
                chain_vec = chain_dir / chain_rel
                quad_vec = quadratic_dir / quad_rel
                chain_vec.parent.mkdir(parents=True, exist_ok=True)
                quad_vec.parent.mkdir(parents=True, exist_ok=True)
                chain_vec.write_bytes(canonical_bytes)
                quad_vec.write_bytes(canonical_bytes)

            rc, stdout, stderr = _run_main(
                [
                    "--check-harness-parity",
                    "--chain-dir",
                    str(chain_dir),
                    "--quadratic-agi-dir",
                    str(quadratic_dir),
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            payload = json.loads(stdout)
            mirrors = payload["vector_mirror_parity"]
            self.assertEqual(set(mirrors.keys()), expected_domains)
            for domain in expected_domains:
                self.assertTrue(mirrors[domain]["match"], f"espelho {domain} deveria casar")

            # Drift em akg_federated_conformance e akg_unified deve falhar em modo fail-closed.
            for domain, _chain_rel, quad_rel in (
                (
                    "akg_federated_conformance",
                    "tests/vectors/akg_federated_conformance_v1.json",
                    "tests/vectors/akg_federated_conformance_v1.json",
                ),
                (
                    "akg_unified",
                    "tests/vectors/akg_unified_v1.json",
                    "tests/vectors/akg_unified_v1.json",
                ),
            ):
                with self.subTest(target="vector_mirror_drift", domain=domain):
                    quad_vec = quadratic_dir / quad_rel
                    original_bytes = quad_vec.read_bytes()
                    quad_vec.write_bytes(original_bytes + b"\n")
                    errors, report = rule.verify_vector_mirrors(chain_dir, quadratic_dir)
                    self.assertTrue(errors, f"drift em {domain} deveria falhar fail-closed")
                    self.assertFalse(report[domain]["match"])
                    quad_vec.write_bytes(original_bytes)

    def test_distinguishes_proto_contract_vs_manifest_pin_drift(self) -> None:
        """Separa deriva de contrato protobuf/API (`proto/` e `src/`) de deriva de manifesto (`Cargo.toml`)."""
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_dir = workspace / "arkhe-chain"
            _write_file(chain_dir, str(PROTO_REL), CANONICAL_PROTO_FIXTURE + "\n")
            _write_file(chain_dir, str(LIB_RS_REL), "pub use pb::{OodHoldState};\n")
            _write_file(
                chain_dir,
                "integrations/arkhe-federation-proto/Cargo.toml",
                '[package]\nname = "arkhe-federation-proto"\nversion = "0.1.0"\n',
            )
            _write_file(chain_dir, str(COMPOSE_REL), "services: {}\n")
            _git(chain_dir, "init")
            _git(chain_dir, "config", "user.name", "Arkhe Test")
            _git(chain_dir, "config", "user.email", "test@arkhe.local")
            _git(chain_dir, "add", ".")
            _git(chain_dir, "commit", "-m", "chore: initial federation proto crate")
            initial_sha = _git(chain_dir, "rev-parse", "HEAD")

            # Commit 2 altera o contrato protobuf/API (`proto/`).
            _write_file(
                chain_dir,
                str(PROTO_REL),
                CANONICAL_PROTO_FIXTURE + "\n// additive proto comment\n",
            )
            _git(chain_dir, "add", str(PROTO_REL))
            _git(chain_dir, "commit", "-m", "feat: update canonical proto contract")
            contract_sha = _git(chain_dir, "rev-parse", "HEAD")

            # Commit 3 altera apenas `integrations/arkhe-federation-proto/Cargo.toml` (Dependabot).
            _write_file(
                chain_dir,
                "integrations/arkhe-federation-proto/Cargo.toml",
                '[package]\nname = "arkhe-federation-proto"\nversion = "0.1.1"\n',
            )
            _git(chain_dir, "add", "integrations/arkhe-federation-proto/Cargo.toml")
            _git(chain_dir, "commit", "-m", "chore(deps): bump x509-parser in Cargo.toml")
            manifest_sha = _git(chain_dir, "rev-parse", "HEAD")

            policy = contract.FederationProtoPinPolicy.for_chain_repo(chain_dir)
            self.assertEqual(policy.proto_contract_paths, contract.CANONICAL_PROTO_CONTRACT_PATHS)
            self.assertEqual(policy.manifest_paths, contract.CANONICAL_PROTO_MANIFEST_PATHS)
            self.assertEqual(policy.effective_min_proto_contract_sha, contract_sha)
            self.assertEqual(policy.effective_min_manifest_sha, manifest_sha)

            # Caso 1: Consumidores em `contract_sha` -> deriva apenas de manifesto (`Cargo.toml`).
            arkhe_dir, quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=contract_sha,
                integration_tests_rev=contract_sha,
                jules_daemon_rev=contract_sha,
            )

            # 1a. Com `--strict-manifest-pins` (padrão CI de release): falha bloqueante com razão distinta.
            rc_strict, _stdout_strict, stderr_strict = _run_main(
                [str(arkhe_dir), str(chain_dir), str(quadratic_dir), "--strict-manifest-pins"]
            )
            self.assertEqual(rc_strict, 1)
            self.assertIn(contract.PIN_DRIFT_REASON_MANIFEST, stderr_strict)
            self.assertNotIn(contract.PIN_DRIFT_REASON_PROTO_CONTRACT, stderr_strict)
            self.assertIn(manifest_sha, stderr_strict)

            # 1b. Com `--no-strict-manifest-pins`: sinaliza aviso distinto sem bloquear.
            rc_relaxed, stdout_relaxed, stderr_relaxed = _run_main(
                [str(arkhe_dir), str(chain_dir), str(quadratic_dir), "--no-strict-manifest-pins"]
            )
            self.assertEqual(rc_relaxed, 0, msg=stderr_relaxed)
            self.assertIn(contract.PIN_DRIFT_REASON_MANIFEST, stderr_relaxed)
            relaxed_payload = json.loads(stdout_relaxed)
            self.assertEqual(relaxed_payload["status"], "ok")
            self.assertFalse(relaxed_payload["strict_manifest_pins"])
            self.assertEqual(relaxed_payload["min_canonical_proto_contract_sha"], contract_sha)
            self.assertEqual(relaxed_payload["min_canonical_manifest_sha"], manifest_sha)
            self.assertEqual(len(relaxed_payload["manifest_pin_warnings"]), 3)

            # Caso 2: Consumidores em `initial_sha` -> deriva de contrato protobuf/API.
            # Deve permanecer bloqueante imediato MESMO com `--no-strict-manifest-pins`.
            arkhe_dir, quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=initial_sha,
                integration_tests_rev=initial_sha,
                jules_daemon_rev=initial_sha,
            )
            rc_contract, _stdout_contract, stderr_contract = _run_main(
                [str(arkhe_dir), str(chain_dir), str(quadratic_dir), "--no-strict-manifest-pins"]
            )
            self.assertEqual(rc_contract, 1)
            self.assertIn(contract.PIN_DRIFT_REASON_PROTO_CONTRACT, stderr_contract)
            self.assertIn(contract_sha, stderr_contract)

            # Caso 3: Consumidores convergidos em `manifest_sha` -> sucesso sem avisos em modo estrito.
            arkhe_dir, quadratic_dir = _write_consumer_repos(
                workspace,
                arkhe_rev=manifest_sha,
                integration_tests_rev=manifest_sha,
                jules_daemon_rev=manifest_sha,
            )
            rc_ok, stdout_ok, stderr_ok = _run_main(
                [str(arkhe_dir), str(chain_dir), str(quadratic_dir), "--strict-manifest-pins"]
            )
            self.assertEqual(rc_ok, 0, msg=stderr_ok)
            ok_payload = json.loads(stdout_ok)
            self.assertEqual(ok_payload["status"], "ok")
            self.assertTrue(ok_payload["strict_manifest_pins"])
            self.assertEqual(ok_payload["manifest_pin_warnings"], [])


if __name__ == "__main__":
    unittest.main()
