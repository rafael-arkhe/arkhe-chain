"""Testes consumidores fail-closed para `scripts/verify_federation_contract.py` e `enum OodHoldState`."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts/verify_federation_contract.py"
PROTO_REL = Path("integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto")
LIB_RS_REL = Path("integration/arkhe-federation-proto/src/lib.rs")
COMPOSE_REL = Path("deploy/federation/docker-compose.yml")


def _load_verifier():
    spec = importlib.util.spec_from_file_location("verify_federation_contract", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _prepare_federation_fixture(tmp_root: Path) -> tuple[Path, Path]:
    """Cria um workspace temporário com um `arkhe` mínimo válido e cópia do contrato de `arkhe-chain`."""
    arkhe_dir = tmp_root / "arkhe"
    chain_dir = tmp_root / "arkhe-chain"

    services_cargo = arkhe_dir / "safe-core-monorepo/crates/arkhe-federation-services/Cargo.toml"
    services_cargo.parent.mkdir(parents=True, exist_ok=True)
    services_cargo.write_text(
        '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
        "[dependencies]\n"
        'arkhe-federation-proto = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
        'rev = "7402f315e0000000000000000000000000000000" }\n',
        encoding="utf-8",
    )

    for rel in (PROTO_REL, LIB_RS_REL, COMPOSE_REL):
        src = REPO_ROOT / rel
        dst = chain_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    return arkhe_dir, chain_dir


def _run_verifier(arkhe_dir: Path, chain_dir: Path) -> tuple[int, str, str]:
    verifier = _load_verifier()
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    old_argv = sys.argv
    try:
        sys.argv = [str(SCRIPT_PATH), str(arkhe_dir), str(chain_dir)]
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            code = verifier.main()
    finally:
        sys.argv = old_argv
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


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
        code, stdout, stderr = _run_verifier(arkhe_dir, chain_dir)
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
        code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
        assert code != 0, "omitir enum OodHoldState deve falhar em modo fail-closed"
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"

        # 3. Divergência de variante ou tag numérico em `enum OodHoldState` deve falhar em modo fail-closed.
        divergent_tag_proto = original_proto.replace(
            "OOD_HOLD_STATE_OOD_HOLD = 2;",
            "OOD_HOLD_STATE_OOD_HOLD = 9;",
        )
        assert divergent_tag_proto != original_proto
        proto_path.write_text(divergent_tag_proto, encoding="utf-8")
        code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
        assert code != 0, "tag divergente em OodHoldState deve falhar em modo fail-closed"
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"

        extra_variant_proto = original_proto.replace(
            "OOD_HOLD_STATE_QUARANTINED = 3;",
            "OOD_HOLD_STATE_QUARANTINED = 3;\n  OOD_HOLD_STATE_DRIFT = 4;",
        )
        proto_path.write_text(extra_variant_proto, encoding="utf-8")
        code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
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
            code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
            assert code != 0, f"omitir '{field_decl}' deve falhar em modo fail-closed"
            assert "ood_hold_state" in stderr, f"erro deve citar ood_hold_state, obtido: {stderr}"

        # 5. Regressão para string livre de status de hold/saúde deve falhar em modo fail-closed.
        free_string_proto = original_proto.replace(
            "OodHoldState ood_hold_state = 9;",
            "string ood_hold_state = 9;",
        )
        proto_path.write_text(free_string_proto, encoding="utf-8")
        code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
        assert code != 0, "string livre ood_hold_state deve falhar em modo fail-closed"
        assert "ood_hold_state" in stderr, f"erro deve citar ood_hold_state, obtido: {stderr}"

        # 6. Remover re-exportação de `OodHoldState` em `arkhe-federation-proto/src/lib.rs` deve falhar.
        proto_path.write_text(original_proto, encoding="utf-8")
        lib_without_export = original_lib_rs.replace("OodHoldState, ", "")
        assert lib_without_export != original_lib_rs
        lib_rs_path.write_text(lib_without_export, encoding="utf-8")
        code, _, stderr = _run_verifier(arkhe_dir, chain_dir)
        assert code != 0, (
            "remover re-exportação Rust de OodHoldState deve falhar em modo fail-closed"
        )
        assert "OodHoldState" in stderr, f"erro deve citar OodHoldState, obtido: {stderr}"


class VerifyFederationContractTests(unittest.TestCase):
    def test_ood_hold_state_enum_consistent_across_federation(self) -> None:
        test_ood_hold_state_enum_consistent_across_federation()


if __name__ == "__main__":
    unittest.main()
