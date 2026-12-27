"""Testes unitários para `scripts/check_lean_bridge_verdict_parity.py`."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts/check_lean_bridge_verdict_parity.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_lean_bridge_verdict_parity", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


parity = _load_module()


class CheckLeanBridgeVerdictParityTests(unittest.TestCase):
    def test_chain_bridges_match_canonical_verdict_codes(self) -> None:
        bridge_paths = [
            REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs",
        ]
        self.assertEqual(
            sorted(parity.CANONICAL_LEAN_VERDICT_CODES.keys()),
            list(range(27)),
        )
        errors = parity.check_parity(
            parity.CANONICAL_LEAN_VERDICT_CODES,
            bridge_paths,
            repo_root=REPO_ROOT,
        )
        self.assertEqual(errors, [])

    def test_duplicate_enum_or_missing_reexport_in_runtime_bridge_fails(self) -> None:
        runtime_bridge = REPO_ROOT / "orchestration/arkhe-runtime/src/lean_bridge.rs"
        original = runtime_bridge.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            dup_rs = Path(tmpdir) / "lean_bridge.rs"
            dup_rs.write_text(
                original + "\npub enum AgiVerdictCode { Ok }\n",
                encoding="utf-8",
            )
            errors = parity.check_parity(
                parity.CANONICAL_LEAN_VERDICT_CODES,
                [dup_rs],
                repo_root=REPO_ROOT,
            )
            self.assertTrue(
                any("duplicado" in err for err in errors),
                f"esperava erro de enum duplicado, obtido: {errors}",
            )

            no_reexport = original.replace("pub use arkhe_agi_lean_bridge::AgiVerdictCode;", "")
            no_reexport_rs = Path(tmpdir) / "lean_bridge_no_reexport.rs"
            no_reexport_rs.write_text(no_reexport, encoding="utf-8")
            with self.assertRaises(ValueError):
                parity.check_parity(
                    parity.CANONICAL_LEAN_VERDICT_CODES,
                    [no_reexport_rs],
                    repo_root=REPO_ROOT,
                )

    def test_missing_verdict_code_fails_parity_check(self) -> None:
        canonical_abi = (
            REPO_ROOT.parent
            / "arkhe/safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs"
        )
        if canonical_abi.is_file():
            original = canonical_abi.read_text(encoding="utf-8")
        else:
            # Fixture autossuficiente quando o clone irmão ../arkhe não está presente no CI.
            arms = "\n".join(
                f"            {code} => Self::Code{code},"
                for code in sorted(parity.CANONICAL_LEAN_VERDICT_CODES)
            )
            disp = "\n".join(
                f'            Self::Code{code} => write!(f, "{label}"),'
                for code, label in sorted(parity.CANONICAL_LEAN_VERDICT_CODES.items())
            )
            original = (
                "impl AgiVerdictCode {\n"
                "    pub const fn from_raw(code: u8) -> Self {\n"
                "        match code {\n"
                f"{arms}\n"
                "            other => Self::Unknown(other),\n"
                "        }\n"
                "    }\n"
                "}\n"
                "impl fmt::Display for AgiVerdictCode {\n"
                "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
                "        match self {\n"
                f"{disp}\n"
                '            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),\n'
                "        }\n"
                "    }\n"
                "}\n"
            )

        arms_map = (
            parity.parse_rust_from_raw(
                canonical_abi
                if canonical_abi.is_file()
                else Path("/dev/null")  # fallback handled below
            )
            if canonical_abi.is_file()
            else {code: f"Code{code}" for code in parity.CANONICAL_LEAN_VERDICT_CODES}
        )

        for code in [0, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26]:
            missing_arm = f"{code} => Self::{arms_map[code]},"
            with self.subTest(missing_arm=missing_arm):
                mutated = original.replace(missing_arm, "")
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_rs = Path(tmpdir) / "abi_generated.rs"
                    tmp_rs.write_text(mutated, encoding="utf-8")
                    errors = parity.check_parity(parity.CANONICAL_LEAN_VERDICT_CODES, [tmp_rs])
                    self.assertTrue(
                        errors,
                        f"esperava falha de paridade ao remover {missing_arm}",
                    )

    def test_check_bridge_pins_rejects_non_strict_json_f01(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão NFC, NaN/Infinity e raiz não-objeto em canonical-agi-kernel.json."""
        rev = "a" * 40
        cargo_toml_content = (
            "[workspace.dependencies]\n"
            f'arkhe-agi-lean-bridge = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{rev}", features = ["serde"] }}\n'
        )
        malicious_payloads = (
            ("duplicate_key", f'{{"canonical_rev": "{rev}", "canonical_rev": "{rev}"}}'),
            ("nfc_collision", f'{{"canonical_rev": "{rev}", "caf\\u00e9": 1, "cafe\\u0301": 2}}'),
            ("nan_constant", f'{{"canonical_rev": "{rev}", "score": NaN}}'),
            ("infinity_constant", f'{{"canonical_rev": "{rev}", "score": Infinity}}'),
            ("non_object_root", '["not-an-object"]'),
        )

        for label, raw_json in malicious_payloads:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmpdir:
                tmp_root = Path(tmpdir)
                (tmp_root / "Cargo.toml").write_text(cargo_toml_content, encoding="utf-8")
                canonical_json = tmp_root / "formal/lean-llm-agi/canonical-agi-kernel.json"
                canonical_json.parent.mkdir(parents=True, exist_ok=True)
                canonical_json.write_text(raw_json, encoding="utf-8")

                errors = parity.check_bridge_pins(tmp_root)
                self.assertTrue(
                    any("FAIL_CLOSED" in err for err in errors),
                    f"{label}: esperado erro FAIL_CLOSED em check_bridge_pins, obtido: {errors}",
                )

    def test_check_bridge_pins_fails_closed_on_rev_divergence(self) -> None:
        """Garante falha fechada quando Cargo.toml e canonical-agi-kernel.json divergem em rev."""
        cargo_rev = "1" * 40
        manifest_rev = "2" * 40
        cargo_toml_content = (
            "[workspace.dependencies]\n"
            f'arkhe-agi-lean-bridge = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{cargo_rev}", features = ["serde"] }}\n'
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "Cargo.toml").write_text(cargo_toml_content, encoding="utf-8")
            canonical_json = tmp_root / "formal/lean-llm-agi/canonical-agi-kernel.json"
            canonical_json.parent.mkdir(parents=True, exist_ok=True)
            canonical_json.write_text(
                f'{{"canonical_rev": "{manifest_rev}"}}\n',
                encoding="utf-8",
            )

            errors = parity.check_bridge_pins(tmp_root)
            self.assertTrue(
                any(
                    "divergência de revisão" in err and cargo_rev in err and manifest_rev in err
                    for err in errors
                ),
                f"esperava erro de divergência de revisão entre Cargo.toml e manifesto, obtido: {errors}",
            )

            canonical_json.write_text(
                f'{{"canonical_rev": "{cargo_rev}"}}\n',
                encoding="utf-8",
            )
            self.assertEqual(parity.check_bridge_pins(tmp_root), [])

    def test_check_bridge_pins_rejects_duplicate_keys_nfc_collisions_and_nan(self) -> None:
        cargo_toml_src = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        canonical_json_src = (
            REPO_ROOT / "formal/lean-llm-agi/canonical-agi-kernel.json"
        ).read_text(encoding="utf-8")
        closing_idx = canonical_json_src.rfind("}")
        self.assertNotEqual(closing_idx, -1)

        cases = (
            ("duplicate_key", '"canonical_rev": "0000000000000000000000000000000000000000"'),
            ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
            ("nan_constant", '"bad_float": NaN'),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "Cargo.toml").write_text(cargo_toml_src, encoding="utf-8")
            manifest_path = tmp_root / "formal/lean-llm-agi/canonical-agi-kernel.json"
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text(canonical_json_src, encoding="utf-8")
            self.assertEqual(parity.check_bridge_pins(tmp_root), [])

            for case_name, fragment in cases:
                with self.subTest(case=case_name):
                    mutated = (
                        f"{canonical_json_src[:closing_idx]}, "
                        f"{fragment}{canonical_json_src[closing_idx:]}"
                    )
                    manifest_path.write_text(mutated, encoding="utf-8")
                    errors = parity.check_bridge_pins(tmp_root)
                    self.assertTrue(
                        any("FAIL_CLOSED" in err for err in errors),
                        f"esperava rejeição FAIL_CLOSED para {case_name}, obtido: {errors}",
                    )


if __name__ == "__main__":
    unittest.main()
