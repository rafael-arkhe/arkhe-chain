"""Testes executáveis (pytest e unittest) para o validador OSEE de hardening binário e alvos fuzz."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_binary_hardening as hardening  # noqa: E402

SAMPLE_C_SOURCE = """\
#include <stdio.h>
#include <string.h>

void copy_frame(const char *input) {
    char buf[64];
    strcpy(buf, input);
    puts(buf);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        copy_frame(argv[1]);
    }
    return 0;
}
"""


def _compile_c_fixture(tmp_dir: Path, name: str, flags: list[str]) -> Path:
    gcc = shutil.which("gcc")
    if gcc is None:
        raise unittest.SkipTest("gcc indisponível no ambiente para compilar fixtures ELF reais")
    src = tmp_dir / "fixture.c"
    if not src.exists():
        src.write_text(SAMPLE_C_SOURCE, encoding="utf-8")
    out = tmp_dir / name
    proc = subprocess.run(
        [gcc, *flags, "-o", str(out), str(src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"falha ao compilar fixture {name}: {proc.stderr}")
    return out


class TestBinaryHardeningValidator(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("readelf") is None:
            self.skipTest("readelf indisponível no ambiente")
        self.validator = hardening.ReadelfHardeningValidator()
        self.strict_policy = hardening.HardeningPolicy.for_profile(
            hardening.HardeningProfile.STRICT_ELF
        )

    def test_accepts_fully_hardened_elf_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "hardened",
                [
                    "-O2",
                    "-fPIE",
                    "-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,relro,-z,now",
                    "-Wl,-z,noexecstack",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertTrue(report.passed, f"violações inesperadas: {report.violations}")
            self.assertTrue(report.has_full_relro)
            self.assertTrue(report.is_pie)
            self.assertTrue(report.has_nx_stack)
            self.assertTrue(report.has_stack_canary)

    def test_rejects_elf_without_relro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "no_relro",
                [
                    "-O2",
                    "-fPIE",
                    "-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,norelro",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_FULL_RELRO", codes)

    def test_rejects_elf_with_partial_relro_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "partial_relro",
                [
                    "-O2",
                    "-fPIE",
                    "-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,relro,-z,lazy",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertFalse(report.passed)
            self.assertTrue(report.has_gnu_relro)
            self.assertFalse(report.has_bind_now)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_FULL_RELRO", codes)

    def test_rejects_elf_without_pie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "no_pie",
                [
                    "-O2",
                    "-fno-PIE",
                    "-no-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,relro,-z,now",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_PIE", codes)

    def test_rejects_elf_without_stack_canary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "no_canary",
                [
                    "-O0",
                    "-fPIE",
                    "-pie",
                    "-fno-stack-protector",
                    "-Wl,-z,relro,-z,now",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_STACK_CANARY", codes)

    def test_rejects_elf_with_executable_stack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "execstack",
                [
                    "-O2",
                    "-fPIE",
                    "-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,relro,-z,now",
                    "-Wl,-z,execstack",
                ],
            )
            report = self.validator.inspect_elf(binary, self.strict_policy)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_NX_STACK", codes)

    def test_rejects_missing_required_sanitizer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = _compile_c_fixture(
                Path(tmp),
                "no_asan",
                [
                    "-O2",
                    "-fPIE",
                    "-pie",
                    "-fstack-protector-strong",
                    "-Wl,-z,relro,-z,now",
                ],
            )
            asan_policy = hardening.HardeningPolicy.for_profile(
                hardening.HardeningProfile.STRICT_ELF,
                require_sanitizers=("asan", "ubsan"),
            )
            report = self.validator.inspect_elf(binary, asan_policy)
            self.assertFalse(report.passed)
            codes = {v.code for v in report.violations}
            self.assertIn("MISSING_SANITIZER", codes)

    def test_rejects_non_elf_and_missing_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "not_an_elf.bin"
            fake.write_bytes(b"NOT_ELF_PAYLOAD")
            report_fake = self.validator.inspect_elf(fake, self.strict_policy)
            self.assertFalse(report_fake.passed)
            self.assertEqual(report_fake.violations[0].code, "INVALID_ELF")

            report_missing = self.validator.inspect_elf(
                Path(tmp) / "does_not_exist", self.strict_policy
            )
            self.assertFalse(report_missing.passed)
            self.assertEqual(report_missing.violations[0].code, "BINARY_NOT_FOUND")

    def test_validates_repo_cargo_config_and_rejects_unhardened_config(self) -> None:
        repo_cfg = REPO_ROOT / ".cargo" / "config.toml"
        report_ok = self.validator.validate_cargo_config(repo_cfg, self.strict_policy)
        self.assertTrue(report_ok.passed, f"violações inesperadas: {report_ok.violations}")
        self.assertTrue(report_ok.has_relro_now)
        self.assertTrue(report_ok.has_pic)

        with tempfile.TemporaryDirectory() as tmp:
            weak_cfg = Path(tmp) / "config.toml"
            weak_cfg.write_text('[build]\nrustflags = ["-Dwarnings"]\n', encoding="utf-8")
            report_fail = self.validator.validate_cargo_config(weak_cfg, self.strict_policy)
            self.assertFalse(report_fail.passed)
            codes = {v.code for v in report_fail.violations}
            self.assertIn("MISSING_CARGO_RELRO_NOW", codes)
            self.assertIn("MISSING_CARGO_PIC", codes)

    def test_cli_json_exit_code_reflects_pass_and_fail(self) -> None:
        repo_cfg = REPO_ROOT / ".cargo" / "config.toml"
        rc = hardening.main(["--cargo-config", str(repo_cfg), "--json"])
        self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            weak_bin = _compile_c_fixture(
                Path(tmp),
                "weak_cli",
                ["-O0", "-no-pie", "-fno-stack-protector", "-Wl,-z,norelro"],
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "check_binary_hardening.py"),
                    "--binary",
                    str(weak_bin),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["passed"])
            codes = {v["code"] for v in payload["violations"]}
            self.assertTrue({"MISSING_FULL_RELRO", "MISSING_PIE", "MISSING_STACK_CANARY"} <= codes)

    def test_osee_fuzz_targets_and_manifest_contract_present(self) -> None:
        fuzz_manifest = REPO_ROOT / "fuzz" / "Cargo.toml"
        self.assertTrue(fuzz_manifest.is_file(), "fuzz/Cargo.toml removido ou ausente")
        data = tomllib.loads(fuzz_manifest.read_text(encoding="utf-8"))
        self.assertNotIn(
            "workspace",
            data,
            "fuzz/Cargo.toml não deve declarar [workspace] separado (violaria check_single_workspace)",
        )
        self.assertTrue(
            data.get("package", {}).get("metadata", {}).get("cargo-fuzz") is True,
            "fuzz/Cargo.toml deve declarar [package.metadata] cargo-fuzz = true",
        )
        declared_bins = {entry["name"] for entry in data.get("bin", [])}
        self.assertTrue(
            {"p2p_binary_parsers", "ffi_rt_frame_shm"}.issubset(declared_bins),
            f"alvos obrigatórios ausentes em fuzz/Cargo.toml: {declared_bins}",
        )
        for target_name in ("p2p_binary_parsers", "ffi_rt_frame_shm"):
            target_file = REPO_ROOT / "fuzz" / "fuzz_targets" / f"{target_name}.rs"
            self.assertTrue(target_file.is_file(), f"alvo ausente: {target_file}")
            source = target_file.read_text(encoding="utf-8")
            self.assertIn("fuzz_target!", source, f"{target_file} sem macro libFuzzer fuzz_target!")


if __name__ == "__main__":
    unittest.main()
