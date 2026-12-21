#!/usr/bin/env python3
"""Contrato e validador automatizado de hardening binário (OSEE).

Define a interface tipada e a implementação real via ``readelf`` para validação
de mitigações ELF (Full RELRO = ``GNU_RELRO`` + ``BIND_NOW``, PIE, NX stack,
Stack Canaries e sanitizers ASan/UBSan) e flags de linker em ``.cargo/config.toml``.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol

VALIDATOR_CONTRACT_VERSION = "osee-hardening-v1"
ELF_MAGIC = b"\x7fELF"
LINUX_TARGETS_EXPECTED = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")

_ELF_TYPE_RE = re.compile(r"^\s*Type:\s*(\S+)", re.MULTILINE)
_GNU_STACK_RE = re.compile(
    r"^\s*GNU_STACK\s+.*?\s([RWE]{1,3})\s+(?:0x)?[0-9a-fA-F]+\s*$",
    re.MULTILINE,
)
_FLAGS_1_LINE_RE = re.compile(r"\(FLAGS_1\).*", re.IGNORECASE)
_BIND_NOW_RE = re.compile(r"\(BIND_NOW\)|\bBIND_NOW\b", re.IGNORECASE)


class HardeningProfile(StrEnum):
    """Perfis suportados para validação de hardening binário."""

    STRICT_ELF = "strict"
    RUST_STABLE = "rust-stable"


@dataclass(frozen=True)
class HardeningPolicy:
    """Política declarativa de controles de hardening exigidos."""

    require_full_relro: bool = True
    require_pie: bool = True
    require_nx: bool = True
    require_stack_canary: bool = True
    require_sanitizers: tuple[str, ...] = ()
    require_cargo_hardening: bool = True

    @classmethod
    def for_profile(
        cls,
        profile: HardeningProfile,
        *,
        require_sanitizers: Sequence[str] = (),
    ) -> HardeningPolicy:
        sanitizers = tuple(sorted({s.strip().lower() for s in require_sanitizers if s.strip()}))
        if profile == HardeningProfile.RUST_STABLE:
            return cls(
                require_full_relro=True,
                require_pie=True,
                require_nx=True,
                require_stack_canary=False,
                require_sanitizers=sanitizers,
                require_cargo_hardening=True,
            )
        return cls(
            require_full_relro=True,
            require_pie=True,
            require_nx=True,
            require_stack_canary=True,
            require_sanitizers=sanitizers,
            require_cargo_hardening=True,
        )


@dataclass(frozen=True)
class HardeningViolation:
    """Violação fail-closed detectada em um binário ELF ou configuração de build."""

    code: str
    target: str
    message: str


@dataclass(frozen=True)
class ElfHardeningReport:
    """Resultado estruturado da inspeção ELF via ``readelf``."""

    path: str
    elf_type: str
    has_gnu_relro: bool
    has_bind_now: bool
    is_pie: bool
    has_nx_stack: bool
    has_stack_canary: bool
    detected_sanitizers: tuple[str, ...] = ()
    violations: tuple[HardeningViolation, ...] = ()

    @property
    def has_full_relro(self) -> bool:
        return self.has_gnu_relro and self.has_bind_now

    @property
    def passed(self) -> bool:
        return len(self.violations) == 0


@dataclass(frozen=True)
class CargoConfigHardeningReport:
    """Resultado estruturado da validação de flags de hardening em ``.cargo/config.toml``."""

    path: str
    targets_checked: tuple[str, ...] = ()
    has_relro_now: bool = False
    has_pic: bool = False
    violations: tuple[HardeningViolation, ...] = ()

    @property
    def passed(self) -> bool:
        return len(self.violations) == 0


@dataclass(frozen=True)
class HardeningReport:
    """Relatório agregado da execução do validador OSEE."""

    contract_version: str = VALIDATOR_CONTRACT_VERSION
    policy: HardeningPolicy = field(default_factory=HardeningPolicy)
    elf_reports: tuple[ElfHardeningReport, ...] = ()
    cargo_config_report: CargoConfigHardeningReport | None = None

    @property
    def violations(self) -> tuple[HardeningViolation, ...]:
        items: list[HardeningViolation] = []
        if self.cargo_config_report is not None:
            items.extend(self.cargo_config_report.violations)
        for report in self.elf_reports:
            items.extend(report.violations)
        return tuple(items)

    @property
    def passed(self) -> bool:
        has_target = self.cargo_config_report is not None or len(self.elf_reports) > 0
        return has_target and len(self.violations) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "contract_version": self.contract_version,
            "passed": self.passed,
            "policy": asdict(self.policy),
            "cargo_config_report": (
                {
                    **asdict(self.cargo_config_report),
                    "passed": self.cargo_config_report.passed,
                }
                if self.cargo_config_report is not None
                else None
            ),
            "elf_reports": [
                {
                    **asdict(r),
                    "has_full_relro": r.has_full_relro,
                    "passed": r.passed,
                }
                for r in self.elf_reports
            ],
            "violations": [asdict(v) for v in self.violations],
        }


class BinaryHardeningValidator(Protocol):
    """Contrato de interface para validadores de hardening binário (OSEE)."""

    def inspect_elf(self, binary_path: Path, policy: HardeningPolicy) -> ElfHardeningReport:
        """Inspeciona um artefato ELF real e retorna relatório com violações fail-closed."""
        ...

    def validate_cargo_config(
        self,
        config_path: Path,
        policy: HardeningPolicy,
    ) -> CargoConfigHardeningReport:
        """Valida flags de hardening de linker em ``.cargo/config.toml``."""
        ...

    def validate(
        self,
        *,
        binaries: Sequence[Path] = (),
        cargo_config: Path | None = None,
        policy: HardeningPolicy | None = None,
    ) -> HardeningReport:
        """Executa a validação completa sobre binários ELF e/ou configuração Cargo."""
        ...


def _run_readelf(readelf_bin: str, flag: str, binary_path: Path) -> str:
    proc = subprocess.run(
        [readelf_bin, flag, str(binary_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"readelf {flag} falhou para {binary_path}: {err}")
    return proc.stdout


def _extract_flags1_tokens(dynamic_output: str) -> set[str]:
    tokens: set[str] = set()
    for line in dynamic_output.splitlines():
        if _FLAGS_1_LINE_RE.search(line):
            for word in re.findall(r"[A-Za-z0-9_]+", line):
                tokens.add(word.upper())
    return tokens


def _has_nx_stack(program_headers: str) -> bool:
    match = _GNU_STACK_RE.search(program_headers)
    if not match:
        return False
    perms = match.group(1).upper()
    return "E" not in perms


def _detect_sanitizers(symbols_output: str) -> tuple[str, ...]:
    found: list[str] = []
    if "__asan_init" in symbols_output or "__asan_version_mismatch_check" in symbols_output:
        found.append("asan")
    if "__ubsan_handle_" in symbols_output:
        found.append("ubsan")
    return tuple(sorted(found))


def _rustflags_to_string(raw: object) -> str:
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        return " ".join(str(item) for item in raw)
    return ""


def _flags_have_full_relro(flags_str: str) -> bool:
    has_relro = "-z,relro" in flags_str or "-z relro" in flags_str
    has_now = ",now" in flags_str or "-z,now" in flags_str or "-z now" in flags_str
    return has_relro and has_now


def _flags_have_pic(flags_str: str) -> bool:
    return "relocation-model=pic" in flags_str or "-fPIE" in flags_str or "-fPIC" in flags_str


class ReadelfHardeningValidator:
    """Implementação fail-closed de ``BinaryHardeningValidator`` usando ``readelf``."""

    def __init__(self, readelf_bin: str | None = None) -> None:
        self._readelf_bin = readelf_bin or shutil.which("readelf") or "readelf"

    def inspect_elf(self, binary_path: Path, policy: HardeningPolicy) -> ElfHardeningReport:
        target = str(binary_path)
        if not binary_path.is_file():
            return ElfHardeningReport(
                path=target,
                elf_type="UNKNOWN",
                has_gnu_relro=False,
                has_bind_now=False,
                is_pie=False,
                has_nx_stack=False,
                has_stack_canary=False,
                violations=(
                    HardeningViolation(
                        code="BINARY_NOT_FOUND",
                        target=target,
                        message=f"Binário ELF não encontrado: {target}",
                    ),
                ),
            )

        with binary_path.open("rb") as fh:
            magic = fh.read(4)
        if magic != ELF_MAGIC:
            return ElfHardeningReport(
                path=target,
                elf_type="NON_ELF",
                has_gnu_relro=False,
                has_bind_now=False,
                is_pie=False,
                has_nx_stack=False,
                has_stack_canary=False,
                violations=(
                    HardeningViolation(
                        code="INVALID_ELF",
                        target=target,
                        message=f"Arquivo não possui magic ELF válido: {target}",
                    ),
                ),
            )

        try:
            header_out = _run_readelf(self._readelf_bin, "-hW", binary_path)
            phdrs_out = _run_readelf(self._readelf_bin, "-lW", binary_path)
            dyn_out = _run_readelf(self._readelf_bin, "-dW", binary_path)
            syms_out = _run_readelf(self._readelf_bin, "-sW", binary_path)
        except RuntimeError as exc:
            return ElfHardeningReport(
                path=target,
                elf_type="READELF_ERROR",
                has_gnu_relro=False,
                has_bind_now=False,
                is_pie=False,
                has_nx_stack=False,
                has_stack_canary=False,
                violations=(
                    HardeningViolation(
                        code="INVALID_ELF",
                        target=target,
                        message=str(exc),
                    ),
                ),
            )

        type_match = _ELF_TYPE_RE.search(header_out)
        elf_type = type_match.group(1) if type_match else "UNKNOWN"
        flags1_tokens = _extract_flags1_tokens(dyn_out)

        has_gnu_relro = "GNU_RELRO" in phdrs_out
        has_bind_now = bool(_BIND_NOW_RE.search(dyn_out)) or ("NOW" in flags1_tokens)
        is_shared_object = binary_path.suffix == ".so" or ".so." in binary_path.name
        is_pie = elf_type == "DYN" and ("PIE" in flags1_tokens or is_shared_object)
        has_nx_stack = _has_nx_stack(phdrs_out)
        has_stack_canary = ("__stack_chk_fail" in syms_out) or ("__stack_chk_guard" in syms_out)
        detected_sanitizers = _detect_sanitizers(syms_out)

        violations: list[HardeningViolation] = []
        if policy.require_full_relro and not (has_gnu_relro and has_bind_now):
            detail = (
                "GNU_RELRO ausente"
                if not has_gnu_relro
                else "Partial RELRO detectado (BIND_NOW ausente)"
            )
            violations.append(
                HardeningViolation(
                    code="MISSING_FULL_RELRO",
                    target=target,
                    message=f"Full RELRO obrigatório ausente em {target}: {detail}",
                )
            )
        if policy.require_pie and not is_pie:
            violations.append(
                HardeningViolation(
                    code="MISSING_PIE",
                    target=target,
                    message=f"PIE obrigatório ausente em {target} (Type={elf_type})",
                )
            )
        if policy.require_nx and not has_nx_stack:
            violations.append(
                HardeningViolation(
                    code="MISSING_NX_STACK",
                    target=target,
                    message=f"Stack não executável (NX / GNU_STACK RW) ausente em {target}",
                )
            )
        if policy.require_stack_canary and not has_stack_canary:
            violations.append(
                HardeningViolation(
                    code="MISSING_STACK_CANARY",
                    target=target,
                    message=f"Stack Canary (__stack_chk_fail) ausente em {target}",
                )
            )
        for required_san in policy.require_sanitizers:
            if required_san not in detected_sanitizers:
                violations.append(
                    HardeningViolation(
                        code="MISSING_SANITIZER",
                        target=target,
                        message=(
                            f"Sanitizer obrigatório '{required_san}' ausente em {target} "
                            f"(detectados: {list(detected_sanitizers)})"
                        ),
                    )
                )

        return ElfHardeningReport(
            path=target,
            elf_type=elf_type,
            has_gnu_relro=has_gnu_relro,
            has_bind_now=has_bind_now,
            is_pie=is_pie,
            has_nx_stack=has_nx_stack,
            has_stack_canary=has_stack_canary,
            detected_sanitizers=detected_sanitizers,
            violations=tuple(violations),
        )

    def validate_cargo_config(
        self,
        config_path: Path,
        policy: HardeningPolicy,
    ) -> CargoConfigHardeningReport:
        target = str(config_path)
        if not config_path.is_file():
            return CargoConfigHardeningReport(
                path=target,
                violations=(
                    HardeningViolation(
                        code="MISSING_CARGO_CONFIG",
                        target=target,
                        message=f"Arquivo .cargo/config.toml ausente: {target}",
                    ),
                ),
            )

        try:
            data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            return CargoConfigHardeningReport(
                path=target,
                violations=(
                    HardeningViolation(
                        code="INVALID_CARGO_CONFIG",
                        target=target,
                        message=f"TOML inválido em {target}: {exc}",
                    ),
                ),
            )

        target_tbl = data.get("target")
        if not isinstance(target_tbl, dict):
            target_tbl = {}

        checked: list[str] = []
        violations: list[HardeningViolation] = []
        all_relro_now = True
        all_pic = True

        for triple in LINUX_TARGETS_EXPECTED:
            entry = target_tbl.get(triple)
            checked.append(triple)
            flags_str = (
                _rustflags_to_string(entry.get("rustflags")) if isinstance(entry, dict) else ""
            )
            relro_ok = _flags_have_full_relro(flags_str)
            pic_ok = _flags_have_pic(flags_str)
            all_relro_now = all_relro_now and relro_ok
            all_pic = all_pic and pic_ok
            if policy.require_cargo_hardening and not relro_ok:
                violations.append(
                    HardeningViolation(
                        code="MISSING_CARGO_RELRO_NOW",
                        target=f"{target}#[target.{triple}]",
                        message=(
                            f"Target Linux '{triple}' em {target} não declara "
                            "Full RELRO (-Wl,-z,relro,-z,now)"
                        ),
                    )
                )
            if policy.require_cargo_hardening and not pic_ok:
                violations.append(
                    HardeningViolation(
                        code="MISSING_CARGO_PIC",
                        target=f"{target}#[target.{triple}]",
                        message=(
                            f"Target Linux '{triple}' em {target} não declara relocation-model=pic"
                        ),
                    )
                )

        return CargoConfigHardeningReport(
            path=target,
            targets_checked=tuple(checked),
            has_relro_now=all_relro_now,
            has_pic=all_pic,
            violations=tuple(violations),
        )

    def validate(
        self,
        *,
        binaries: Sequence[Path] = (),
        cargo_config: Path | None = None,
        policy: HardeningPolicy | None = None,
    ) -> HardeningReport:
        active_policy = policy or HardeningPolicy()
        cargo_report = (
            self.validate_cargo_config(cargo_config, active_policy)
            if cargo_config is not None
            else None
        )
        elf_reports = tuple(self.inspect_elf(Path(b), active_policy) for b in binaries)
        return HardeningReport(
            contract_version=VALIDATOR_CONTRACT_VERSION,
            policy=active_policy,
            elf_reports=elf_reports,
            cargo_config_report=cargo_report,
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador OSEE de hardening binário ELF (Full RELRO, PIE, NX, Stack Canaries, "
            "ASan/UBSan) e configuração de linker Cargo."
        )
    )
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Caminho para um binário ELF a inspecionar (pode ser repetido).",
    )
    parser.add_argument(
        "--cargo-config",
        type=Path,
        default=None,
        help="Caminho para .cargo/config.toml a validar.",
    )
    parser.add_argument(
        "--profile",
        choices=[p.value for p in HardeningProfile],
        default=HardeningProfile.STRICT_ELF.value,
        help="Perfil de política: 'strict' (padrão) ou 'rust-stable'.",
    )
    parser.add_argument(
        "--require-sanitizer",
        action="append",
        default=[],
        choices=["asan", "ubsan"],
        help="Exige presença do sanitizer especificado no ELF (pode ser repetido).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório estruturado em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.binary and args.cargo_config is None:
        parser.error("Informe ao menos --binary ou --cargo-config para validação.")

    policy = HardeningPolicy.for_profile(
        HardeningProfile(args.profile),
        require_sanitizers=args.require_sanitizer,
    )
    validator = ReadelfHardeningValidator()
    report = validator.validate(
        binaries=[Path(b) for b in args.binary],
        cargo_config=args.cargo_config,
        policy=policy,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    elif report.passed:
        print(
            f"OK [{report.contract_version}]: hardening binário validado "
            f"(ELFs={len(report.elf_reports)}, cargo_config={report.cargo_config_report is not None})."
        )
    else:
        for violation in report.violations:
            print(
                f"ERRO [{violation.code}] {violation.target}: {violation.message}",
                file=sys.stderr,
            )

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
