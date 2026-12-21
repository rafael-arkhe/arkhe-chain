#!/usr/bin/env python3
"""Contrato e validador automatizado de hardening binário (OSEE).

Define a interface tipada para validação de mitigações ELF (Full RELRO =
``GNU_RELRO`` + ``BIND_NOW``, PIE, NX stack, Stack Canaries e sanitizers
ASan/UBSan) e flags de linker em ``.cargo/config.toml``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol, Sequence

VALIDATOR_CONTRACT_VERSION = "osee-hardening-v1"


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
