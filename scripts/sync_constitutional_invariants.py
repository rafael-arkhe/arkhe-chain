#!/usr/bin/env python3
"""Gerador e verificador determinístico offline do manifesto constitucional Arkhe.

Lê o manifesto versionado ``formal/constitutional_invariants.json`` (fonte única
de verdade para ``INV-ARKHE-01``..``INV-ARKHE-18``) e gera ou valida:
  - ``kernel/arkhe-core/src/invariants.rs``
  - ``kernel/arkhe-l10n/locales/pt-BR.json`` e ``en-US.json``
  - Opcionalmente (via ``--quadratic-agi-root``):
      - ``locales/pt-BR.json`` e ``locales/en-US.json``
      - ``docs/ARCHITECTURE.md`` (seção 4)
      - Em modo ``--check``, falha fechado (código de saída ``1``) caso o
        diretório informado não exista ou não contenha todos os 3 alvos
        esperados.

Uso (a partir da raiz de ``arkhe-chain``):
    python3 scripts/sync_constitutional_invariants.py --generate
    python3 scripts/sync_constitutional_invariants.py --check
    python3 scripts/sync_constitutional_invariants.py --check --quadratic-agi-root ../quadratic-agi
    python3 scripts/sync_constitutional_invariants.py --check --quadratic-agi-only --quadratic-agi-root ../quadratic-agi
    python3 scripts/sync_constitutional_invariants.py --print-hashes
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import (  # noqa: E402
    canonicalize_nfc_jcs_bytes,
    loads_strict_json_object,
)

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = Path("formal/constitutional_invariants.json")
RUST_MODULE_REL = Path("kernel/arkhe-core/src/invariants.rs")
L10N_PT_BR_REL = Path("kernel/arkhe-l10n/locales/pt-BR.json")
L10N_EN_US_REL = Path("kernel/arkhe-l10n/locales/en-US.json")
QUADRATIC_AGI_PT_BR_REL = Path("locales/pt-BR.json")
QUADRATIC_AGI_EN_US_REL = Path("locales/en-US.json")
QUADRATIC_AGI_ARCH_REL = Path("docs/ARCHITECTURE.md")
QUADRATIC_AGI_EXPECTED_TARGETS: tuple[Path, ...] = (
    QUADRATIC_AGI_PT_BR_REL,
    QUADRATIC_AGI_EN_US_REL,
    QUADRATIC_AGI_ARCH_REL,
)

ALLOWED_DOMAINS = (
    "TcbAndEpistemicBoundaries",
    "KernelConfinement",
    "EpistemicEconomicSeparation",
    "AutonomyAndHardGates",
)
ALLOWED_LAYERS = (
    "Kernel",
    "EvidenceKernel",
    "KernelConfinement",
    "KernelGovernanceBoundary",
    "Governance",
)
ALLOWED_ENGINES = ("rust_native", "wasm_verifier", "lean4_bridge")

DOMAIN_HEADINGS = {
    "TcbAndEpistemicBoundaries": "1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:",
    "KernelConfinement": "2. **INV-ARKHE-07 a INV-ARKHE-10 (Kernel Confinement)**:",
    "EpistemicEconomicSeparation": (
        "3. **INV-ARKHE-11 a INV-ARKHE-13 (Epistemic-Economic Separation — RFC-0003 / ADR-016)**:"
    ),
    "AutonomyAndHardGates": "4. **INV-ARKHE-14 a INV-ARKHE-18 (Autonomy & Hard Gates)**:",
}

ARCH_SECTION_START = "1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:"
ARCH_SECTION_END_MARKER = "\n---\n\n## 5."


def canonical_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serializa objeto em bytes UTF-8 canônicos `UTF-8 -> NFC -> RFC 8785 (JCS)` (sem NaN/Infinity)."""
    return canonicalize_nfc_jcs_bytes(obj)


def canonical_json_sha256(obj: Any) -> str:
    return canonical_sha256_bytes(canonical_json_bytes(obj))


def load_manifest(manifest_path: Path) -> tuple[dict[str, Any], str]:
    if not manifest_path.is_file():
        raise ValueError(f"Manifesto constitucional ausente: {manifest_path}")

    raw_bytes = manifest_path.read_bytes()
    manifest_sha256 = canonical_sha256_bytes(raw_bytes)
    data = loads_strict_json_object(
        raw_bytes.decode("utf-8"),
        context=str(manifest_path),
    )

    if data.get("schema_version") != 1:
        raise ValueError(f"schema_version não suportada: {data.get('schema_version')!r}")

    version = data.get("manifest_version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("manifest_version obrigatório e não vazio.")

    invariants = data.get("invariants")
    if not isinstance(invariants, list) or len(invariants) != 18:
        raise ValueError(
            f"O manifesto constitucional deve declarar exatamente 18 invariantes (obtido: {len(invariants) if isinstance(invariants, list) else type(invariants).__name__})."
        )

    for idx, inv in enumerate(invariants, start=1):
        expected_id = f"INV-ARKHE-{idx:02d}"
        expected_variant = f"InvArkhe{idx:02d}"
        if not isinstance(inv, dict):
            raise ValueError(f"Entrada #{idx} deve ser um objeto JSON.")
        if inv.get("id") != expected_id:
            raise ValueError(
                f"Entrada #{idx} deve ter id={expected_id!r}, obtido {inv.get('id')!r}."
            )
        if inv.get("rust_variant") != expected_variant:
            raise ValueError(
                f"Entrada {expected_id} deve ter rust_variant={expected_variant!r}, obtido {inv.get('rust_variant')!r}."
            )
        for field in (
            "title",
            "title_en",
            "description",
            "description_en",
            "architecture_description",
            "normative_source",
        ):
            val = inv.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Campo obrigatório {field!r} ausente ou vazio em {expected_id}.")
        if inv.get("domain") not in ALLOWED_DOMAINS:
            raise ValueError(f"Domínio inválido em {expected_id}: {inv.get('domain')!r}")
        if inv.get("layer") not in ALLOWED_LAYERS:
            raise ValueError(f"Camada inválida em {expected_id}: {inv.get('layer')!r}")
        enforcement = inv.get("enforcement")
        if not isinstance(enforcement, dict):
            raise ValueError(f"Vínculo enforcement ausente em {expected_id}.")
        if enforcement.get("engine") not in ALLOWED_ENGINES:
            raise ValueError(
                f"Motor de aplicação inválido em {expected_id}: {enforcement.get('engine')!r}"
            )
        if enforcement.get("fail_closed") is not True:
            raise ValueError(f"Invariante {expected_id} deve exigir fail_closed=true.")

    return data, manifest_sha256


def _rust_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_rust_invariants(manifest: dict[str, Any], manifest_sha256: str) -> str:
    version = manifest["manifest_version"]
    invariants = manifest["invariants"]

    lines: list[str] = [
        "//! Registro tipado dos 18 invariantes constitucionais do ecossistema Arkhe (`INV-ARKHE-01`..`INV-ARKHE-18`).",
        "//!",
        "//! ARQUIVO GERADO AUTOMATICAMENTE a partir de `formal/constitutional_invariants.json`.",
        "//! Gerador: `python3 scripts/sync_constitutional_invariants.py --generate`",
        "//! NÃO EDITE MANUALMENTE — atualize o manifesto constitucional e reexecute o gerador.",
        "",
        "use serde::{Deserialize, Serialize};",
        "use std::fmt;",
        "",
        "/// Versão canônica do manifesto constitucional (`formal/constitutional_invariants.json`).",
        f"pub const CONSTITUTIONAL_MANIFEST_VERSION: &str = {_rust_str(version)};",
        "",
        "/// Resumo SHA-256 canônico (hexadecimal minúsculo) de `formal/constitutional_invariants.json`.",
        "pub const CONSTITUTIONAL_MANIFEST_SHA256: &str =",
        f"    {_rust_str(manifest_sha256)};",
        "",
        "/// Domínio normativo do invariante conforme a arquitetura canônica e RFC-0003.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]",
        "pub enum InvariantDomain {",
        "    /// INV-ARKHE-01 a INV-ARKHE-06.",
        "    TcbAndEpistemicBoundaries,",
        "    /// INV-ARKHE-07 a INV-ARKHE-10.",
        "    KernelConfinement,",
        "    /// INV-ARKHE-11 a INV-ARKHE-13 (RFC-0003 / ADR-016).",
        "    EpistemicEconomicSeparation,",
        "    /// INV-ARKHE-14 a INV-ARKHE-18.",
        "    AutonomyAndHardGates,",
        "}",
        "",
        "/// Camada responsável pela aplicação normativa do invariante.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]",
        "pub enum EnforcementLayer {",
        "    Kernel,",
        "    EvidenceKernel,",
        "    KernelConfinement,",
        "    KernelGovernanceBoundary,",
        "    Governance,",
        "}",
        "",
        "/// Metadados normativos de um invariante constitucional.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub struct InvariantMetadata {",
        "    pub invariant: ArkheInvariant,",
        "    pub id: &'static str,",
        "    pub title: &'static str,",
        "    pub description: &'static str,",
        "    pub domain: InvariantDomain,",
        "    pub layer: EnforcementLayer,",
        "    pub normative_source: &'static str,",
        "}",
        "",
        "/// Enum fechado contendo todos os 18 invariantes constitucionais `INV-ARKHE-01` a `INV-ARKHE-18`.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]",
        "pub enum ArkheInvariant {",
    ]

    for inv in invariants:
        lines.append(f"    {inv['rust_variant']},")

    lines.extend(
        [
            "}",
            "",
            "impl ArkheInvariant {",
            "    /// Lista exaustiva e ordenada de todos os 18 invariantes.",
            "    pub const ALL: [ArkheInvariant; 18] = [",
        ]
    )

    for inv in invariants:
        lines.append(f"        Self::{inv['rust_variant']},")

    lines.extend(
        [
            "    ];",
            "",
            "    /// Retorna os metadados normativos completos do invariante em `pt-BR`.",
            "    pub const fn metadata(self) -> InvariantMetadata {",
            "        match self {",
        ]
    )

    for inv in invariants:
        lines.extend(
            [
                f"            Self::{inv['rust_variant']} => InvariantMetadata {{",
                "                invariant: self,",
                f"                id: {_rust_str(inv['id'])},",
                f"                title: {_rust_str(inv['title'])},",
                f"                description: {_rust_str(inv['description'])},",
                f"                domain: InvariantDomain::{inv['domain']},",
                f"                layer: EnforcementLayer::{inv['layer']},",
                f"                normative_source: {_rust_str(inv['normative_source'])},",
                "            },",
            ]
        )

    lines.extend(
        [
            "        }",
            "    }",
            "",
            "    pub const fn id(self) -> &'static str {",
            "        self.metadata().id",
            "    }",
            "",
            "    pub const fn title(self) -> &'static str {",
            "        self.metadata().title",
            "    }",
            "",
            "    pub const fn description(self) -> &'static str {",
            "        self.metadata().description",
            "    }",
            "",
            "    pub const fn domain(self) -> InvariantDomain {",
            "        self.metadata().domain",
            "    }",
            "",
            "    pub const fn layer(self) -> EnforcementLayer {",
            "        self.metadata().layer",
            "    }",
            "",
            "    pub fn from_id(id: &str) -> Option<Self> {",
            "        match id {",
        ]
    )

    for inv in invariants:
        lines.append(f"            {_rust_str(inv['id'])} => Some(Self::{inv['rust_variant']}),")

    lines.extend(
        [
            "            _ => None,",
            "        }",
            "    }",
            "}",
            "",
            "impl fmt::Display for ArkheInvariant {",
            "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {",
            "        f.write_str(self.id())",
            "    }",
            "}",
            "",
            "/// Resultado discreto de verificação (proibido usar pontuações contínuas `f64`).",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]",
            "pub enum VerificationOutcome {",
            "    Pass,",
            "    Fail,",
            "    Inconclusive,",
            "}",
            "",
            "#[cfg(test)]",
            "mod tests {",
            "    use super::*;",
            "    use std::collections::BTreeSet;",
            "",
            "    #[test]",
            "    fn manifest_metadata_constants_are_valid() {",
            "        assert!(!CONSTITUTIONAL_MANIFEST_VERSION.is_empty());",
            "        assert_eq!(CONSTITUTIONAL_MANIFEST_SHA256.len(), 64);",
            "        assert!(CONSTITUTIONAL_MANIFEST_SHA256",
            "            .bytes()",
            "            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));",
            "    }",
            "",
            "    #[test]",
            "    fn registry_contains_all_18_unique_invariants() {",
            "        assert_eq!(ArkheInvariant::ALL.len(), 18);",
            "        let mut seen_ids = BTreeSet::new();",
            "",
            "        for (idx, inv) in ArkheInvariant::ALL.iter().enumerate() {",
            '            let expected_id = format!("INV-ARKHE-{:02}", idx + 1);',
            "            let meta = inv.metadata();",
            "            assert_eq!(meta.invariant, *inv);",
            "            assert_eq!(meta.id, expected_id);",
            "            assert!(!meta.title.is_empty());",
            "            assert!(!meta.description.is_empty());",
            "            assert!(!meta.normative_source.is_empty());",
            "            assert_eq!(ArkheInvariant::from_id(meta.id), Some(*inv));",
            "            assert!(seen_ids.insert(meta.id));",
            "        }",
            "",
            "        assert_eq!(seen_ids.len(), 18);",
            '        assert_eq!(ArkheInvariant::from_id("INV-ARKHE-00"), None);',
            '        assert_eq!(ArkheInvariant::from_id("INV-ARKHE-19"), None);',
            "    }",
            "",
            "    #[test]",
            "    fn domains_match_constitutional_architecture() {",
            "        for inv in [",
            "            ArkheInvariant::InvArkhe07,",
            "            ArkheInvariant::InvArkhe08,",
            "            ArkheInvariant::InvArkhe09,",
            "            ArkheInvariant::InvArkhe10,",
            "        ] {",
            "            assert_eq!(inv.domain(), InvariantDomain::KernelConfinement);",
            "        }",
            "",
            "        for inv in [",
            "            ArkheInvariant::InvArkhe11,",
            "            ArkheInvariant::InvArkhe12,",
            "            ArkheInvariant::InvArkhe13,",
            "        ] {",
            "            assert_eq!(inv.domain(), InvariantDomain::EpistemicEconomicSeparation);",
            "        }",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def build_invariant_locale_entries(manifest: dict[str, Any], locale: str) -> dict[str, str]:
    title_key = "title" if locale == "pt-BR" else "title_en"
    desc_key = "description" if locale == "pt-BR" else "description_en"
    entries: dict[str, str] = {}
    for inv in manifest["invariants"]:
        inv_id = inv["id"]
        entries[f"invariant.{inv_id}.title"] = inv[title_key]
        entries[f"invariant.{inv_id}.description"] = inv[desc_key]
    return entries


def merge_locale_catalog(existing_path: Path, invariant_entries: dict[str, str]) -> str:
    if existing_path.is_file():
        existing = loads_strict_json_object(
            existing_path.read_text(encoding="utf-8"),
            context=str(existing_path),
        )
    else:
        existing = {}

    merged: dict[str, str] = {}
    for k, v in existing.items():
        if not k.startswith("invariant.INV-ARKHE-"):
            merged[k] = v
    for k, v in invariant_entries.items():
        merged[k] = v

    return json.dumps(merged, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def render_architecture_invariants_block(manifest: dict[str, Any]) -> str:
    by_domain: dict[str, list[dict[str, Any]]] = {d: [] for d in ALLOWED_DOMAINS}
    for inv in manifest["invariants"]:
        by_domain[inv["domain"]].append(inv)

    lines: list[str] = []
    for domain in ALLOWED_DOMAINS:
        lines.append(DOMAIN_HEADINGS[domain])
        for inv in by_domain[domain]:
            lines.append(
                f"   - **{inv['id']} ({inv['title_en']})**: {inv['architecture_description']}"
            )
    return "\n".join(lines) + "\n"


def update_architecture_markdown(arch_path: Path, manifest: dict[str, Any]) -> str:
    content = arch_path.read_text(encoding="utf-8")
    start_idx = content.find(ARCH_SECTION_START)
    if start_idx == -1:
        raise ValueError(f"Bloco de invariantes não encontrado em {arch_path}")
    end_idx = content.find(ARCH_SECTION_END_MARKER, start_idx)
    if end_idx == -1:
        raise ValueError(f"Fim da seção 4 não encontrado em {arch_path}")

    rendered_block = render_architecture_invariants_block(manifest)
    return content[:start_idx] + rendered_block + content[end_idx:]


def compute_expected_hashes(manifest: dict[str, Any], manifest_sha256: str) -> dict[str, str]:
    pt_entries = build_invariant_locale_entries(manifest, "pt-BR")
    en_entries = build_invariant_locale_entries(manifest, "en-US")
    arch_block = render_architecture_invariants_block(manifest)
    return {
        "manifest_version": manifest["manifest_version"],
        "sha256": manifest_sha256,
        "pt_br_invariants_sha256": canonical_json_sha256(pt_entries),
        "en_us_invariants_sha256": canonical_json_sha256(en_entries),
        "architecture_spec_sha256": canonical_sha256_bytes(arch_block.encode("utf-8")),
    }


_LEGACY_NORMATIVE_SOURCE_ALIASES: dict[str, str] = {
    'normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md"': (
        'normative_source: "rfcs/0003-epistemic-economic-separation"'
    ),
}


def _normalize_rust_check_content(content: str) -> str:
    normalized = content
    for legacy, canonical in _LEGACY_NORMATIVE_SOURCE_ALIASES.items():
        normalized = normalized.replace(legacy, canonical)
    return normalized


def _check_or_write(
    path: Path,
    expected: str,
    check_only: bool,
    label: str,
    *,
    normalize_rust_legacy_sources: bool = False,
) -> bool:
    if check_only:
        if not path.is_file():
            print(f"::error::Arquivo gerado ausente: {label}", file=sys.stderr)
            return False
        actual = path.read_text(encoding="utf-8")
        comparable_actual = (
            _normalize_rust_check_content(actual) if normalize_rust_legacy_sources else actual
        )
        if comparable_actual != expected:
            diff = "".join(
                difflib.unified_diff(
                    comparable_actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=f"a/{label}",
                    tofile=f"b/{label} (esperado)",
                )
            )
            print(f"::error::Deriva detectada em {label}:\n{diff}", file=sys.stderr)
            return False
        print(f"ok: {label} alinhado ao manifesto constitucional")
        return True

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(expected, encoding="utf-8")
    print(f"Gerado: {label}")
    return True


def validate_quadratic_agi_targets(qroot: Path) -> list[str]:
    """Valida que ``qroot`` existe e contém os 3 alvos esperados de ``quadratic-agi``.

    Retorna uma lista de mensagens de erro (vazia se todos os 3 alvos existirem).
    """
    expected_labels = ", ".join(rel.as_posix() for rel in QUADRATIC_AGI_EXPECTED_TARGETS)
    if not qroot.is_dir():
        return [
            f"FAIL_CLOSED: diretório --quadratic-agi-root ausente ou inválido: {qroot} "
            f"(alvos esperados: {expected_labels})"
        ]

    missing = [
        rel.as_posix() for rel in QUADRATIC_AGI_EXPECTED_TARGETS if not (qroot / rel).is_file()
    ]
    if missing:
        return [
            f"FAIL_CLOSED: diretório --quadratic-agi-root ({qroot}) não contém os 3 alvos "
            f"constitucionais esperados ({expected_labels}); ausente(s): {', '.join(missing)}"
        ]

    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida código Rust, catálogos l10n e especificação a partir de formal/constitutional_invariants.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generate", action="store_true", help="Gera/atualiza arquivos derivados.")
    mode.add_argument(
        "--check", action="store_true", help="Valida ausência de deriva (fail-closed)."
    )
    mode.add_argument(
        "--print-hashes",
        action="store_true",
        help="Imprime os hashes SHA-256 canônicos do manifesto e artefatos derivados em JSON.",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="Raiz do repositório arkhe-chain.")
    parser.add_argument(
        "--quadratic-agi-root",
        type=Path,
        default=None,
        help=(
            "Raiz opcional do repositório quadratic-agi para sincronizar/validar "
            "locales/pt-BR.json, locales/en-US.json e docs/ARCHITECTURE.md "
            "(em --check, falha fechado se o diretório não contiver os 3 alvos esperados)."
        ),
    )
    parser.add_argument(
        "--quadratic-agi-only",
        action="store_true",
        help="Sincroniza/valida apenas os alvos de quadratic-agi (exige --quadratic-agi-root; não requer kernel/).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if args.quadratic_agi_only and not args.print_hashes and args.quadratic_agi_root is None:
        print(
            "::error::FAIL_CLOSED: --quadratic-agi-only exige --quadratic-agi-root.",
            file=sys.stderr,
        )
        return 1

    manifest, manifest_sha256 = load_manifest(root / MANIFEST_REL)

    if args.print_hashes:
        print(
            json.dumps(compute_expected_hashes(manifest, manifest_sha256), indent=2, sort_keys=True)
        )
        return 0

    check_only = bool(args.check)
    all_ok = True

    pt_entries = build_invariant_locale_entries(manifest, "pt-BR")
    en_entries = build_invariant_locale_entries(manifest, "en-US")

    if not args.quadratic_agi_only:
        rust_expected = render_rust_invariants(manifest, manifest_sha256)
        all_ok &= _check_or_write(
            root / RUST_MODULE_REL,
            rust_expected,
            check_only,
            str(RUST_MODULE_REL),
            normalize_rust_legacy_sources=True,
        )

        l10n_pt_path = root / L10N_PT_BR_REL
        l10n_en_path = root / L10N_EN_US_REL
        all_ok &= _check_or_write(
            l10n_pt_path,
            merge_locale_catalog(l10n_pt_path, pt_entries),
            check_only,
            str(L10N_PT_BR_REL),
        )
        all_ok &= _check_or_write(
            l10n_en_path,
            merge_locale_catalog(l10n_en_path, en_entries),
            check_only,
            str(L10N_EN_US_REL),
        )

    if args.quadratic_agi_root is not None:
        qroot = args.quadratic_agi_root.resolve()
        if check_only:
            target_errors = validate_quadratic_agi_targets(qroot)
            if target_errors:
                for err in target_errors:
                    print(f"::error::{err}", file=sys.stderr)
                return 1

        q_pt_path = qroot / QUADRATIC_AGI_PT_BR_REL
        q_en_path = qroot / QUADRATIC_AGI_EN_US_REL
        q_arch_path = qroot / QUADRATIC_AGI_ARCH_REL

        all_ok &= _check_or_write(
            q_pt_path,
            merge_locale_catalog(q_pt_path, pt_entries),
            check_only,
            f"quadratic-agi/{QUADRATIC_AGI_PT_BR_REL.as_posix()}",
        )
        all_ok &= _check_or_write(
            q_en_path,
            merge_locale_catalog(q_en_path, en_entries),
            check_only,
            f"quadratic-agi/{QUADRATIC_AGI_EN_US_REL.as_posix()}",
        )
        all_ok &= _check_or_write(
            q_arch_path,
            update_architecture_markdown(q_arch_path, manifest),
            check_only,
            f"quadratic-agi/{QUADRATIC_AGI_ARCH_REL.as_posix()}",
        )

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
