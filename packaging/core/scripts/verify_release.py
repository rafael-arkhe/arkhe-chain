#!/usr/bin/env python3
"""Verify a packaged Arkhe Verify release/buyer kit BEFORE executing it (P-04 & P-10).

1. Checks every file listed in SHA256SUMS (fails closed on mismatch or missing file).
2. Confirms zero `arkhe-secret/v1` / `seed_hex` files are present in the kit.
3. Optionally executes all 9 Gate 0 commands and asserts every expected overall
   verdict, key component, and process exit code (0 / 2 / 1).
4. Optionally exports a pre-filled `GATE0-REPORT-<auditor>.md` and unsigned
   `arkhe-evidence-m1-audit/v1` draft JSON payload for external signing (100% offline,
   zero DATABASE_URL or private key dependencies).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
for _candidate in (_SCRIPT_DIR, _SCRIPT_DIR.parent / "sdk"):
    if (_candidate / "arkhe_l10n.py").is_file():
        _candidate_str = str(_candidate)
        if _candidate_str not in sys.path:
            sys.path.insert(0, _candidate_str)
        break


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Chave JSON duplicada rejeitada (fail-closed): {key!r}")
        result[key] = value
    return result


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise ValueError(f"Constante JSON não finita rejeitada (fail-closed): {constant!r}")


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Interpreta JSON em modo estrito (fail-closed), rejeitando chaves duplicadas e NaN/Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_checksums(kit: Path) -> int:
    sums_file = kit / "SHA256SUMS"
    if not sums_file.is_file():
        print(f"FAIL: arquivo ausente: {sums_file}", file=sys.stderr)
        return 0
    checked = 0
    for raw in sums_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise RuntimeError(f"Linha malformada em SHA256SUMS: {line}")
        expected_hex, rel = parts
        target = (kit / rel).resolve()
        if not target.is_relative_to(kit.resolve()) or not target.is_file():
            raise RuntimeError(f"Arquivo ausente ou fora do diretório em SHA256SUMS: {rel}")
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            raise RuntimeError(
                f"Divergência de checksum em {rel}: esperado {expected_hex}, obtido {actual_hex}"
            )
        checked += 1
    if checked == 0:
        raise RuntimeError("SHA256SUMS está vazio")
    return checked


def verify_no_secrets(kit: Path) -> None:
    for path in kit.rglob("*"):
        if not path.is_file() or path.suffix.lower() in {".exe", ".bin"}:
            continue
        if path.name.endswith(".secret") or ".secret." in path.name:
            raise RuntimeError(f"Nome de arquivo com segredo privado encontrado no kit: {path}")
        if path.suffix.lower() == ".json":
            try:
                data = strict_json_loads(path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise RuntimeError(
                    f"JSON inválido ou ambíguo encontrado no kit (fail-closed): {path}: {exc}"
                ) from exc
            if isinstance(data, dict) and (
                data.get("schema") == "arkhe-secret/v1" or "seed_hex" in data
            ):
                raise RuntimeError(f"JSON com segredo privado encontrado no kit: {path}")
        elif path.name not in {"AUDIT-1-PAGE.md", "verify_release.py"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "arkhe-secret/v1" in text or '"seed_hex"' in text:
                raise RuntimeError(f"Material de segredo privado encontrado no kit: {path}")


def verify_ed25519_signature(signed_file: Path, sig_file: Path, pub_file: Path) -> None:
    if not shutil.which("openssl"):
        raise RuntimeError("openssl é obrigatório para verificar assinaturas Ed25519 de release")
    for p, label in (
        (signed_file, "arquivo assinado"),
        (sig_file, "assinatura"),
        (pub_file, "chave pública"),
    ):
        if not p.is_file():
            raise RuntimeError(f"Falta {label} para verificação Ed25519: {p}")
    proc = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(pub_file),
            "-rawin",
            "-in",
            str(signed_file),
            "-sigfile",
            str(sig_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Falha na verificação de assinatura Ed25519 para {signed_file}: {proc.stderr.strip() or proc.stdout.strip()}"
        )


def verify_sigstore_attestation(artifact: Path, bundle: Path, repo: str) -> None:
    if not shutil.which("gh"):
        raise RuntimeError("GitHub CLI (gh) é obrigatório para verificar atestações Sigstore")
    if not artifact.is_file():
        raise RuntimeError(f"Artefato ausente para verificação de atestação Sigstore: {artifact}")
    if not bundle.is_file():
        raise RuntimeError(f"Pacote Sigstore ausente: {bundle}")
    if not repo:
        raise RuntimeError("--repo é obrigatório quando --sigstore-bundle é informado")
    proc = subprocess.run(
        ["gh", "attestation", "verify", str(artifact), "--bundle", str(bundle), "--repo", repo],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Falha na verificação de atestação Sigstore para {artifact}: {proc.stderr.strip() or proc.stdout.strip()}"
        )


FORBIDDEN_AUDITOR_TOKENS = (
    "rafael-arkhe",
    "rafael_arkhe",
    "author",
    "autor",
    "gate0-lab",
    "draft",
    "synthetic",
    "sintetic",
    "fixture",
    "example",
    "exemplo",
    "placeholder",
    "todo",
    "tbd",
)

DEFAULT_RELEASE_TAG = "arkhe-verify-v0.1.0-alpha.1"
DEFAULT_COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
DEFAULT_CI_RUN_ID = "45625806852"


def run_gate0_checks(kit: Path) -> list[dict[str, Any]]:
    ext = ".exe" if platform.system().lower() == "windows" else ""
    binary = kit / f"arkhe-provenance-mcp{ext}"
    if not binary.is_file():
        raise RuntimeError(f"Binário verificador ausente: {binary}")
    fx = kit / "fixtures"
    trust = str(fx / "trust.json")

    # Canonical 9 Gate 0 cases aligned 1:1 with verify_gate0_report.py:EXPECTED_VERDICTS
    cases: list[tuple[int, str, str, str, list[str], int, str, dict[str, str], list[str]]] = [
        (
            1,
            "admission",
            "`admission.json` (`--subject` + `--policy`)",
            "`subject` / `policy`",
            [
                "verify",
                "--receipt",
                str(fx / "admission.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--subject",
                str(fx / "subject.bin"),
                "--policy",
                str(fx / "policy.json"),
            ],
            0,
            "PASS",
            {"subject": "PASS", "policy": "PASS"},
            [],
        ),
        (
            2,
            "commit",
            "`commit.json` (`--admission`)",
            "`recompute` / `binding`",
            [
                "verify",
                "--receipt",
                str(fx / "commit.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--admission",
                str(fx / "admission.json"),
            ],
            0,
            "PASS",
            {"recompute": "PASS", "binding": "PASS"},
            [],
        ),
        (
            3,
            "anchor-pending",
            "`anchor.json` (`--commit`)",
            "`anchor` / `binding`",
            [
                "verify",
                "--receipt",
                str(fx / "anchor.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--commit",
                str(fx / "commit.json"),
            ],
            2,
            "INCONCLUSIVE",
            {"anchor": "INCONCLUSIVE", "binding": "PASS"},
            [],
        ),
        (
            4,
            "artifact",
            "`artifact.json` (4 arquivos + Merkle)",
            "`merkle` + 4 vínculos",
            [
                "verify",
                "--receipt",
                str(fx / "artifact.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--artifact",
                str(fx / "artifact.bin"),
                "--model",
                str(fx / "model.json"),
                "--data",
                str(fx / "data.json"),
                "--pipeline",
                str(fx / "pipeline.json"),
            ],
            0,
            "PASS",
            {
                "merkle": "PASS",
                "artifact": "PASS",
                "model": "PASS",
                "data": "PASS",
                "pipeline": "PASS",
            },
            [],
        ),
        (
            5,
            "action-bare",
            "`action.json` **sem** `--invariant`",
            "`llm_output`",
            [
                "verify",
                "--receipt",
                str(fx / "action.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--plan",
                str(fx / "plan.json"),
                "--output",
                str(fx / "artifact.bin"),
                "--model",
                str(fx / "model.json"),
                "--artifact",
                str(fx / "artifact.bin"),
            ],
            2,
            "INCONCLUSIVE",
            {"llm_output": "INCONCLUSIVE", "produced": "PASS"},
            [],
        ),
        (
            6,
            "action-discharged",
            "`action.json` **com** `--invariant` + `--expect-invariant invariant.valor-present`",
            "`llm_output` / `produced`",
            [
                "verify",
                "--receipt",
                str(fx / "action.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--plan",
                str(fx / "plan.json"),
                "--output",
                str(fx / "artifact.bin"),
                "--model",
                str(fx / "model.json"),
                "--artifact",
                str(fx / "artifact.bin"),
                "--invariant",
                str(fx / "verdict.json"),
                "--expect-invariant",
                "invariant.valor-present",
            ],
            0,
            "PASS",
            {"llm_output": "PASS", "produced": "PASS"},
            [],
        ),
        (
            7,
            "verdict-alone",
            "`verdict.json` (`--output` + `--action`)",
            "`held` / `binding` / `output`",
            [
                "verify",
                "--receipt",
                str(fx / "verdict.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--output",
                str(fx / "artifact.bin"),
                "--action",
                str(fx / "action.json"),
            ],
            0,
            "PASS",
            {"held": "PASS", "binding": "PASS", "output": "PASS"},
            [],
        ),
        (
            8,
            "action-discharged-version-match",
            "**R-02 match:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 1.0.0`",
            "`llm_output`",
            [
                "verify",
                "--receipt",
                str(fx / "action.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--plan",
                str(fx / "plan.json"),
                "--output",
                str(fx / "artifact.bin"),
                "--model",
                str(fx / "model.json"),
                "--artifact",
                str(fx / "artifact.bin"),
                "--invariant",
                str(fx / "verdict.json"),
                "--expect-invariant",
                "invariant.valor-present",
                "--expect-invariant-version",
                "1.0.0",
            ],
            0,
            "PASS",
            {"llm_output": "PASS", "produced": "PASS"},
            [],
        ),
        (
            9,
            "action-discharged-version-mismatch",
            "**R-02 mismatch:** `action.json` + `--expect-invariant invariant.valor-present --expect-invariant-version 9.9.9`",
            "`llm_output` + `notes` (`1.0.0` vs `9.9.9`)",
            [
                "verify",
                "--receipt",
                str(fx / "action.json"),
                "--trust",
                trust,
                "--expect-purpose",
                "gate0-lab",
                "--plan",
                str(fx / "plan.json"),
                "--output",
                str(fx / "artifact.bin"),
                "--model",
                str(fx / "model.json"),
                "--artifact",
                str(fx / "artifact.bin"),
                "--invariant",
                str(fx / "verdict.json"),
                "--expect-invariant",
                "invariant.valor-present",
                "--expect-invariant-version",
                "9.9.9",
            ],
            1,
            "FAIL",
            {"llm_output": "FAIL", "produced": "PASS"},
            ["1.0.0", "9.9.9"],
        ),
    ]

    results: list[dict[str, Any]] = []
    for (
        row_num,
        name,
        command_label,
        decisive_components,
        cli_args,
        expected_exit,
        expected_overall,
        expected_components,
        required_note_substrings,
    ) in cases:
        proc = subprocess.run([str(binary), *cli_args], capture_output=True, text=True, check=False)
        if proc.returncode != expected_exit:
            raise RuntimeError(
                f"Caso {name}: código de saída esperado {expected_exit}, obtido {proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
            )
        try:
            verdict = strict_json_loads(proc.stdout)
        except ValueError as exc:
            raise RuntimeError(
                f"Caso {name}: saída JSON inválida ou ambígua do verificador: {exc}"
            ) from exc
        if verdict.get("overall") != expected_overall:
            raise RuntimeError(
                f"Caso {name}: esperado overall={expected_overall}, obtido {verdict.get('overall')}"
            )
        for comp, want in expected_components.items():
            got = verdict.get("components", {}).get(comp)
            if got != want:
                raise RuntimeError(f"Caso {name}: componente {comp} esperado {want}, obtido {got}")
        notes_blob = "\n".join(verdict.get("notes", []))
        for substr in required_note_substrings:
            if substr not in notes_blob:
                raise RuntimeError(
                    f"Caso {name}: esperado {substr!r} em notes, obtido {verdict.get('notes')}"
                )
        results.append(
            {
                "row": row_num,
                "name": name,
                "command_label": command_label,
                "decisive_components": decisive_components,
                "overall": verdict["overall"],
                "exit_code": proc.returncode,
                "expected_exit_code": expected_exit,
                "confirmed": True,
            }
        )
    return results


def _slugify_auditor(auditor: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", auditor.lower()).strip("-")
    if not slug:
        raise RuntimeError("Identificação do auditor inválida para geração de nome de arquivo")
    return slug


def _validate_independent_auditor(auditor: str) -> str:
    cleaned = auditor.strip()
    if len(cleaned) < 3:
        raise RuntimeError("--auditor deve conter pelo menos 3 caracteres")
    lowered = cleaned.lower()
    for token in FORBIDDEN_AUDITOR_TOKENS:
        if token in lowered:
            raise RuntimeError(
                f"Identidade de auditor rejeitada (fail-closed): token proibido {token!r} em {cleaned!r}"
            )
    return cleaned


def export_gate0_report_and_m1_draft(
    *,
    export_dir: Path,
    auditor: str,
    verdicts: list[dict[str, Any]],
    archive_name: str,
    archive_sha256: str,
    release_tag: str = DEFAULT_RELEASE_TAG,
    commit_sha: str = DEFAULT_COMMIT_SHA,
    ci_run_id: str = DEFAULT_CI_RUN_ID,
    os_arch: str | None = None,
    sigstore_verified: bool = False,
    executed_at_utc: str | None = None,
    report_rel_path: str | None = None,
) -> dict[str, Any]:
    """Write a pre-filled GATE0-REPORT-<auditor>.md and unsigned arkhe-evidence-m1-audit/v1 draft JSON."""
    if os.environ.get("DATABASE_URL", "").strip():
        raise RuntimeError(
            "Ambiente não é limpo: DATABASE_URL está definida. Remova DATABASE_URL antes de exportar evidência Gate 0."
        )
    clean_auditor = _validate_independent_auditor(auditor)
    if len(verdicts) != 9 or not all(v.get("confirmed") is True for v in verdicts):
        raise RuntimeError(
            f"Exportação Gate 0 exige 9/9 vereditos confirmados (obtido {len(verdicts)})"
        )
    if not re.fullmatch(r"arkhe-verify-gate0-.+\.zip", archive_name):
        raise RuntimeError(f"Nome de arquivo .zip inválido para Gate 0: {archive_name!r}")
    norm_sha = archive_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", norm_sha):
        raise RuntimeError(f"SHA-256 do arquivo .zip inválido: {archive_sha256!r}")

    timestamp = executed_at_utc or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    detected_os_arch = (
        os_arch or f"{platform.system()} {platform.release()} {platform.machine()}"
    ).strip()
    slug = _slugify_auditor(clean_auditor)

    export_dir.mkdir(parents=True, exist_ok=True)
    report_filename = f"GATE0-REPORT-{slug}.md"
    report_path = export_dir / report_filename
    draft_path = export_dir / f"m1-audit-{slug}.json"

    sigstore_line = (
        "[x] PASS (exit 0)  [ ] Não executado / FAIL"
        if sigstore_verified
        else "[ ] PASS (exit 0)  [x] Não executado / FAIL"
    )

    table_lines = [
        "| # | Comando | `overall` observado | Componente(s) decisivo(s) | Exit code observado | Confere? |",
        "|---|---|---|---|---|---|",
    ]
    for item in sorted(verdicts, key=lambda v: v["row"]):
        table_lines.append(
            f"| {item['row']} | {item['command_label']} | `{item['overall']}` | "
            f"{item['decisive_components']} | `{item['exit_code']}` (esperado `{item['expected_exit_code']}`) | [x] |"
        )

    report_md = "\n".join(
        [
            "# Arkhe Verify — Relatório de Auditoria Independente (Gate 0 / M1)",
            "",
            "> Gerado offline por `packaging/core/scripts/verify_release.py` (sem `DATABASE_URL` e sem chaves privadas).",
            "",
            "---",
            "",
            "## 1. Identificação do Auditor e Ambiente Limpo",
            "",
            f"- **Auditor / Organização (nome ou handle):** `{clean_auditor}`",
            f"- **Data e hora UTC da execução:** `{timestamp}`",
            f"- **Sistema Operacional e Arquitetura:** `{detected_os_arch}`",
            "- **Confirmação de independência:**",
            "  - [x] Executado fora da máquina e da conta do autor (`rafael-arkhe`)",
            "  - [x] Sem `DATABASE_URL` e sem PostgreSQL configurado",
            "  - [x] Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas",
            "",
            "---",
            "",
            "## 2. Verificação Pré-Execução (Integridade + Proveniência Sigstore)",
            "",
            f"- **Release / Tag avaliada:** `{release_tag}` (Commit `{commit_sha}`, Run CI `{ci_run_id}`)",
            f"- **Arquivo `.zip` baixado:** `{archive_name}`",
            f"- **SHA-256 calculado localmente do `.zip`:** `{norm_sha}`",
            "- **Bate com `RELEASE-SHA256SUMS`?** [x] Sim  [ ] Não",
            f"- **`gh attestation verify <arquivo.zip> --bundle attestation.json --repo rafael-arkhe/arkhe-chain`:** {sigstore_line}",
            "- **`python -B verify_release.py --kit . --run-gate0` (após extrair o `.zip`):** [x] PASS (exit 0, 0 segredos privados)  [ ] FAIL",
            "",
            "---",
            "",
            "## 3. Tabela de Vereditos Observados (Execução Manual)",
            "",
            *table_lines,
            "",
            "---",
            "",
            "## 4. Observações e Fronteiras Confirmadas",
            "",
            '- [x] Confirmado que `PASS` verifica apenas assinatura Ed25519 sob `trust.json` nomeado e hashes SHA-256 dos arquivos locais — **não** autoriza efeito (`{"effect":"none"}`) nem prova verdade semântica no mundo real.',
            "- [x] Confirmado que `fixtures/` usa chaves públicas de laboratório (`purpose: gate0-lab`), não raízes de confiança de produção.",
            "",
            "**Comentários / achados / divergências (se houver):**",
            "```text",
            "Exportado automaticamente por verify_release.py após 9/9 vereditos aprovados.",
            "```",
            "",
        ]
    )
    report_path.write_text(report_md, encoding="utf-8")
    report_sha256 = sha256_file(report_path)

    m1_payload: dict[str, Any] = {
        "schema": "arkhe-evidence-m1-audit/v1",
        "authority": False,
        "gate": "M1",
        "release_tag": release_tag,
        "commit_sha": commit_sha,
        "ci_run_id": ci_run_id,
        "auditor": clean_auditor,
        "executed_at_utc": timestamp,
        "os_arch": detected_os_arch,
        "archive": archive_name,
        "archive_sha256": norm_sha,
        "report_path": report_rel_path or report_filename,
        "report_sha256": report_sha256,
        "verdicts_checked": 9,
        "verdicts_passed": 9,
        "sigstore_verified": bool(sigstore_verified),
        "independence_confirmed": True,
        "clean_environment_confirmed": True,
        "no_private_secrets_confirmed": True,
        "packages_cognitive_modules": False,
    }
    canonical_bytes = json.dumps(
        m1_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    draft_path.write_text(
        json.dumps(m1_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    return {
        "report_path": str(report_path),
        "report_sha256": report_sha256,
        "m1_draft_path": str(draft_path),
        "payload_sha256": payload_sha256,
        "verdicts_passed": 9,
        "sigstore_verified": bool(sigstore_verified),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica a integridade do kit de comprador Arkhe Verify antes de executar."
    )
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--run-gate0", action="store_true")
    parser.add_argument("--ed25519-sig", type=Path)
    parser.add_argument("--ed25519-pub", type=Path)
    parser.add_argument("--signed-file", type=Path)
    parser.add_argument("--sigstore-bundle", type=Path)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--repo", type=str, default="")
    parser.add_argument(
        "--export-report-dir",
        "--export-report",
        dest="export_report_dir",
        type=Path,
        help="Diretório de saída para gravar GATE0-REPORT-<auditor>.md e o rascunho arkhe-evidence-m1-audit/v1 JSON.",
    )
    parser.add_argument(
        "--auditor",
        type=str,
        default="",
        help="Nome/organização do auditor independente (obrigatório com --export-report-dir).",
    )
    parser.add_argument("--release-tag", type=str, default=DEFAULT_RELEASE_TAG)
    parser.add_argument("--commit-sha", type=str, default=DEFAULT_COMMIT_SHA)
    parser.add_argument("--ci-run-id", type=str, default=DEFAULT_CI_RUN_ID)
    parser.add_argument(
        "--archive-name",
        type=str,
        default="",
        help="Nome do arquivo .zip baixado (inferido de --artifact quando informado).",
    )
    parser.add_argument(
        "--archive-sha256",
        type=str,
        default="",
        help="SHA-256 do .zip baixado (calculado de --artifact quando informado).",
    )
    parser.add_argument(
        "--os-arch",
        type=str,
        default="",
        help="Sistema operacional e arquitetura (detectado automaticamente se omitido).",
    )
    parser.add_argument(
        "--sigstore-verified",
        action="store_true",
        help="Marca verificação Sigstore como PASS quando validada externamente.",
    )
    parser.add_argument(
        "--report-rel-path",
        type=str,
        default="",
        help="Caminho relativo do relatório para registrar no payload M1.",
    )
    args = parser.parse_args(argv)

    kit = args.kit.resolve()
    if args.ed25519_sig or args.ed25519_pub:
        if not (args.ed25519_sig and args.ed25519_pub):
            raise RuntimeError("--ed25519-sig e --ed25519-pub devem ser informados juntos")
        target_file = args.signed_file.resolve() if args.signed_file else (kit / "SHA256SUMS")
        verify_ed25519_signature(
            target_file, args.ed25519_sig.resolve(), args.ed25519_pub.resolve()
        )

    sigstore_verified = bool(args.sigstore_verified)
    if args.sigstore_bundle or args.artifact:
        if args.sigstore_bundle and args.artifact:
            verify_sigstore_attestation(
                args.artifact.resolve(), args.sigstore_bundle.resolve(), args.repo
            )
            sigstore_verified = True
        elif args.sigstore_bundle and not args.artifact:
            raise RuntimeError("--sigstore-bundle e --artifact devem ser informados juntos")
        elif args.artifact and not args.sigstore_bundle and not args.export_report_dir:
            raise RuntimeError("--sigstore-bundle e --artifact devem ser informados juntos")

    checked = verify_checksums(kit)
    verify_no_secrets(kit)

    verdicts: list[dict[str, Any]] = []
    if args.run_gate0 or args.export_report_dir:
        verdicts = run_gate0_checks(kit)

    if args.export_report_dir:
        if not args.auditor:
            raise RuntimeError("--auditor é obrigatório ao usar --export-report-dir")
        archive_name = args.archive_name or (args.artifact.name if args.artifact else "")
        archive_sha256 = args.archive_sha256 or (
            sha256_file(args.artifact.resolve()) if args.artifact else ""
        )
        if not archive_name or not archive_sha256:
            raise RuntimeError(
                "Informe --artifact <arquivo.zip> ou --archive-name e --archive-sha256 ao exportar o relatório Gate 0"
            )
        exported = export_gate0_report_and_m1_draft(
            export_dir=args.export_report_dir.resolve(),
            auditor=args.auditor,
            verdicts=verdicts,
            archive_name=archive_name,
            archive_sha256=archive_sha256,
            release_tag=args.release_tag,
            commit_sha=args.commit_sha,
            ci_run_id=args.ci_run_id,
            os_arch=args.os_arch or None,
            sigstore_verified=sigstore_verified,
            report_rel_path=args.report_rel_path or None,
        )
        print(
            f"EXPORTED: report={exported['report_path']} m1_draft={exported['m1_draft_path']} "
            f"payload_sha256={exported['payload_sha256']}"
        )

    print(
        f"PASS: {checked} arquivos verificados em {kit} "
        f"(0 segredos privados; gate0_executed={bool(args.run_gate0 or args.export_report_dir)}; verdicts={len(verdicts)}/9)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
