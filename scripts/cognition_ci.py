"""Run cognition CI gates and collect hash-verified evidence without claiming a signature."""

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SPEC = Path("docs/COGNITION-SDK.md")
AGI_PREFLIGHT_SCHEMA_VERSION = "arkhe.agi_preflight.v1"
AGI_PREFLIGHT_REQUIRED_GATE_IDS: tuple[str, ...] = (
    "constitutional-parity",
    "rust-metacognition",
    "rust-constitutional-enforcement",
    "rust-dream-rsi-phic",
    "python-cognition-critical",
    "python-patchwork-audit",
    "ruff-check",
    "ruff-format",
    "guardrail-pt-br-locale",
    "guardrail-spec-lock",
    "guardrail-python-undefined-names",
)
AGI_PREFLIGHT_CRITICAL_PYTHON_PATHS: tuple[str, ...] = (
    "scripts/cognition_ci.py",
    "scripts/sync_constitutional_invariants.py",
    "scripts/check_pt_br_locale.py",
    "scripts/verify_spec_lock.py",
    "scripts/check_python_undefined_names.py",
    "cognition/arkhe-runtime/arkhe_runtime/metacognition/gate.py",
    "cognition/arkhe-runtime/arkhe_runtime/metacognition/rollback.py",
    "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py",
    "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
)
AGI_PREFLIGHT_PYTHON_TEST_PATHS: tuple[str, ...] = (
    "cognition/arkhe-runtime/tests/test_l4_gate.py",
    "cognition/arkhe-runtime/tests/test_operational_governance.py",
    "cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py",
    "cognition/arkhe-runtime/tests/test_gate_invariants.py",
)


@dataclass(frozen=True)
class AgiPreflightGate:
    """Especificação determinística de um portão obrigatório do preflight unificado da AGI."""

    gate_id: str
    category: str
    description: str
    command: tuple[str, ...]
    env_overrides: tuple[tuple[str, str], ...] = ()
    required: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "gate_id": self.gate_id,
            "category": self.category,
            "description": self.description,
            "command": list(self.command),
            "env_overrides": dict(self.env_overrides),
            "required": self.required,
        }


@dataclass(frozen=True)
class AgiPreflightGateResult:
    """Resultado individual da execução de um portão do preflight unificado da AGI."""

    gate_id: str
    category: str
    status: str
    exit_code: int
    duration_ms: int
    command: tuple[str, ...]
    error: str = ""

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["command"] = list(self.command)
        return data


@dataclass(frozen=True)
class AgiPreflightReport:
    """Relatório estruturado fail-closed emitido pelo preflight unificado da AGI."""

    schema: str
    repo_root: str
    sibling_quadratic_agi_root: str | None
    scope: str
    dry_run: bool
    ok: bool
    failed_gates: tuple[str, ...]
    results: tuple[AgiPreflightGateResult, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "repo_root": self.repo_root,
            "sibling_quadratic_agi_root": self.sibling_quadratic_agi_root,
            "scope": self.scope,
            "dry_run": self.dry_run,
            "ok": self.ok,
            "failed_gates": list(self.failed_gates),
            "results": [item.to_dict() for item in self.results],
        }


AgiPreflightRunner = Callable[[AgiPreflightGate, Path], tuple[int, str]]


def _is_valid_quadratic_agi_root(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "docs" / "ARCHITECTURE.md").is_file()
        and (path / "locales" / "pt-BR.json").is_file()
    )


def resolve_sibling_quadratic_agi_root(
    repo_root: Path,
    sibling_repos: Path | None = None,
) -> Path | None:
    """Resolve de forma segura o checkout irmão `quadratic-agi` (fail-closed se explícito e ausente)."""
    resolved_root = repo_root.resolve()
    if sibling_repos is not None:
        base = sibling_repos.resolve()
        for candidate in (base / "quadratic-agi", base):
            if _is_valid_quadratic_agi_root(candidate):
                return candidate.resolve()
        raise ValueError(
            "FAIL_CLOSED: repositório irmão `quadratic-agi` ausente ou incompleto em "
            f"{base} (esperado docs/ARCHITECTURE.md e locales/pt-BR.json)."
        )

    auto_candidate = resolved_root.parent / "quadratic-agi"
    if _is_valid_quadratic_agi_root(auto_candidate):
        return auto_candidate.resolve()
    return None


def build_agi_preflight_gates(
    repo_root: Path = ROOT,
    *,
    python_executable: str = sys.executable,
    sibling_quadratic_agi_root: Path | None = None,
) -> list[AgiPreflightGate]:
    """Constrói a sequência determinística de portões obrigatórios do preflight unificado da AGI."""
    resolved_root = repo_root.resolve()
    parity_cmd: list[str] = [
        python_executable,
        "scripts/sync_constitutional_invariants.py",
        "--check",
    ]
    if sibling_quadratic_agi_root is not None:
        parity_cmd.extend(["--quadratic-agi-root", str(sibling_quadratic_agi_root.resolve())])

    runtime_pythonpath = os.pathsep.join(
        (
            str(resolved_root / "cognition/arkhe-runtime"),
            str(resolved_root / "python/arkhe-attestation/src"),
        )
    )
    py_env = (("PYTHONPATH", runtime_pythonpath),)

    return [
        AgiPreflightGate(
            gate_id="constitutional-parity",
            category="constitutional",
            description="Paridade constitucional cross-repo (INV-ARKHE-01..18)",
            command=tuple(parity_cmd),
        ),
        AgiPreflightGate(
            gate_id="rust-metacognition",
            category="rust",
            description="Suíte Rust de arkhe-metacognition (PhiCBoundaryVerdict e invariantes)",
            command=("cargo", "test", "--locked", "-p", "arkhe-metacognition"),
        ),
        AgiPreflightGate(
            gate_id="rust-constitutional-enforcement",
            category="rust",
            description="Suíte Rust de constitutional_enforcement em arkhe-kernel",
            command=(
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-kernel",
                "--test",
                "constitutional_enforcement",
            ),
        ),
        AgiPreflightGate(
            gate_id="rust-dream-rsi-phic",
            category="rust",
            description="Suíte Rust de Dream-RSI causal loop e coerência Phi_C em arkhe-agent",
            command=(
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-agent",
                "--test",
                "dream_rsi_causal_loop",
            ),
        ),
        AgiPreflightGate(
            gate_id="python-cognition-critical",
            category="python",
            description=(
                "Suítes Python críticas (SelfReferenceEnvelope, gate.py, rollback.py, "
                "WorkingMemoryAsmEngine e operational_governance)"
            ),
            command=(
                python_executable,
                "-m",
                "pytest",
                *AGI_PREFLIGHT_PYTHON_TEST_PATHS,
                "-q",
            ),
            env_overrides=py_env,
        ),
        AgiPreflightGate(
            gate_id="python-patchwork-audit",
            category="python",
            description="Auditoria fail-closed arkhe_runtime.patchwork_audit --check",
            command=(python_executable, "-m", "arkhe_runtime.patchwork_audit", "--check"),
            env_overrides=py_env,
        ),
        AgiPreflightGate(
            gate_id="ruff-check",
            category="lint",
            description="Lint estático ruff check nos caminhos Python críticos da AGI",
            command=("ruff", "check", *AGI_PREFLIGHT_CRITICAL_PYTHON_PATHS),
        ),
        AgiPreflightGate(
            gate_id="ruff-format",
            category="lint",
            description="Formatação ruff format --check nos caminhos Python críticos da AGI",
            command=("ruff", "format", "--check", *AGI_PREFLIGHT_CRITICAL_PYTHON_PATHS),
        ),
        AgiPreflightGate(
            gate_id="guardrail-pt-br-locale",
            category="guardrail",
            description="Guardrail de política de idioma pt-BR e anti-antropomorfismo",
            command=(python_executable, "scripts/check_pt_br_locale.py"),
        ),
        AgiPreflightGate(
            gate_id="guardrail-spec-lock",
            category="guardrail",
            description="Guardrail de integridade e rastreabilidade do spec-lock",
            command=(python_executable, "scripts/verify_spec_lock.py"),
        ),
        AgiPreflightGate(
            gate_id="guardrail-python-undefined-names",
            category="guardrail",
            description="Guardrail estático contra nomes Python indefinidos",
            command=(python_executable, "scripts/check_python_undefined_names.py"),
        ),
    ]


def _default_agi_preflight_runner(gate: AgiPreflightGate, repo_root: Path) -> tuple[int, str]:
    env = os.environ.copy()
    for key, value in gate.env_overrides:
        if key == "PYTHONPATH" and env.get("PYTHONPATH"):
            env[key] = f"{value}{os.pathsep}{env['PYTHONPATH']}"
        else:
            env[key] = value
    try:
        completed = subprocess.run(
            list(gate.command),
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return (127, f"erro ao executar comando {gate.command[0]!r}: {exc}")

    if completed.returncode == 0:
        return (0, "")
    detail = (completed.stderr or "").strip() or (completed.stdout or "").strip()
    if len(detail) > 600:
        detail = detail[-600:]
    return (completed.returncode, detail or f"comando retornou código {completed.returncode}")


def run_agi_preflight(
    repo_root: Path = ROOT,
    *,
    sibling_repos: Path | None = None,
    gates: list[AgiPreflightGate] | None = None,
    selected_gates: tuple[str, ...] | None = None,
    fail_fast: bool = False,
    dry_run: bool = False,
    runner: AgiPreflightRunner | None = None,
) -> AgiPreflightReport:
    """Executa o preflight unificado da AGI em modo estritamente fail-closed."""
    resolved_root = repo_root.resolve()
    sibling_root = resolve_sibling_quadratic_agi_root(resolved_root, sibling_repos=sibling_repos)
    gate_plan = (
        list(gates)
        if gates is not None
        else build_agi_preflight_gates(
            resolved_root,
            python_executable=sys.executable,
            sibling_quadratic_agi_root=sibling_root,
        )
    )

    results: list[AgiPreflightGateResult] = []
    failed_gates: list[str] = []

    if selected_gates is not None:
        by_id = {gate.gate_id: gate for gate in gate_plan}
        unknown = [gid for gid in selected_gates if gid not in by_id]
        if unknown:
            raise ValueError(f"FAIL_CLOSED: gate(s) desconhecido(s): {', '.join(unknown)}")
        active_gates = [by_id[gid] for gid in selected_gates]
        scope = "partial"
    else:
        active_gates = gate_plan
        scope = "full"
        present_ids = {gate.gate_id for gate in active_gates}
        for required_id in AGI_PREFLIGHT_REQUIRED_GATE_IDS:
            if required_id not in present_ids:
                failed_gates.append(required_id)
                results.append(
                    AgiPreflightGateResult(
                        gate_id=required_id,
                        category="contract",
                        status="FAIL",
                        exit_code=2,
                        duration_ms=0,
                        command=(),
                        error=f"FAIL_CLOSED: gate obrigatório ausente do contrato: {required_id}",
                    )
                )

    exec_runner = _default_agi_preflight_runner if runner is None else runner

    for gate in active_gates:
        if dry_run:
            results.append(
                AgiPreflightGateResult(
                    gate_id=gate.gate_id,
                    category=gate.category,
                    status="DRY_RUN",
                    exit_code=0,
                    duration_ms=0,
                    command=gate.command,
                )
            )
            continue

        started = time.monotonic()
        exit_code, error_detail = exec_runner(gate, resolved_root)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        if exit_code == 0:
            results.append(
                AgiPreflightGateResult(
                    gate_id=gate.gate_id,
                    category=gate.category,
                    status="PASS",
                    exit_code=0,
                    duration_ms=elapsed_ms,
                    command=gate.command,
                )
            )
        else:
            failed_gates.append(gate.gate_id)
            results.append(
                AgiPreflightGateResult(
                    gate_id=gate.gate_id,
                    category=gate.category,
                    status="FAIL",
                    exit_code=exit_code,
                    duration_ms=elapsed_ms,
                    command=gate.command,
                    error=error_detail,
                )
            )
            if fail_fast:
                break

    return AgiPreflightReport(
        schema=AGI_PREFLIGHT_SCHEMA_VERSION,
        repo_root=str(resolved_root),
        sibling_quadratic_agi_root=str(sibling_root) if sibling_root is not None else None,
        scope=scope,
        dry_run=dry_run,
        ok=len(failed_gates) == 0,
        failed_gates=tuple(failed_gates),
        results=tuple(results),
    )


def format_agi_preflight_report(report: AgiPreflightReport) -> str:
    """Formata o relatório do preflight unificado da AGI em pt-BR para o terminal."""
    lines = [
        f"Arkhe AGI Preflight Unificado ({report.repo_root})",
        f"  Escopo: {report.scope} | Dry-run: {'sim' if report.dry_run else 'não'} | "
        f"Irmão quadratic-agi: {report.sibling_quadratic_agi_root or 'não detectado (fail-closed local)'}",
    ]
    for item in report.results:
        lines.append(
            f"  [{item.status:7}] [{item.category:14}] {item.gate_id:34} "
            f"rc={item.exit_code} ({item.duration_ms} ms)"
        )
        if item.error:
            first_line = item.error.splitlines()[0]
            lines.append(f"            detalhe: {first_line}")
    if report.ok:
        verdict = "APROVADO (dry-run)" if report.dry_run else "APROVADO"
    else:
        verdict = f"REPROVADO (fail-closed; falhas: {', '.join(report.failed_gates)})"
    lines.append(f"Resultado: {verdict}")
    return "\n".join(lines)


GATES = {
    "conformance": [("cognition", ["scripts/cognition_conformance.py"])],
    "dependencies": [
        ("boundaries", ["scripts/check_boundaries.py"]),
        (
            "dependency-regressions",
            [
                "-m",
                "unittest",
                "discover",
                "-s",
                "scripts/tests",
                "-p",
                "test_cognition_dependencies.py",
                "-v",
            ],
        ),
        (
            "evidence-regressions",
            [
                "-m",
                "unittest",
                "discover",
                "-s",
                "scripts/tests",
                "-p",
                "test_cognition_ci.py",
                "-v",
            ],
        ),
    ],
    "architecture": [("architecture", ["scripts/check_architecture.py"])],
}
CONTEXT = ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def run_gate(gate, output):
    output = output.resolve()
    if not output.is_relative_to(ROOT / "docs/evidence"):
        raise ValueError("gate evidence must stay inside docs/evidence")
    output.mkdir(parents=True, exist_ok=False)
    before = digest(ROOT / SPEC)
    shutil.copyfile(ROOT / SPEC, output / "COGNITION-SDK.md")
    code = 0
    for name, command in GATES[gate]:
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/record_gate.py"),
                name,
                "--",
                sys.executable,
                *command,
            ],
            cwd=ROOT,
            env={**os.environ, "ARKHE_EVIDENCE_DIR": str(output)},
        )
        if result.returncode:
            code = result.returncode
            break
    after = digest(ROOT / SPEC)
    write_json(
        output / "receipt.json",
        {
            "schema": 1,
            "gate": gate,
            "exit_code": code,
            "specification_before_sha256": before,
            "specification_after_sha256": after,
            "context": {key: os.environ[key] for key in CONTEXT if key in os.environ},
            "execution": "github-actions"
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else "local",
        },
    )
    return code or (1 if before != after else 0)


def safe_file(folder, relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or len(path.parts) != 1:
        raise ValueError("invalid evidence filename")
    candidate = folder / path
    if candidate.is_symlink() or not candidate.is_file():
        raise ValueError("missing or linked evidence file: " + relative)
    return candidate


def validate_gate(folder, gate, expected_context, expected_spec):
    receipt = loads_strict_json_object(
        safe_file(folder, "receipt.json").read_text(encoding="utf-8"),
        context="receipt.json",
    )
    data = loads_strict_json_object(
        safe_file(folder, "results.json").read_text(encoding="utf-8"),
        context="results.json",
    )
    if receipt["gate"] != gate or receipt["exit_code"] != 0:
        raise ValueError("gate failed or identity mismatched")
    if receipt["context"] != expected_context:
        raise ValueError("receipt run context mismatched")
    if expected_context and receipt["execution"] != "github-actions":
        raise ValueError("local receipt cannot stand in for GitHub execution")
    if any(
        receipt[key] != expected_spec
        for key in ("specification_before_sha256", "specification_after_sha256")
    ):
        raise ValueError("specification changed or mismatched")
    if digest(safe_file(folder, "COGNITION-SDK.md")) != expected_spec:
        raise ValueError("specification copy mismatched")
    attempts = data["attempts"]
    if [a["gate"] for a in attempts] != [name for name, _ in GATES[gate]]:
        raise ValueError("missing, repeated or unexpected gate attempts")
    for key, value in expected_context.items():
        if data["context"].get(key) != value:
            raise ValueError("results run context mismatched")
    sources = set()
    files = {"receipt.json", "results.json", "COGNITION-SDK.md", "RESULTS.md"}
    for attempt, (_, expected_command) in zip(attempts, GATES[gate]):
        if attempt["command"][1:] != expected_command:
            raise ValueError("unexpected gate command")
        if attempt["exit_code"] != 0 or attempt["status"] != "PASS":
            raise ValueError("unsuccessful attempt")
        if (
            attempt["source_changed_during_execution"]
            or attempt["source_before_sha256"] != attempt["source_after_sha256"]
        ):
            raise ValueError("source changed during execution")
        if digest(safe_file(folder, attempt["log"])) != attempt["log_sha256"]:
            raise ValueError("log hash mismatched")
        inputs_path = safe_file(folder, attempt["inputs"])
        inputs = loads_strict_json_object(
            inputs_path.read_text(encoding="utf-8"),
            context=attempt["inputs"],
        )
        encoded = json.dumps(
            inputs, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        identity = hashlib.sha256(encoded).hexdigest()
        if identity != attempt["source_before_sha256"]:
            raise ValueError("source inventory hash mismatched")
        sources.add(identity)
        files.update((attempt["log"], attempt["inputs"]))
    if len(sources) != 1:
        raise ValueError("source identity differs between attempts")
    for name in files:
        safe_file(folder, name)
    return sources.pop(), sorted(files)


def bundle(inputs, output, expected_context=None, job_results=None):
    inputs, output = inputs.resolve(), output.resolve()
    if output == inputs or output.is_relative_to(inputs) or inputs.is_relative_to(output):
        raise ValueError("bundle and inputs must not overlap")
    output.mkdir(parents=True, exist_ok=False)
    expected_context = expected_context or {}
    report = {
        "schema": 1,
        "status": "PASS",
        "context": expected_context,
        "created_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "execution": "github-actions" if expected_context else "local",
        "signature": "not-generated-by-this-script",
        "gates": {},
        "errors": [],
        "scope": "Interface, dependency and architecture checks only; no runtime sandbox certification",
    }
    expected_spec = digest(ROOT / SPEC)
    shutil.copyfile(ROOT / SPEC, output / "COGNITION-SDK.md")
    report["specification_sha256"] = expected_spec
    identities = set()
    for gate in GATES:
        try:
            folders = [
                p.parent
                for p in inputs.glob("*/receipt.json")
                if loads_strict_json_object(p.read_text(encoding="utf-8"), context=str(p)).get(
                    "gate"
                )
                == gate
            ]
            if len(folders) != 1:
                raise ValueError("expected exactly one receipt")
            folder = folders[0]
            if folder.is_symlink():
                raise ValueError("linked evidence directory")
            identity, files = validate_gate(folder, gate, expected_context, expected_spec)
            target = output / "gates" / gate
            target.mkdir(parents=True)
            for name in files:
                shutil.copyfile(safe_file(folder, name), target / name)
            identities.add(identity)
            report["gates"][gate] = {"status": "PASS", "source_sha256": identity}
        except (OSError, ValueError, KeyError, TypeError) as error:
            report["gates"][gate] = {"status": "FAIL"}
            report["errors"].append(gate + ": " + str(error))
    if len(identities) != 1:
        report["errors"].append("gates do not share one source identity")
    if job_results is not None:
        report["upstream_jobs"] = job_results
        if not job_results or any(v.get("result") != "success" for v in job_results.values()):
            report["errors"].append("an upstream GitHub job failed, was skipped or cancelled")
    if report["errors"]:
        report["status"] = "FAIL"
    write_json(output / "results.json", report)
    lines = [
        "# Cognition CI evidence",
        "",
        "Result: " + report["status"],
        "",
        report["scope"],
        "",
        "Hashes detect tampering; they are not signatures.",
        "OIDC attestation, when eligible, is produced separately by GitHub Actions.",
        "",
    ]
    lines.extend("- " + gate + ": " + result["status"] for gate, result in report["gates"].items())
    lines.extend(["", *report["errors"]])
    (output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    paths = sorted(p for p in output.rglob("*") if p.is_file())
    checksums = "".join(digest(p) + "  " + p.relative_to(output).as_posix() + "\n" for p in paths)
    (output / "SHA256SUMS").write_text(checksums, encoding="utf-8")
    print(report["status"] + ": " + str(output / "REPORT.md"))
    return 0 if report["status"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gate = commands.add_parser("gate")
    gate.add_argument("gate", choices=GATES)
    gate.add_argument("--output", type=Path, required=True)
    collect = commands.add_parser("bundle")
    collect.add_argument("--inputs", type=Path, required=True)
    collect.add_argument("--output", type=Path, required=True)
    preflight = commands.add_parser(
        "agi-preflight",
        help="Executa o preflight local unificado fail-closed da AGI.",
    )
    preflight.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório arkhe-chain.",
    )
    preflight.add_argument(
        "--sibling-repos",
        type=Path,
        default=None,
        help="Diretório contendo repositórios irmãos (ex.: ..) para paridade cross-repo fail-closed.",
    )
    preflight.add_argument(
        "--list-gates",
        action="store_true",
        help="Lista os portões obrigatórios em ordem determinística sem executá-los.",
    )
    preflight.add_argument(
        "--dry-run",
        action="store_true",
        help="Valida o contrato e exibe o plano de execução sem invocar subprocessos.",
    )
    preflight.add_argument(
        "--fail-fast",
        action="store_true",
        help="Interrompe a execução imediatamente na primeira falha.",
    )
    preflight.add_argument(
        "--gates",
        default=None,
        help="Lista opcional separada por vírgulas de gate_ids específicos para execução direcionada.",
    )
    preflight.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite saída estruturada em JSON.",
    )
    args = parser.parse_args()
    if args.command == "gate":
        return run_gate(args.gate, args.output)
    if args.command == "agi-preflight":
        try:
            sibling_root = resolve_sibling_quadratic_agi_root(
                args.root,
                sibling_repos=args.sibling_repos,
            )
            if args.list_gates:
                gates = build_agi_preflight_gates(
                    args.root,
                    python_executable=sys.executable,
                    sibling_quadratic_agi_root=sibling_root,
                )
                payload = {
                    "schema": AGI_PREFLIGHT_SCHEMA_VERSION,
                    "repo_root": str(args.root.resolve()),
                    "sibling_quadratic_agi_root": (
                        str(sibling_root) if sibling_root is not None else None
                    ),
                    "gates": [gate.to_dict() for gate in gates],
                }
                if args.as_json:
                    print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False))
                else:
                    for idx, gate in enumerate(gates, start=1):
                        print(f"{idx:2d}. [{gate.category}] {gate.gate_id}: {gate.description}")
                return 0

            selected = (
                tuple(part.strip() for part in args.gates.split(",") if part.strip())
                if args.gates
                else None
            )
            report = run_agi_preflight(
                args.root,
                sibling_repos=args.sibling_repos,
                selected_gates=selected,
                fail_fast=args.fail_fast,
                dry_run=args.dry_run,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False, allow_nan=False))
        else:
            print(format_agi_preflight_report(report))
        return 0 if report.ok else 1
    context = {key: os.environ[key] for key in CONTEXT if key in os.environ}
    if os.environ.get("GITHUB_ACTIONS") == "true" and len(context) != len(CONTEXT):
        raise ValueError("incomplete GitHub run identity")
    jobs = (
        loads_strict_json_object(os.environ["ARKHE_JOB_RESULTS"], context="ARKHE_JOB_RESULTS")
        if "ARKHE_JOB_RESULTS" in os.environ
        else None
    )
    return bundle(args.inputs, args.output, context, jobs)


if __name__ == "__main__":
    raise SystemExit(main())
