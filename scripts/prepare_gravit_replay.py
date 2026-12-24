"""Prepare an offline replay image context from approved, pinned source hashes."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

BASE = "0f65c70efd46927afd01a86aa27d7b49e5e84e1189cce56587e2874c96521979"
GRAVIT_REPLAY_USER = "gravit"
GRAVIT_REPLAY_GROUP = "gravit"
GRAVIT_REPLAY_UID = 10001
GRAVIT_REPLAY_GID = 10001
GRAVIT_REPLAY_DOCKERFILE_REL = Path("docs/evidence/2026-10-24-gravit-replay/Dockerfile")


def _parse_dockerfile_instructions(dockerfile_text: str) -> list[tuple[str, str]]:
    """Extrai instruções lógicas (KEYWORD, args) tratando continuações com barra invertida."""
    instructions: list[tuple[str, str]] = []
    buffer: list[str] = []

    for raw_line in dockerfile_text.splitlines():
        stripped = raw_line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
        elif stripped.startswith("#"):
            continue

        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue

        buffer.append(stripped)
        logical_line = " ".join(part for part in buffer if part).strip()
        buffer.clear()
        if not logical_line:
            continue

        parts = logical_line.split(None, 1)
        keyword = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((keyword, value))

    if buffer:
        logical_line = " ".join(part for part in buffer if part).strip()
        if logical_line:
            parts = logical_line.split(None, 1)
            keyword = parts[0].upper()
            value = parts[1].strip() if len(parts) > 1 else ""
            instructions.append((keyword, value))

    return instructions


def _is_root_principal(token: str) -> bool:
    cleaned = token.strip().lower()
    if not cleaned:
        return True
    if cleaned == "root":
        return True
    if cleaned.isdigit():
        return int(cleaned) == 0
    return False


def validate_non_root_dockerfile(dockerfile_text: str) -> str:
    """Valida em modo fail-closed que o estágio final do Dockerfile usa USER non-root.

    Exige:
    - instrução FROM válida;
    - criação explícita de usuário/grupo non-root com UID/GID e ajuste de posse (`chown`);
    - diretiva USER efetiva final non-root (nem `root`, nem `0`, sem variáveis não resolvidas)
      posicionada antes de ENTRYPOINT/CMD.
    """
    instructions = _parse_dockerfile_instructions(dockerfile_text)
    if not instructions:
        raise ValueError("FAIL_CLOSED: Dockerfile vazio ou sem instruções válidas.")

    final_stage: list[tuple[str, str]] = []
    for keyword, value in instructions:
        if keyword == "FROM":
            final_stage = [(keyword, value)]
        elif final_stage:
            final_stage.append((keyword, value))

    if not final_stage:
        raise ValueError("FAIL_CLOSED: Dockerfile sem instrução FROM.")

    user_directives: list[tuple[int, str]] = []
    exec_indices: list[int] = []
    has_user_creation = False
    has_chown = False

    for idx, (keyword, value) in enumerate(final_stage):
        if keyword == "USER":
            user_directives.append((idx, value))
        elif keyword in {"ENTRYPOINT", "CMD"}:
            exec_indices.append(idx)
        elif keyword == "RUN":
            if re.search(r"\b(groupadd|addgroup)\b", value) and re.search(
                r"\b(useradd|adduser)\b", value
            ):
                has_user_creation = True
            if re.search(r"\bchown\b", value):
                has_chown = True
        elif keyword == "COPY" and "--chown=" in value:
            has_chown = True

    if not user_directives:
        raise ValueError(
            "FAIL_CLOSED: Dockerfile não define diretiva USER non-root no estágio final."
        )

    last_user_idx, raw_user_spec = user_directives[-1]
    user_spec = raw_user_spec.split("#", 1)[0].strip()
    if not user_spec or len(user_spec.split()) != 1:
        raise ValueError(f"FAIL_CLOSED: diretiva USER inválida no Dockerfile: {raw_user_spec!r}.")
    if "$" in user_spec:
        raise ValueError(
            f"FAIL_CLOSED: diretiva USER não pode depender de variável não resolvida: {user_spec!r}."
        )

    principals = user_spec.split(":")
    if len(principals) > 2 or any(_is_root_principal(part) for part in principals):
        raise ValueError(
            f"FAIL_CLOSED: diretiva USER final deve ser non-root (recebido: {user_spec!r})."
        )

    if exec_indices and last_user_idx > min(exec_indices):
        raise ValueError(
            "FAIL_CLOSED: diretiva USER non-root deve aparecer antes de ENTRYPOINT/CMD."
        )

    if not has_user_creation:
        raise ValueError(
            "FAIL_CLOSED: Dockerfile deve criar usuário/grupo non-root dedicado com UID/GID explícito."
        )

    if not has_chown:
        raise ValueError(
            "FAIL_CLOSED: Dockerfile deve configurar posse non-root (chown/--chown) dos diretórios."
        )

    return user_spec


def render_gravit_replay_dockerfile(base_image: str = BASE) -> str:
    """Renderiza o Dockerfile endurecido do gravit-replay com usuário/grupo non-root explícito."""
    uid = GRAVIT_REPLAY_UID
    gid = GRAVIT_REPLAY_GID
    user = GRAVIT_REPLAY_USER
    group = GRAVIT_REPLAY_GROUP
    dockerfile = (
        f"FROM {base_image}\n"
        "USER 0:0\n"
        "RUN set -eux; \\\n"
        f"    getent group {gid} >/dev/null || groupadd --gid {gid} {group}; \\\n"
        f"    getent passwd {uid} >/dev/null || useradd --uid {uid} --gid {gid}"
        f" --home-dir /work --shell /usr/sbin/nologin --no-create-home {user}; \\\n"
        "    mkdir -p /opt/replay /work /out; \\\n"
        f"    chown -R {uid}:{gid} /opt/replay /work /out\n"
        f"COPY --chown={uid}:{gid} gravit_replay.py test_gravit_replay.py"
        " trusted-context.json /opt/replay/\n"
        f"COPY --chown={uid}:{gid} fixtures /opt/replay/fixtures/\n"
        "WORKDIR /work\n"
        f"USER {uid}:{gid}\n"
        'ENTRYPOINT ["python", "-I", "/opt/replay/gravit_replay.py"]\n'
        "CMD []\n"
    )
    validate_non_root_dockerfile(dockerfile)
    return dockerfile


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--source-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    source = args.verifier.resolve()
    approved = json.loads(args.source_manifest.read_text(encoding="utf-8-sig"))
    commit = approved["repos"]["verifier"]["commit"]
    assert commit == "7887252fc84def69a794d2e32ce65721eb9a25d9"
    paths = sorted(
        list((source / "gravit_verifier").rglob("*.py"))
        + list((source / "bindings").glob("*.yaml"))
        + list((source / "bindings").glob("*.yml"))
        + [
            source / "tests/golden" / n
            for n in ("trust_root.json", "registry.json", "registry.json.sig")
        ]
    )
    files = {}
    for path in paths:
        name = path.relative_to(source).as_posix()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest == approved["source_files_sha256"]["verifier/" + name], name
        files[name] = digest
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = {
        "verifier_commit": commit,
        "base_image_id": BASE,
        "files": files,
        "trust_scope": "PUBLIC FIXTURE ROOT ONLY; not an operational trust deployment",
    }
    (args.output / "trusted-context.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    for name in ("gravit_replay.py", "test_gravit_replay.py"):
        shutil.copyfile(Path(__file__).with_name(name), args.output / name)
    shutil.copytree(
        Path("kernel/arkhe-kernel/tests/fixtures/gravit/signatures"), args.output / "fixtures"
    )
    (args.output / "Dockerfile").write_text(
        render_gravit_replay_dockerfile(BASE),
        encoding="utf-8",
    )
    print(json.dumps({"status": "PASS", "pinned_runtime_files": len(files), "base_image_id": BASE}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
