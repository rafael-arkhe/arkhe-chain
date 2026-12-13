"""Build a self-contained local Intra distribution. Run from the repository root."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign as code_sign  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0"
DIST = ROOT / "dist" / f"Arkhe-{VERSION}-windows-x64"


def run(*args):
    subprocess.run(list(map(str, args)), cwd=ROOT, check=True)


def build_update_manifest(
    *,
    version: str,
    channel: str,
    feed_url: str,
    artifacts: dict[str, Path],
    signing_provider: str,
    publisher_subject: str = "",
    publisher_thumbprint: str = "",
) -> dict:
    """Create the verified auto-update manifest with SHA-256 digests and data preservation contract."""
    entries = {}
    for kind, path in artifacts.items():
        if path and path.is_file():
            entries[kind] = {
                "filename": path.name,
                "size": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "url": f"{feed_url.rstrip('/')}/{path.name}" if feed_url else path.name,
            }
    return {
        "schema": 1,
        "product": "Arkhe Intra",
        "version": version,
        "channel": channel,
        "feedUrl": feed_url,
        "preserveUserDataDir": "%LOCALAPPDATA%\\Arkhe\\Intra",
        "signing": {
            "provider": signing_provider,
            "requireAuthenticode": signing_provider != "none",
            "publisherSubject": publisher_subject,
            "publisherThumbprint": publisher_thumbprint,
        },
        "artifacts": entries,
    }


def package_velopack(
    vpk_path: str, version: str, channel: str, dist_dir: Path, out_dir: Path
) -> dict[str, Path]:
    """Package Velopack auto-updating Windows distribution with delta feed support."""
    out_dir.mkdir(parents=True, exist_ok=True)
    run(
        vpk_path,
        "pack",
        "--packId",
        "ArkheIntra",
        "--packVersion",
        version,
        "--packDir",
        dist_dir,
        "--mainExe",
        "Arkhe.exe",
        "--packTitle",
        "Arkhe Intra",
        "--packAuthors",
        "Arkhe",
        "--channel",
        channel,
        "--outputDir",
        out_dir,
    )
    produced: dict[str, Path] = {}
    setup_exe = out_dir / f"ArkheIntra-{channel}-Setup.exe"
    if not setup_exe.exists():
        matches = sorted(out_dir.glob("*Setup.exe"))
        if matches:
            setup_exe = matches[0]
    if setup_exe.exists():
        produced["velopackSetup"] = setup_exe
    for nupkg in sorted(out_dir.glob("*-full.nupkg")):
        produced["velopackFull"] = nupkg
    for delta in sorted(out_dir.glob("*-delta.nupkg")):
        produced["velopackDelta"] = delta
    feed_json = out_dir / f"releases.{channel}.json"
    if feed_json.exists():
        produced["velopackFeed"] = feed_json
    return produced


def copy(source, target, exclude_modules=False):
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        ignore = [".env", ".env.*", "*.pdb", "*.tsbuildinfo"] + (
            ["node_modules"] if exclude_modules else []
        )
        source_path = "\\\\?\\" + str(source.resolve()) if os.name == "nt" else str(source)
        target_path = "\\\\?\\" + str(target.absolute()) if os.name == "nt" else str(target)
        shutil.copytree(
            source_path, target_path, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*ignore)
        )
    else:
        shutil.copy2(source, target)


def to_msi_version(version: str) -> str:
    """Convert a semantic version (optionally with prerelease suffix) into a valid MSI numeric version."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?", version)
    if not match:
        raise ValueError(f"Invalid version: {version}")
    major, minor, patch = (int(part) for part in match.groups())
    if major > 255 or minor > 255 or patch > 65535:
        raise ValueError(f"MSI version out of bounds (max 255.255.65535): {version}")
    return f"{major}.{minor}.{patch}"


def installer(wix):
    ns = "http://wixtoolset.org/schemas/v4/wxs"
    ET.register_namespace("", ns)

    def el(parent, tag, **attrs):
        return ET.SubElement(parent, f"{{{ns}}}{tag}", attrs)

    doc = ET.Element(f"{{{ns}}}Wix")
    msi_version = to_msi_version(VERSION)
    package = el(
        doc,
        "Package",
        Name="Arkhe Intra",
        Manufacturer="Arkhe",
        Version=msi_version,
        UpgradeCode="A17C1F72-8AF4-4C72-B50C-78B73DB512A3",
        Scope="perUser",
        Language="1046",
    )
    el(
        package,
        "MajorUpgrade",
        AllowSameVersionUpgrades="yes",
        DowngradeErrorMessage="Uma versão mais recente do Arkhe já está instalada.",
    )
    el(package, "MediaTemplate", EmbedCab="yes")
    local = el(package, "StandardDirectory", Id="LocalAppDataFolder")
    programs = el(local, "Directory", Id="UserPrograms", Name="Programs")
    install = el(programs, "Directory", Id="INSTALLFOLDER", Name="Arkhe")
    directories = {".": install}
    feature = el(package, "Feature", Id="Complete", Title="Arkhe Intra", Level="1")
    for path in sorted(DIST.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(DIST)
        parent = install
        for index in range(1, len(relative.parts)):
            key = str(Path(*relative.parts[:index]))
            if key not in directories:
                directories[key] = el(
                    parent,
                    "Directory",
                    Id="D" + hashlib.sha256(key.encode()).hexdigest()[:24],
                    Name=relative.parts[index - 1],
                )
            parent = directories[key]
        identity = hashlib.sha256(relative.as_posix().encode()).hexdigest()[:24]
        component = el(
            parent,
            "Component",
            Id="C" + identity,
            Guid=str(uuid.uuid5(uuid.NAMESPACE_URL, "arkhe/windows/" + relative.as_posix())),
        )
        el(component, "File", Id="F" + identity, Source=str(path), KeyPath="yes")
        el(feature, "ComponentRef", Id="C" + identity)
    menu = el(package, "StandardDirectory", Id="ProgramMenuFolder")
    folder = el(menu, "Directory", Id="ArkheMenu", Name="Arkhe")
    component = el(folder, "Component", Id="Menu", Guid="5CAAE2D8-A3BB-46F3-BAA7-DFA76CF4DFE2")
    el(
        component,
        "Shortcut",
        Id="Launch",
        Name="Arkhe Intra",
        Target="[INSTALLFOLDER]Arkhe.exe",
        WorkingDirectory="INSTALLFOLDER",
    )
    el(
        component,
        "Shortcut",
        Id="Stop",
        Name="Parar Arkhe",
        Target="[INSTALLFOLDER]arkhe-cli.exe",
        Arguments="stop",
        WorkingDirectory="INSTALLFOLDER",
    )
    el(component, "RemoveFolder", Id="RemoveMenu", On="uninstall")
    el(
        component,
        "RegistryValue",
        Root="HKCU",
        Key="Software\\Arkhe\\Intra",
        Name="Installed",
        Type="integer",
        Value="1",
        KeyPath="yes",
    )
    el(feature, "ComponentRef", Id="Menu")
    source = ROOT / "ops/local/packaging/Arkhe.wxs"
    source.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(doc).write(source, encoding="utf-8", xml_declaration=True)
    run(wix, "build", source, "-arch", "x64", "-pdbtype", "none", "-o", Path(str(DIST) + ".msi"))


def main():
    global DIST, VERSION
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--channel", default="stable")
    parser.add_argument("--update-feed-url", default=os.environ.get("ARKHE_UPDATE_FEED_URL", ""))
    parser.add_argument(
        "--signing-provider",
        choices=("none", "azure-trusted-signing", "digicert-keylocker"),
        default=os.environ.get("ARKHE_SIGNING_PROVIDER", "none"),
    )
    parser.add_argument("--require-signing", action="store_true")
    parser.add_argument(
        "--velopack",
        action="store_true",
        help="Build Velopack auto-update feed alongside MSI fallback",
    )
    parser.add_argument("--vpk", default=str(ROOT / "ops/local/packaging/tools/vpk.exe"))
    parser.add_argument("--wix", default=str(ROOT / "ops/local/packaging/tools/wix.exe"))
    parser.add_argument("--output-name", default="")
    args = parser.parse_args()
    try:
        to_msi_version(args.version)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if args.require_signing and args.signing_provider == "none":
        raise SystemExit("Signing is required (--require-signing) but --signing-provider is none.")
    VERSION = args.version
    output_name = args.output_name or f"Arkhe-{VERSION}-windows-x64"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,80}", output_name):
        raise SystemExit("Output name must be a simple directory name.")
    DIST = ROOT / "dist" / output_name
    if DIST.exists():
        raise SystemExit(f"Refusing to overwrite existing output: {DIST}. Move it aside first.")
    if not args.skip_build:
        env = {
            **os.environ,
            "NODE_OPTIONS": '--require="' + str(ROOT / "packaging/windows/windows-links.cjs") + '"',
        }
        subprocess.run(["pnpm.cmd", "build:intra"], cwd=ROOT, env=env, check=True)
        run(
            "cargo",
            "build",
            "--release",
            "--locked",
            "-p",
            "arkhe-ollama",
            "-p",
            "arkhe-verify-cli",
        )
        run(
            "dotnet",
            "publish",
            "packaging/windows/Arkhe.Launcher.csproj",
            "-c",
            "Release",
            f"-p:Version={VERSION}",
            "-o",
            "ops/local/packaging/launcher",
        )
        run(
            "dotnet",
            "publish",
            "packaging/windows/Arkhe.Launcher.csproj",
            "-c",
            "Release",
            f"-p:Version={VERSION}",
            "-p:OutputType=WinExe",
            "-p:AssemblyName=ArkheDesktop",
            "-o",
            "ops/local/packaging/desktop",
        )
    standalone = ROOT / "apps/arkhe-intra/.next/standalone"
    copy(standalone, DIST / "app", exclude_modules=True)
    # Flatten the traced pnpm store to ordinary node_modules. This avoids long
    # Windows install paths and removes every workspace junction from the result.
    versions = {}
    for modules in sorted((standalone / "node_modules/.pnpm").glob("*/node_modules")):
        for folder in sorted(modules.iterdir()):
            packages = list(folder.iterdir()) if folder.name.startswith("@") else [folder]
            for package in packages:
                metadata = package / "package.json"
                if not metadata.exists():
                    continue
                info = json.loads(metadata.read_text(encoding="utf-8"))
                name, version = info["name"], info["version"]
                if name in versions:
                    if versions[name] != version:
                        raise SystemExit(f"Conflicting traced versions: {name}")
                    continue
                versions[name] = version
                copy(package, DIST / "app/node_modules" / name, exclude_modules=True)
    app = DIST / "app/apps/arkhe-intra"
    if not (app / "server.js").exists():
        raise SystemExit("Missing monorepo standalone server.js")
    copy(ROOT / "apps/arkhe-intra/.next/static", app / ".next/static")
    copy(ROOT / "apps/arkhe-intra/public", app / "public")
    # Server-side hashing uses the Node-target WASM build, distinct from the
    # browser-target verifier copied into public/verifier.
    copy(
        ROOT / "verification/crates/arkhe-verify-wasm/pkg",
        DIST / "verification/crates/arkhe-verify-wasm/pkg",
    )
    copy(Path(shutil.which("node")), DIST / "runtime/node.exe")
    copy(ROOT / "ops/local/packaging/launcher/arkhe.exe", DIST / "arkhe-cli.exe")
    copy(ROOT / "ops/local/packaging/desktop/ArkheDesktop.exe", DIST / "Arkhe.exe")
    for name in ["arkhe-ollama", "arkhe-verify"]:
        copy(ROOT / f"target/release/{name}.exe", DIST / f"bin/{name}.exe")
    copy(ROOT / "apps/arkhe-intra/scripts/setup.mjs", DIST / "setup/scripts/setup.mjs")
    copy(ROOT / "apps/arkhe-intra/lib/paths.mjs", DIST / "setup/lib/paths.mjs")
    copy(ROOT / "packaging/windows/server-host.mjs", DIST / "setup/server-host.mjs")
    copy(ROOT / "config/ollama.json", DIST / "config/ollama.json")
    copy(ROOT / "config/architecture.json", DIST / "config/architecture.json")
    (DIST / "config/updater.json").write_text(
        json.dumps(
            {
                "version": VERSION,
                "channel": args.channel,
                "feedUrl": args.update_feed_url,
                "requireAuthenticode": args.signing_provider != "none",
                "publisherSubject": os.environ.get("ARKHE_PUBLISHER_SUBJECT", ""),
                "publisherThumbprint": os.environ.get("ARKHE_PUBLISHER_THUMBPRINT", ""),
                "preserveUserDataDir": "%LOCALAPPDATA%\\Arkhe\\Intra",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    copy(ROOT / "packaging/windows/README.md", DIST / "README.md")
    copy(ROOT / "packaging/windows/licenses", DIST / "licenses")
    # Fail if tracing picked up any local credentials or signing material.
    for path in DIST.rglob("*"):
        if path.is_file() and (
            path.name in {"credentials.json", "accounts.json", "intra.sqlite", ".env.local"}
            or path.name.endswith(".private.pem")
        ):
            raise SystemExit(f"Private file found in package: {path}")
    # Sign all 4 required executables before computing manifest.sha256.json and packaging installers.
    if args.signing_provider != "none":
        code_sign.sign_artifacts(
            args.signing_provider, code_sign.discover_distribution_binaries(DIST), verify=True
        )
    manifest = {
        p.relative_to(DIST).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(DIST.rglob("*"))
        if p.is_file()
    }
    (DIST / "manifest.sha256.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    shutil.make_archive(str(DIST), "zip", DIST.parent, DIST.name)
    installer(args.wix)
    msi_path = Path(str(DIST) + ".msi")
    zip_path = Path(str(DIST) + ".zip")
    release_artifacts: dict[str, Path] = {"zip": zip_path, "msi": msi_path}
    installers_to_sign = [msi_path]
    if args.velopack:
        vpk_artifacts = package_velopack(
            args.vpk, VERSION, args.channel, DIST, DIST.parent / "velopack"
        )
        release_artifacts.update(vpk_artifacts)
        if "velopackSetup" in vpk_artifacts:
            installers_to_sign.append(vpk_artifacts["velopackSetup"])
    if args.signing_provider != "none":
        code_sign.sign_artifacts(args.signing_provider, installers_to_sign, verify=True)
    hashes = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in release_artifacts.values()
        if p.is_file()
    }
    (DIST.parent / (DIST.name + ".sha256.json")).write_text(
        json.dumps(hashes, indent=2), encoding="utf-8"
    )
    if output_name == f"Arkhe-{VERSION}-windows-x64":
        (DIST.parent / "SHA256SUMS.json").write_text(json.dumps(hashes, indent=2), encoding="utf-8")
    update_manifest = build_update_manifest(
        version=VERSION,
        channel=args.channel,
        feed_url=args.update_feed_url,
        artifacts=release_artifacts,
        signing_provider=args.signing_provider,
        publisher_subject=os.environ.get("ARKHE_PUBLISHER_SUBJECT", ""),
        publisher_thumbprint=os.environ.get("ARKHE_PUBLISHER_THUMBPRINT", ""),
    )
    (DIST.parent / "update-manifest.json").write_text(
        json.dumps(update_manifest, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "output": str(DIST),
                "version": VERSION,
                "signing": args.signing_provider,
                "sha256": hashes,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
