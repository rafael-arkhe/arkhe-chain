"""Cloud hardware-backed Authenticode code signing for Arkhe Windows releases.

Supports:
  - azure-trusted-signing (signtool + Azure.CodeSigning.Dlib.dll via OIDC/env)
  - digicert-keylocker (smctl sign via KeyLocker vault credentials)

Hardware-backed signing keys stay in cloud vaults and are never stored on disk
or exposed to pull request workflows.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REQUIRED_DISTRIBUTION_BINARIES = (
    "Arkhe.exe",
    "arkhe-cli.exe",
    "bin/arkhe-ollama.exe",
    "bin/arkhe-verify.exe",
)

AZURE_TIMESTAMP_URL = "http://timestamp.acs.microsoft.com"
DIGICERT_TIMESTAMP_URL = "http://timestamp.digicert.com"


def discover_distribution_binaries(dist_dir: Path) -> list[Path]:
    """Return the exact required executables inside a staged Windows distribution."""
    targets: list[Path] = []
    missing: list[str] = []
    for rel in REQUIRED_DISTRIBUTION_BINARIES:
        candidate = dist_dir / rel
        if not candidate.is_file():
            missing.append(rel)
        else:
            targets.append(candidate)
    if missing:
        raise FileNotFoundError(
            f"Missing required Windows binaries for signing: {', '.join(missing)}"
        )
    return targets


def build_azure_metadata(env: dict[str, str]) -> dict[str, str]:
    """Build Azure Trusted Signing metadata JSON from environment variables."""
    endpoint = env.get("AZURE_TRUSTED_SIGNING_ENDPOINT", "").strip()
    account = env.get("AZURE_TRUSTED_SIGNING_ACCOUNT", "").strip()
    profile = env.get("AZURE_TRUSTED_SIGNING_PROFILE", "").strip()
    missing = [
        name
        for name, val in [
            ("AZURE_TRUSTED_SIGNING_ENDPOINT", endpoint),
            ("AZURE_TRUSTED_SIGNING_ACCOUNT", account),
            ("AZURE_TRUSTED_SIGNING_PROFILE", profile),
        ]
        if not val
    ]
    if missing:
        raise RuntimeError(f"Missing Azure Trusted Signing configuration: {', '.join(missing)}")
    return {
        "Endpoint": endpoint,
        "CodeSigningAccountName": account,
        "CertificateProfileName": profile,
    }


def build_sign_command(
    provider: str,
    target: Path,
    *,
    env: dict[str, str] | None = None,
    metadata_file: Path | None = None,
) -> list[str]:
    """Construct the provider-specific signing command for a single PE/MSI artifact."""
    env_map = env if env is not None else dict(os.environ)
    if provider == "azure-trusted-signing":
        signtool = env_map.get("SIGNTOOL_PATH") or shutil.which("signtool") or "signtool.exe"
        dlib = env_map.get("AZURE_SIGNING_DLIB_PATH", "").strip()
        if not dlib:
            raise RuntimeError("Missing AZURE_SIGNING_DLIB_PATH for Azure Trusted Signing")
        if metadata_file is None:
            raise RuntimeError("metadata_file is required for Azure Trusted Signing")
        return [
            signtool,
            "sign",
            "/v",
            "/debug",
            "/fd",
            "SHA256",
            "/tr",
            env_map.get("AZURE_TIMESTAMP_URL", AZURE_TIMESTAMP_URL),
            "/td",
            "SHA256",
            "/dlib",
            dlib,
            "/dmdf",
            str(metadata_file),
            str(target),
        ]
    if provider == "digicert-keylocker":
        smctl = env_map.get("SMCTL_PATH") or shutil.which("smctl") or "smctl.exe"
        keypair = env_map.get("SM_KEYPAIR_ALIAS", "").strip()
        if not keypair:
            raise RuntimeError("Missing SM_KEYPAIR_ALIAS for DigiCert KeyLocker")
        missing = [k for k in ("SM_HOST", "SM_API_KEY") if not env_map.get(k, "").strip()]
        if missing:
            raise RuntimeError(f"Missing DigiCert KeyLocker configuration: {', '.join(missing)}")
        return [
            smctl,
            "sign",
            "--keypair-alias",
            keypair,
            "--timestamp",
            env_map.get("DIGICERT_TIMESTAMP_URL", DIGICERT_TIMESTAMP_URL),
            "--input",
            str(target),
        ]
    raise ValueError(f"Unsupported signing provider: {provider}")


def build_verify_command(target: Path, *, env: dict[str, str] | None = None) -> list[str]:
    env_map = env if env is not None else dict(os.environ)
    signtool = env_map.get("SIGNTOOL_PATH") or shutil.which("signtool") or "signtool.exe"
    return [signtool, "verify", "/pa", "/v", str(target)]


def sign_artifacts(
    provider: str,
    targets: list[Path],
    *,
    verify: bool = True,
    dry_run: bool = False,
    env: dict[str, str] | None = None,
) -> list[dict[str, object]]:
    """Sign and optionally verify each target artifact using the configured cloud provider."""
    env_map = env if env is not None else dict(os.environ)
    results: list[dict[str, object]] = []
    if provider == "none":
        return [{"target": str(t), "provider": "none", "signed": False} for t in targets]

    with tempfile.TemporaryDirectory(prefix="arkhe-signing-") as tmp:
        metadata_file: Path | None = None
        if provider == "azure-trusted-signing":
            metadata = build_azure_metadata(env_map)
            metadata_file = Path(tmp) / "metadata.json"
            metadata_file.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

        for target in targets:
            if not target.is_file():
                raise FileNotFoundError(f"Cannot sign missing artifact: {target}")
            cmd = build_sign_command(provider, target, env=env_map, metadata_file=metadata_file)
            if not dry_run:
                subprocess.run(cmd, check=True, env=env_map)
            verified = False
            if verify:
                verify_cmd = build_verify_command(target, env=env_map)
                if not dry_run:
                    subprocess.run(verify_cmd, check=True, env=env_map)
                verified = not dry_run
            results.append(
                {
                    "target": str(target),
                    "provider": provider,
                    "signed": not dry_run,
                    "verified": verified,
                    "command": cmd,
                }
            )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign Arkhe Windows release artifacts.")
    parser.add_argument(
        "--provider",
        choices=("none", "azure-trusted-signing", "digicert-keylocker"),
        default=os.environ.get("ARKHE_SIGNING_PROVIDER", "none"),
    )
    parser.add_argument(
        "--dist-dir", type=Path, help="Staged distribution directory to sign all 4 binaries"
    )
    parser.add_argument(
        "--no-verify", action="store_true", help="Skip signtool verify after signing"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Validate config and print signing commands only"
    )
    parser.add_argument("--require-signing", action="store_true", help="Fail if provider is 'none'")
    parser.add_argument(
        "artifacts", nargs="*", type=Path, help="Additional installer/binary artifacts to sign"
    )
    args = parser.parse_args()

    if args.require_signing and args.provider == "none":
        raise SystemExit("Signing is required (--require-signing) but --provider is 'none'.")

    targets: list[Path] = []
    if args.dist_dir is not None:
        targets.extend(discover_distribution_binaries(args.dist_dir))
    targets.extend(args.artifacts)
    if not targets:
        raise SystemExit("No signing targets provided.")

    results = sign_artifacts(
        args.provider,
        targets,
        verify=not args.no_verify,
        dry_run=args.dry_run,
    )
    print(
        json.dumps({"provider": args.provider, "count": len(results), "results": results}, indent=2)
    )


if __name__ == "__main__":
    main()
