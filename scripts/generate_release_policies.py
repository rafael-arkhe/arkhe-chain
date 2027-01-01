#!/usr/bin/env python3
"""Deterministic release-policy generator and CI drift checker.

Reads the active `arkhe-verify-v*` release tag and immutable GHCR digest from
`config/release-policy.json` and deterministically renders:
  1. `ops/verification/kubernetes/admission-policy/policy.yaml`
  2. `ops/multicloud/charts/arkhe-service/values-aws.yaml`
  3. `ops/multicloud/charts/arkhe-service/values-azure.yaml`
  4. Default inputs and `kind-admission` defaults in `.github/workflows/multicloud-validate.yml`

Fails closed if:
  - release tag does not match `arkhe-verify-v<semver>`
  - image repository points outside `ghcr.io/rafael-arkhe/arkhe-provenance-mcp`
  - image digest is missing or malformed (`sha256:<64-hex>`)
  - OIDC issuer/subject contains wildcards or regex metacharacters

Uses only the Python 3.12 standard library (zero external dependencies).
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_federation_contract import (  # noqa: E402
    StrictJsonF01Error,
    loads_strict_json_object,
)

METADATA_REL = "config/release-policy.json"
POLICY_YAML_REL = "ops/verification/kubernetes/admission-policy/policy.yaml"
VALUES_AWS_REL = "ops/multicloud/charts/arkhe-service/values-aws.yaml"
VALUES_AZURE_REL = "ops/multicloud/charts/arkhe-service/values-azure.yaml"
MULTICLOUD_WORKFLOW_REL = ".github/workflows/multicloud-validate.yml"

ALLOWED_IMAGE_REPOSITORY = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp"
RELEASE_TAG_RE = re.compile(r"^arkhe-verify-v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
WILDCARD_OR_REGEX_RE = re.compile(r"[*?\[\]^$]")

INPUTS_START = "# BEGIN GENERATED:release-policy-inputs"
INPUTS_END = "# END GENERATED:release-policy-inputs"
KIND_DEFAULTS_START = "# BEGIN GENERATED:release-policy-kind-defaults"
KIND_DEFAULTS_END = "# END GENERATED:release-policy-kind-defaults"


@dataclass(frozen=True)
class ReleasePolicyMetadata:
    release_tag: str
    image_repository: str
    image_digest: str
    oidc_issuer: str
    workflow_ref: str
    fulcio_url: str
    rekor_url: str

    @property
    def pinned_image_ref(self) -> str:
        return f"{self.image_repository}@{self.image_digest}"

    @property
    def exact_oidc_subject(self) -> str:
        return f"{self.workflow_ref}@refs/tags/{self.release_tag}"


def load_release_policy_metadata(metadata_path: Path) -> ReleasePolicyMetadata:
    """Load and fail-closed validate release metadata from JSON."""
    if not metadata_path.is_file():
        raise ValueError(f"Missing release policy metadata file: {metadata_path}")
    try:
        raw = loads_strict_json_object(
            metadata_path.read_text(encoding="utf-8"),
            context=str(metadata_path),
        )
    except StrictJsonF01Error as exc:
        raise ValueError(
            f"Strict JSON violation in release policy metadata {metadata_path}: {exc}"
        ) from exc
    except Exception as exc:
        raise ValueError(f"Invalid JSON in release policy metadata {metadata_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Release policy metadata must be a JSON object")

    release_tag = str(raw.get("release_tag", "")).strip()
    if not RELEASE_TAG_RE.match(release_tag):
        raise ValueError(
            f"Invalid release_tag {release_tag!r}: must match 'arkhe-verify-v<semver>' without wildcards"
        )

    image_repository = str(raw.get("image_repository", "")).strip()
    if image_repository != ALLOWED_IMAGE_REPOSITORY:
        raise ValueError(
            f"Forbidden image_repository {image_repository!r}: must be {ALLOWED_IMAGE_REPOSITORY!r}"
        )

    image_digest = str(raw.get("image_digest", "")).strip()
    if not SHA256_DIGEST_RE.match(image_digest):
        raise ValueError(
            f"Missing or malformed image_digest {image_digest!r}: must match 'sha256:<64 lowercase hex>'"
        )
    hex_part = image_digest.removeprefix("sha256:")
    if len(set(hex_part)) == 1:
        raise ValueError(
            f"Placeholder uniform image_digest {image_digest!r} is forbidden: "
            "must not repeat a single hex character"
        )

    oidc_issuer = str(raw.get("oidc_issuer", "")).strip()
    workflow_ref = str(raw.get("workflow_ref", "")).strip()
    fulcio_url = str(raw.get("fulcio_url", "")).strip()
    rekor_url = str(raw.get("rekor_url", "")).strip()

    for field_name, value in (
        ("oidc_issuer", oidc_issuer),
        ("workflow_ref", workflow_ref),
        ("fulcio_url", fulcio_url),
        ("rekor_url", rekor_url),
    ):
        if not value.startswith("https://"):
            raise ValueError(f"Field {field_name!r} must be a valid https:// URL (got {value!r})")
        if WILDCARD_OR_REGEX_RE.search(value):
            raise ValueError(
                f"Field {field_name!r} must not contain wildcard or regex characters: {value!r}"
            )

    meta = ReleasePolicyMetadata(
        release_tag=release_tag,
        image_repository=image_repository,
        image_digest=image_digest,
        oidc_issuer=oidc_issuer,
        workflow_ref=workflow_ref,
        fulcio_url=fulcio_url,
        rekor_url=rekor_url,
    )
    if WILDCARD_OR_REGEX_RE.search(meta.exact_oidc_subject):
        raise ValueError(
            f"Generated OIDC subject contains forbidden wildcard/regex chars: {meta.exact_oidc_subject!r}"
        )
    return meta


def render_policy_yaml(meta: ReleasePolicyMetadata) -> str:
    return (
        "# Generated by scripts/generate_release_policies.py from config/release-policy.json.\n"
        "# Do not edit manually; run `python3 scripts/generate_release_policies.py --write`.\n"
        "# Rendered reference manifest; for parameterized per-environment rendering use:\n"
        "#   helm template arkhe-service ops/multicloud/charts/arkhe-service \\\n"
        "#     -f ops/multicloud/charts/arkhe-service/values-aws.yaml \\\n"
        f"#     --set image.repository={meta.image_repository} \\\n"
        f"#     --set image.digest={meta.image_digest} --set configSecret=arkhe-runtime\n"
        "# Rendering with an empty authorities list or regex wildcards fails closed.\n"
        "apiVersion: policy.sigstore.dev/v1beta1\n"
        "kind: ClusterImagePolicy\n"
        "metadata:\n"
        "  name: arkhe-signed-images\n"
        "  annotations:\n"
        "    arkhe.io/overlay-source: ops/multicloud/charts/arkhe-service\n"
        "    arkhe.io/fail-closed-webhook-policy: Fail\n"
        f"    arkhe.io/release-tag: {meta.release_tag}\n"
        f"    arkhe.io/pinned-image-ref: {meta.pinned_image_ref}\n"
        "spec:\n"
        "  mode: enforce\n"
        "  images:\n"
        f'    - glob: "{meta.image_repository}@*"\n'
        "  authorities:\n"
        "    - name: arkhe-release-keyless\n"
        "      keyless:\n"
        f'        url: "{meta.fulcio_url}"\n'
        "        identities:\n"
        f'          - issuer: "{meta.oidc_issuer}"\n'
        f'            subject: "{meta.exact_oidc_subject}"\n'
        "      ctlog:\n"
        f'        url: "{meta.rekor_url}"\n'
    )


def render_values_aws_yaml(meta: ReleasePolicyMetadata) -> str:
    return (
        "# Generated by scripts/generate_release_policies.py from config/release-policy.json.\n"
        "# Do not edit manually; run `python3 scripts/generate_release_policies.py --write`.\n"
        "cloud: aws\n"
        "# Set workload-specific IRSA role using a private environment values file.\n"
        "serviceAccount:\n"
        "  annotations: {}\n"
        "topologySpread:\n"
        "  zone:\n"
        "    enabled: true\n"
        "    maxSkew: 1\n"
        "    topologyKey: topology.kubernetes.io/zone\n"
        "    whenUnsatisfiable: DoNotSchedule\n"
        "ingress:\n"
        "  className: alb\n"
        "serviceMesh:\n"
        "  enabled: true\n"
        "  provider: cilium\n"
        "  mtlsMode: STRICT\n"
        "  allowedPrincipals:\n"
        "    - spiffe://cluster.local/ns/ingress-nginx/sa/ingress-nginx\n"
        "ciliumL7:\n"
        "  enabled: true\n"
        "admissionPolicy:\n"
        "  enabled: true\n"
        "  name: arkhe-signed-images\n"
        "  mode: enforce\n"
        "  images:\n"
        f'    - glob: "{meta.image_repository}@sha256:*"\n'
        "  authorities:\n"
        "    - name: arkhe-release-keyless\n"
        "      keyless:\n"
        f"        url: {meta.fulcio_url}\n"
        "        identities:\n"
        f"          - issuer: {meta.oidc_issuer}\n"
        f"            subject: {meta.exact_oidc_subject}\n"
        "      ctlog:\n"
        f"        url: {meta.rekor_url}\n"
    )


def render_values_azure_yaml(meta: ReleasePolicyMetadata) -> str:
    return (
        "# Generated by scripts/generate_release_policies.py from config/release-policy.json.\n"
        "# Do not edit manually; run `python3 scripts/generate_release_policies.py --write`.\n"
        "cloud: azure\n"
        "podLabels:\n"
        '  azure.workload.identity/use: "true"\n'
        "# Set workload-specific azure.workload.identity/client-id in environment values.\n"
        "serviceAccount:\n"
        "  annotations: {}\n"
        "topologySpread:\n"
        "  zone:\n"
        "    enabled: true\n"
        "    maxSkew: 1\n"
        "    topologyKey: topology.kubernetes.io/zone\n"
        "    whenUnsatisfiable: DoNotSchedule\n"
        "ingress:\n"
        "  className: azure-application-gateway\n"
        "serviceMesh:\n"
        "  enabled: true\n"
        "  provider: cilium\n"
        "  mtlsMode: STRICT\n"
        "  allowedPrincipals:\n"
        "    - spiffe://cluster.local/ns/ingress-nginx/sa/ingress-nginx\n"
        "ciliumL7:\n"
        "  enabled: true\n"
        "admissionPolicy:\n"
        "  enabled: true\n"
        "  name: arkhe-signed-images\n"
        "  mode: enforce\n"
        "  images:\n"
        f'    - glob: "{meta.image_repository}@sha256:*"\n'
        "  authorities:\n"
        "    - name: arkhe-release-keyless\n"
        "      keyless:\n"
        f"        url: {meta.fulcio_url}\n"
        "        identities:\n"
        f"          - issuer: {meta.oidc_issuer}\n"
        f"            subject: {meta.exact_oidc_subject}\n"
        "      ctlog:\n"
        f"        url: {meta.rekor_url}\n"
    )


def _render_multicloud_inputs_block(meta: ReleasePolicyMetadata) -> str:
    return (
        f"      {INPUTS_START}\n"
        "      signed_image_ref:\n"
        "        description: 'Optional pinned signed OCI image ref (repo@sha256:...) to test in kind'\n"
        "        required: false\n"
        f"        default: '{meta.pinned_image_ref}'\n"
        "      expected_oidc_issuer:\n"
        "        description: 'Exact Fulcio OIDC issuer for signed_image_ref'\n"
        "        required: false\n"
        f"        default: '{meta.oidc_issuer}'\n"
        "      expected_oidc_subject:\n"
        "        description: 'Exact Fulcio OIDC subject for signed_image_ref'\n"
        "        required: false\n"
        f"        default: '{meta.exact_oidc_subject}'\n"
        f"      {INPUTS_END}"
    )


def _render_multicloud_kind_defaults_block(meta: ReleasePolicyMetadata) -> str:
    return (
        f"            {KIND_DEFAULTS_START}\n"
        f'            SIGNED_REF="{meta.pinned_image_ref}"\n'
        f'            ISSUER="{meta.oidc_issuer}"\n'
        f'            SUBJECT="{meta.exact_oidc_subject}"\n'
        f"            {KIND_DEFAULTS_END}"
    )


def render_multicloud_workflow(existing_text: str, meta: ReleasePolicyMetadata) -> str:
    normalized = existing_text.replace("\r\n", "\n")

    inputs_block = _render_multicloud_inputs_block(meta)
    if INPUTS_START in normalized and INPUTS_END in normalized:
        updated = re.sub(
            rf"[ \t]*{re.escape(INPUTS_START)}.*?{re.escape(INPUTS_END)}",
            inputs_block,
            normalized,
            count=1,
            flags=re.DOTALL,
        )
    else:
        inputs_pattern = re.compile(
            r"      signed_image_ref:\n.*?      expected_oidc_subject:\n.*?        default: '[^']*'",
            re.DOTALL,
        )
        updated, count = inputs_pattern.subn(inputs_block, normalized, count=1)
        if count != 1:
            raise ValueError(
                "Unable to locate workflow_dispatch inputs block in multicloud-validate.yml"
            )

    kind_block = _render_multicloud_kind_defaults_block(meta)
    if KIND_DEFAULTS_START in updated and KIND_DEFAULTS_END in updated:
        updated = re.sub(
            rf"[ \t]*{re.escape(KIND_DEFAULTS_START)}.*?{re.escape(KIND_DEFAULTS_END)}",
            kind_block,
            updated,
            count=1,
            flags=re.DOTALL,
        )
    else:
        kind_pattern = re.compile(
            r"            SIGNED_REF=\"ghcr\.io/sigstore/policy-controller/policy-controller:v0\.10\.3\"\n"
            r".*?            SUBJECT=\"keyless@projectsigstore\.iam\.gserviceaccount\.com\"",
            re.DOTALL,
        )
        updated, count = kind_pattern.subn(kind_block, updated, count=1)
        if count != 1:
            raise ValueError(
                "Unable to locate kind-admission default image block in multicloud-validate.yml"
            )

    updated = updated.replace(
        '--set image.repository="ghcr.io/sigstore/policy-controller/policy-controller"',
        f'--set image.repository="{meta.image_repository}"',
    )
    return updated


def compute_rendered_targets(root: Path, metadata_path: Path | None = None) -> dict[Path, str]:
    meta_file = metadata_path if metadata_path is not None else root / METADATA_REL
    meta = load_release_policy_metadata(meta_file)

    workflow_path = root / MULTICLOUD_WORKFLOW_REL
    if not workflow_path.is_file():
        raise ValueError(f"Missing workflow file: {workflow_path}")

    return {
        root / POLICY_YAML_REL: render_policy_yaml(meta),
        root / VALUES_AWS_REL: render_values_aws_yaml(meta),
        root / VALUES_AZURE_REL: render_values_azure_yaml(meta),
        workflow_path: render_multicloud_workflow(workflow_path.read_text(encoding="utf-8"), meta),
    }


def check_drift(root: Path, metadata_path: Path | None = None) -> list[str]:
    targets = compute_rendered_targets(root, metadata_path=metadata_path)
    drifted: list[str] = []
    for path, expected in targets.items():
        rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
        if not path.is_file():
            drifted.append(f"Missing generated file: {rel}")
            continue
        actual = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        if actual != expected:
            drifted.append(
                f"Drift detected in {rel}: does not match config/release-policy.json. "
                "Run `python3 scripts/generate_release_policies.py --write`."
            )
    return drifted


def write_targets(root: Path, metadata_path: Path | None = None) -> list[Path]:
    targets = compute_rendered_targets(root, metadata_path=metadata_path)
    written: list[Path] = []
    for path, content in targets.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically render Kubernetes OIDC admission policies and multicloud-validate.yml defaults."
    )
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Repository root directory."
    )
    parser.add_argument(
        "--metadata",
        type=Path,
        default=None,
        help=f"Optional path to release-policy JSON metadata (default: <root>/{METADATA_REL}).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write", action="store_true", help="Render and write all target policy files."
    )
    mode.add_argument(
        "--check", action="store_true", help="Fail non-zero if any target file has drifted."
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    metadata_path = args.metadata.resolve() if args.metadata else None

    try:
        if args.write:
            written = write_targets(root, metadata_path=metadata_path)
            print(f"OK: rendered {len(written)} release policy file(s) from {METADATA_REL}.")
            return 0
        drifted = check_drift(root, metadata_path=metadata_path)
    except ValueError as exc:
        print(f"FAIL: Release policy validation error: {exc}", file=sys.stderr)
        return 1

    if drifted:
        print(f"FAIL: Release policy drift detected ({len(drifted)} file(s)):", file=sys.stderr)
        for msg in drifted:
            print(f"  - {msg}", file=sys.stderr)
        return 1

    meta = load_release_policy_metadata(metadata_path if metadata_path else root / METADATA_REL)
    print(
        f"PASS: Release admission policies are synchronized "
        f"(tag={meta.release_tag}, image={meta.pinned_image_ref})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
