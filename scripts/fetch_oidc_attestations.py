#!/usr/bin/env python3
"""Busca bundles Sigstore DSSE fixados no `release_manifest.json` via API GitHub Attestations.

Consulta `/repos/{owner}/{repo}/attestations` para `rafael-arkhe/arkhe`
(`ProofReleaseVerifier`) e `rafael-arkhe/quadratic-agi` (`ContainmentGateSecondary`),
selecionando exclusivamente o bundle cujo predicado `humanoid-conformance-report/v1`
corresponde ao `component` e ao `commit_sha` fixados no manifesto de release.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from conformance_attestation import (  # noqa: E402
    CONFORMANCE_PREDICATE_TYPE,
    HEX40_RE,
    loads_strict_json,
)

REMOTE_ATTESTATION_TARGETS: tuple[tuple[str, str, str], ...] = (
    (
        "rafael-arkhe/arkhe",
        "ProofReleaseVerifier",
        "proof_release_conformance_report.sigstore.json",
    ),
    (
        "rafael-arkhe/quadratic-agi",
        "ContainmentGateSecondary",
        "containment_secondary_conformance_report.sigstore.json",
    ),
)


def _default_http_get_json(url: str, token: str | None = None) -> dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "arkhe-humanoid-conformance-fetcher/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return loads_strict_json(resp.read().decode("utf-8"))


def _extract_predicate_target(bundle: dict[str, Any]) -> tuple[str | None, str | None]:
    dsse = bundle.get("dsseEnvelope")
    if not isinstance(dsse, dict) or not isinstance(dsse.get("payload"), str):
        return None, None
    try:
        statement = loads_strict_json(base64.b64decode(dsse["payload"]).decode("utf-8"))
    except Exception:
        return None, None
    if not isinstance(statement, dict):
        return None, None
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return None, None
    target = predicate.get("target")
    if not isinstance(target, dict):
        return None, None
    comp = target.get("component")
    sha = target.get("commit_sha")
    return (
        comp if isinstance(comp, str) else None,
        sha.lower() if isinstance(sha, str) else None,
    )


def fetch_pinned_attestations(
    release_manifest_path: Path,
    output_dir: Path,
    *,
    api_base_url: str = "https://api.github.com",
    token: str | None = None,
    predicate_type: str = CONFORMANCE_PREDICATE_TYPE,
    http_get_json: Callable[[str, str | None], dict[str, Any]] = _default_http_get_json,
) -> tuple[dict[str, Path], list[str]]:
    """Baixa os bundles Sigstore DSSE fixados no `release_manifest.json` para `output_dir`."""
    if not release_manifest_path.is_file():
        return {}, [f"Manifesto de release ausente: {release_manifest_path}"]

    try:
        manifest = loads_strict_json(release_manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {}, [f"Manifesto de release inválido ({release_manifest_path}): {exc}"]

    if not isinstance(manifest, dict):
        return {}, [f"Manifesto de release deve ser objeto JSON: {release_manifest_path}"]

    repos = manifest.get("repositories")
    if not isinstance(repos, dict):
        return {}, [f"Manifesto de release sem objeto 'repositories': {release_manifest_path}"]

    output_dir.mkdir(parents=True, exist_ok=True)
    fetched: dict[str, Path] = {}
    errors: list[str] = []

    for repo, expected_component, out_filename in REMOTE_ATTESTATION_TARGETS:
        expected_sha = repos.get(repo)
        if not isinstance(expected_sha, str) or not HEX40_RE.match(expected_sha.lower()):
            errors.append(
                f"SHA inválido ou ausente no manifesto de release para '{repo}': {expected_sha!r}"
            )
            continue
        expected_sha = expected_sha.lower()

        query = urllib.parse.urlencode({"predicate_type": predicate_type, "per_page": "30"})
        url = f"{api_base_url.rstrip('/')}/repos/{repo}/attestations?{query}"
        try:
            response = http_get_json(url, token)
        except urllib.error.URLError as exc:
            errors.append(f"Falha ao consultar GitHub Attestations API para '{repo}': {exc}")
            continue
        except Exception as exc:
            errors.append(f"Erro inesperado ao obter atestações de '{repo}': {exc}")
            continue

        attestations = response.get("attestations") if isinstance(response, dict) else None
        if not isinstance(attestations, list):
            errors.append(f"Resposta inválida da API de atestações para '{repo}'")
            continue

        matched_bundle: dict[str, Any] | None = None
        for item in attestations:
            if not isinstance(item, dict):
                continue
            bundle = item.get("bundle")
            if not isinstance(bundle, dict):
                continue
            comp, sha = _extract_predicate_target(bundle)
            if comp == expected_component and sha == expected_sha:
                matched_bundle = bundle
                break

        if matched_bundle is None:
            errors.append(
                f"Nenhum bundle OIDC Sigstore encontrado em '{repo}' para "
                f"component='{expected_component}' e commit_sha='{expected_sha}'"
            )
            continue

        dest = output_dir / out_filename
        try:
            serialized_bundle = (
                json.dumps(matched_bundle, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            )
        except ValueError as exc:
            errors.append(
                f"Bundle OIDC de '{repo}' contém valor JSON não-finito proibido pela disciplina AACA/F0.1: {exc}"
            )
            continue
        except TypeError as exc:
            errors.append(f"Falha ao serializar bundle OIDC Sigstore estrito para '{repo}': {exc}")
            continue
        dest.write_text(serialized_bundle, encoding="utf-8")
        fetched[repo] = dest

    return fetched, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Baixa bundles OIDC Sigstore de rafael-arkhe/arkhe e rafael-arkhe/quadratic-agi fixados em release_manifest.json."
    )
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--api-base-url", default="https://api.github.com")
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    fetched, errors = fetch_pinned_attestations(
        args.release_manifest,
        args.output_dir,
        api_base_url=args.api_base_url,
        token=token,
    )
    for repo, path in fetched.items():
        print(f"Bundle OIDC baixado para {repo}: {path}")
    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
