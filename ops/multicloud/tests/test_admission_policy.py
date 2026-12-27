import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore[import-not-found]
except ModuleNotFoundError:
    yaml = None  # type: ignore[assignment]


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or line[i - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    for i, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (i == 0 or text[i - 1] != "\\"):
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_key_colon(text: str) -> int:
    in_single = False
    in_double = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (i == 0 or text[i - 1] != "\\"):
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == len(text) or text[i + 1].isspace():
                return i
    return -1


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return None
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_top_level(inner, ",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            colon = _find_key_colon(item)
            if colon != -1:
                k = str(_parse_yaml_scalar(item[:colon]))
                v = _parse_yaml_scalar(item[colon + 1 :])
                out[k] = v
        return out
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "Null", "NULL", "~"):
        return None
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _parse_yaml_stdlib(text: str) -> Any:
    entries: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        entries.append((indent, cleaned.lstrip(" ")))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(entries):
            return None, idx
        indent, content = entries[idx]
        if indent < min_indent:
            return None, idx
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            list_indent = indent
            while idx < len(entries):
                cur_indent, cur_content = entries[idx]
                if cur_indent != list_indent or not (
                    cur_content.startswith("- ") or cur_content == "-"
                ):
                    break
                rest = cur_content[2:].strip() if cur_content.startswith("- ") else ""
                idx += 1
                if not rest:
                    child, idx = parse_block(idx, list_indent + 1)
                    items.append(child)
                    continue
                colon = _find_key_colon(rest)
                if colon != -1:
                    item_dict: dict[str, Any] = {}
                    k = str(_parse_yaml_scalar(rest[:colon]))
                    v_raw = rest[colon + 1 :].strip()
                    if v_raw:
                        item_dict[k] = _parse_yaml_scalar(v_raw)
                    else:
                        child, idx = parse_block(idx, list_indent + 2)
                        item_dict[k] = child
                    if idx < len(entries) and entries[idx][0] > list_indent:
                        extra, idx = parse_block(idx, list_indent + 1)
                        if isinstance(extra, dict):
                            item_dict.update(extra)
                    items.append(item_dict)
                else:
                    items.append(_parse_yaml_scalar(rest))
            return items, idx

        mapping: dict[str, Any] = {}
        map_indent = indent
        while idx < len(entries):
            cur_indent, cur_content = entries[idx]
            if cur_indent != map_indent or cur_content.startswith("- "):
                break
            colon = _find_key_colon(cur_content)
            if colon == -1:
                break
            k = str(_parse_yaml_scalar(cur_content[:colon]))
            v_raw = cur_content[colon + 1 :].strip()
            idx += 1
            if v_raw:
                mapping[k] = _parse_yaml_scalar(v_raw)
            else:
                if idx < len(entries) and entries[idx][0] > map_indent:
                    child, idx = parse_block(idx, entries[idx][0])
                    mapping[k] = child
                else:
                    mapping[k] = None
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    return parsed


def _load_yaml_text(text: str) -> Any:
    if yaml is not None:
        return yaml.safe_load(text)
    return _parse_yaml_stdlib(text)


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
DATA_PLANE_APPSET = ROOT / "ops/multicloud/gitops/applicationsets/data-plane.yaml"
POLICY_TEMPLATE = CHART / "templates/cluster-image-policy.yaml"
STATIC_POLICY = ROOT / "ops/verification/kubernetes/admission-policy/policy.yaml"
ARCHITECTURE_DOC = ROOT / "ops/multicloud/docs/ARCHITECTURE.md"
CADDYFILE = ROOT / "ops/enterprise/Caddyfile"
ENVOY_CONFIG = ROOT / "ops/otel/envoy.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64


class AdmissionPolicyTests(unittest.TestCase):
    def test_static_policy_binds_exact_oidc_without_empty_authorities_or_regex(self):
        text = STATIC_POLICY.read_text(encoding="utf-8")
        self.assertIn("kind: ClusterImagePolicy", text)
        self.assertNotIn("authorities: []", text)
        self.assertNotIn("issuerRegExp", text)
        self.assertNotIn("subjectRegExp", text)
        self.assertIn("https://token.actions.githubusercontent.com", text)
        self.assertIn("arkhe-verify-release.yml@", text)

    def test_helm_template_contains_fail_closed_guards(self):
        tpl = POLICY_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("admissionPolicy.authorities must not be empty", tpl)
        self.assertIn("issuerRegExp", tpl)
        self.assertIn("subjectRegExp", tpl)
        self.assertIn("must not contain wildcard or regex characters", tpl)

    def test_helm_rendering_enforces_exact_authorities_when_helm_available(self):
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        # 1. Valid AWS/Azure values render a concrete ClusterImagePolicy
        for cloud in ("aws", "azure"):
            res = subprocess.run(
                [
                    helm,
                    "template",
                    "arkhe-ask",
                    str(CHART),
                    "-f",
                    str(CHART / f"values-{cloud}.yaml"),
                    "--set",
                    "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                    "--set",
                    f"image.digest={DUMMY_DIGEST}",
                    "--set",
                    "configSecret=arkhe-runtime",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("kind: ClusterImagePolicy", res.stdout)
            self.assertIn("https://token.actions.githubusercontent.com", res.stdout)

        # 2. Empty authorities must fail with non-zero exit code
        empty_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-ask",
                str(CHART),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-runtime",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(empty_res.returncode, 0, "empty authorities must fail rendering")
        self.assertIn("admissionPolicy.authorities must not be empty", empty_res.stderr)

        # 3. Wildcard subject must fail with non-zero exit code
        wild_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-ask",
                str(CHART),
                "-f",
                str(CHART / "values-aws.yaml"),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-runtime",
                "--set",
                "admissionPolicy.authorities[0].keyless.identities[0].subject=https://github.com/rafael-arkhe/*",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(wild_res.returncode, 0, "wildcard subject must fail rendering")
        self.assertRegex(wild_res.stderr, re.compile(r"wildcard|regex"))

    def test_staging_promotion_uses_workflow_call_and_env_backed_probes(self):
        staging_wf = (ROOT / ".github/workflows/staging-promotion.yml").read_text(encoding="utf-8")
        on_section = staging_wf.split("concurrency:")[0]
        self.assertIn("workflow_call:", on_section)
        self.assertIn("workflow_dispatch:", on_section)
        self.assertNotIn("\n  push:", on_section)
        self.assertIn("vars.ARKHE_STAGING_UNSIGNED_PROBE_IMAGE", staging_wf)
        self.assertIn("vars.ARKHE_STAGING_UNAUTHORIZED_PROBE_IMAGE", staging_wf)

        verify_wf = (ROOT / ".github/workflows/arkhe-verify-release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("promote-staging:", verify_wf)
        self.assertIn("uses: ./.github/workflows/staging-promotion.yml", verify_wf)
        self.assertIn(
            "image_repository: ${{ needs.docker-image.outputs.oci_image_name }}", verify_wf
        )
        self.assertIn("image_digest: ${{ needs.docker-image.outputs.oci_image_digest }}", verify_wf)

    def test_staging_admission_probe_requires_three_distinct_digests(self):
        import sys

        scripts_dir = str(ROOT / "ops/multicloud/scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import staging_admission_probe  # noqa: E402

        img_a = f"ghcr.io/rafael-arkhe/arkhe-provenance-mcp@{DUMMY_DIGEST}"
        img_b = f"ghcr.io/rafael-arkhe/probe@sha256:{'b' * 64}"
        with self.assertRaises(ValueError):
            staging_admission_probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=img_a,
                unsigned_image=img_a,
                unauthorized_image=img_b,
            )
        with self.assertRaises(ValueError):
            staging_admission_probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=img_a,
                unsigned_image="",
                unauthorized_image=img_b,
            )

    def test_applicationset_layers_cloud_base_values_before_staging_overlay(self):
        def _deep_merge(base: dict, overlay: dict) -> dict:
            merged = dict(base)
            for key, value in overlay.items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = _deep_merge(merged[key], value)
                else:
                    merged[key] = value
            return merged

        appset = _load_yaml_text(DATA_PLANE_APPSET.read_text(encoding="utf-8"))
        helm_cfg = appset["spec"]["template"]["spec"]["source"]["helm"]
        self.assertIs(
            helm_cfg.get("ignoreMissingValueFiles"),
            False,
            "data-plane.yaml deve definir ignoreMissingValueFiles: false (fail-closed).",
        )

        value_files = helm_cfg.get("valueFiles", [])
        self.assertIsInstance(value_files, list)
        self.assertGreaterEqual(
            len(value_files),
            3,
            f"data-plane.yaml deve empilhar values.yaml, values-<cloud>.yaml e overlay staging; obtido: {value_files!r}",
        )
        self.assertEqual(value_files[0], "values.yaml")

        cloud_base_entry = value_files[1]
        self.assertEqual(
            cloud_base_entry,
            'values-{{ index .metadata.labels "arkhe.io/cloud" }}.yaml',
            "values-<cloud>.yaml deve ser empilhado como base fixa antes do overlay de staging.",
        )

        staging_overlay_entry = value_files[2]
        self.assertIn("arkhe.io/environment", staging_overlay_entry)
        self.assertIn('"staging"', staging_overlay_entry)
        self.assertIn("-staging.yaml", staging_overlay_entry)

        base_values = _load_yaml_text((CHART / "values.yaml").read_text(encoding="utf-8"))
        azure_base = _load_yaml_text((CHART / "values-azure.yaml").read_text(encoding="utf-8"))
        azure_staging = _load_yaml_text(
            (CHART / "values-azure-staging.yaml").read_text(encoding="utf-8")
        )
        merged_azure = _deep_merge(_deep_merge(base_values, azure_base), azure_staging)

        self.assertEqual(merged_azure["podLabels"]["azure.workload.identity/use"], "true")
        self.assertEqual(
            merged_azure["topologySpread"]["zone"]["whenUnsatisfiable"], "DoNotSchedule"
        )
        self.assertEqual(merged_azure["ingress"]["className"], "azure-application-gateway")
        self.assertEqual(merged_azure["admissionPolicy"]["environment"], "staging-azure")
        self.assertTrue(merged_azure["serviceMesh"]["enabled"])
        self.assertTrue(merged_azure["ciliumL7"]["enabled"])

        aws_base = _load_yaml_text((CHART / "values-aws.yaml").read_text(encoding="utf-8"))
        aws_staging = _load_yaml_text(
            (CHART / "values-aws-staging.yaml").read_text(encoding="utf-8")
        )
        merged_aws = _deep_merge(_deep_merge(base_values, aws_base), aws_staging)

        self.assertEqual(merged_aws["topologySpread"]["zone"]["whenUnsatisfiable"], "DoNotSchedule")
        self.assertEqual(merged_aws["ingress"]["className"], "alb")
        self.assertEqual(merged_aws["admissionPolicy"]["environment"], "staging-aws")
        self.assertTrue(merged_aws["serviceMesh"]["enabled"])
        self.assertTrue(merged_aws["ciliumL7"]["enabled"])


class EdgeHardeningAndScopeContractTests(unittest.TestCase):
    def test_adr_005_formalizes_aws_azure_scope_and_gcp_trigger(self):
        doc = ARCHITECTURE_DOC.read_text(encoding="utf-8")
        self.assertIn("## ADR-005", doc)
        self.assertIn("aws-eks", doc)
        self.assertIn("azure-aks", doc)
        self.assertIn("gcp-gke", doc)
        self.assertRegex(doc, re.compile(r"fora\s+de\s+escopo|gatilho", re.IGNORECASE))

    def test_caddyfile_enforces_defensive_cache_headers_and_request_body_limit(self):
        caddy = CADDYFILE.read_text(encoding="utf-8")
        self.assertRegex(
            caddy,
            re.compile(r"@api\s+path\s+/api/\*", re.MULTILINE),
            "Caddyfile deve definir matcher @api para /api/*",
        )
        self.assertRegex(
            caddy,
            re.compile(
                r'header\s+@api\s+(?:Cache-Control\s+"no-store"|\{[^}]*Cache-Control\s+"no-store"[^}]*\})',
                re.DOTALL,
            ),
            'Caddyfile deve impor Cache-Control "no-store" em /api/*',
        )
        self.assertRegex(
            caddy,
            re.compile(r"@assets\s+path\s+/assets/\*", re.MULTILINE),
            "Caddyfile deve definir matcher @assets para /assets/*",
        )
        self.assertRegex(
            caddy,
            re.compile(
                r'header\s+@assets\s+(?:Cache-Control\s+"public,\s*max-age=31536000,\s*immutable"|\{[^}]*Cache-Control\s+"public,\s*max-age=31536000,\s*immutable"[^}]*\})',
                re.DOTALL,
            ),
            "Caddyfile deve restringir cache imutável a /assets/*",
        )
        self.assertIn("X-Frame-Options DENY", caddy)
        self.assertRegex(
            caddy,
            re.compile(r"request_body\s*\{[^}]*max_size\s+10MB[^}]*\}", re.DOTALL),
            "Caddyfile deve limitar request_body a 10MB",
        )
        self.assertIn("@metrics path /api/metrics", caddy)
        self.assertIn("respond @metrics 404", caddy)

    def test_envoy_edge_enforces_timeouts_header_limits_and_metrics_block(self):
        envoy_text = ENVOY_CONFIG.read_text(encoding="utf-8")
        self.assertIn("name: arkhe_chain_edge_ingress", envoy_text)
        self.assertRegex(envoy_text, re.compile(r"^\s+request_timeout:\s+30s\s*$", re.MULTILINE))
        self.assertRegex(
            envoy_text, re.compile(r"^\s+max_request_headers_kb:\s+32\s*$", re.MULTILINE)
        )

        metrics_block = re.search(
            r'-\s+match:\s*\n\s+prefix:\s*"/metrics"\s*\n\s+direct_response:\s*\n\s+status:\s*404\b',
            envoy_text,
        )
        self.assertIsNotNone(
            metrics_block,
            "Envoy deve bloquear /metrics com direct_response status 404 na borda pública",
        )

        mcp_route = re.search(
            r'-\s+match:\s*\n\s+prefix:\s*"/mcp"\s*\n\s+route:\s*\n(?:\s+(?:cluster:\s*arkhe_mcp_cluster|timeout:\s*15s)\s*\n){2}',
            envoy_text,
        )
        self.assertIsNotNone(
            mcp_route,
            "Rota /mcp no Envoy deve definir cluster arkhe_mcp_cluster e timeout: 15s",
        )

        root_route = re.search(
            r'-\s+match:\s*\n\s+prefix:\s*"/"\s*\n\s+route:\s*\n(?:\s+(?:cluster:\s*arkhe_runtime_cluster|timeout:\s*15s)\s*\n){2}',
            envoy_text,
        )
        self.assertIsNotNone(
            root_route,
            "Rota / no Envoy deve definir cluster arkhe_runtime_cluster e timeout: 15s",
        )

        self.assertLess(
            metrics_block.start(),
            root_route.start(),
            "Bloqueio de /metrics deve preceder a rota catch-all / no Envoy",
        )

        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError:
            return

        parsed = yaml.safe_load(envoy_text)
        listeners = parsed["static_resources"]["listeners"]
        edge = next(item for item in listeners if item["name"] == "arkhe_chain_edge_ingress")
        hcm = edge["filter_chains"][0]["filters"][0]["typed_config"]
        self.assertEqual(hcm["request_timeout"], "30s")
        self.assertEqual(hcm["max_request_headers_kb"], 32)
        routes = hcm["route_config"]["virtual_hosts"][0]["routes"]
        by_prefix = {r["match"]["prefix"]: r for r in routes}
        self.assertEqual(by_prefix["/metrics"]["direct_response"]["status"], 404)
        self.assertEqual(by_prefix["/mcp"]["route"]["timeout"], "15s")
        self.assertEqual(by_prefix["/"]["route"]["timeout"], "15s")


if __name__ == "__main__":
    unittest.main()
