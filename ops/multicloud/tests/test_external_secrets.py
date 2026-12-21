import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
SCHEMA_PATH = CHART / "values.schema.json"
VALUES_PATH = CHART / "values.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64


def _helm_cmd(subcommand: str, cloud: str, extra_args: list[str]) -> list[str]:
    helm = shutil.which("helm")
    assert helm is not None
    base = [helm, subcommand]
    if subcommand == "template":
        base.append("arkhe-ask")
    base.extend(
        [
            str(CHART),
            "-f",
            str(CHART / f"values-{cloud}.yaml"),
            "--set",
            "image.repository=ghcr.io/rafael-arkhe/arkhe-ask",
            "--set",
            f"image.digest={DUMMY_DIGEST}",
            "--set",
            "configSecret=arkhe-runtime",
        ]
    )
    base.extend(extra_args)
    return base


class ExternalSecretsManifestTests(unittest.TestCase):
    def test_values_defaults_are_backward_compatible_without_literal_secrets(self):
        values_text = VALUES_PATH.read_text(encoding="utf-8")
        self.assertIn("externalSecrets:", values_text)
        self.assertIn("enabled: false", values_text)
        self.assertIn('refreshInterval: "1h"', values_text)
        self.assertIn("kind: ClusterSecretStore", values_text)
        self.assertIn('targetSecretName: ""', values_text)
        self.assertIn("data: []", values_text)

    def test_external_secret_fails_closed_without_store_or_keys(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        ext_schema = schema["properties"]["externalSecrets"]
        then_clause = ext_schema["allOf"][0]["then"]
        self.assertEqual(
            then_clause["properties"]["secretStoreRef"]["properties"]["name"]["minLength"],
            1,
        )
        self.assertEqual(then_clause["properties"]["targetSecretName"]["minLength"], 1)
        self.assertEqual(then_clause["properties"]["data"]["minItems"], 1)

        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        # 1. Empty secretStoreRef.name must fail both helm lint and helm template
        empty_store_args = [
            "--set",
            "externalSecrets.enabled=true",
            "--set",
            "externalSecrets.secretStoreRef.name=",
            "--set",
            "externalSecrets.targetSecretName=arkhe-runtime",
            "--set",
            "externalSecrets.data[0].secretKey=DATABASE_URL",
            "--set",
            "externalSecrets.data[0].remoteRef.key=arkhe/runtime/db",
        ]
        for subcommand in ("lint", "template"):
            res = subprocess.run(
                _helm_cmd(subcommand, "aws", empty_store_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                res.returncode,
                0,
                f"helm {subcommand} unexpectedly succeeded with empty secretStoreRef.name",
            )

        # 2. Empty data list must fail both helm lint and helm template
        empty_data_args = [
            "--set",
            "externalSecrets.enabled=true",
            "--set",
            "externalSecrets.secretStoreRef.name=arkhe-vault",
            "--set",
            "externalSecrets.targetSecretName=arkhe-runtime",
            "--set",
            "externalSecrets.data={}",
        ]
        for subcommand in ("lint", "template"):
            res = subprocess.run(
                _helm_cmd(subcommand, "azure", empty_data_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                res.returncode,
                0,
                f"helm {subcommand} unexpectedly succeeded with empty externalSecrets.data",
            )

        # 3. Empty targetSecretName must fail both helm lint and helm template
        empty_target_args = [
            "--set",
            "externalSecrets.enabled=true",
            "--set",
            "externalSecrets.secretStoreRef.name=arkhe-vault",
            "--set",
            "externalSecrets.targetSecretName=",
            "--set",
            "externalSecrets.data[0].secretKey=DATABASE_URL",
            "--set",
            "externalSecrets.data[0].remoteRef.key=arkhe/runtime/db",
        ]
        for subcommand in ("lint", "template"):
            res = subprocess.run(
                _helm_cmd(subcommand, "aws", empty_target_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                res.returncode,
                0,
                f"helm {subcommand} unexpectedly succeeded with empty targetSecretName",
            )


if __name__ == "__main__":
    unittest.main()
