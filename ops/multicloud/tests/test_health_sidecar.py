import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
WORKLOAD_TEMPLATE = CHART / "templates/workload.yaml"
CONFIGMAP_TEMPLATE = CHART / "templates/health-sidecar-configmap.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64
SIDECAR_DIGEST = "sha256:" + "b" * 64


class HealthSidecarManifestTests(unittest.TestCase):
    def test_workload_template_enforces_sidecar_hardening_and_budget(self):
        tpl = WORKLOAD_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("name: arkhe-health-agent", tpl)
        self.assertIn("readOnlyRootFilesystem: true", tpl)
        self.assertIn("capabilities: { drop: [ALL] }", tpl)
        self.assertIn("path: /readyz", tpl)
        self.assertIn("path: /healthz", tpl)
        self.assertIn("healthSidecar.image.digest must be a sha256 digest", tpl)
        self.assertNotIn("emptyDir: {}", tpl)
        self.assertIn(".Values.tmpSizeLimit", tpl)
        self.assertIn(".Values.healthSidecar.sharedRunSizeLimit", tpl)
        self.assertGreaterEqual(tpl.count("sizeLimit:"), 2)
        self.assertTrue(CONFIGMAP_TEMPLATE.is_file())

    def test_values_enforce_32mi_memory_and_50m_cpu_limits(self):
        values = (CHART / "values.yaml").read_text(encoding="utf-8")
        self.assertIn("memory: 32Mi", values)
        self.assertIn("cpu: 50m", values)
        self.assertIn('tmpSizeLimit: "128Mi"', values)
        self.assertIn('sharedRunSizeLimit: "16Mi"', values)

    def test_helm_renders_http_and_unix_ipc_sidecars_when_helm_available(self):
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        # 1. HTTP service + sidecar
        http_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-ask",
                str(CHART),
                "-f",
                str(CHART / "values-aws.yaml"),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-ask",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-ask-secret",
                "--set",
                "healthSidecar.enabled=true",
                "--set",
                f"healthSidecar.image.digest={SIDECAR_DIGEST}",
                "--set",
                "healthSidecar.dbSecretName=arkhe-health-ro-db",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(http_res.returncode, 0, http_res.stderr)
        self.assertIn("name: arkhe-health-agent", http_res.stdout)
        self.assertIn("path: /readyz", http_res.stdout)
        self.assertIn("path: /healthz", http_res.stdout)
        self.assertIn("memory: 32Mi", http_res.stdout)
        self.assertIn("cpu: 50m", http_res.stdout)
        self.assertIn("ARKHE_HEALTH_DATABASE_URL", http_res.stdout)
        self.assertNotIn("emptyDir: {}", http_res.stdout)
        self.assertIn('sizeLimit: "128Mi"', http_res.stdout)
        self.assertIn('sizeLimit: "16Mi"', http_res.stdout)

        # 2. Unix-IPC daemon + sidecar
        ipc_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-broker-daemon",
                str(CHART),
                "-f",
                str(CHART / "values-azure.yaml"),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-broker-daemon",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-broker-secret",
                "--set",
                "healthSidecar.enabled=true",
                "--set",
                "healthSidecar.nonHttpService=true",
                "--set",
                f"healthSidecar.image.digest={SIDECAR_DIGEST}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ipc_res.returncode, 0, ipc_res.stderr)
        self.assertIn("name: arkhe-health-agent", ipc_res.stdout)
        self.assertIn('type = "unix"', ipc_res.stdout)
        self.assertIn("/run/arkhe/arkhe-broker-daemon.sock", ipc_res.stdout)


if __name__ == "__main__":
    unittest.main()
