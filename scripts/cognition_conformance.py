import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]

subprocess.check_call([sys.executable, str(root / "scripts/check_boundaries.py")])

cargo = shutil.which("cargo")
if not cargo:
    raise SystemExit("FAIL cargo unavailable: conformance cannot be validated")

bridge_env = os.environ.copy()
bridge_env.setdefault("ARKHE_PYTHON_BIN", sys.executable)

subprocess.check_call(
    [cargo, "test", "-p", "arkhe-cognition-sdk", "--locked"], cwd=root, env=bridge_env
)
subprocess.check_call(
    [
        cargo,
        "test",
        "-p",
        "arkhe-learning",
        "-p",
        "arkhe-metacognition",
        "-p",
        "arkhe-world-model",
        "-p",
        "arkhe-perception",
        "-p",
        "arkhe-agent",
        "--locked",
    ],
    cwd=root,
    env=bridge_env,
)
subprocess.check_call(
    [cargo, "test", "-p", "arkhe-cognition-bridge", "--locked"], cwd=root, env=bridge_env
)
subprocess.check_call(
    [cargo, "build", "-p", "arkhe-python-bridge", "--locked"], cwd=root, env=bridge_env
)
subprocess.check_call(
    [cargo, "test", "-p", "arkhe-runtime", "--test", "cognition_conformance", "--locked"],
    cwd=root,
    env=bridge_env,
)

py_runtime_dir = root / "cognition/arkhe-runtime"
py_env = os.environ.copy()
py_env["PYTHONPATH"] = str(py_runtime_dir) + (
    os.pathsep + py_env["PYTHONPATH"] if py_env.get("PYTHONPATH") else ""
)
subprocess.check_call(
    [sys.executable, "-m", "pytest", "tests", "-v"], cwd=py_runtime_dir, env=py_env
)

subprocess.check_call(
    [cargo, "test", "-p", "arkhe-runtime", "--test", "cognition_conformance", "--locked"], cwd=root
)

subprocess.check_call([cargo, "build", "-p", "arkhe-python-bridge", "--locked"], cwd=root)

py_runtime_dir = root / "cognition" / "arkhe-runtime"
py_env = os.environ.copy()
existing_pythonpath = py_env.get("PYTHONPATH", "")
py_env["PYTHONPATH"] = (
    f"{py_runtime_dir}{os.pathsep}{existing_pythonpath}"
    if existing_pythonpath
    else str(py_runtime_dir)
)
subprocess.check_call(
    [sys.executable, "-m", "pytest", str(py_runtime_dir / "tests")],
    cwd=root,
    env=py_env,
)
print(
    "PASS real cognition modules, Python cognitive runtime tests, and ContainmentGate rejection tests"
)
