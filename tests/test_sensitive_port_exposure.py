"""Testes executáveis (pytest) para validação de exposição de portas sensíveis.

Garante:
1. Baseline limpo nos manifestos reais do repositório (Compose + Kubernetes/Helm).
2. Rejeição fail-closed de casos negativos injetados via `tmp_path` (Compose, K8s e Helm).
3. Aceitação de casos positivos seguros (loopback 127.0.0.1/::1, `expose:` interno, `ClusterIP`).
4. Paridade do parser fallback em stdlib quando `PyYAML` não está presente.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_sensitive_port_exposure.py"

sys.path.insert(0, str(ROOT))
from scripts import check_sensitive_port_exposure as validator  # noqa: E402


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_real_repository_manifests_pass_baseline() -> None:
    """Valida todos os manifestos reais do repositório e confirma alvos obrigatórios."""
    result = _run_cli()
    assert result.returncode == 0, (
        f"Validador falhou no baseline:\n{result.stdout}\n{result.stderr}"
    )
    assert "OK:" in result.stdout

    checked_files, violations = validator.validate_repository(ROOT, require_mandatory_targets=True)
    assert violations == []
    assert "docker-compose.yml" in checked_files
    assert "ops/jobplan/docker-compose.yml" in checked_files
    assert "ops/multicloud/charts/arkhe-service/values.yaml" in checked_files
    assert "ops/multicloud/charts/arkhe-service/templates/workload.yaml" in checked_files


@pytest.mark.parametrize(
    ("service_name", "ports_yaml", "expected_port_token"),
    [
        ("redis", '["0.0.0.0:6379:6379"]', "6379"),
        ("postgres", '["5432:5432"]', "5432"),
        ("postgres_v6", '["[::]:5432:5432"]', "5432"),
        ("mysql_star", '["*:3306:3306"]', "3306"),
        ("docker_api", '["2375:2375"]', "2375"),
        ("telnet_single", '["23"]', "23"),
        ("smb_single", '["445/tcp"]', "445"),
        ("rdp_exposed", '["3389:3389"]', "3389"),
        ("mongo_target_only", '["27018:27017"]', "27017"),
        ("k8s_api", '["6443:6443"]', "6443"),
        ("kubelet", '["10250:10250"]', "10250"),
        ("redis_env_wildcard", '["${BIND_IP:-0.0.0.0}:6379:6379"]', "6379"),
        ("postgres_range", '["5430-5435:5430-5435"]', "5432"),
    ],
)
def test_compose_short_syntax_rejects_sensitive_ports_outside_loopback(
    tmp_path: Path,
    service_name: str,
    ports_yaml: str,
    expected_port_token: str,
) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        f"services:\n  {service_name}:\n    image: alpine:3.20\n    ports: {ports_yaml}\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode != 0, f"Esperada falha para {service_name} ({ports_yaml})"
    assert expected_port_token in result.stderr
    assert service_name in result.stderr
    assert "docker-compose.yml" in result.stderr


@pytest.mark.parametrize(
    "host_ip_line",
    [
        "",
        '        host_ip: "0.0.0.0"\n',
        '        host_ip: "::"\n',
        '        host_ip: "*"\n',
    ],
)
def test_compose_long_syntax_rejects_sensitive_ports_outside_loopback(
    tmp_path: Path, host_ip_line: str
) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:16\n"
        "    ports:\n"
        "      - target: 5432\n"
        "        published: 5432\n"
        f"{host_ip_line}"
        "        protocol: tcp\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode != 0
    assert "5432" in result.stderr
    assert "compose.service/db" in result.stderr


def test_k8s_loadbalancer_and_nodeport_reject_sensitive_ports(tmp_path: Path) -> None:
    manifest = tmp_path / "db-service.yaml"
    manifest.write_text(
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: exposed-postgres\n"
        "spec:\n"
        "  type: LoadBalancer\n"
        "  ports:\n"
        "    - name: pg\n"
        "      port: 5432\n"
        "      targetPort: 5432\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: exposed-redis\n"
        "spec:\n"
        "  type: NodePort\n"
        "  ports:\n"
        "    - name: redis\n"
        "      port: 6379\n"
        "      targetPort: 6379\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode != 0
    assert "5432" in result.stderr
    assert "6379" in result.stderr
    assert "exposed-postgres" in result.stderr
    assert "exposed-redis" in result.stderr


def test_k8s_hostport_and_hostnetwork_are_rejected(tmp_path: Path) -> None:
    manifest = tmp_path / "workload.yaml"
    manifest.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: bad-workload\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostNetwork: true\n"
        "      containers:\n"
        "        - name: cache\n"
        "          image: redis:7-alpine\n"
        "          ports:\n"
        "            - name: redis\n"
        "              containerPort: 6379\n"
        "              hostPort: 6379\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode != 0
    assert "hostNetwork" in result.stderr
    assert "6379" in result.stderr
    assert "bad-workload" in result.stderr


def test_helm_chart_rejects_loadbalancer_sensitive_port_and_hostport(tmp_path: Path) -> None:
    chart_dir = tmp_path / "charts" / "bad-service"
    templates_dir = chart_dir / "templates"
    templates_dir.mkdir(parents=True)

    (chart_dir / "Chart.yaml").write_text(
        "apiVersion: v2\nname: bad-service\nversion: 0.1.0\n",
        encoding="utf-8",
    )
    (chart_dir / "values.yaml").write_text(
        "port: 5432\nservice:\n  type: LoadBalancer\n  port: 5432\n",
        encoding="utf-8",
    )
    (templates_dir / "workload.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: cache\n"
        "          image: redis:7\n"
        "          ports:\n"
        "            - containerPort: 6379\n"
        "              hostPort: 6379\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: {{ .Release.Name }}\n"
        "spec:\n"
        "  type: {{ .Values.service.type }}\n"
        "  ports:\n"
        "    - port: {{ .Values.service.port }}\n"
        "      targetPort: {{ .Values.port }}\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode != 0
    assert "5432" in result.stderr
    assert "6379" in result.stderr


def test_safe_compose_and_k8s_manifests_pass(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  postgres:\n"
        "    image: postgres:16\n"
        '    ports: ["127.0.0.1:55432:5432"]\n'
        "  postgres_env:\n"
        "    image: postgres:16\n"
        "    ports:\n"
        '      - "127.0.0.1:${PG_PORT:-55433}:5432"\n'
        "  redis_v6:\n"
        "    image: redis:7-alpine\n"
        '    ports: ["[::1]:6379:6379"]\n'
        "  postgres_long:\n"
        "    image: postgres:16\n"
        "    ports:\n"
        "      - target: 5432\n"
        "        published: 55434\n"
        "        host_ip: 127.0.0.1\n"
        "  internal_db:\n"
        "    image: postgres:16\n"
        '    expose: ["5432", "6379"]\n',
        encoding="utf-8",
    )

    k8s = tmp_path / "safe-k8s.yaml"
    k8s.write_text(
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: internal-postgres\n"
        "spec:\n"
        "  type: ClusterIP\n"
        "  ports:\n"
        "    - name: pg\n"
        "      port: 5432\n"
        "      targetPort: 5432\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: public-web\n"
        "spec:\n"
        "  type: LoadBalancer\n"
        "  ports:\n"
        "    - name: https\n"
        "      port: 443\n"
        "      targetPort: 8443\n",
        encoding="utf-8",
    )

    result = _run_cli("--root", str(tmp_path))
    assert result.returncode == 0, f"Casos positivos falharam:\n{result.stdout}\n{result.stderr}"


def test_stdlib_yaml_fallback_parity_with_negative_and_positive_cases(tmp_path: Path) -> None:
    """Garante que o parser YAML em stdlib produz o mesmo veredito sem depender de PyYAML."""
    bad_compose = tmp_path / "docker-compose.yml"
    bad_compose.write_text(
        "services:\n  redis:\n    image: redis:7\n    ports:\n      - '0.0.0.0:6379:6379'\n",
        encoding="utf-8",
    )

    _, violations = validator.validate_repository(tmp_path, force_stdlib=True)
    assert len(violations) == 1
    assert "6379" in violations[0].port

    bad_compose.write_text(
        "services:\n  redis:\n    image: redis:7\n    ports:\n      - '127.0.0.1:6379:6379'\n",
        encoding="utf-8",
    )
    _, clean_violations = validator.validate_repository(tmp_path, force_stdlib=True)
    assert clean_violations == []
