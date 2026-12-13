#!/usr/bin/env bash
# Provisionamento e validação do runner self-hosted Linux rootless Podman + crun.
set -euo pipefail

RUNNER_VERSION="2.323.0"
RUNNER_SHA256="0dbc9bf5a58620fc52cb6cc0448abcca964a8d74b5f39773b7afcad9ab691e19"
CHECK_ONLY=false
REPO_URL=""
RUNNER_NAME="$(hostname)-podman-crun"
INSTALL_DIR="${HOME}/actions-runner-podman"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only)
      CHECK_ONLY=true
      shift
      ;;
    --repo)
      REPO_URL="$2"
      shift 2
      ;;
    --runner-name)
      RUNNER_NAME="$2"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    *)
      echo "Argumento desconhecido: $1" >&2
      exit 2
      ;;
  esac
done

echo "[1/3] Validando pré-requisitos rootless Podman, crun e cgroup v2..."
command -v podman >/dev/null || { echo "ERRO: podman não encontrado" >&2; exit 1; }
command -v crun >/dev/null || { echo "ERRO: crun não encontrado" >&2; exit 1; }
command -v python3 >/dev/null || { echo "ERRO: python3 não encontrado" >&2; exit 1; }

OCI_RUNTIME="$(podman info --format '{{.Host.OCIRuntime.Name}}')"
ROOTLESS="$(podman info --format '{{.Host.Security.Rootless}}')"
CGROUP_VER="$(podman info --format '{{.Host.CgroupsVersion}}')"

if [[ "$OCI_RUNTIME" != "crun" ]]; then
  echo "ERRO: runtime OCI deve ser crun (obtido: ${OCI_RUNTIME})" >&2
  exit 1
fi
if [[ "$ROOTLESS" != "true" ]]; then
  echo "ERRO: Podman deve executar em modo rootless (obtido: ${ROOTLESS})" >&2
  exit 1
fi
if [[ "$CGROUP_VER" != "v2" ]]; then
  echo "ERRO: cgroup v2 obrigatório (obtido: ${CGROUP_VER})" >&2
  exit 1
fi

echo "PASS: Podman rootless + crun + cgroup v2 validados."
if [[ "$CHECK_ONLY" == "true" ]]; then
  exit 0
fi

if [[ -z "$REPO_URL" || -z "${RUNNER_REG_TOKEN:-}" ]]; then
  echo "ERRO: informe --repo <url> e exporte RUNNER_REG_TOKEN." >&2
  exit 1
fi

echo "[2/3] Baixando GitHub Actions Runner v${RUNNER_VERSION} com validação SHA-256..."
mkdir -p "$INSTALL_DIR"
TARBALL="${INSTALL_DIR}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz"
URL="https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz"
curl -fsSL -o "$TARBALL" "$URL"
printf '%s  %s\n' "$RUNNER_SHA256" "$TARBALL" | sha256sum -c -
tar -xzf "$TARBALL" -C "$INSTALL_DIR"

echo "[3/3] Configurando runner isolado com rótulos [self-hosted,linux,x64,podman-crun]..."
cd "$INSTALL_DIR"
./config.sh \
  --unattended \
  --url "$REPO_URL" \
  --token "$RUNNER_REG_TOKEN" \
  --name "$RUNNER_NAME" \
  --labels "self-hosted,linux,x64,podman-crun" \
  --ephemeral \
  --disableupdate
echo "PASS: Runner configurado em modo efêmero. Inicie com ./run.sh ou serviço systemd sem root."
