#!/usr/bin/env bash
set -euo pipefail

# Bootstrap fail-closed para instâncias Linux com GPU NVIDIA alugada (RunPod, Vast.ai, Lambda, VM cloud).
# Não baixa segredos, não grava pesos no repositório e interrompe em qualquer pré-requisito ausente.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODELS_DIR="${ARKHE_MODELS_DIR:-/models}"
OUTPUT_DIR="${ARKHE_OUTPUT_DIR:-/output}"
MIN_DISK_GB="${ARKHE_MIN_DISK_GB:-20}"

echo "[arkhe-gpu] Repo root: ${REPO_ROOT}"
echo "[arkhe-gpu] Models dir: ${MODELS_DIR}"
echo "[arkhe-gpu] Output dir: ${OUTPUT_DIR}"

# 1. Verificar Python 3
if ! command -v python3 >/dev/null 2>&1; then
  echo "[arkhe-gpu] ERRO: python3 nao encontrado." >&2
  exit 1
fi
python3 --version

# 2. Verificar GPU NVIDIA via nvidia-smi (modo estrito por padrao; ARKHE_ALLOW_NO_GPU=1 permite dry-run)
if command -v nvidia-smi >/dev/null 2>&1; then
  echo "[arkhe-gpu] nvidia-smi detectado:"
  nvidia-smi --query-gpu=name,driver_version,memory.total,compute_cap --format=csv,noheader
else
  if [[ "${ARKHE_ALLOW_NO_GPU:-0}" == "1" ]]; then
    echo "[arkhe-gpu] AVISO: nvidia-smi ausente, seguindo apenas porque ARKHE_ALLOW_NO_GPU=1."
  else
    echo "[arkhe-gpu] ERRO: nvidia-smi nao encontrado. Defina ARKHE_ALLOW_NO_GPU=1 apenas para dry-run." >&2
    exit 1
  fi
fi

# 3. Verificar espaco livre em disco no diretorio de saida/modelos
mkdir -p "${MODELS_DIR}" "${OUTPUT_DIR}"
AVAIL_KB="$(df -Pk "${MODELS_DIR}" | awk 'NR==2 {print $4}')"
AVAIL_GB="$((AVAIL_KB / 1024 / 1024))"
echo "[arkhe-gpu] Espaco livre em ${MODELS_DIR}: ${AVAIL_GB} GiB (minimo: ${MIN_DISK_GB} GiB)"
if (( AVAIL_GB < MIN_DISK_GB )); then
  echo "[arkhe-gpu] ERRO: espaco em disco insuficiente." >&2
  exit 1
fi

# 4. Verificar manifesto SHA-256 do handoff externo, se presente
if [[ -f "${REPO_ROOT}/docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py" ]]; then
  echo "[arkhe-gpu] Validando pacote de handoff externo..."
  python3 "${REPO_ROOT}/docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py"
fi

# 5. Validar integridade opcional de arquivo de modelo pinado
if [[ -n "${ARKHE_MODEL_PATH:-}" ]]; then
  if [[ ! -f "${ARKHE_MODEL_PATH}" ]]; then
    echo "[arkhe-gpu] ERRO: ARKHE_MODEL_PATH nao existe: ${ARKHE_MODEL_PATH}" >&2
    exit 1
  fi
  if [[ -z "${ARKHE_MODEL_SHA256:-}" ]]; then
    echo "[arkhe-gpu] ERRO: defina ARKHE_MODEL_SHA256 para validar o modelo em modo fail-closed." >&2
    exit 1
  fi
  ACTUAL_SHA="$(sha256sum "${ARKHE_MODEL_PATH}" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA}" != "${ARKHE_MODEL_SHA256}" ]]; then
    echo "[arkhe-gpu] ERRO: divergencia SHA-256 do modelo (esperado ${ARKHE_MODEL_SHA256}, obtido ${ACTUAL_SHA})." >&2
    exit 1
  fi
  echo "[arkhe-gpu] SHA-256 do modelo confirmado: ${ACTUAL_SHA}"
fi

# 6. Sondar toolchain CUDA/Triton/Nsight no host (opcional em imagem runtime)
echo "[arkhe-gpu] Sondando toolchain CUDA/Triton/Nsight no host:"
for tool in nvcc ncu nsys; do
  if command -v "${tool}" >/dev/null 2>&1; then
    TOOL_PATH="$(command -v "${tool}")"
    TOOL_VER="$("${tool}" --version 2>&1 | tail -n 1 || true)"
    echo "[arkhe-gpu]   ${tool}: disponivel (${TOOL_PATH}) ${TOOL_VER}"
  else
    echo "[arkhe-gpu]   ${tool}: ausente no host"
  fi
done
TRITON_STATUS="$(python3 -c '
import importlib.metadata, importlib.util
spec = importlib.util.find_spec("triton")
if spec is None:
    print("ausente")
else:
    try:
        ver = importlib.metadata.version("triton")
    except importlib.metadata.PackageNotFoundError:
        ver = "versao-desconhecida"
    print(f"disponivel ({ver})")
' 2>/dev/null || echo "indisponivel")"
echo "[arkhe-gpu]   triton: ${TRITON_STATUS}"

# 7. Executar probe de ambiente (e validar resumo Nsight externo se informado)
PROBE_DIR="${OUTPUT_DIR}/probe-$(date -u +%Y%m%dT%H%M%SZ)"
PROBE_ARGS=(--mode probe --output-dir "${PROBE_DIR}")
if [[ -n "${ARKHE_NSIGHT_SUMMARY_PATH:-}" ]]; then
  if [[ ! -f "${ARKHE_NSIGHT_SUMMARY_PATH}" ]]; then
    echo "[arkhe-gpu] ERRO: ARKHE_NSIGHT_SUMMARY_PATH nao existe: ${ARKHE_NSIGHT_SUMMARY_PATH}" >&2
    exit 1
  fi
  echo "[arkhe-gpu] Validando resumo Nsight externo: ${ARKHE_NSIGHT_SUMMARY_PATH}"
  PROBE_ARGS+=(--nsight-summary "${ARKHE_NSIGHT_SUMMARY_PATH}")
fi

python3 "${REPO_ROOT}/ops/gpu/run_gpu_validation.py" "${PROBE_ARGS[@]}"

echo "[arkhe-gpu] Bootstrap concluido. Probe salvo em: ${PROBE_DIR}"
