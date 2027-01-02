#!/usr/bin/env bash
set -euo pipefail

# Baixa os certificados raiz oficiais AC-Raiz da ICP-Brasil (ITI) e grava o pacote PEM
# em integration/arkhe-pix/crates/arkhe-pix-bcb-native/certs/icp-brasil-ac-raiz.pem.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_FILE="${SCRIPT_DIR}/../crates/arkhe-pix-bcb-native/certs/icp-brasil-ac-raiz.pem"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

URLS=(
  "https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt"
  "https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv10.crt"
  "https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv11.crt"
  "https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv12.crt"
)

: > "${TMP_DIR}/bundle.pem"
for url in "${URLS[@]}"; do
  name="$(basename "${url}")"
  curl -fsSL --proto '=https' --tlsv1.2 "${url}" -o "${TMP_DIR}/${name}"
  if grep -q "BEGIN CERTIFICATE" "${TMP_DIR}/${name}"; then
    cat "${TMP_DIR}/${name}" >> "${TMP_DIR}/bundle.pem"
  else
    openssl x509 -inform DER -in "${TMP_DIR}/${name}" -outform PEM >> "${TMP_DIR}/bundle.pem"
  fi
  printf '\n' >> "${TMP_DIR}/bundle.pem"
done

mv "${TMP_DIR}/bundle.pem" "${OUT_FILE}"
echo "Pacote ICP-Brasil AC-Raiz atualizado em ${OUT_FILE}"
