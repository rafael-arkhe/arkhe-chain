#!/usr/bin/env sh
set -eu

OUT_DIR="${1:-/certs}"
mkdir -p "$OUT_DIR"

if [ -f "$OUT_DIR/ca.crt" ] && [ -f "$OUT_DIR/runtime.crt" ] && [ -f "$OUT_DIR/gateway.crt" ]; then
  echo "mTLS certificates already exist in $OUT_DIR"
  exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/ca.key" \
  -out "$OUT_DIR/ca.crt" \
  -days 30 \
  -subj "/CN=arkhe-federation-ca"

issue_cert() {
  NAME="$1"
  DNS="$2"
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$OUT_DIR/${NAME}.key" \
    -out "$OUT_DIR/${NAME}.csr" \
    -subj "/CN=${DNS}"
  cat > "$OUT_DIR/${NAME}.ext" <<EOF
subjectAltName=DNS:${DNS},DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth,clientAuth
EOF
  openssl x509 -req -in "$OUT_DIR/${NAME}.csr" \
    -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
    -out "$OUT_DIR/${NAME}.crt" -days 30 -extfile "$OUT_DIR/${NAME}.ext"
  rm -f "$OUT_DIR/${NAME}.csr" "$OUT_DIR/${NAME}.ext"
}

issue_cert "cognition" "cognition.arkhe.local"
issue_cert "verifier" "verifier.arkhe.local"
issue_cert "anchor" "anchor.arkhe.local"
issue_cert "runtime" "runtime.arkhe.local"
issue_cert "runtime-peer" "runtime-peer.arkhe.local"
issue_cert "gateway" "gateway.arkhe.local"

chmod 644 "$OUT_DIR"/*.crt "$OUT_DIR"/*.key
echo "Generated mTLS certificates in $OUT_DIR"
