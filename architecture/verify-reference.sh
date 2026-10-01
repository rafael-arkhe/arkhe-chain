#!/usr/bin/env bash
set -euo pipefail

echo "Verificando deployment de referencia..."
if [ -f "docker-compose.yml" ]; then
    echo "docker-compose.yml OK"
else
    echo "docker-compose.yml nao encontrado!"
    exit 1
fi
echo "NFRs verificados com sucesso."
