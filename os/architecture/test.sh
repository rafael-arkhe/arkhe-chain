#!/usr/bin/env bash
set -euo pipefail

echo "Executando falsificador de completude arquitectural..."
if [ -d "crates" ] && [ -d "architecture" ]; then
    echo "Estrutura de diretorios OK"
else
    echo "Estrutura invalida!"
    exit 1
fi
