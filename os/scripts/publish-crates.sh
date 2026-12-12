#!/usr/bin/env bash
# Publica todos os crates publicáveis do workspace na ordem topológica.
# Aceita APENAS versões estáveis (X.Y.Z, sem sufixo de pré-lançamento).
#
# Uso:
#   bash scripts/publish-crates.sh --dry-run
#   bash scripts/publish-crates.sh --token "$CRATES_IO_TOKEN"
#
# Variáveis de ambiente:
#   CARGO_REGISTRY_TOKEN  token do crates.io (se --token não for passado)
#   CARGO_PUBLISH_DELAY   segundos entre publicações (default: 15)
#
# Exit 0: todos os crates publicados (ou já existentes).
# Exit 1: versão instável, dry-run falhou, ou publicação falhou.

set -euo pipefail

# ─── Configuração ─────────────────────────────────────────────────────────
TOKEN="${CARGO_REGISTRY_TOKEN:-}"
DRY_RUN=false
DELAY="${CARGO_PUBLISH_DELAY:-15}"
WORKSPACE_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# ─── Parse de argumentos ──────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --token)   TOKEN="$2"; shift 2 ;;
    --delay)   DELAY="$2"; shift 2 ;;
    *) echo "Argumento desconhecido: $1" >&2; exit 2 ;;
  esac
done

cd "$WORKSPACE_ROOT"

# ─── 1. Extrair versão do workspace ───────────────────────────────────────
VERSION=$(cargo metadata --format-version=1 --no-deps | python3 -c '
import json, sys
meta = json.load(sys.stdin)
if meta.get("packages"):
    print(meta["packages"][0]["version"])
' 2>/dev/null || true)

if [[ -z "$VERSION" ]]; then
  VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/' || true)
fi

if [[ -z "$VERSION" ]]; then
  echo "❌ Não foi possível extrair a versão de Cargo.toml" >&2
  exit 1
fi
echo "Versão do workspace: $VERSION"

# ─── 2. Verificar que a versão é ESTÁVEL ──────────────────────────────────
# Semver estável: X.Y.Z (sem -alpha, -beta, -rc, -pre, etc.)
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "❌ Versão não-estável detectada: $VERSION" >&2
  echo "   Esta script aceita apenas versões estáveis (X.Y.Z)." >&2
  echo "   Para publicar um pré-lançamento, use um branch separado." >&2
  exit 1
fi
echo "✅ Versão estável: $VERSION"

# ─── 3. Verificar token (a menos que seja dry-run) ────────────────────────
if [[ "$DRY_RUN" == false && -z "$TOKEN" ]]; then
  echo "❌ Token do crates.io ausente." >&2
  echo "   Define CARGO_REGISTRY_TOKEN ou passa --token <token>." >&2
  exit 1
fi

# ─── 4. Obter lista de crates publicáveis ─────────────────────────────────
echo ""
echo "═══ A obter lista de crates publicáveis ═══"
PUBLISHABLE=$(cargo metadata --format-version=1 --no-deps \
  | python3 -c '
import json, sys
meta = json.load(sys.stdin)
pkgs = [p for p in meta["packages"]
        if p.get("publish") is None or "crates-io" in (p.get("publish") or [])]
for p in pkgs:
    print(p["name"])
')

if [[ -z "$PUBLISHABLE" ]]; then
  echo "⚠️  Nenhum crate publicável encontrado." >&2
  exit 0
fi

COUNT=$(echo "$PUBLISHABLE" | wc -l | tr -d ' ')
echo "Encontrados $COUNT crates publicáveis:"
echo "$PUBLISHABLE" | sed 's/^/   /'
echo ""

# ─── 5. Tentar cargo publish --workspace (Rust 1.90+) ─────────────────────
RUST_VERSION=$(rustc --version | grep -oP '\d+\.\d+' | head -1)
RUST_MAJOR=$(echo "$RUST_VERSION" | cut -d. -f1)
RUST_MINOR=$(echo "$RUST_VERSION" | cut -d. -f2)

USE_WORKSPACE_PUBLISH=false
if [[ "$RUST_MAJOR" -gt 1 ]] || [[ "$RUST_MAJOR" -eq 1 && "$RUST_MINOR" -ge 90 ]]; then
  USE_WORKSPACE_PUBLISH=true
fi

if [[ "$USE_WORKSPACE_PUBLISH" == true ]]; then
  echo "═══ Rust $RUST_VERSION detectado — usando cargo publish --workspace ═══"
  if [[ "$DRY_RUN" == true ]]; then
    echo "   [dry-run] cargo publish --workspace --dry-run"
    cargo publish --workspace --dry-run || {
      echo "❌ Dry-run falhou." >&2
      exit 1
    }
    echo "✅ Dry-run concluído com sucesso."
    exit 0
  else
    echo "   cargo publish --workspace"
    cargo publish --workspace --token "$TOKEN" || {
      echo "❌ Publicação falhou." >&2
      exit 1
    }
    echo "✅ Workspace publicado."
    exit 0
  fi
fi

# ─── 6. Fallback: publicação individual topologicamente ordenada ──────────
echo "═══ Rust $RUST_VERSION — fallback para publicação individual ordenada ═══"
echo ""

# Obter ordem topológica via cargo metadata + Python
ORDERED=$(cargo metadata --format-version=1 \
  | python3 -c '
import json, sys
from collections import defaultdict, deque

meta = json.load(sys.stdin)
ws_members = set(meta.get("workspace_members", []))
packages = {p["id"]: p for p in meta["packages"]}
# Filtrar publicáveis (apenas workspace_members)
publishable = {p["id"]: p for p in meta["packages"]
               if p["id"] in ws_members and (p.get("publish") is None or "crates-io" in (p.get("publish") or []))}

# Construir grafo de dependências internas
deps = defaultdict(set)
for pid in publishable:
    for dep in packages[pid]["dependencies"]:
        dep_id = dep.get("path")
        if not dep_id:
            continue
        # Só considerar dependências internas ao workspace
        for other_id in publishable:
            if packages[other_id]["manifest_path"].startswith(dep_id):
                deps[pid].add(other_id)

# Kahn topological sort
in_degree = {pid: len([d for d in deps[pid] if d in publishable]) for pid in publishable}

queue = deque(sorted([pid for pid, d in in_degree.items() if d == 0]))
order = []
while queue:
    pid = queue.popleft()
    order.append(pid)
    for other in publishable:
        if pid in deps[other]:
            in_degree[other] -= 1
            if in_degree[other] == 0:
                queue.append(other)

for pid in order:
    print(publishable[pid]["name"])
')

if [[ -z "$ORDERED" ]]; then
  echo "❌ Não foi possível determinar a ordem topológica." >&2
  exit 1
fi

echo "Ordem topológica:"
echo "$ORDERED" | sed 's/^/   /'
echo ""

# Publicar cada crate
STEP=0
TOTAL=$(echo "$ORDERED" | wc -l | tr -d ' ')
while IFS= read -r CRATE; do
  STEP=$((STEP + 1))
  echo "═══ [$STEP/$TOTAL] $CRATE ═══"

  # Verificar se esta versão já existe no crates.io (idempotência)
  EXISTS=$(curl -sf "https://crates.io/api/v1/crates/$CRATE/$VERSION" \
    -H "User-Agent: arkhe-publish-script/1.0" \
    | { grep -c '"num"' || true; })

  if [[ "$EXISTS" -gt 0 ]]; then
    echo "   ⏭️  $CRATE@$VERSION já existe — ignorado"
    continue
  fi

  if [[ "$DRY_RUN" == true ]]; then
    echo "   [dry-run] cargo publish -p $CRATE --dry-run"
    cargo publish -p "$CRATE" --dry-run || {
      echo "❌ Dry-run falhou para $CRATE." >&2
      exit 1
    }
  else
    echo "   cargo publish -p $CRATE"
    cargo publish -p "$CRATE" --token "$TOKEN" || {
      echo "❌ Publicação falhou para $CRATE." >&2
      exit 1
    }
    echo "   ✅ $CRATE@$VERSION publicado"
    echo "   ⏳ Aguardando ${DELAY}s para propagação do índice..."
    sleep "$DELAY"
  fi
done <<< "$ORDERED"

echo ""
if [[ "$DRY_RUN" == true ]]; then
  echo "✅ Dry-run de $TOTAL crates concluído com sucesso."
else
  echo "✅ $TOTAL crates publicados (ou já existentes) em crates.io."
fi
