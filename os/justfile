# Arkhe — automação de desenvolvimento

set shell := ["bash", "-cu"]

# Variáveis
TOOLCHAIN := "1.87.0"
LIMINE_DIR := "limine"
OVMF_FD := "/usr/share/OVMF/OVMF_CODE.fd"

# Default
default: check

# ═══════════════════════════════════════════
# Verificação
# ═══════════════════════════════════════════

check: fmt clippy test

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

test-doc:
    cargo test --workspace --doc

# ═══════════════════════════════════════════
# Arkhe-Test Pipeline
# ═══════════════════════════════════════════

arkhe-test:
    cargo run -p arkhe-test

arkhe-test-suite:
    cargo test -p arkhe-test

# ═══════════════════════════════════════════
# Arquitectura
# ═══════════════════════════════════════════

arch-test:
    bash architecture/test.sh

arch-verify:
    bash architecture/verify-reference.sh

arch-score:
    bash scripts/score-audit.sh latest

meta-invariants:
    bash scripts/verify-meta-invariants.sh

# ═══════════════════════════════════════════
# Build
# ═══════════════════════════════════════════

build:
    cargo build --workspace --release

build-pc:
    bash scripts/build-pc.sh release native

build-mobile:
    bash scripts/build-mobile.sh

build-iso:
    cargo run -p arkhe-iso -- build

build-image:
    cargo run -p arkhe-image-builder -- build

build-all-images:
    bash scripts/build-all-images.sh

generate-release-manifest:
    bash scripts/generate-release-manifest.sh

install-pc:
    bash scripts/install-pc.sh

install-mobile:
    bash scripts/install-mobile.sh

# ═══════════════════════════════════════════
# Deployment
# ═══════════════════════════════════════════

compose-up:
    docker compose up -d

compose-down:
    docker compose down

compose-logs:
    docker compose logs -f

# ═══════════════════════════════════════════
# Limpeza
# ═══════════════════════════════════════════

clean:
    cargo clean

clean-all: clean
    rm -rf target/
    rm -rf limine/
    docker compose down -v
