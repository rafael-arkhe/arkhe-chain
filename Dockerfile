# Arkhe OS — imagem de deployment
FROM rust:1.87-slim AS builder

WORKDIR /build

# Dependências de build
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    squashfs-tools \
    && rm -rf /var/lib/apt/lists/*

# Cache de dependências
COPY Cargo.toml Cargo.lock ./
COPY crates/arkhe-os-core/Cargo.toml crates/arkhe-os-core/
COPY crates/arkhe-os-config/Cargo.toml crates/arkhe-os-config/
COPY crates/arkhe-os-modules/Cargo.toml crates/arkhe-os-modules/
COPY crates/arkhe-os-build/Cargo.toml crates/arkhe-os-build/
COPY crates/arkhe-os-boot/Cargo.toml crates/arkhe-os-boot/
COPY crates/arkhe-os-verify/Cargo.toml crates/arkhe-os-verify/
COPY crates/arkhe-os-wormgraph/Cargo.toml crates/arkhe-os-wormgraph/
RUN mkdir -p crates/arkhe-os-core/src crates/arkhe-os-config/src \
    crates/arkhe-os-modules/src crates/arkhe-os-build/src \
    crates/arkhe-os-boot/src crates/arkhe-os-verify/src \
    crates/arkhe-os-wormgraph/src && \
    echo "fn main() {}" > crates/arkhe-os-core/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-config/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-modules/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-build/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-boot/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-verify/src/lib.rs && \
    echo "fn main() {}" > crates/arkhe-os-wormgraph/src/lib.rs && \
    cargo build --release 2>/dev/null || true

# Código real
COPY . .

# Build
RUN cargo build --release --bin arkhe-os

# Imagem final
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    squashfs-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/arkhe-os /usr/local/bin/

RUN useradd -r -s /bin/false arkhe
USER arkhe

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD curl -sf http://localhost:8080/health || exit 1

CMD ["arkhe-os", "serve"]
