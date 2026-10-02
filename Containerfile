FROM rust:1.82-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin arkhe-os-core

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os-core /usr/bin/arkhe-os-core
USER 65532:65532
ENTRYPOINT ["/usr/bin/arkhe-os-core"]
