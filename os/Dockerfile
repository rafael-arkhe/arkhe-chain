FROM rust:1.100-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os /usr/bin/arkhe-os
USER 65532:65532
ENTRYPOINT ["/usr/bin/arkhe-os"]
