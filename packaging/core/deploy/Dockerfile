FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p arkhe-provenance-mcp --bin arkhe-provenance-mcp

# Runtime distroless sem shell; sondas de prontidão usam HTTP GET /health (compose/Kubernetes).
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/target/release/arkhe-provenance-mcp /usr/local/bin/arkhe-provenance-mcp
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/arkhe-provenance-mcp"]
