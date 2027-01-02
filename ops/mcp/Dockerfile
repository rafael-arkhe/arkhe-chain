FROM docker.io/library/rust:1.100.1-bookworm AS build
WORKDIR /src
ENV CARGO_BUILD_JOBS=2
COPY . /src
RUN cargo build --release --locked -p arkhe-provenance-mcp --bin arkhe-provenance-mcp

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /src/target/release/arkhe-provenance-mcp /usr/local/bin/arkhe-provenance-mcp
USER 65532:65532
ENV MCP_PORT=8787
EXPOSE 8787
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/arkhe-provenance-mcp", "--probe-readyz"]
ENTRYPOINT ["/usr/local/bin/arkhe-provenance-mcp"]
CMD ["serve", "--bind", "0.0.0.0:8787"]
