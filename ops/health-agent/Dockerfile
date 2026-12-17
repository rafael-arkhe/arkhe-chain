# Imagem distroless multi-estagio para o sidecar arkhe-health-agent.
# Executa sem privilegios (UID 65532), sistema de arquivos raiz somente leitura e consumo < 32 MiB.
FROM docker.io/library/rust:1.100.1-bookworm AS build
WORKDIR /src
ENV CARGO_BUILD_JOBS=2
COPY orchestration/arkhe-health-agent/Cargo.toml orchestration/arkhe-health-agent/Cargo.lock ./
COPY orchestration/arkhe-health-agent/src ./src
RUN cargo build --release --locked --bin arkhe-health-agent

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/arkhe-health-agent /usr/local/bin/arkhe-health-agent
USER 65532:65532
EXPOSE 9091
ENTRYPOINT ["/usr/local/bin/arkhe-health-agent"]
CMD ["--config", "/etc/arkhe-health/probes.toml"]
