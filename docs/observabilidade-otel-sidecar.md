# Observabilidade com OpenTelemetry Collector Sidecar e Logs JSON

Esta arquitetura padroniza todos os 15 serviços de runtime do ecossistema Arkhe em logs estruturados JSON (`NDJSON`) em `stdout` com correlação por `trace_id` (W3C `traceparent`), descarregando a ingestão OTLP e a criação de spans HTTP de borda para um OpenTelemetry Collector (`otelcol-contrib`) e um proxy reverso Envoy.

## Componentes da arquitetura

1. **Padronização de logs JSON leves nos 14 serviços sem `opentelemetry-otlp`**:
   - Os 10 serviços anteriormente sem instrumentação (`arkhe-runtime`, `arkhe-broker-daemon`, `arkhe-safety-daemon`, `arkhe-license-issuer`, `l4-governance-gateway`, `governance-sidecar`, `omninode`, `hyperspace-node`, `arkhe-os-core` e `arkhe-ai-mcp`) utilizam apenas `tracing` e `tracing-subscriber` (`env-filter`, `json`).
   - Os 4 serviços que emitiam texto simples (`arkhe-billing-api`, `packaging/arkhe-provenance-mcp`, `solana/arkhe-provenance-mcp` e `arkhe-jules-daemon`) foram migrados para `.json()`.
   - Nenhum dos 14 binários adiciona `opentelemetry-otlp` nem clientes HTTP bloqueantes de exportação, preservando tempos de compilação rápidos e binários enxutos.
   - Os serviços HTTP extraem `trace_id` e `parent_span_id` do cabeçalho W3C `traceparent` e anexam ambos ao span raiz da requisição, garantindo que os logs JSON carreguem correlação de trace sem registrar query strings, corpos de requisição, JWTs ou tokens secretos.

2. **Serviço `arkhe-ask` com exportação OTLP preservada**:
   - O `apps/arkhe-ask/src/telemetry.rs` mantém sua exportação OTLP ativa via `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` apontando para o mesmo `otel-collector:4318/v1/traces`, além de emitir logs JSON estruturados sem chamadas operacionais a `eprintln!`.

3. **OpenTelemetry Collector (`otel-collector`)**:
   - Configurado em `ops/otel/collector-config.yaml` e implantado via `docker-compose.yml` usando `otel/opentelemetry-collector-contrib:0.135.0`.
   - Recebe traces via OTLP (gRPC `:4317` do proxy de borda e HTTP `:4318` do `arkhe-ask`).
   - Usa o receptor `filelog` com `container`, `json_parser`, `severity_parser` e `trace_parser` para ler os logs JSON em `stdout` dos contêineres e mapear `trace_id` e `parent_span_id` para os registros OTLP.

4. **Proxy reverso de borda (`edge-proxy`)**:
   - Configurado em `ops/otel/envoy.yaml` e implantado via `docker-compose.yml` com `envoy.tracers.opentelemetry`.
   - Gera ou propaga cabeçalhos W3C `traceparent` e exporta spans HTTP de entrada e saída para `otel-collector:4317`.

5. **Execução em modo autônomo (standalone)**:
   - Todos os serviços executam normalmente sem o proxy sidecar ou o OpenTelemetry Collector, escrevendo logs JSON válidos diretamente em `stdout`.

## Limitações conhecidas de observabilidade

Esta arquitetura prioriza baixo custo de dependências Rust e tempos de build reduzidos. Em consequência, **não** são emitidos spans filhos internos (*in-process child spans*) nos 14 serviços sem `opentelemetry-otlp` para:

- Consultas de banco de dados (PostgreSQL / SQLite);
- Provas criptográficas e verificações de assinaturas;
- Comunicação IPC via socket Unix no `arkhe-jules-daemon`, `arkhe-broker-daemon`, `arkhe-safety-daemon` e `governance-sidecar`;
- Saltos internos de malha P2P entre `omninode` e `hyperspace-node`.

A rastreabilidade distribuída cobre os limites HTTP (spans gerados pelo proxy de borda e pelo `arkhe-ask`) correlacionados por `trace_id` com todos os logs JSON dos serviços.
