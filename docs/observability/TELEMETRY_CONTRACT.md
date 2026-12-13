# Contrato de Telemetria da Plataforma Arkhe (OpenTelemetry, Logs JSON e Prometheus)

Este documento define o contrato canônico de observabilidade para os serviços de execução em Rust nos repositórios `arkhe-chain`, `arkhe-os` e `quadratic-agi`, modelado diretamente na implementação de referência `apps/arkhe-ask/src/telemetry.rs`.

## 1. Variáveis de Ambiente Obrigatórias e Opcionais

| Variável | Obrigatória | Padrão | Descrição |
| --- | --- | --- | --- |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | Não | *(vazio — desabilitado)* | Endpoint HTTP/protobuf do OpenTelemetry Collector (ex.: `http://otel-collector:4318/v1/traces`). Quando ausente ou vazia, a exportação OTLP é ignorada graciosamente para preservar fluxos de desenvolvimento local. |
| `OTEL_SERVICE_NAME` | Não | Nome padrão do serviço (ex.: `arkhe-runtime`) | Identificador do atributo de recurso `service.name` nos spans OTLP. |
| `RUST_LOG` | Não | `<crate>=info` (ou `info,<crate>=info`) | Filtro dinâmico de nível de log via `tracing_subscriber::EnvFilter`. |

## 2. Esquema de Logs Estruturados JSON

Todos os serviços inicializam `tracing_subscriber::fmt::layer().json().with_current_span(false).with_span_list(false)`.

Cada linha emitida em `stdout` deve ser um objeto JSON válido contendo os campos canônicos:

- `timestamp`: carimbo de data/hora ISO-8601 (UTC)
- `level`: nível do evento (`ERROR`, `WARN`, `INFO`, `DEBUG`, `TRACE`)
- `fields`: objeto com `message` e pares chave/valor estruturados
- `target`: módulo Rust emissor do evento

Logs operacionais com `println!` ou `eprintln!` são proibidos em serviços instrumentados; utilize sempre as macros `tracing::info!`, `tracing::warn!`, `tracing::error!` e `tracing::debug!`. Saídas de dados de subcomandos CLI puros (ex.: `keygen`, `sign`, `verify`, `audit-expectation`) permanecem em `stdout`.

## 3. Propagação W3C `traceparent`

- Todos os serviços registram `opentelemetry_sdk::propagation::TraceContextPropagator` como propagador global via `opentelemetry::global::set_text_map_propagator`.
- Serviços HTTP extraem o contexto pai dos cabeçalhos da requisição (`traceparent`, `tracestate`) na camada `http_span` e vinculam o span raiz `http.server` ao contexto remoto.
- A captura de contexto entre fronteiras assíncronas (`capture_context`) permite apenas as chaves `traceparent` e `tracestate`, cada uma limitada a no máximo `512` bytes.
- A restauração de contexto (`restore_parent`) usa `TraceContextPropagator` via `global::get_text_map_propagator`.

## 4. Atributos HTTP de Baixa Cardinalidade e Métricas `/metrics`

Todos os serviços HTTP expõem um endpoint `GET /metrics` com `Content-Type: text/plain; version=0.0.4; charset=utf-8` e aplicam a camada `axum-prometheus` com `EndpointLabel::MatchedPathWithFallbackFn(|_| "unmatched".into())` e histogramas `axum_http_requests_duration_seconds` nos buckets `[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0]`.

Os atributos canônicos do span `http.server` são:

| Atributo | Descrição |
| --- | --- |
| `otel.name` | `"{METHOD} {route}"` quando há rota casada, ou `"{METHOD}"` quando `unmatched` |
| `otel.kind` | Sempre `"server"` |
| `http.request.method` | Método HTTP padronizado (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`, ou `_OTHER`) |
| `http.route` | Padrão de rota de baixa cardinalidade (`MatchedPath`) ou `"unmatched"` |
| `http.response.status_code` | Código de status HTTP numérico (`i64`) registrado após a resposta |
| `otel.status_code` | Registrado como `"ERROR"` apenas para respostas `5xx` |

## 5. Guardrails de Privacidade

Conforme `apps/arkhe-ask/src/telemetry.rs`, os seguintes dados **nunca** devem aparecer como atributos de span ou rótulos de métrica:

- Query strings de URL
- Corpos de requisição ou resposta (payloads JSON/binários)
- Tokens JWT, chaves de API ou cabeçalhos `Authorization`
- Identificadores de tenant (`tenant_id`, `X-Tenant-Id`) ou caminhos não casados (`unmatched` substitui o caminho bruto)

## 6. Matriz de Versões de Crates OpenTelemetry

Para evitar acoplamento entre repositórios (sem dependências git entre `arkhe-chain`, `arkhe-os` e `quadratic-agi`), cada workspace mantém seu módulo local de telemetria alinhado às versões abaixo:

| Crate | Versão | Features | Workspaces |
| --- | --- | --- | --- |
| `opentelemetry` | `0.33` | padrão | `arkhe-chain`, `packaging/core`, `solana/arkhe-provenance-mcp`, `arkhe-os`, `quadratic-agi/arkhe-jules` |
| `opentelemetry_sdk` | `0.33` | padrão (`testing` em `dev-dependencies`) | todos os 4 workspaces + `solana/arkhe-provenance-mcp` |
| `opentelemetry-otlp` | `0.33` | `default-features = false`, `["trace", "http-proto", "reqwest-blocking-client", "reqwest-rustls"]` | todos os 4 workspaces + `solana/arkhe-provenance-mcp` |
| `tracing` | `0.1` | padrão | todos os 4 workspaces + `solana/arkhe-provenance-mcp` |
| `tracing-subscriber` | `0.3` | `["env-filter", "json"]` | todos os 4 workspaces + `solana/arkhe-provenance-mcp` |
| `tracing-opentelemetry` | `0.34` | padrão | todos os 4 workspaces + `solana/arkhe-provenance-mcp` |
| `metrics` | `0.24` | padrão | workspaces com serviços HTTP |
| `axum-prometheus` | `0.10.1` | padrão | workspaces com serviços HTTP |
| `metrics-exporter-prometheus` | `0.18.3` | `default-features = false` | workspaces com serviços HTTP |

## 7. Escopo de Implantação em Fases

- **Fase 1 (Serviços HTTP de borda — 9 serviços):** `arkhe-ask`, `arkhe-runtime`, `arkhe-license-issuer`, `l4-governance-gateway`, `solana/crates/arkhe-provenance-mcp`, `packaging/core/arkhe-provenance-mcp`, `packaging/core/arkhe-billing-api`, `arkhe-os-core` e `arkhe-ai-mcp`.
- **Fase 2 (Daemons em segundo plano e nós P2P — 6 serviços):** `arkhe-broker-daemon`, `arkhe-safety-daemon`, `governance-sidecar`, `omninode`, `hyperspace-node` e `arkhe-jules-daemon`.
