# Worker de Verificação `x402` (`integrations/x402-verify-worker`)

Adaptador *edge* determinístico e *fail-closed* para conferência de cabeçalhos de recibo `x402` (`X-Payment-Receipt`) vinculados ao endereço `PAY_TO`, sem autoridade de execução (`authority: false`).

## Estrutura

- `src/index.mjs`: handler ESM compatível com Cloudflare Workers (`fetch(request, env)`).
- `wrangler.toml`: manifesto declarativo do worker isolado.
- `tests/worker.test.mjs`: suíte determinística de testes positivos e negativos (`node --test`).
