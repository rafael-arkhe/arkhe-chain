# Guia Complementar em pt-BR — Pacote Selado `verification/docs/`

> **Aviso de não normatividade:** este documento é um guia complementar em português do Brasil (pt-BR) destinado à leitura e navegação. Ele **não é normativo** e **não substitui** os artefatos originais em inglês listados em [`verification/MANIFEST.sha256`](../../verification/MANIFEST.sha256). Os documentos sob `verification/docs/` permanecem inalterados byte a byte para preservar a integridade criptográfica do selo SHA-256 verificado automaticamente pelo `ptbr_guard.py`.

## Visão geral do pacote selado

O pacote `verification/` reúne o núcleo de verificação independente (`arkhe-verify-core`, CLI e WASM), vetores de teste determinísticos e a documentação técnica e arquitetural sob `verification/docs/`, incluindo registros de decisão arquitetural (ADRs), guia de execução, integrações externas e cópia selada do perfil MMR.

## Mapa dos documentos selados (`verification/MANIFEST.sha256`)

| Arquivo selado | SHA-256 registrado | Escopo principal |
|---|---|---|
| [`verification/docs/ARCHITECTURE.md`](../../verification/docs/ARCHITECTURE.md) | `3591e99adac1b19c59222448421967d5abda74dd3c02abe197abc7fe3f71a8d2` | Arquitetura do núcleo de verificação (`c2pa`, `cbor`, `gguf`, `hash`, `mmr`) e fronteiras entre crates |
| [`verification/docs/EXECUTION.md`](../../verification/docs/EXECUTION.md) | `42e12ea5c364a9b1e21b46b2c9916bd25b1f8330fe4d3a3f468b961ae93bd7b4` | Execução de testes, verificação de vetores dourados/negativos e evidências de rodada |
| [`verification/docs/INTEGRATIONS.md`](../../verification/docs/INTEGRATIONS.md) | `32029a582a631cbe4997afc5a4028e434624e46b0b6ae5f9a4ea49ff5d557e6f` | Contratos de integração com MCP, Cosign, C2PA e ambientes WASM/CLI |
| [`verification/docs/MMR-PROFILE.md`](../../verification/docs/MMR-PROFILE.md) | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` | Especificação selada do perfil MMR v1 aplicada ao verificador |
| [`docs/adr/ADR-027-mcp-as-primary-surface.md`](../adr/ADR-027-mcp-as-primary-surface.md) *(legado: `verification/docs/ADR/ADR-0001-...`)* | `1adf1c7eb61ccdd3d52576a902633b784787ccf7af4bbcb3d36b78afeca3d64d` | Decisão de adotar MCP como superfície primária de verificação |
| [`docs/adr/ADR-028-cosign-as-container-bridge.md`](../adr/ADR-028-cosign-as-container-bridge.md) *(legado: `verification/docs/ADR/ADR-0002-...`)* | `b4e84b4b74d0fa1d8c94fe54bc828dddb6b2f1b89c391b4810873e6fd5f305e6` | Decisão de usar Cosign como ponte de atestação para contêineres |
| [`docs/adr/ADR-029-wormgraph-as-substrate.md`](../adr/ADR-029-wormgraph-as-substrate.md) *(legado: `verification/docs/ADR/ADR-0003-...`)* | `1589147b065560c85cc6c50a0f8e2f8e5acbcd8523061c53017e45c788715498` | Decisão de adotar o WormGraph como substrato de evidências |
| [`docs/adr/ADR-030-golden-vectors-independence.md`](../adr/ADR-030-golden-vectors-independence.md) *(legado: `verification/docs/ADR/ADR-0004-...`)* | `3069c0fc14ff890e85d4b77c0fffa21d5919eadfaa1db38a6e304ce61d70a038` | Decisão de manter geração independente de vetores dourados |

## Verificação de integridade

Os checksums individuais dos documentos sob `verification/docs/` podem ser conferidos contra [`verification/MANIFEST.sha256`](../../verification/MANIFEST.sha256), que também está registrado em `sealedManifestPaths` no arquivo `.github/ptbr-guard.json`. Qualquer adulteração de um documento selado gera erro `[sealed-manifest]` na CI.
