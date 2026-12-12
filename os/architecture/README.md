# Arquitetura Arkhe OS

A arquitetura do Arkhe é organizada em 5 camadas com fronteiras explícitas e isoladas:

- **Camada 0**: Fundamentos (sem dependências Arkhe: `arkhe-crypto-sharing`, `arkhe-logos-blend`, `arkhe-ipv7`)
- **Camada 1**: Sistema Operacional (`arkhe-os-core`, `arkhe-os-config`, `arkhe-os-modules`, `arkhe-os-build`, `arkhe-os-boot`, `arkhe-os-verify`, `arkhe-os-wormgraph`, `arkhe-iso`, `arkhe-image-builder`, `arkhe-flock`, `arkhe-consensus-tpm`)
- **Camada 2**: Servidor MCP de IA Fail-Closed (`arkhe-ai-core`, `arkhe-ai-context`, `arkhe-ai-routing`, `arkhe-ai-verify`, `arkhe-ai-mcp`)
- **Camada 3**: Extensões e Ferramentas (`arkhe-code-review`, `arkhe-web4`, `arkhe-dotnet`, `arkhe-domains`, `arkhe-governance`, `arkhe-pea`, `arkhe-mobile`)
- **Camada 4**: Experimentos e Prototipagem (`arkhe-ventoy`, `arkhe-hubble-ml`, `arkhe-experiments`)

Para detalhes completos da especificação técnica da arquitetura, fluxo de dados e limites de memória, consulte [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
