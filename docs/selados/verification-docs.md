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

## Addendum Epistêmico dos ADRs Selados

> **Finalidade:** os arquivos `docs/adr/ADR-027`..`ADR-030` são selados byte a byte em `MANIFEST.sha256` (conforme `ADR-021`) e permanecem inalterados. Este addendum registra, em pt-BR, as cinco cláusulas epistêmicas obrigatórias de cada decisão para validação automática por `scripts/check_adr_epistemic.py`.

### ADR-027 — MCP como superfície primária orientada a IDE e agentes

#### Alternativas Rejeitadas

- **Construir uma extensão proprietária de VS Code/LSP como superfície primária de verificação:** rejeitada para a Fase 1 porque fragmenta o esforço de manutenção por editor e tende a duplicar regras de verificação na camada de UI.
- **Expor apenas CLI manual sem protocolo estruturado de ferramentas para agentes:** rejeitada por dificultar a integração automatizada com agentes de codificação e fluxos assistidos por IDE que consomem esquemas tipados.

#### Premissas & Incertezas

- **Premissas verificadas:** o protocolo MCP padroniza a descoberta e invocação de ferramentas de verificação por agentes e IDEs, mantendo a semântica normativa centralizada no núcleo `arkhe-verify-core`.
- **Incertezas declaradas:** a especificação do ecossistema MCP evolui rapidamente entre clientes; extensões LSP/VS Code futuras podem ser necessárias para diagnósticos inline de baixa latência, desde que permaneçam clientes finos sem propriedade sobre a semântica de verificação.

#### Tensões / Paradoxos Aceitos

- **Portabilidade multi-agente via MCP vs. riqueza de UX nativa em um único IDE:** aceitamos adiar anotações inline específicas de editor para garantir uma superfície única, auditável e independente de fornecedor de IDE na Fase 1.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** constatação de que a maioria dos fluxos reais de desenvolvedores não consegue consumir verificações via MCP por limitações de protocolo ou segurança, ou duplicação de lógica de verificação fora do núcleo canônico.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou ao iniciar a especificação de uma extensão LSP/VS Code dedicada.

#### Responsável pela Revisão

- **Equipe responsável:** Engenharia de Verificação & Superfície MCP (`verification`), com revisão semestral.

### ADR-028 — Cosign como ponte para o ecossistema de contêineres

#### Alternativas Rejeitadas

- **Criar formato proprietário de assinatura e distribuição de metadados OCI para imagens de contêiner:** rejeitada por gerar alto custo de manutenção, incompatibilidade com registros OCI padrão e atrito de adoção em pipelines corporativos existentes.
- **Aceitar assinaturas Cosign sem vincular o resultado ao modelo interno de evidências da Arkhe:** rejeitada por impedir rastreabilidade unificada em WormGraph/MMR e enfraquecer o controle *fail-closed* sobre políticas locais de verificação.

#### Premissas & Incertezas

- **Premissas verificadas:** Cosign/Sigstore já fornece transporte OCI maduro e verificação de assinatura/atestação para artefatos de contêiner; a Arkhe atua como camada de vinculação dessa verificação ao seu próprio modelo de evidências.
- **Incertezas declaradas:** dependências externas do ecossistema Sigstore (como Rekor/Fulcio em modo keyless ou mudanças de formato de bundle) exigem validação offline/pinned e política clara de revogação para evitar indisponibilidade ou acoplamento a infraestrutura pública única.

#### Tensões / Paradoxos Aceitos

- **Interoperabilidade imediata com a cadeia de suprimentos OCI vs. soberania total do formato de transporte:** aceitamos depender das convenções de transporte do Cosign em troca de interoperabilidade imediata, mantendo o modelo de evidências e a decisão final sob controle da Arkhe.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** quebra incompatível de formato no ecossistema Cosign/Sigstore que comprometa verificação determinística offline, ou vulnerabilidade crítica na ponte de integração que impeça garantia *fail-closed*.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou a cada atualização de versão major do Cosign/Sigstore utilizada na CI.

#### Responsável pela Revisão

- **Equipe responsável:** Segurança de Cadeia de Suprimentos & Verificação (`verification` e `integrations/cosign`), com revisão semestral.

### ADR-029 — WormGraph como substrato de evidências causais

#### Alternativas Rejeitadas

- **Transformar o WormGraph em plataforma monolítica acumulando IDE, dashboard operacional e orquestrador de deploy:** rejeitada por violar separação de responsabilidades, inflar a base de código confiável (TCB) e acoplar integridade de evidências a ciclos de mudança de UI e infraestrutura.
- **Armazenar evidências apenas como logs planos desconectados sem grafo causal verificável:** rejeitada por impossibilitar auditoria determinística da linhagem entre artefatos, decisões, provas e recibos.

#### Premissas & Incertezas

- **Premissas verificadas:** restringir o WormGraph ao papel de substrato de vinculação causal de evidências mantém o núcleo pequeno, verificável e reutilizável por múltiplas superfícies (CLI, MCP, UI e orquestradores externos).
- **Incertezas declaradas:** consumidores externos podem demandar consultas ricas de visualização ou governança; sem fronteiras explícitas de contrato, há risco de pressão gradual para incorporar lógica de apresentação ou orquestração no substrato.

#### Tensões / Paradoxos Aceitos

- **Minimalismo da base confiável (TCB) vs. entrega integrada "tudo-em-um":** aceitamos a necessidade de compor o WormGraph com ferramentas separadas de UI e deploy para preservar a simplicidade e auditabilidade do substrato de evidências.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** introdução de dependências de UI, IDE ou orquestração de deploy dentro das crates centrais do WormGraph, ou incapacidade de camadas superiores consumirem o grafo causal sem quebrar o isolamento do substrato.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou diante de qualquer proposta de nova crate/serviço que amplie o escopo do WormGraph.

#### Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core & Proveniência (`verification` e `arkhe-chain`), com revisão semestral.

### ADR-030 — Independência dos vetores dourados de conformidade

#### Alternativas Rejeitadas

- **Gerar os vetores esperados dinamicamente durante a execução da própria CI usando o código sob teste:** rejeitada porque um bug introduzido no verificador passaria a regenerar saídas erradas como "esperadas", mascarando regressões silenciosamente (*tautologia de teste*).
- **Validar apenas paridade relativa entre nativo e WASM sem contrato estático externo:** rejeitada porque ambos os alvos compilados do mesmo código-fonte podem compartilhar exatamente o mesmo defeito de serialização ou criptografia.

#### Premissas & Incertezas

- **Premissas verificadas:** a CI consome bytes e digests estáticos versionados; o gerador independente de vetores nunca é invocado pelo portão de conformidade, garantindo que a paridade nativo/WASM seja provada contra um contrato externo fixo.
- **Incertezas declaradas:** a atualização legítima do protocolo exige disciplina manual explícita para regenerar vetores com o gerador independente e auditar o diff criptográfico, o que adiciona fricção controlada em mudanças de versão.

#### Tensões / Paradoxos Aceitos

- **Rigor anti-regressão e independência de oráculo vs. velocidade de atualização de fixtures:** aceitamos o processo deliberadamente manual e auditável de atualização de vetores dourados para eliminar o risco de validação circular na CI.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** detecção de qualquer passo de CI invocando o gerador de vetores antes do portão de conformidade, ou divergência entre saída nativa, saída WASM e os digests estáticos versionados sem falha imediata do pipeline.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou ao introduzir novas versões de formato de recibo, perfil MMR ou primitiva criptográfica nos vetores dourados.

#### Responsável pela Revisão

- **Equipe responsável:** Verificação Independente & Qualidade Criptográfica (`verification`), com revisão semestral e a cada release de vetores dourados.

