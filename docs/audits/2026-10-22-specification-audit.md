# Auditoria do repositório contra as especificações Arkhe fornecidas

Data da auditoria: 22 de outubro de 2026. Escopo: workspace raiz ativo, fronteira de autorização,
snapshots de origem de desenvolvimento, adaptadores de verificação e inventário de superfícies. Os dois
documentos fornecidos misturam interfaces propostas, código histórico, correções de auditoria
e integrações futuras. Código proposto não é tratado como contrato atual
quando conflita com as fronteiras de confiança explícitas do repositório.

## Defeitos verificados e correções

| Prioridade | Achado | Correção e evidência |
|---|---|---|
| P1 | `ContainmentGate::authorize` exigia admissão apenas para cinco tipos de intenção protegidos. `Publish`, `ApproveExpense`, `Hire`, `Fire` e `SignContract` podiam passar com um registro de worker arbitrário fornecido pelo chamador e uma política permissiva. Isso viola o requisito de que transições protegidas exigem evidência verificada. | Usar o classificador existente de protegido/não protegido para requisitos de admissão. Todos os dez tipos protegidos rejeitam antes da resolução de política neste ponto de entrada. A nova regressão falhou antes da correção. Autorização admitida e roteada permanecem os caminhos protegidos suportados. |
| P2 | O workspace Cargo continha a ponte Python, mas `config/architecture.json` não. O verificador de arquitetura também omitia toda a árvore `integrations/` da descoberta Rust. | Registrar a ponte e varrer `integrations/` em busca de crates Rust ativos. A validação de arquitetura agora reporta 25 crates Rust, sete pacotes Node e 16 migrações inalteradas. |
| P2 | O catálogo de desenvolvimento assumia que os nomes base de diretório eram nomes de pacote Cargo. A ponte geraria `cargo test -p bridge`, embora seu pacote seja `arkhe-python-bridge`. | Ler o nome explícito do pacote na seção `package` do manifesto. A regressão verifica o pacote da ponte e o comando gerado. |
| P2 | Snapshots de desenvolvimento copiavam um manifesto Cargo raiz referenciando a ponte, mas omitiam a árvore de código-fonte da ponte. Uma sandbox isolada não conseguia carregar o workspace completo. | Incluir apenas a subárvore de código-fonte da ponte de `integrations/`; preservar a allowlist de origem e as exclusões de privacidade existentes. A regressão verifica que seu manifesto está incluído. |
| P2 | A verificação de fronteira de cognição falhava em `cognition/arkhe-main`, um diretório não crate casado pelo seu glob de nome. | Derivar os crates de cognição ativos a partir do workspace Cargo raiz em vez de nomes de diretório. Manifestos ausentes para membros declarados ainda falham em vez de serem silenciosamente ignorados. |

A API bruta de autorização agora rejeita propostas protegidas que antes passavam
sob políticas permissivas personalizadas. Essa é uma correção intencional de segurança;
chamadores devem fornecer evidência admitida via `authorize_admitted` ou
`authorize_routed_admitted`. O runtime de desenvolvimento ainda suporta seus três
tipos de intenção explicitamente não protegidos. Ele não ganha uma API de execução protegida.

## Cobertura de especificação e trabalho remanescente

| Área da especificação | Evidência no repositório | Avaliação |
|---|---|---|
| Workspace unificado Rust/TypeScript | Manifestos raiz, locks, registro de arquitetura, verificador de arquitetura | Implementado; defeitos de registro e descoberta corrigidos. |
| Evidência protegida e roteamento de revisão | `kernel/arkhe-kernel/src/lib.rs`, registros tipados de worker/revisão, admissão de preview, admissão de bug-bounty | Implementado em perfis específicos; registros genéricos fornecidos pelo chamador não autorizam mais ações protegidas. Esta auditoria não certifica todo provedor ou produtor de admissão. |
| Registros canônicos e MMR | Codificador canônico central, perfil MMR do verificador, vetores comitados | Implementado com testes executáveis. Inclusão não autentica um checkpoint nem autoriza uma ação. |
| Portões de verificação GGUF | `verification/crates/arkhe-verify-core/src/gguf/`, `tests/gguf_supply_chain.rs` | Implementados testes sintéticos de cadeia de suprimentos; não é evidência de que publicadores externos arbitrários de modelos ou hardware sejam confiáveis. |
| Mapa de telas do console web | Rotas Intra para documentos, recibos, auditoria, credenciais, verificação, desenvolvimento e avaliações | Cobertura parcial. Esta aplicação é uma bancada local de documentos/desenvolvimento, não o console operacional de 24 telas especificado. Uma visualização dedicada de Detalhe de Evidência com a cadeia completa proposta de verificação não é estabelecida por esta auditoria. |
| CLI | CLI de verificação e CLI de preview | Comandos existentes não estabelecem a conclusão da interface proposta de 12 comandos. |
| MCP | `integrations/verify-mcp/src/index.ts` | Três ferramentas implementadas: digest/canonização de artefato, inclusão MMR e verificação de assinatura de alegação Arkhe. A interface proposta de oito ferramentas permanece incompleta. |
| Verificação no navegador | Pacote WASM para navegador, verificação offline Intra, testes MCP contra o adaptador WASM | Integração do verificador implementada; os quatro widgets reutilizáveis propostos não estão estabelecidos como biblioteca separada de widgets. |
| Desktop | Empacotamento Windows e lançador | Distribuição Windows existe. Nenhuma configuração ativa de Tauri foi encontrada no inventário de fontes inspecionado; o cofre Tauri de seis telas permanece um entregável separado. |
| SDK/API | Contratos Rust, HTTP de runtime, ponte Python | Implementação parcial; não estabelece todo contrato SDK proposto. |
| Agente externo de código, atestação GPU, FinOps | Propostas no texto de arquitetura fornecido | Não certificados por compilação local do workspace. Credenciais de provedor, admissão independente, contabilização real de custos e testes de serviços externos exigem evidência própria de implementação. |
| Inglês (US) | Instrução de saída fornecida versus aplicação e documentação em português existentes | Esta auditoria e novos diagnósticos foram originalmente em inglês. A localização existente do produto permanece incompleta; alterar rotas estabelecidas e todas as strings de UI exige uma migração de localização. |

Nomes de protocolo e provedor são mantidos onde identificam contratos reais de
compatibilidade. A justificativa de renomeação por marca registrada da proposta não é aceita como
defeito verificado nem como razão para renomear silenciosamente interfaces públicas.

## Validação

- Verificação de arquitetura: aprovada, 25 crates Rust / sete pacotes Node / 16 migrações imutáveis.
- Compilação inicial travada do workspace: aprovada.
- Testes do Intra após correções: 45 aprovados, zero falhas ou pulos.
- Testes MCP do verificador contra adaptador/WASM construído existente: 12 aprovados, zero falhas ou pulos.
- Contrato estático de vetores golden: aprovado, dez vetores.
- Testes completos travados do workspace Rust e doc-tests: aprovados. Casos dependentes de banco de dados foram ignorados ou protegidos por feature; esta não foi uma validação em banco de dados ativo.
- Suíte focada de regressão do kernel após o teste adicional final de intenção não protegida: cinco aprovados.
- Verificação de fronteira de cognição: aprovada, incluindo a allowlist de fechamento de dependências resolvidas.
- Verificação de formatação dos arquivos Rust modificados: aprovada.

Validação em banco de dados ativo, hardware, provedor externo, implantação em produção e
usabilidade por usuários não são inferidas a partir destes testes locais. Alegações históricas de
status em `docs/STATUS.md` descrevem suas datas originais, não execução recente.
