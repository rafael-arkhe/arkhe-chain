# Auditoria do repositório em relação às especificações fornecidas do Arkhe

Data da auditoria: 22 de outubro de 2026. Escopo: workspace raiz ativo, fronteira de
autorização, snapshots de código-fonte de desenvolvimento, adaptadores verificadores e
inventário de superfícies. Os dois documentos fornecidos misturam interfaces propostas, código
histórico, correções de auditoria e integrações futuras. Código proposto não é tratado como
contrato atual quando entra em conflito com as fronteiras de confiança explícitas do repositório.

## Defeitos verificados e correções

| Prioridade | Achado | Correção e evidência |
|---|---|---|
| P1 | `ContainmentGate::authorize` exigia admissão apenas para cinco tipos de intenção protegidos. `Publish`, `ApproveExpense`, `Hire`, `Fire` e `SignContract` podiam passar com um registro de worker arbitrário fornecido pelo chamador e uma política permissiva. Isso viola o requisito de que transições protegidas exigem evidência verificada. | Usar o classificador existente protegido/não protegido para requisitos de admissão. Todos os dez tipos protegidos são rejeitados antes da resolução de política neste ponto de entrada. A nova regressão falhou antes da correção. Autorização admitida e roteada permanecem os caminhos protegidos suportados. |
| P2 | O workspace Cargo continha a ponte Python, mas `config/architecture.json` não. O verificador de arquitetura também omitia toda a árvore `integrations/` da descoberta Rust. | Registrar a ponte e varrer `integrations/` em busca de crates Rust ativos. A validação de arquitetura agora reporta 25 crates Rust, sete pacotes Node e 16 migrações inalteradas. |
| P2 | O catálogo de desenvolvimento assumia que os nomes base de diretório eram nomes de pacote Cargo. A ponte geraria `cargo test -p bridge`, embora seu pacote seja `arkhe-python-bridge`. | Ler o nome explícito do pacote na seção package do manifesto. A regressão verifica o pacote da ponte e o comando gerado. |
| P2 | Snapshots de desenvolvimento copiavam um manifesto Cargo raiz referenciando a ponte, mas omitiam a árvore de código-fonte da ponte. Um sandbox isolado não conseguia carregar o workspace completo. | Incluir apenas a subárvore de código-fonte da ponte em `integrations/`; preservar a lista de permissão de código-fonte e as exclusões de privacidade existentes. A regressão verifica se seu manifesto está incluído. |
| P2 | A verificação de fronteira de cognição falhou em `cognition/arkhe-main`, um diretório não-crate casado pelo glob de nome. | Derivar crates ativos de cognição a partir do workspace Cargo raiz em vez de nomes de diretório. Manifestos ausentes para membros declarados ainda falham em vez de serem silenciosamente ignorados. |

A API bruta de autorização agora rejeita propostas protegidas que antes passavam sob políticas
permissivas customizadas. Esta é uma correção de segurança intencional; chamadores devem
fornecer evidência admitida por meio de `authorize_admitted` ou `authorize_routed_admitted`.
O runtime de desenvolvimento ainda suporta seus três tipos de intenção explicitamente não
protegidos. Ele não ganha uma API de execução protegida.

## Cobertura da especificação e trabalho remanescente

| Área da especificação | Evidência no repositório | Avaliação |
|---|---|---|
| Workspace unificado Rust/TypeScript | Manifestos raiz, locks, registro de arquitetura, verificador de arquitetura | Implementado; defeitos de registro e descoberta corrigidos. |
| Evidência protegida e roteamento de revisão | `kernel/arkhe-kernel/src/lib.rs`, registros tipados de worker/revisão, admissão de preview, admissão de bug-bounty | Implementado em perfis específicos; registros genéricos fornecidos pelo chamador não autorizam mais ações protegidas. Esta auditoria não certifica todo provedor ou produtor de admissão. |
| Registros canônicos e MMR | Codificador canônico central, perfil MMR do verificador, vetores confirmados | Implementado com testes executáveis. Inclusão não autentica um checkpoint nem autoriza uma ação. |
| Portões de verificação GGUF | `verification/crates/arkhe-verify-core/src/gguf/`, `tests/gguf_supply_chain.rs` | Testes sintéticos de cadeia de suprimentos implementados; não é evidência de que publicadores externos arbitrários de modelos ou hardware sejam confiáveis. |
| Mapa de telas do console web | Rotas Intra para documentos, recibos, auditoria, credenciais, verificação, desenvolvimento e avaliações | Cobertura parcial. Este app é uma bancada local de documentos/desenvolvimento, não o console de operador de 24 telas especificado. Uma tela dedicada de Detalhe de Evidência com a cadeia de verificação completa proposta não é estabelecida por esta auditoria. |
| CLI | CLI verificadora e CLI de preview | Comandos existentes não estabelecem conclusão da interface proposta de 12 comandos. |
| MCP | `integrations/verify-mcp/src/index.ts` | Três ferramentas implementadas: digest/canonicalização de artefato, inclusão MMR e verificação de assinatura de alegação Arkhe. A interface proposta de oito ferramentas permanece incompleta. |
| Verificação em navegador | Pacote WASM para navegador, verificação offline Intra, testes MCP contra o adaptador WASM | Integração do verificador implementada; os quatro widgets reutilizáveis propostos não estão estabelecidos como biblioteca separada de widgets. |
| Desktop | Empacotamento e lançador Windows | Distribuição Windows existe. Nenhuma configuração Tauri ativa foi encontrada no inventário de código-fonte inspecionado; o cofre Tauri de seis telas permanece um entregável separado. |
| SDK/API | Contratos Rust, runtime HTTP, ponte Python | Implementação parcial; não estabelece todo contrato de SDK proposto. |
| Agente externo de código, atestação de GPU, FinOps | Propostas no texto de arquitetura fornecido | Não certificados pela compilação local do workspace. Credenciais de provedor, admissão independente, contabilidade real de custos e testes de serviços externos exigem evidência própria de implementação. |
| Inglês (EUA) | Instrução de saída fornecida versus aplicativo e documentação existentes em português | Esta auditoria e novos diagnósticos foram originalmente redigidos em inglês. A localização existente do produto permanece incompleta; alterar rotas estabelecidas e todas as strings de interface exige uma migração de localização. |

Nomes de protocolo e provedor são mantidos onde identificam contratos reais de compatibilidade.
A justificativa de renomeação de marca da proposta não é aceita como defeito verificado nem
como razão para renomear silenciosamente interfaces públicas.

## Validação

- Verificação de arquitetura: aprovada, 25 crates Rust / sete pacotes Node / 16 migrações imutáveis.
- Compilação inicial travada do workspace: aprovada.
- Testes do Intra após correções: 45 aprovados, zero falhas ou ignorados.
- Testes do verificador MCP contra o adaptador/WASM compilado existente: 12 aprovados, zero falhas ou ignorados.
- Contrato estático de vetores golden: aprovado, dez vetores.
- Testes completos do workspace Rust travado e testes de documentação: aprovados. Casos dependentes de banco de dados foram ignorados ou protegidos por feature; não se tratou de validação com banco de dados ativo.
- Suíte focada de regressão do kernel após o teste adicional final de intenção não protegida: cinco aprovados.
- Verificação de fronteira de cognição: aprovada, incluindo a lista de permissão do fechamento de dependências resolvidas.
- Verificação de formatação para os arquivos Rust modificados: aprovada.

Validação de banco de dados ativo, hardware, provedor externo, implantação em produção e
usabilidade por usuários não são inferidas a partir destes testes locais. Alegações históricas
de status em `docs/STATUS.md` descrevem suas datas originais, não execução recente.
