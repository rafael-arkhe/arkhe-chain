# Especificação Técnica Consolidada do Arkhe

Versão: proposta 0.1. Data: 21 de outubro de 2026. Idioma: Português (BR).

## 1. Finalidade e escopo

Arkhe é um sistema de evidência e autorização para ações protegidas. O AGI Coder é uma aplicação proposta desse sistema a fluxos de trabalho de codificação, combinando um provedor de codificação substituível, verificação independente, planejamento persistente e responsabilização criptográfica. O nome não estabelece inteligência geral nem autonomia não supervisionada em produção.

O primeiro alvo de release é um fluxo delimitado de repositório: capturar uma requisição, gerar um candidato por meio de um provedor, testar de forma independente um candidato imutável, obter autorização de política, aplicar uma ação protegida explicitamente permitida e exportar evidências verificáveis de forma independente.

Três extensões compartilham a infraestrutura de evidências, mas possuem premissas de confiança distintas: ancoragem institucional de checkpoints no Besu, computação atestada para DePIN e provas privadas de política. Nenhuma delas é pré-requisito para o primeiro piloto de codificação.

Os termos `MUST` (DEVE), `MUST NOT` (NÃO DEVE) e `SHOULD` (DEVERIA) descrevem requisitos propostos de aceite. Eles não afirmam que todos os requisitos já existem em código.

Fora de escopo para a primeira release: provar correção arbitrária de programas, certificar conformidade institucional, lançar um token, penalidades financeiras automáticas, operar um consórcio em produção e reivindicar que toda ação em uma cadeia externa seja governada pelo Arkhe.

## 2. Baseline de evidências e vocabulário de status

| Área | Baseline inspecionado | Fronteira de qualificação |
| --- | --- | --- |
| AGI Coder | Quatorze crates Rust, pacotes SDK e MCP, contratos de provedor, testes, CLI, ponte DeepInfer | Código-fonte e relatório local de validação existentes inspecionados; sem nova execução nesta tarefa |
| Journal do AGI Coder | Admissão em memória, replay, conflitos, estados terminais; migração SQL fornecida | Sem recuperação de falhas em produção nem adaptador de runtime durável |
| Persistência do Arkhe pai | Journal de bug-bounty apoiado por PostgreSQL e caminhos de evidência existentes | Candidato à reutilização; não qualifica automaticamente uma aplicação/perfil diferente |
| Verificação independente | Oráculos de domínio finito e campanhas reais de mutação por subprocesso | O chamador fornece testes, mutantes e ambiente confiável de execução |
| MMR | Perfis separados do Arkhe pai e do AGI; verificação Rust/TypeScript e vetores de referência | Identidade de perfil é obrigatória; raízes locais não estabelecem testemunho público |
| Jules | Adaptador REST, extração de atividades, roteador conservador de revisão, integração HTTP local | Sessão ao vivo e reconciliação de ações protegidas permanecem trabalho separado de qualificação |
| DeepInfer | Interface de provedor e ponte Python delimitada | Execução nativa em hardware permanece não qualificada no relatório inspecionado |
| Besu | Protótipo B0 local existente de ancoragem de checkpoint com quatro validadores | Não é prova de consórcio independente nem de implantação Agglayer |
| Atestação de carga de trabalho | Composição existente `AttestedWorkerVerifier` com dependências de verificação injetadas | Qualificação nativa de verificador de hardware permanece pendente |
| DePIN / ZK de política | Propostas de design nos anexos | Nenhuma implementação ponta a ponta de produção estabelecida por esta revisão |

Utilize `PROPOSED`, `SOURCE_INSPECTED`, `LOCAL_VALIDATED`, `CI_VALIDATED` e `ENVIRONMENT_QUALIFIED`, sempre com revisão de código-fonte, ambiente e link de evidência. Estes são status delimitados de engenharia. A terminologia existente `LEMMA`/`THEOREM` pode ser mantida em documentos históricos, mas NÃO DEVE (`MUST NOT`) ser apresentada como prova matemática ou certificação.

Referências de baseline: [Arquitetura AGI](../../../agi-coder/docs/ARCHITECTURE.md), [maturidade](../../../agi-coder/docs/MATURITY.md), [validação histórica](../../../agi-coder/docs/VALIDATION.md), [protótipo B0](../../../ops/besu/README.md) e [atestação parcial de carga de trabalho](../../security/WORKLOAD-ATTESTATION-2026-10-18.md).

## 3. Arquitetura e autoridade

```mermaid
flowchart TD
  U[Authenticated request] --> P[Planner and sourced memory]
  P --> I[Canonical intent and admission journal]
  I --> W[Replaceable provider: Jules or local model]
  W --> C[Immutable candidate snapshot]
  C --> V[Independent isolated verifier]
  V --> E[Signed evidence and artifact store]
  I --> G[Policy and containment gate]
  E --> G
  G --> A[Scoped authorization]
  A --> O[Durable protected-action outbox]
  O --> X[Protected executor]
  X --> R[Receipt or reconciliation]
  E --> M[Versioned MMR checkpoint]
  M --> T[Optional external anchor]
  M --> F[Offline verifier]
```

O planejador, o modelo, o provedor, o navegador e o cliente MCP NÃO DEVEM (`MUST NOT`) deter raiz de política nem autoridade de assinatura de ação protegida. O gate decide se uma ação específica é autorizada; o executor impõe essa decisão na fronteira de efeito. Uma mensagem de sucesso na UI, flag de conclusão do provedor ou declaração assinada do provedor é insuficiente.

A criação de job no provedor é em si um efeito externo, potencialmente faturável. Ela requer admissão durável e autorização de despacho antes da submissão. A publicação ou implantação de candidato requer uma autorização separada baseada em verificação concluída. Um WER pós-execução não pode autorizar retroativamente a chamada inicial ao provedor.

O workspace principal do Arkhe permanece a autoridade para seus perfis existentes. `agi-coder` permanece um workspace separado até que um design de interoperabilidade revisado especifique a fronteira de tradução. Nomes semelhantes não estabelecem codificações ou políticas de confiança compatíveis.

## 4. Modelo de ameaças e propriedades de segurança

Assuma provedores maliciosos ou comprometidos, resumos de testes forjados, injeção de prompt em texto recuperado, código candidato malicioso, replay entre inquilinos, chaves obsoletas/revogadas, substituição de armazenamento de evidências, quedas de workers, respostas de rede ambíguas e erros administrativos. Um endpoint de cadeia/RPC pode mentir ou ficar indisponível. Um fornecedor de atestação ou signatário aprovado permanece parte de uma base de confiança explicitamente documentada.

| ID | Propriedade obrigatória |
| --- | --- |
| SEC-01 | Todo despacho externo DEVE (`MUST`) ter um registro durável de admissão antes do efeito. |
| SEC-02 | Retentativas exatas DEVEM (`MUST`) retornar o desfecho registrado ou o estado atual; vínculos imutáveis alterados DEVEM (`MUST`) gerar conflito. |
| SEC-03 | A autorização do gate DEVE (`MUST`) vincular intenção esperada, candidato/saída exatos, identidade da evidência, revisão da política, inquilino, ação e frescor. |
| SEC-04 | Os testes DEVEM (`MUST`) executar contra o artefato exato posteriormente consumido pelo executor protegido. |
| SEC-05 | Evidência obrigatória ausente, inválida, expirada, de perfil desconhecido ou não verificável DEVE (`MUST`) negar autorização. |
| SEC-06 | Desfechos remotos desconhecidos DEVEM (`MUST`) entrar em reconciliação; retentativas NÃO DEVEM (`MUST NOT`) criar silenciosamente efeitos duplicados. |
| SEC-07 | A verificação de evidências DEVE (`MUST`) usar raízes de confiança configuradas de forma independente, não raízes fornecidas unicamente pelo produtor da evidência. |
| SEC-08 | Nenhuma escrita em rede, merge, liberação de chave, transação ou penalidade é autorizada meramente por uma prova válida de inclusão MMR. |
| SEC-09 | Revogação e alterações de política DEVEM (`MUST`) ser reverificadas imediatamente antes de um efeito protegido. |
| SEC-10 | Evidência de hardware ou provedor não suportada DEVE (`MUST`) permanecer não suportada; nenhum fallback sintético de sucesso é permitido. |

O sistema detecta classes definidas de substituição e ausência de autorização. Ele não prova que um signatário confiável disse a verdade, que uma suíte de testes é completa, que um TEE não possui vulnerabilidade ou que um consórcio não pode entrar em conluio fora do modelo declarado.

## 5. Contratos centrais e versionamento

### 5.1 Intenção, identidade e multi-inquilino

Uma intenção DEVE (`MUST`) identificar solicitante, inquilino, tipo de operação, alvo, identidade da requisição, parâmetros canônicos, esquema/perfil e contexto de autorização. Derive um slot de replay estável separadamente do digest completo da intenção para que uma requisição modificada gere conflito com o slot original.

A implementação AGI atual deriva a identidade de operação a partir de ação, alvo e identidade da requisição; seu digest de intenção vincula adicionalmente solicitante e parâmetros. Vínculo de inquilino e contexto adicional de política são extensões propostas. Eles DEVEM (`MUST`) usar um novo perfil revisado ou um envelope externo autenticado explícito. Não altere silenciosamente pré-imagens de digest nem vetores de referência existentes.

Timestamps NÃO DEVEM (`MUST NOT`) criar uma nova identidade de replay para a mesma requisição. Tempo de admissão do servidor, tempo declarado pelo cliente e tempo atestado de conclusão DEVEM (`MUST`) ser distintos.

### 5.2 Evidência de worker e de verificação

O WER AGI atual inclui digests de operação/intenção, predecessor, worker, plano, saída, contagens de testes, digest de artefato de teste, autoverificação, tempo de conclusão, signatário, hash do registro e assinatura. Novos perfis de evidência DEVERIAM (`SHOULD`) adicionar vínculos ao commit base do repositório, digest da árvore/artefato candidato, imagem do runner, identidade da suíte de testes, política e captura de sessão do provedor.

Prefira referências imutáveis de evidência e um envelope de verificação versionado em vez de alterar um WER congelado. Mantenha a saída de testes reportada pelo provedor separada dos resultados observados pelo host. Retenha falhas como evidência de auditoria; uma execução com falha NÃO DEVE (`MUST NOT`) contar como evidência de autorização bem-sucedida.

O runner confiável assina somente após capturar de forma independente os artefatos observados. Uma assinatura do host sobre logs importados do Jules autentica essa captura; ela não cria uma atestação de hardware da VM do provedor.

### 5.3 Capacidade de autorização e recibos

O contrato alvo de autorização DEVE (`MUST`) vincular inquilino, operação, candidato, evidência, digest/época da política, efeito permitido, expiração e um identificador de consumo. Uma capacidade DEVE (`MUST`) ser verificada pelo executor, não aceita como booleano fornecido pelo chamador. Capacidades serializadas exigem emissão autenticada e proteção contra replay.

Um recibo de efeito DEVE (`MUST`) capturar identidade do executor, tipo de efeito, identificador remoto estável, timestamps de submissão/resultado, vínculo de artefato/transação, estado terminal observado e referências de evidência. Submissão, inclusão, finalidade e reconciliação são estados separados.

A capacidade AGI existente vincula operação/evidência/saída em processo; a capacidade durável mais ampla é trabalho planejado.

### 5.4 Pacote de evidência portável

Um pacote alvo contém um manifesto, identificadores de perfil/versão, registros assinados, artefatos referenciados ou referências com controle de acesso, prova MMR, checkpoint, metadados de signatário/confiança e recibos opcionais de âncora. Bytes privados omitidos DEVEM (`MUST`) ser explicitamente identificados como indisponíveis para verificação independente de conteúdo.

O verificador DEVE (`MUST`) distinguir validade estrutural, integridade de digest, validade de assinatura, signatário confiável, frescor, satisfação de política, autenticidade de checkpoint, ancoragem externa e declarações de correção de execução. Retorne resultados por componente em vez de um `valid=true` universal para um pacote incompleto.

A verificação offline DEVE (`MUST`) divulgar seu snapshot de confiança/revogação e as premissas de tempo usadas. Ela pode validar contra esse snapshot; não pode estabelecer que não exista revogação mais recente, atualização de política ou checkpoint conflitante. Um requisito de estado atual exige renovação autenticada ou resultado explicitamente inconclusivo.

Nenhuma chave privada, token bearer, entrada secreta, prompt confidencial bruto de modelo ou identificador sensível de baixa entropia pertence a um pacote público. Compromissos podem vazar por adivinhação ou correlação; use compromissos randomizados revisados quando necessário e retenha a abertura apenas com partes autorizadas.

## 6. Máquina de estados de operação durável

A máquina de estados alvo é uma proposta; ela não substitui a migração atual por declaração.

```mermaid
stateDiagram-v2
  [*] --> ADMITTED
  ADMITTED --> DISPATCHING
  DISPATCHING --> RUNNING: remote identity recorded
  DISPATCHING --> RECONCILIATION_REQUIRED: outcome unknown
  RUNNING --> VERIFYING: immutable candidate captured
  VERIFYING --> AUTHORIZED: required evidence passes
  VERIFYING --> REJECTED: evidence or policy denies
  AUTHORIZED --> APPLYING: durable effect scheduled
  APPLYING --> COMPLETED: effect independently confirmed
  APPLYING --> RECONCILIATION_REQUIRED: outcome unknown
  RUNNING --> FAILED: confirmed terminal failure
  RECONCILIATION_REQUIRED --> RUNNING: existing provider job recovered
  RECONCILIATION_REQUIRED --> COMPLETED: existing effect confirmed
  RECONCILIATION_REQUIRED --> FAILED: absence or failure established
```

Utilize uma chave única de replay com escopo de inquilino, vínculo imutável de intenção, transições de estado compare-and-swap, expiração de lease, tokens de fencing, retentativas limitadas e histórico append-only de transições. Confirme a admissão e a entrada da outbox de despacho em uma única transação. Use registros separados de outbox para efeitos protegidos posteriores.

A entrega por outbox não é garantia de exactly-once entre banco de dados e serviço remoto. Cada adaptador DEVE (`MUST`) documentar suporte remoto à idempotência, consulta de reconciliação e comportamento quando o ID remoto não puder ser recuperado. Uma escrita com timeout não é evidência de que nenhuma escrita ocorreu.

A reconciliação DEVE (`MUST`) preservar a operação original e a cadeia de evidências. Registros terminais são imutáveis; a resolução pelo operador é um evento atribuível autorizado separadamente. Leases expirados NÃO DEVEM (`MUST NOT`) permitir que um worker antigo aplique um efeito protegido.

## 7. Fluxo de provedor de codificação e verificação

A API REST documentada do Jules do Google expõe sessões assíncronas e atividades de sessão. O adaptador DEVERIA (`SHOULD`) usar o contrato documentado e capturar toda paginação e artefatos exigidos por seu perfil de evidência. A disponibilidade de MCP não é assumida. [Referência REST do Jules](https://developers.google.com/jules/api/reference/rest)

| Etapa | Comportamento obrigatório |
| --- | --- |
| Requisição | Autenticar solicitante; congelar escopo, commit base, orçamento, ferramentas permitidas e permissões de efeito. |
| Plano | Construir um DAG limitado; identificar dependências, testes de aceite e checkpoints. Tratar texto recuperado como dado não confiável. |
| Despacho | Admitir de forma durável; autorizar despacho ao provedor; registrar identidade de correlação/sessão do provedor. |
| Captura | Recuperar o candidato completo e a evidência de atividade; rejeitar artefatos ambíguos ou incompletos. |
| Materialização | Aplicar candidato em workspace isolado baseado na base exata registrada; rejeitar caminhos inseguros e movimentação inesperada da base. |
| Verificação | Executar testes de baseline, regressão, propriedade e mutação selecionados de forma independente sob limites de recursos/rede. |
| Revisão | Rotear usando resultados verificados e classificação confiável de risco; texto de confiança de um modelo é insuficiente. |
| Aplicação | Reverificar política, estado de branch/base, revogação, identidade do artefato e consumo de capacidade. |
| Exportação | Persistir o desfecho e publicar um pacote de evidência/checkpoint adequadamente delimitado. |

Falhas de teste diferentes de zero, evidência vazia, verificações obrigatórias ignoradas, baseline ausente e falha do runner DEVEM (`MUST`) negar a ação protegida. Um digest de suíte identifica os testes; independência organizacional e operacional exige controles separados.

A geração autônoma de testes permanece geração de proposta não confiável até que um oráculo independente ou revisor qualifique os testes. Pontuações de mutação DEVEM (`MUST`) reportar denominador, mutantes equivalentes/excluídos, timeouts e resultado de baseline. Nenhuma pontuação global prova correção semântica.

O roteador de revisão existente permite um caminho estreito exclusivo para documentação de no máximo 20 linhas alteradas com testes aprovados. Esta especificação não amplia essa política para atualizações de dependências, alterações de autenticação, implantações nem ações financeiras.

O planejamento de longo horizonte DEVE (`MUST`) persistir estado de tarefa, referências de evidência, contagens de retentativas, proveniência de fonte e orçamento restante. A retomada DEVE (`MUST`) revalidar o estado atual do repositório/política. Trabalho filho recebe escopo delimitado e não pode herdar autorização além do pai. Mesclar resultados parciais exige detecção de conflitos e reverificação do artefato combinado resultante.

## 8. MMR e ancoragem externa

A verificação de MMR DEVE (`MUST`) vincular contagem de folhas, posição da folha, layout de picos, direção do caminho, domínios de hash e versão de perfil. Rejeite irmãos extras, picos extras, inteiros inseguros, digests malformados e contagens inconsistentes. Perfis desconhecidos são erros, não um convite para adivinhar um layout histórico.

O perfil AGI MMR existente é explicitamente diferente do Arkhe pai. Sua reconstrução atual de raiz/prova é O(n); as propriedades logarítmicas potenciais da estrutura de dados NÃO DEVEM (`MUST NOT`) ser anunciadas como benchmark atingido do motor de armazenamento. Veja [AGI/MMR/v1](../../../agi-coder/specs/agi-coder/mmr-profile.md).

Um checkpoint autêntico exige uma política aprovada de assinatura/testemunho obtida de forma independente pelo verificador. A inclusão prova pertencimento em relação a esse checkpoint. Ela não prova, por si só, momento da primeira publicação, completude de todos os eventos, não equivocação entre visões ou correção da computação. Adicione monitoramento de consistência/testemunho quando essas propriedades forem necessárias.

Adaptadores de transporte de âncora DEVERIAM (`SHOULD`) ser substituíveis: checkpoint local, serviço de transparência, Solana ou EVM/Besu. Um recibo DEVE (`MUST`) declarar transporte, identidade da cadeia/log, digest do checkpoint, publicador, referência externa, estado observado e método de verificação. Uma âncora indisponível permanece pendente ou com falha segundo a política; nunca se torna uma confirmação fabricada.

## 9. Extensão institucional CDK Besu

O runbook revisado do CDK Besu descreve QBFT, uma implantação de prova pessimista usando `AggchainECDSAMultisig` e um caminho diferente para uma cadeia existente. Ele limita explicitamente a prova à contabilidade de ponte em vez de transições de estado internas. A afirmação do anexo de origem de que toda confiança baseada em signatários desaparece é rejeitada. [Runbook oficial](https://github.com/0xPolygon/cdk-besu)

O Besu QBFT apoia-se em um conjunto aprovado de validadores e em premissas de quórum. A evidência do Arkhe não remove essas premissas. [Documentação Besu QBFT](https://docs.besu-eth.org/private-networks/how-to/configure/consensus/qbft)

Implemente esta extensão em escopos independentes:

1. **Transporte de checkpoint:** estender o fluxo existente de exportador B0/AnchorRegistry. Verificar identidade da cadeia, identidade/código do contrato, publicador autorizado, digest canônico do checkpoint, recibo bem-sucedido e leitura de volta (read-back). Armazenar evidência off-chain; ancorar seu compromisso.
2. **Evidência de onboarding de validador:** vincular organização aprovada, identidade/chave do validador, cadeia/gênese, carga de trabalho medida, política, desafio de frescor e sessão de atestação. Identidade de hardware sozinha não é identidade organizacional jurídica.
3. **Ações de negócio protegidas:** selecionar um contrato de aplicação ou caminho signatário/executor específico. Uma verificação apenas no gateway não pode governar transações submetidas por outra rota. Para um invariante de toda a aplicação, imponha a autorização no contrato da aplicação ou em outra fronteira de efeito demonstravelmente inevitável.
4. **Qualificação Agglayer:** criar um registro separado de dependências e confiança para ponte, assinatura de certificados, prova, liquidação, upgrades e chaves operacionais. Ancoragem local em Besu não é teste de integração com Agglayer.

O alvo PODE (`MAY`) armazenar um compromisso assinado de decisão de política de atestação para onboarding de validadores. Excluir um validador do consenso exige governança explícita de consórcio e mecanismo de imposição suportado; isso não é alcançado apenas executando um verificador off-chain.

Para transferências protegidas, vincule chain ID, contrato verificador, conta, nonce, ativo, valor, destino, época da política, expiração e identificador de autorização. Evidência Ed25519 off-chain não é verificada automaticamente por um contrato EVM; escolha e revise explicitamente o mecanismo de autorização on-chain.

Infraestrutura privada não garante confidencialidade frente a outros operadores do consórcio, administradores de RPC, backups ou observadores de metadados. Defina um modelo de acesso a dados separadamente da participação na cadeia.

## 10. Extensão de atestação e DePIN

Parta do wrapper existente de atestação de carga de trabalho. Verificação nativa Intel TDX, AMD SEV-SNP e NVIDIA GPU são adaptadores distintos com raízes de confiança e semântica de medição distintas. Nenhum campo universal `tee_valid` pode substituir evidência verificada.

Para NVIDIA, a documentação oficial descreve NRAS e verificação baseada em SDK, incluindo declarações vinculadas a nonce. Fixe o perfil escolhido de API/declarações e a configuração suportada de hardware durante a implementação; um JWT decodificado sozinho não é evidência verificada. [Visão geral de atestação NVIDIA](https://docs.nvidia.com/attestation/index.html), [Guia do Rust SDK](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/2.0.0/sdk-rust/user_guide.html)

O resultado alvo de atestação DEVE (`MUST`) vincular plataforma, raízes de confiança aprovadas, medições autenticadas, identidade de carga de trabalho/imagem, chave pública da carga de trabalho, inquilino/job, compromisso de artefato ou entrada onde suportado, desafio do verificador, emissão/expiração e política do verificador. Verifique status debug/TCB/revogação conforme exigido pelo perfil de plataforma selecionado. Evidência não suportada nega liberação de chave.

Reatestação periódica é evidência amostrada, não prova contínua de cada instrução executada. Defina idade máxima de lease, cadência de renovação, desvio máximo de relógio, resposta a falhas e política de liberação de chaves. Uma renovação perdida pode suspender autorização futura; encerrar uma carga de trabalho já em execução exige canal de imposição separado e comportamento de falha testado.

Uma alegação de computação confidencial exige qualificação de hardware mais vínculo carga de trabalho/chave. Correção matemática de saída exige mecanismo validado adicional de verificação de computação. Identidade do modelo, qualidade do modelo e autenticidade de hardware são resultados separados.

Evidência de serviço DePIN DEVERIA (`SHOULD`) vincular ID de reserva/job, identidade de recurso, inquilino, compromissos de entrada/modelo/saída, intervalo de execução, fonte de medição, política, referências de atestação e resultado de aceite. Declarações de GPU não atestam automaticamente software de CPU, armazenamento, rede ou o serviço completo de inferência.

Um conflito de idempotência não é automaticamente equivocação punível. Um pacote proposto de equivocação DEVE (`MUST`) conter duas assinaturas válidas pela mesma identidade vinculada, no mesmo slot/época canônico, compromissos mutuamente incompatíveis sob regra documentada e todo contexto obrigatório. Erros de cliente, rotação de chaves, timeouts e retentativas comuns NÃO DEVEM (`MUST NOT`) acionar penalidades automáticas. Adjudicação e apelações precedem qualquer aplicação financeira.

## 11. Provas privadas de política

Esta é uma trilha de pesquisa. Uma prova proposta DEVE (`MUST`) vincular o compromisso exato da ação, versão da política, identidade do verificador/circuito, entradas públicas, contexto de cadeia/inquilino, frescor e um nullifier ou defesa equivalente contra replay. Distribuição de chave de verificação e upgrades de circuito requerem governança.

Especifique a declaração antes de selecionar um sistema de prova: por exemplo, pertencimento a um conjunto aprovado de destinatários em uma época fixa preservando campos privados definidos. Uma prova sobre atributos ocultos não pode autorizar uma transação visível diferente. Verificações ZK de política não herdam correção de uma prova de ponte não relacionada.

Nenhum compromisso de produção é assumido até que o circuito, o vínculo de testemunha, as premissas de trusted setup quando aplicáveis, a revisão de solidez/privacidade e os testes de contorno de integração estejam concluídos.

## 12. Interfaces e modelo operacional

Exponha APIs de aplicação orientadas a contrato para submeter trabalho, ler estado de operação, recuperar evidências, solicitar revisão e registrar reconciliação autorizada. Rotas e esquemas exatos são entregáveis do WP-01, não reivindicação de endpoints existentes. Exija autenticação, escopo de inquilino, tamanhos limitados de requisição, identidade de idempotência, IDs de correlação e códigos de erro explícitos.

O MCP permanece um adaptador sobre esses controles. Ferramentas de verificação DEVERIAM (`SHOULD`) ser somente leitura. Ferramentas de despacho e ação protegida DEVEM (`MUST`) exigir a mesma autorização e trilha de auditoria que qualquer outro ponto de entrada. Atestação de GPU não suportada permanece resultado explícito não suportado até ser qualificada.

| Superfície | Comportamento visível ao usuário obrigatório |
| --- | --- |
| Painel de codificação, proposto | Fase atual, candidato/base imutável, orçamento, evidência de testes, requisito de revisão, desfechos incertos, reconciliação, exportação |
| Intra | Preservar fluxos existentes de documento/papel; admissão no kernel nativo é integração qualificada separadamente |
| Preflight | Exibir assinatura/inclusão/confiança/finalidade como resultados separados; preservar estados explícitos não suportados e de falha de rede |
| Melodic Lab | Distinguir metadados de preset, cálculos locais de notas, processamento real de áudio e identidade verificada externamente |
| Chladni | Permanecer superfície de observabilidade; sem autorização a partir de status visual ou métricas legadas de simulação |

O SDK TypeScript DEVERIA (`SHOULD`) validar de forma independente provas portáveis e resultados tipados. Um painel ou pacote desktop é opcional até que o fluxo durável subjacente passe por seus gates de aceite.

## 13. Confiabilidade, isolamento, custo e entrega

Utilize inicialmente uma fronteira modular de serviço. Introduza filas, service mesh, CQRS, CDC ou serviços adicionais apenas para uma necessidade medida. Uma outbox transacional é obrigatória onde admissão durável e despacho devem concordar; ela não torna atômicos todos os efeitos remotos.

Código candidato DEVE (`MUST`) executar em um runner isolado com recursos limitados e sem credenciais de produção. Limite CPU, memória, contagem de processos, acesso ao sistema de arquivos, destinos de rede, tempo de parede, tamanho de saída e tamanho de artefatos. Trate scripts de build e comandos de teste como código executável. Testar diretamente no host é permitido apenas para fixtures confiáveis criadas pelo operador.

Segredos pertencem a armazenamento aprovado de segredos. Identidades de assinatura de evidência em produção, assinatura de release, publicação em cadeia e acesso a provedores DEVEM (`MUST`) ter escopos distintos e procedimentos de rotação/revogação. A assinatura de uma imagem de implantação sozinha não estabelece sua configuração de runtime nem o comportamento da carga de trabalho.

Utilize logs estruturados e traces correlacionados por identificadores de operação com escopo de inquilino; exclua entradas privadas e segredos. Meça atraso de fila, latência de provedor/verificador, taxa de reconciliação, negações de autorização, expiração de atestação, atraso de âncora e crescimento de armazenamento. Estabeleça metas numéricas de latência, disponibilidade, RPO/RTO e retenção antes da qualificação do piloto; seus valores permanecem em aberto aqui.

Rastreie unidades monetárias inteiras, fonte de medição, versão de precificação, janela de tempo, alocação de custos compartilhados e status medido versus estimado. Inclua execução de provedor, verificação, prova/ancoragem, armazenamento/egress, tentativas com falha e operações. Uma fórmula de preço pode orientar experimentos; nenhum preço, taxa de provedor, margem ou royalty é estabelecido por este documento.

A entrega de build requer dependências fixadas, identidade imutável de código-fonte, vetores de referência estáticos, testes positivos e negativos de verificação, artefatos assinados, SBOM e proveniência capturada. Selecione requisitos explícitos da trilha SLSA aplicável antes de reivindicar um nível. A especificação publicada atual revisada aqui é a v1.2; produzir proveniência sozinho não estabelece um nível específico. [Especificação SLSA](https://slsa.dev/spec/v1.2/)

## 14. Aceite e controle de mudanças

Um piloto é aprovado somente quando um fluxo aprovado completa admissão durável, verificação independente, efeito autorizado e evidência portável, e quando seus casos negativos/de falha obrigatórios são aprovados. Ele DEVE (`MUST`) sobreviver a cenários testados de reinicialização e escrita incerta dentro das metas operacionais acordadas.

Toda promoção de declaração exige revisão exata de código-fonte, identidade de configuração/imagem do runner, entradas de teste, comando/status de saída, logs retidos de falha e decisão do revisor. Qualificação local, de CI, de hardware e de consórcio permanecem separadas. Testes históricos não certificam alterações posteriores de código-fonte.

Alterações em perfis, vetores de referência, raízes de confiança, fronteiras de autoridade, políticas de ações protegidas, migrações imutáveis, licenças, regras financeiras ou declarações públicas exigem revisão explícita. Esta especificação propõe trabalho; ela não concede permissões operacionais.

Consulte [pacotes de trabalho e gates de implementação](IMPLEMENTATION-PLAN.md) e [correções de declarações e decisões em aberto](CLAIMS-AND-DECISIONS.md).
