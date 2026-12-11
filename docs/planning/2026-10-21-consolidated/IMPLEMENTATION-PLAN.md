# Plano de Implementação do Arkhe

Versão: proposta 0.1. Data: 21 de outubro de 2026. Idioma: Português (BR).

Este plano implementa a [especificação técnica](TECHNICAL-SPECIFICATION.md). Ele propõe trabalho futuro; caixas marcadas ou resultados aprovados de implementação não estão implícitos. Os responsáveis abaixo são papéis necessários, não pessoas designadas. Datas de calendário e estimativas requerem decisões de equipe e ambiente.

## 1. Estratégia de entrega

Entregar primeiro um fluxo de trabalho de codificação durável. Estender em seguida a ancoragem de checkpoints existente. Qualificar integrações de hardware e consórcio de forma independente. Manter provas ZK de política e aplicação financeira fora do primeiro piloto.

Não reconstrua crates centrais funcionais apenas para reproduzir a árvore de diretórios do anexo. Reutilize o código existente onde seu perfil, fronteira de autoridade e evidência satisfaçam o contrato alvo. Não adicione módulos vazios para inflar a conclusão.

```mermaid
flowchart LR
  P0[WP-00 Baseline] --> P1[WP-01 Contracts]
  P1 --> P2[WP-02 Durable state]
  P1 --> P3[WP-03 Verification runner]
  P2 --> P4[WP-04 Provider capture]
  P3 --> P4
  P4 --> P5[WP-05 Protected executor]
  P5 --> P6[WP-06 Evidence export]
  P6 --> P7[WP-07 Coding pilot]
  P6 --> P8[WP-08 Besu anchoring]
  P1 --> P9[WP-09 Native attestation]
  P8 --> P10[WP-10 Institutional pilot]
  P9 --> P10
  P9 --> P11[WP-11 DePIN evidence]
  P6 --> P11
  P1 --> P12[WP-12 Policy proof research]
  P7 --> P13[WP-13 Release qualification]
```

Os requisitos operacionais do WP-13 começam durante o WP-01; o gate final ocorre após o piloto selecionado. O WP-12 não está no caminho crítico do piloto de codificação. Releases institucionais e DePIN exigem seus gates adicionais de qualificação mesmo se o piloto de codificação tiver sido aprovado.

## 2. Baseline e contratos

### WP-00 — Baseline reproduzível

Responsável: mantenedor do repositório. Dependência: nenhuma.

Entregáveis: inventário imutável de código-fonte, mapa de arquitetura/perfis, ambiente selecionado, logs de validação retidos e delta frente aos relatórios existentes. Identificar separadamente as fronteiras do Arkhe pai, AGI Coder, B0 Besu e atestação de carga de trabalho.

Aceite: executar build/testes/lints/verificações de formatação Rust documentados, testes de contrato Python e build/testes TypeScript para a revisão escolhida. Preservar motivos de testes ignorados e falhas. Revisar o journal PostgreSQL existente do workspace pai antes de propor um novo adaptador. Registrar explicitamente hardware e serviços indisponíveis.

Condição de parada: uma falha inexplicada no baseline bloqueia promoção de capacidade. A documentação pode prosseguir enquanto o defeito estiver registrado; a qualificação de implantação não pode.

### WP-01 — Contratos versionados e ADRs de autoridade

Responsável: mantenedor do kernel com revisor de segurança. Dependência: WP-00.

Entregáveis: esquemas versionados para intenções com escopo de inquilino, captura de provedor, evidência de verificação, autorização durável, recibos de efeito, pacotes de checkpoint/confiança e erros de API. Adicionar ADRs para interoperabilidade de perfis, autorização de despacho versus ação protegida, custódia de chaves, distribuição de raízes de confiança e semântica de revogação.

Aceite: vetores estáticos positivos/negativos; canonicalização entre linguagens onde suportado; rejeição de versões desconhecidas; alteração de inquilino/solicitante/parâmetros/saída/política falha no teste de vínculo correspondente. Especificar valores ausentes versus vazios, unidades de timestamp, intervalos de inteiros, tamanhos máximos e identificadores de algoritmos.

Gate de compatibilidade: manter vetores existentes e checksums imutáveis de migração. Um novo perfil não deve se passar pelo Arkhe pai atual nem por `AGI/*/v1`.

## 3. Fluxo de trabalho de codificação durável

### WP-02 — Admissão durável, outbox e reconciliação

Responsável: engenheiro de armazenamento/runtime. Dependência: WP-01.

Locais de implementação: estender `agi-coder-journal` atrás de uma interface explícita de armazenamento; avaliar `integration/arkhe-bugbounty/src/postgres.rs` para semântica reutilizável, não equivalência direta de esquema. Adicionar migrações em vez de editar migrações publicadas.

Entregáveis: admissão/outbox transacional, histórico de estados, leases/fencing de workers, isolamento de inquilinos, IDs remotos registrados, política limitada de despacho e comandos autorizados de reconciliação.

Aceite: retentativas exatas concorrentes produzem um único despacho admitido; vínculos imutáveis alterados geram conflito; um processo reiniciado retorna o desfecho durável; detentores de lease obsoleto não podem concluir; leases expirados não reenviam cegamente jobs ambíguos. Injetar falhas antes/depois de cada commit local e submissão remota. Verificar acesso ao banco com privilégio mínimo e rejeição entre inquilinos.

Nenhuma retomada automática para efeitos em produção é permitida até que os testes de escrita incerta sejam aprovados.

### WP-03 — Candidato imutável e runner de verificação independente

Responsável: engenheiro de verificação com revisor de segurança de plataforma. Dependência: WP-01.

Locais de implementação: `agi-coder-verification`, `agi-coder-pipeline` e um runner controlado separadamente.

Entregáveis: materialização de base/candidato, manifesto de artefatos, identidade de imagem do runner, política limitada de execução, verificações de baseline/regressão/propriedades, campanha de mutação aprovada pelo chamador, captura de stdout/stderr e artefatos de teste, e assinatura de envelope de verificação.

Aceite: arquivos substituídos ou commits candidatos alterados são rejeitados; escapes por traversal/symlink falham; testes maliciosos não conseguem ler um segredo canário nem gravar fora do workspace permitido; limites de tempo/saída/processos encerram o runner de forma previsível. Baseline com falha, suíte vazia, verificação obrigatória ignorada ou artefato de teste alterado negam a autorização. Verificar o artefato combinado após mesclar alterações geradas de forma independente.

Gate de independência: selecionar um nome de modelo ou string de autor diferente não é suficiente por si só. Registrar quem selecionou o oráculo, quem controlou a execução e quem pode assinar a evidência resultante.

### WP-04 — Adaptadores do Jules e de inferência local

Responsável: engenheiro de integração de provedores. Dependências: WP-02 e WP-03.

Locais de implementação: `agi-coder-jules`, `agi-coder-inference` existentes e composição provedor-para-WER.

Entregáveis: paginação/captura completa de atividades, validação de patch/base, mapeamento de requisição/sessão do provedor, verificação observada pelo host, regras específicas de timeout/reconciliação do provedor e fixtures determinísticas de replay. Manter propostas do DeepInfer rotuladas como não verificadas até que o WP-03 qualifique o artefato.

Aceite: atividades malformadas/desconhecidas falham de forma conservadora quando a evidência obrigatória não puder ser estabelecida; paginação incompleta é detectada; testes ausentes do provedor não são fabricados. Um timeout de criação produz desfecho incerto sem submissão duplicada. Executar um teste ao vivo autorizado em um repositório designado apenas após os testes locais passarem; reter ID do provedor, candidato exato, artefatos de teste e recibo.

Pré-requisito externo: conta de provedor delimitada, repositório de testes, orçamento permitido e permissões documentadas. A qualificação nativa do DeepInfer requer seu próprio ambiente de hardware compatível.

### WP-05 — Executor protegido e imposição de revisão

Responsável: engenheiro de runtime com administrador do repositório. Dependências: WP-02, WP-03 e WP-04.

Entregáveis: uma ação protegida concreta, como aplicar um candidato verificado a uma branch de integração designada; validação/consumo de capacidade; verificações atualizadas de branch/base; roteamento obrigatório de revisão; reconciliação de desfechos remotos incertos; e ausência de caminhos de contorno via credenciais do provedor.

Aceite: capacidades forjadas, saída/base/política alteradas, replay, revogação e autorizações expiradas falham. Tentativas diretas de efeito sem a autorização do executor são bloqueadas por permissões. O candidato exato testado é o artefato exato aplicado. A movimentação da branch de destino durante a verificação exige reavaliação em vez de merge silencioso.

Gate de escopo: sucesso em uma branch de integração não autoriza merges em `main` protegida, implantações, releases nem transações financeiras.

### WP-06 — Evidência portável e autenticidade de checkpoint

Responsável: engenheiro de verificação/SDK. Dependências: WP-01 e WP-05.

Entregáveis: pacote de exportação versionado, configuração separada de confiança, saída do verificador em nível de componente, persistência durável de append/checkpoint MMR, metadados de signatário/histórico de chaves, adaptador opcional de âncora externa e paridade Rust/TypeScript para cada perfil suportado.

Aceite: verificar offline com configuração de confiança fornecida de forma independente. Alterar registro, artefato, assinatura, checkpoint, contagem/índice de folha, ordem de picos, perfil ou referência de âncora e confirmar a rejeição correspondente. Um pacote forjado autoconsistente com raiz não confiável deve falhar na verificação de confiança. Reinicialização preserva ordem de append/checkpoints. Bytes privados omitidos são divulgados como limitação de verificação.

Gate de desempenho: publicar latência medida de append/prova/exportação e uso de armazenamento em tamanhos acordados. Não atribuir alegações assintóticas de desempenho a uma implementação que reconstrói toda a floresta.

### WP-07 — Piloto delimitado de codificação e interface de usuário

Responsável: engenheiro de aplicação com operador do piloto. Dependências: WP-02 a WP-06.

Entregáveis: um fluxo ponta a ponta, APIs autenticadas de operação/status/evidência, CLI ou painel mínimo, visões de revisão/reconciliação, semântica de pausa/cancelamento e exercício de checkpoint/retomada de longo horizonte. Empacotamento desktop opcional segue as mesmas APIs.

Aceite: um operador consegue submeter, inspecionar, retomar após reinicialização, revisar, aplicar a ação permitida e verificar de forma independente a evidência exportada. A UI exibe custo estimado versus medido, verificações ausentes, evidência expirada e desfechos desconhecidos. Nenhum selo de sucesso aparece apenas pela conclusão do provedor.

Para interfaces existentes, manter escopos separados: admissão no kernel nativo do Intra, verificações de cadeia/finalidade do Preflight, pipeline real de áudio do Melodic e observabilidade somente leitura do Chladni. Sucesso anterior em testes de UI não implica que essas integrações nativas distintas estejam concluídas.

Gate de saída: atender à matriz de falhas na Seção 7 e às metas operacionais acordadas no WP-01. Publicar o pacote de evidências, limitações conhecidas e decisão do revisor.

## 4. Trilha Besu e institucional

### WP-08 — Qualificar ancoragem B0 existente

Responsável: engenheiro de integração EVM. Dependências: WP-01 e WP-06.

Locais de implementação: `ops/besu`, `scripts/besu_b0.py` existentes, exportador de checkpoint, contrato de registro e adaptadores de verificação.

Entregáveis: identidades fixadas de código-fonte/imagem/contrato, registros duráveis de checkpoint/recibo, vínculos explícitos de cadeia/gênese/registro/publicador, comportamento controlado de retentativa e reconciliação, e verificação independente de recibo/leitura de volta (read-back).

Aceite: checkpoint correto ancora uma vez; retentativas exatas recuperam o mesmo resultado; checkpoint/índice conflitante e publicadores não autorizados falham. Cadeia errada, contrato/código errado, checkpoint adulterado, recibo revertido e respostas RPC desonestas não podem produzir resultado de âncora verificada. Reter evidências sem segredos de carteira.

Validadores locais em único host continuam sendo um teste de mecânica. Não rotule este gate como qualificação de consórcio independente ou de Agglayer.

### WP-09 — Um perfil nativo de atestação

Responsável: engenheiro de computação confidencial com revisor independente de segurança. Dependência: WP-01; pode prosseguir em paralelo ao piloto de codificação.

Entregáveis: escolher um perfil de hardware/plataforma, integrar um verificador nativo por meio do wrapper existente, definir medições aceitas e raízes de confiança, implementar desafios de frescor gerados pelo verificador, vincular chave de carga de trabalho/job/artefato e documentar a imposição de renovação/expiração.

Aceite: evidência real válida do hardware escolhido passa; nonce errado, chave de carga de trabalho substituída, token obsoleto/futuro, estado debug/TCB não permitido, medições alteradas, certificado/JWT malformado, emissor desconhecido e raízes revogadas falham. Testar uma indisponibilidade de renovação e demonstrar que futuras liberações de chave/efeitos protegidos param conforme especificado.

Gate de qualificação: fixtures e um token analisado são insuficientes. Reter evidência bruta, resultado de validação, identidade de hardware/firmware/configuração e decisão do revisor. Plataformas adicionais requerem gates separados.

### WP-10 — Piloto institucional Besu

Responsável: líder de consórcio/plataforma. Dependências: WP-08 e WP-09 para qualquer alegação de validador atestado.

Entregáveis: registro organização-para-validador/chave, política de evidência de onboarding, contrato/executor de aplicação protegida selecionado, fronteira inevitável de autorização, governança de troca de validadores e mapa de confiança documentado para qualquer extensão cross-chain solicitada.

Aceite: submissão direta de transação não consegue contornar a política da aplicação escolhida; autorização está vinculada aos campos reais da transação e à época da política. Exercitar rotação de validador, revogação de chave, perda de quórum, indisponibilidade de política e inscrição de nó não autorizado. Transporte de checkpoint e admissão de validador são avaliados separadamente.

Conectividade Agglayer é um sub-gate separado: fixar seus componentes/contratos e política de certificados, executar transferências de teste em ambiente aprovado, verificar recibos de liquidação/reivindicação e testar interrupção de serviço. Não reimplante um ledger existente usando um runbook de cadeia nova sem um design de migração revisado.

## 5. Trilhas DePIN e de pesquisa

### WP-11 — Evidência de job atestada e detecção de equivocação

Responsável: engenheiro de plataforma de computação. Dependências: WP-06 e WP-09.

Entregáveis: uma integração job/recurso, medição autenticada, compromissos de entrada/modelo/saída, lease de atestação, evidência portável, contabilização verificada de custo e um detector de equivocação que produz evidência sem movimentar fundos.

Aceite: evidência de hardware transplantada não consegue autorizar outro job/chave/inquilino; renovação obsoleta bloqueia o próximo efeito definido; substituição de saída falha. Duas declarações assinadas incompatíveis no mesmo slot canônico produzem um pacote de conflito revisável. Retentativas comuns, conflitos de cliente, mudanças de época, rotação de chaves e timeouts não produzem penalidade.

A aplicação financeira permanece desabilitada até que definições de infração, adjudicação, apelações, parâmetros econômicos, custódia e contratos recebam aprovação e testes separados.

### WP-12 — Viabilidade de provas privadas de política

Responsável: engenheiro de criptografia. Dependência: WP-01.

Entregáveis: uma declaração estreita, modelo de ameaça/privacidade, vínculo entrada pública/ação, governança de circuito/chave de verificação, premissas do sistema de prova, benchmarks e decisão de prosseguir/parar.

Aceite: uma declaração válida verifica; alteração de época de política, ação, compromisso de destinatário, nullifier ou chave de verificação falha. Testar replay, provas malformadas, substituição de testemunha e vazamento de privacidade por entradas públicas. Exigir revisão independente de circuito/segurança antes de um piloto em produção.

Nenhuma dependência de uma prova de ponte não relacionada pode substituir a solidez da política da aplicação.

## 6. Qualificação operacional e de release

### WP-13 — Release reproduzível e recuperação

Responsável: engenheiro de SRE/release com revisor de segurança. Dependência: piloto selecionado concluído; trabalho operacional inicia antes.

Entregáveis: dependências fixadas, SBOM, proveniência, artefatos assinados, identidades de privilégio mínimo, política explícita de cadeia de suprimentos, runbooks de backup/restauração e rotação de chaves, telemetria sem segredos, procedimento de upgrade/rollback, relatório de custo medido e decisão assinada de qualificação.

Aceite: reexecutar build limpo e verificação contra o candidato a release; rejeitar artefatos não assinados ou de assunto incorreto; restaurar estado durável em ambiente separado; demonstrar RPO/RTO configurados; exercitar falha, indisponibilidade de banco, indisponibilidade de provedor, perda de lease e indisponibilidade de âncora. Verificar que o rollback não invalida a interpretação de evidências existentes.

Gate de release: nenhuma raiz de confiança não revisada, nenhuma alegação sem suporte de sucesso em hardware, nenhum caminho silencioso de contorno, nenhum teste obrigatório ignorado sem explicação e nenhum efeito incerto não resolvido. Especificar os requisitos SLSA exatos satisfeitos; não inferir um nível a partir de um arquivo de workflow.

## 7. Matriz obrigatória de falhas

| ID do Teste | Cenário | Resultado obrigatório | Pacote de trabalho |
| --- | --- | --- | --- |
| AT-01 | Mesma requisição submetida concorrentemente e reenviada após reinicialização | Um despacho admitido; replay/status durável | WP-02 |
| AT-02 | Mesmo slot de replay, inquilino/solicitante/parâmetros diferentes | Isolamento ou conflito; sem despacho | WP-01/02 |
| AT-03 | Provedor aceitou o job, resposta perdida | Reconciliação; sem reenvio cego | WP-02/04 |
| AT-04 | Lease expira enquanto um worker antigo permanece ativo | Fencing impede efeito protegido | WP-02/05 |
| AT-05 | Candidato/base/artefato de teste alterado após verificação | Negação e exigência de nova verificação | WP-03/05 |
| AT-06 | Sem testes, baseline falhando ou testes obrigatórios ignorados | Sem autorização | WP-03 |
| AT-07 | Candidato tenta escape de sistema de arquivos/rede/segredo | Falha contida com evidência retida | WP-03 |
| AT-08 | Provedor emite evidência de atividade não suportada ou truncada | Desfecho explícito incompleto/não suportado | WP-04 |
| AT-09 | Chave revogada ou política alterada antes do efeito | Negação na fronteira de efeito | WP-05 |
| AT-10 | Efeito teve sucesso remotamente, confirmação local perdida | Recuperar recibo existente; sem efeito duplicado | WP-05 |
| AT-11 | Estrutura válida, signatário/raiz de checkpoint não confiável | Integridade pode passar; confiança falha | WP-06 |
| AT-12 | Mutação de MMR/perfil/contagem/caminho | Rejeição na verificação | WP-06 |
| AT-13 | Cadeia/registro errado ou recibo RPC de sucesso fabricado | Sem desfecho de âncora verificada | WP-08 |
| AT-14 | Replay de atestação, chave de carga de trabalho errada, lease obsoleto | Rejeitar liberação de chave/ação protegida | WP-09 |
| AT-15 | Submissão direta contornando o gateway de política | Ação protegida da aplicação falha | WP-10 |
| AT-16 | Conflito de cliente ou retentativa benigna confundida com equivocação | Conflito registrado; sem penalidade automática | WP-11 |
| AT-17 | Prova reutilizada para outra ação ou época de política | Rejeitar vínculo prova/ação | WP-12 |
| AT-18 | Restauração ou rollback altera interpretação de evidência anterior | Rejeitar mudança incompatível ou preservar verificação versionada | WP-13 |

Todo registro de teste deve incluir digests de código-fonte/configuração, ambiente, entradas, resultados esperados/reais, status de saída, logs e revisor. Testes negativos obrigatórios não podem ser substituídos por capturas de tela ou por um caminho feliz bem-sucedido.

### Rastreabilidade de requisitos de segurança

| Requisito da especificação | Implementação primária | Cenários de aceite |
| --- | --- | --- |
| SEC-01: admissão antes do despacho | WP-02/04 | AT-01, AT-03 |
| SEC-02: replay exato e vínculos conflitantes | WP-01/02 | AT-01, AT-02 |
| SEC-03: contexto exato de autorização | WP-01/05 | AT-02, AT-05, AT-09 |
| SEC-04: artefato testado igual ao artefato consumido | WP-03/05 | AT-05, AT-07 |
| SEC-05: evidência ausente/inválida nega | WP-03/04/06 | AT-06, AT-08, AT-11, AT-12 |
| SEC-06: efeitos incertos reconciliam | WP-02/04/05 | AT-03, AT-10 |
| SEC-07: raízes de confiança independentes | WP-06/09 | AT-11, AT-14 |
| SEC-08: inclusão não autoriza efeito | WP-05/08/10 | AT-09, AT-13, AT-15 |
| SEC-09: reverificar revogação e política | WP-05/09/10 | AT-09, AT-14, AT-15 |
| SEC-10: sem fallback de sucesso não suportado | WP-04/06/09 | AT-08, AT-11, AT-14 |

## 8. Decisões necessárias antes do cronograma

| Decisão | Necessária para | Posição inicial proposta |
| --- | --- | --- |
| Repositório inicial e ação protegida | WP-01/05 | Repositório de testes designado e branch de integração |
| Interoperabilidade de wire-profile | WP-01 | Adaptadores explícitos; manter perfis existentes distintos |
| Implantação de banco e responsabilidade de migração | WP-02 | Reutilizar práticas operacionais estabelecidas de PostgreSQL |
| Runtime de isolamento e lista permitida de rede | WP-03 | Runner dedicado sem credenciais de produção |
| Conta de provedor/orçamento/suporte de reconciliação | WP-04 | Um provedor e piloto ao vivo delimitado |
| Custódia de chaves e política de revisão | WP-05/13 | Chaves delimitadas separadas e revisão conservadora |
| Retenção, RPO/RTO, SLOs, orçamento máximo | WP-01/13 | Medir carga do piloto; aprovar limites numéricos antes da qualificação |
| Ancoragem somente Besu versus ativos cross-chain | WP-08/10 | Ancoragem de checkpoint primeiro |
| Acesso a hardware e medições aprovadas | WP-09 | Uma plataforma nativa antes de suporte multiplataforma |
| Política de licenciamento, token, royalty e penalidade | Trabalho comercial/governança | Preservar licenças atuais; sem alterações econômicas automáticas |

## 9. Definição de pronto

A entrega selecionada está concluída apenas quando seus contratos, implementação executável, matriz de aceite, evidências reproduzíveis, runbooks operacionais e decisão de qualificação concordam sobre a mesma revisão de código-fonte e escopo. Atualize o registro de capacidades com essas referências. Mantenha trabalho não resolvido como backlog explícito em vez de promover toda a plataforma após um único teste bem-sucedido de subsistema.
