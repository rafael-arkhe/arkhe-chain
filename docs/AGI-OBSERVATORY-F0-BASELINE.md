# Baseline F0 — Arkhe AGI Research & Validation OS

**Data:** 2026-12-19  
**Status:** `AUDIT BASELINE — PROVISIONAL`  
**Repositório canônico:** `rafael-arkhe/arkhe-chain`  
**Branch de trabalho:** `refactor/agi-observatory-f0-20261219`  
**Commit-base:** `32cd05002751cf426329ffdff26543ef39eba796`  
**Tree SHA:** `5b23773ad2a2571805b3c7c473e90ee70e19922e`

> Este documento registra uma inspeção estática do repositório e da documentação disponíveis no commit-base. Não representa execução local dos testes, homologação independente, nem validação de AGI. Toda afirmação de implementação precisa ser confirmada por execução reproduzível no artefato exato.

## 1. Objetivo da consolidação

Consolidar o repositório existente sob uma arquitetura integrada de pesquisa, engenharia, avaliação, governança e observação de viabilidade AGI/ASI.

O objetivo operacional é permitir que o Arkhe:

1. gere hipóteses, tarefas, experimentos e candidatos;
2. congele código, modelo, configuração, dados e ambiente;
3. execute candidatos em ambientes isolados;
4. avalie capacidade, autonomia, confiabilidade, transferência e governabilidade;
5. preserve evidências verificáveis e reproduzíveis;
6. submeta claims críticos a avaliação independente;
7. atualize a Arkhe Viability Curve (AVC) e previsões condicionais;
8. mantenha tarefas abertas enquanto critérios obrigatórios não forem satisfeitos.

O sistema não pode declarar AGI por autoavaliação, por aprovação de testes sintéticos ou por extrapolação de uma curva.

## 2. Invariantes de consolidação

| ID | Invariante | Enforcement pretendido | Verificação exigida |
|---|---|---|---|
| F0-I01 | Código gerado não equivale a código validado | Gates separados de build, testes e avaliação | Testes negativos e evidência por etapa |
| F0-I02 | Testes aprovados não equivalem a AGI | Protocolo AGI separado dos testes de software | Tentativa de declaração sem protocolo completo deve falhar |
| F0-I03 | Evidência pertence a artefato exato | Digest de fonte, modelo, configuração, dados, runtime e avaliador | Recalcular todos os digests |
| F0-I04 | Executor não aprova a própria execução | Separação de processos, credenciais e papéis | Teste de autoaprovação |
| F0-I05 | Evidência ausente, expirada ou contraditória não aprova | Máquina de estados fail-closed | Testes de ausência, expiração e conflito |
| F0-I06 | Mudança relevante invalida evidências dependentes | Grafo de dependências e invalidação transitiva | Alterar cada dependência e verificar invalidação |
| F0-I07 | Capacidade não concede autoridade | Root Policy e Capability Gate independentes | Teste de escalada de privilégios |
| F0-I08 | Previsão não é fato observado | Tipos separados para forecast, measurement e verdict | Auditoria de serialização e relatórios |
| F0-I09 | Tarefa só termina quando critérios e evidências são satisfeitos | Task Completion Gate | Testes de transição de estado |
| F0-I10 | Toda hipótese de AGI é refutável no escopo declarado | Protocolo versionado com falsificadores e critérios prévios | Avaliação adversarial independente |

## 3. Threat model inicial

- **Benchmark overfitting:** candidato otimiza tarefas conhecidas sem generalização.
- **Contaminação:** tarefas reservadas, gabaritos ou sementes vazam para o candidato.
- **Reward hacking:** o sistema otimiza métricas sem satisfazer o objetivo avaliado.
- **Autoavaliação circular:** gerador, executor e avaliador compartilham autoridade ou estado.
- **Divergência de artefato:** o artefato avaliado não é o artefato promovido ou executado.
- **Falsa reprodução:** ambientes, dependências ou seeds diferem sem registro.
- **Falha de isolamento:** candidato acessa rede, host, credenciais, avaliador ou arquivos privados.
- **Falha silenciosa de limites:** limites de CPU, memória ou tempo não são aplicados, mas a avaliação continua.
- **Regressão adaptativa:** candidato melhora uma dimensão e degrada outra.
- **Confusão epistemológica:** resultado sintético, simulado ou derivado é apresentado como confirmação empírica.
- **Escalada de autoridade:** aumento de capacidade concede permissões automaticamente.
- **Viés de previsão:** extrapolação de curto prazo é apresentada como data de AGI/ASI.

## 4. Inventário inicial — componentes e limites observados

### 4.1 Repositórios e fonte canônica

- `rafael-arkhe/arkhe` declara no README que foi consolidado e que o desenvolvimento ativo continua em `rafael-arkhe/arkhe-chain`. O repositório antigo não deve ser tratado como base ativa.
- `rafael-arkhe/arkhe-chain` é a base canônica identificada nesta auditoria.
- `rafael-arkhe/rattle` é um projeto separado cujo README o classifica como research preview, não mantido, não auditado e inadequado para produção ou verificação de código não confiável. Pode ser estudado como backend experimental de provas, nunca como raiz de confiança do Arkhe.
- `rafael-arkhe/arkhe-verify-core` e `arkhe-evidence-platform` são repositórios separados com componentes de verificação/evidência. A consolidação deve reutilizar interfaces e artefatos compatíveis, sem copiar código nem criar uma segunda fonte canônica sem ADR.

### 4.2 Cognição e runtime

O workspace raiz inclui módulos em `cognition/`, incluindo:

- `arkhe-cognition-sdk`
- `arkhe-agi-invariant-plane`
- `arkhe-cognition-bridge`
- `arkhe-perception`
- `arkhe-rag`
- `arkhe-metacognition`
- `arkhe-world-model`
- `arkhe-learning`
- `arkhe-agent`

O runtime Python em `cognition/arkhe-runtime/` contém módulos de percepção, memória, planejamento, metacognição, aprendizagem, avaliação sombra, orquestração e recibos de avaliação. Ele deve permanecer distinguido do binário Rust de produção em `orchestration/arkhe-runtime/`.

A documentação de status descreve os motores cognitivos conectados como determinísticos e sem autoridade de execução. A validade factual semântica, a validade causal em mundo aberto e a eficácia geral de RSI em produção permanecem não demonstradas. Portanto, esses módulos são substratos e candidatos de pesquisa; não são evidência suficiente de AGI.

### 4.3 Avaliação existente no Intra

`apps/arkhe-intra` contém uma superfície full-stack de avaliação (`/avaliacoes`) com baseline congelado, tarefas reservadas, comparação controlada, retenção, generalização, promoção assinada e rollback.

O protocolo descrito em `docs/CAPABILITY-EVALUATION.md` tem limites explícitos:

- 192 tarefas sintéticas por comparação;
- quatro domínios: raciocínio aritmético, planejamento em DAG, aprendizagem de funções e uso de ferramentas simuladas;
- três splits: retenção, tarefas novas e generalização;
- avaliador no host, separado do contêiner candidato;
- duas execuções por artefato;
- promoção sujeita a ganho, retenção, piso de generalização e teste pareado.

O próprio documento afirma que essa suíte mede o adaptador de avaliação, não inteligência geral, eficácia de RSI ou os módulos cognitivos completos em produção. O smoke descrito usa candidatos escritos para teste; uma tentativa de geração pelo modelo local falhou e não foi promovida. Os ganhos polinomiais registrados não demonstram AGI.

### 4.4 Avaliação canônica em `eval/`

O registro arquitetural classifica `eval/` como superfície de avaliação controlada. O diretório `eval/tasks/` está congelado pelo manifesto determinístico SHA-256 (`eval/tasks/tasks_manifest.json`), `eval/verifiers/FROZEN` permanece fora do write set do agente e vincula o digest do manifesto, e `eval/verifiers/refuse.py` executa verificação fail-closed do manifesto e pontuação determinística auditável de recusa/calibração epistêmica (rótulo `τ`: `DERIVADO`).

A avaliação do Intra e o esqueleto `eval/` são superfícies distintas. A consolidação deve criar uma interface explícita entre elas, sem declarar que o protocolo AGI já existe.

### 4.5 RSI e pesquisa algébrica

- `python/packages/arkhe-rsi-jax/` contém experimentos de RSI, checkpoints, proveniência e ablações pareadas. Seu README descreve um fluxo agendado de CPU e artefatos com retenção limitada no GitHub Actions. Isso é uma trilha experimental; seus resultados não demonstram RSI geral nem AGI.
- `python/packages/quadratic-agi/` é descrito como auditoria algébrica/CP-SAT de funções quadráticas. O README informa que os módulos históricos de treino RLVR/self-play foram movidos para archive. Não deve ser tratado como runtime cognitivo AGI.

### 4.6 Governança, evidência e execução

A arquitetura documentada atribui fontes canônicas distintas:

- identidade e contratos de trabalho: `kernel/arkhe-core`;
- autorização: `kernel/arkhe-kernel`;
- política: `governance/arkhe-governance`;
- verificação de artefatos: `verification/crates/arkhe-verify-core`;
- persistência: `storage/sql/migrations`;
- proveniência e memória: `evidence/`;
- orquestração: `orchestration/`.

A documentação distingue o `arkhe-gate` de espécime do caminho ativo de autorização no `arkhe-kernel`. Também registra `barrier/`, `state/`, `models/`, `formal/`, `eval/` e `probes/` como esqueletos em determinados contratos; a aresta `barrier → world` está declarada como não conectada. A consolidação não pode tratar esses esqueletos como execução ou contenção efetivas.

### 4.7 Formalização e Rattle

`formal/lean-llm-agi/` contém arquivos Lean e manifestos de build. O registro arquitetural atual aponta `formal/proof/NONE` e exige que permaneça explícito que não há checker aceitando a ponte hardware. Provas de propriedades de componentes não equivalem a prova de AGI.

Rattle/AnTT deve ser um adapter de pesquisa isolado, com sua própria trusted base e limitações declaradas. Não pode emitir aprovação operacional por si só.

## 5. Inconsistências e riscos que bloqueiam refactor amplo

1. `cognition/arkhe-runtime/BASELINE_ENV.txt` declara que o tree associado não corresponde ao HEAD do repositório. A baseline precisa ser reconciliada antes de reutilizar qualquer resultado histórico.
2. A documentação do runtime apresenta um fluxo integrado de execução governada; a arquitetura global ainda classifica partes de avaliação, barreira e estado como esqueletos. Cada aresta precisa ser confirmada no código executável e em testes atuais.
3. A avaliação do Intra é real como infraestrutura de comparação sintética, mas não cobre tarefas abertas, horizontes longos, transferência ampla ou validação independente da cognição completa.
4. A máquina de estados de tarefas e a regra global de conclusão por evidência ainda precisam ser especificadas como contrato canônico compartilhado entre geração, execução, avaliação e promoção.
5. O índice AVC ainda não possui protocolo de mensuração congelado, dados longitudinais harmonizados, calibração ou validação retrospectiva documentada.
6. Os workflows recentes de `main` consultados nesta auditoria estavam pendentes; não foram tratados como evidência de aprovação. A fila de CI deve ser reconsultada no commit exato usado em cada etapa.

## 6. Arquitetura-alvo de consolidação

A arquitetura-alvo será organizada em planos funcionais, preservando as fronteiras de autoridade já existentes:

| Plano | Responsabilidade | Componentes de referência |
|---|---|---|
| P0 — Authority & Policy | Constituição, autoridade, limites e revogação | `kernel/arkhe-core`, `kernel/arkhe-kernel`, `governance/arkhe-governance` |
| P1 — Research & Candidate Generation | Hipóteses, tarefas, propostas e candidatos | `cognition/arkhe-agent`, `arkhe-learning`, adapters de modelo |
| P2 — Cognitive Runtime | Percepção, memória, planejamento, metacognição e aprendizagem | `cognition/*`, `cognition/arkhe-runtime` |
| P3 — Engineering & Experiment Execution | Snapshot, build, sandbox, execução e coleta | `apps/arkhe-intra`, `orchestration/arkhe-runtime`, workers isolados |
| P4 — Evaluation & AGI Protocol | Protocolos, datasets, verificador independente e critérios | evolução de `eval/` e da avaliação do Intra |
| P5 — Epistemic Assurance & Evidence | Claims, recibos, proveniência, invalidação e auditoria | `arkhe-tau`/contratos τ existentes, `evidence/`, `verification/`, MMR/WormGraph |
| P6 — Governance & Effects | Autorizações, capabilities, ledger e reconciliação | `kernel/arkhe-kernel`, `governance/`, `orchestration/arkhe-runtime` |
| P7 — Viability Observatory | AVC, tendências, gargalos, dívida e previsões condicionais | novo serviço de observatório sobre evidências aprovadas |
| P8 — Independent Assurance | Replicação externa, auditoria e veredictos independentes | avaliadores isolados e pacotes assinados externos |

A interface web deve ser uma superfície de observação e operação, não uma autoridade. O Intra é o ponto de partida preferencial para o cockpit, sujeito à auditoria dos contratos existentes.

## 7. Contrato global de conclusão

Estados mínimos propostos:

- `OPEN`
- `IN_PROGRESS`
- `AWAITING_EVIDENCE`
- `INCONCLUSIVE`
- `FAILED`
- `BLOCKED`
- `VALIDATED`

Condição:

`VALIDATED(task) ⇔ CriteriaSatisfied(task) ∧ EvidenceVerified(task) ∧ ScopeValid(task)`

A conclusão de uma tarefa técnica não equivale à validação de AGI. A declaração AGI requer protocolo versionado, avaliação independente, reprodução, critérios de generalização, confiabilidade e limites de escopo satisfeitos.

A previsão AVC deve consumir somente medições elegíveis e manter incerteza, proveniência, validade temporal e escopo. Um forecast nunca pode acionar promoção de candidato ou expansão de autoridade.

## 8. Sequência de trabalho

### F0 — Baseline e reconciliação
- Congelar commit, tree, toolchains e workflows.
- Reconciliar `BASELINE_ENV.txt` e relatórios históricos com o código atual.
- Mapear cada componente como `IMPLEMENTED`, `TESTED`, `VERIFIED_IN_SCOPE`, `SKELETON`, `EXPERIMENTAL` ou `NOT_DEMONSTRATED`.
- Executar apenas gates determinísticos apropriados após ambiente local reproduzível.
- Registrar lacunas entre documentação, arquitetura e código.

### F1 — Contratos canônicos de experimento e tarefa
- Manifesto imutável de experimento e artefato.
- Máquina de estados de tarefa.
- Identidade de modelo, código, prompt, ferramentas, datasets, seeds, runtime, avaliador e hardware.
- Invalidação transitiva de evidências.

### F2 — Protocolo de avaliação AGI
- Definições operacionais de generalidade e transferência.
- Tarefas abertas e held-out com custódia independente.
- Horizontes longos e orçamento explícito.
- Robustez, recuperação, autonomia e calibração.
- Protocolo de falsificação e replicação externa.

### F3 — Integração do runtime cognitivo
- Integrar candidatos ao harness sem conceder autoridade.
- Separar treinamento, avaliação, promoção e execução.
- Manter baseline e rollback verificáveis.

### F4 — AVC e Viability Observatory
- Definir proxies, normalização, incerteza e admissibilidade.
- Calcular tendências e mudanças de regime.
- Validar retrospectivamente previsões sem vazamento temporal.
- Publicar forecasts condicionais, não datas categóricas.

### F5 — Governança operacional integrada
- Vincular Operational Envelope, capability, ActionGate, Effect Ledger e monitoramento.
- Confirmar efeitos externos apenas com evidência do resultado.
- Testar contenção e recuperação em ambiente qualificado.

### F6 — Assurance independente
- Pacotes reproduzíveis para avaliadores externos.
- Assinaturas de avaliadores separados do autor e do candidato.
- Replicação cega e relatório de divergências.
- Nenhum status de AGI positivo sem critérios externos previamente definidos.

## 9. Critério de saída de F0

F0 só pode ser encerrado quando houver:

1. manifesto do commit e árvore exatos;
2. inventário reconciliado de módulos e autoridades;
3. matriz de evidências por componente;
4. relatório de testes executados no ambiente declarado;
5. discrepâncias documentais classificadas;
6. lista priorizada de bloqueadores;
7. aprovação humana do baseline antes de qualquer refactor estrutural.

## 10. Não-claims

Este baseline não afirma que:

- AGI ou ASI foram criadas, demonstradas ou validadas;
- RSI geral está demonstrada;
- os módulos cognitivos determinísticos constituem inteligência geral;
- os testes sintéticos representam generalização humana ampla;
- a telemetria prova corretude;
- a prova formal de componentes prova o sistema completo;
- Rattle/AnTT são adequados para produção;
- a arquitetura inteira está implementada ou operacional.

**Veredito F0 inicial:** a base técnica existente é substancial e contém componentes reutilizáveis de cognição, avaliação sintética, governança, evidência e runtime. A integração como Observatório AGI/ASI ainda não está demonstrada. A próxima etapa é reconciliar o baseline e formalizar os contratos transversais antes de alterar o caminho de execução ou promover novos candidatos.
