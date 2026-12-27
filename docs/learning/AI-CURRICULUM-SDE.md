# Currículo de IA: 13 módulos com entregáveis verificáveis

Plano proposto a partir dos 40 subtópicos fornecidos. Este documento organiza
aprendizagem e critérios de aceitação; não afirma que os projetos já foram construídos.
O fio condutor é um assistente de documentos: receber, recuperar, responder,
propor publicação e executar somente após autorização independente.

## Como usar SDE neste percurso

Cada projeto declara objetivo, restrições, avaliador, ponto de aplicação,
evidência e procedimento de alteração. Nem todo conteúdo teórico é um stencil.
Não classificamos módulos inteiros como M0–M3: na convenção MOF, M3 é
meta-metamodelo, não motor de verificação. Um modelo de ML não é automaticamente
uma política; seu resultado pode alimentar uma proposta ou uma avaliação probabilística.
Autorizar ferramentas exige controles próprios sobre identidade, recurso e ação.

Os gates abaixo são exercícios propostos. Limiares numéricos são escolhas
didáticas, versionadas antes da execução; não são padrões de segurança industrial.

## Protocolo operacional: repetição espaçada, recordação ativa e rubrica de checkpoint

Para evitar retenção ilusória e excesso de confiança (calibrado por ECE e pela taxa de
`falsos_aprovados`), cada módulo segue um protocolo operacional fixo composto por quatro
mecanismos complementares:

1. **Cadência de repetição espaçada (`D+1`, `D+3`, `D+7`, `D+21`):**
   - **D+1 (24 h):** recordação sem consulta da estrutura central, invariantes e comandos do módulo.
   - **D+3 (72 h):** reprodução de um caso negativo ou mutante que viola o gate proposto.
   - **D+7 (7 dias):** aplicação cruzada em um cenário do assistente de documentos (sem olhar o gabarito).
   - **D+21 (21 dias):** revisão de consolidação com contraexemplo inédito e checagem de calibração de confiança.
   - **Regra de regressão:** qualquer `falso_aprovado` ou falha no gate reinicia o item para `D+1`.

2. **Protocolo de recordação ativa por `erro_nomeado`:**
   - Todo erro encontrado em revisão, mutação ou execução é catalogado sob um rótulo explícito de `erro_nomeado` (por exemplo: `limite trocado: <= virou <`, `linha removida: faltou um passo`, `retorno fixo: devolve sempre 0`, `negacao removida: caiu o not`).
   - Itens que geraram `falsos_aprovados` entram com prioridade máxima na fila de recordação ativa: antes de consultar a solução, o aprendiz deve nomear o `erro_nomeado`, escrever uma entrada mínima que exponha a falha e declarar sua confiança pré-veredito.
   - **Integração no motor executável:** `work/arkhe-learn-slice/attest_progress.py` (`run_session`, com `policy="spaced"`) já utiliza `SpacedRepetitionScheduler` (`work/arkhe-learn-slice/scheduler.py`), combinando agendamento determinístico SM-2/FSRS-lite, fila prioritária de recordação ativa para `falso_aprovado` e Feynman Gate executável (`verify_feynman_counterexample`); a sessão permanece simulada (`StudentModel`) até integração com aprendizes reais.

3. **Schema obrigatório de checkpoint por módulo (4 cláusulas):**
   Ao concluir cada um dos 13 módulos (`### Módulo 01` a `### Módulo 13`), o checkpoint deve preencher explicitamente as quatro cláusulas abaixo:
   - **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** tarefa concreta de recuperação em cada um dos quatro marcos temporais.
   - **Recordação ativa por `erro_nomeado`:** classes de erro nomeado e critérios de triagem de `falsos_aprovados` sem consulta ao material.
   - **Checkpoint Feynman:** explicação em linguagem simples sem jargão opaco acompanhada de pelo menos um contraexemplo concreto que falsifique um modelo mental ingênuo.
   - **Tensões e paradoxos arquiteturais:** par de forças concorrentes, modo de falha quando um polo domina e invariante que delimita o equilíbrio aceitável.

4. **Rubrica de tensões e paradoxos arquiteturais:**
   - **Polo A vs. Polo B:** explicitar duas propriedades desejáveis que entram em conflito no módulo (por exemplo, conveniência vs. isolamento, expressividade vs. verificabilidade, latência vs. precisão).
   - **Modo de falha dominante:** descrever o que quebra silenciosamente quando se otimiza apenas um dos polos.
   - **Fronteira verificável:** indicar o contrato, gate ou evidência objetiva que impede a degradação silenciosa.

## Os 13 módulos

| Módulo e conteúdos | Entregável | Restrição e gate proposto | Relação com a demo |
|---|---|---|---|
| **01 Python & Fundamentals** — Python, Git, Linux, APIs; estruturas e algoritmos; OOP e engenharia | CLI Python para ler documentos e chamar uma API local; histórico Git e instruções reproduzíveis | Entrada inválida retorna erro sem alteração; executar em ambiente limpo; explicar custo temporal da busca usada | Implementar uma operação, normalizar pedido e separar leitura de escrita |
| **02 Mathematics for AI** — álgebra linear, cálculo; probabilidade, estatística; otimização e gradientes | Notebook com similaridade vetorial, regressão e descida de gradiente | Em pontos suaves, comparar gradiente analítico com diferenças finitas: erro absoluto <= 1e-5 em 10 casos fixos; tratar vetor nulo explicitamente | Fundamentar métricas e reconhecer hipóteses; não equivale a autorização |
| **03 Data Engineering** — NumPy, Pandas, SQL; limpeza; features e pipelines | Pipeline de ingestão com schema, origem, tenant e divisão de dados | Rejeitar campos obrigatórios ausentes; nenhuma identidade de documento cruza treino/teste; repetir ingestão não duplica IDs | Contrato de entrada e snapshot do documento |
| **04 Machine Learning** — regressão, classificação; clustering, árvores; avaliação | Classificador de documentos comparado com baseline; exercício separado de clustering | Congelar split e métrica antes de avaliar; relatório apresenta baseline, resultado, matriz de confusão e limitações; ausência de ganho impede promover o modelo | Avaliação com evidência, sem tratar predição como permissão |
| **05 Deep Learning** — redes, backpropagation; PyTorch ou TensorFlow; transformers e atenção | Rede pequena e exercício de atenção com máscaras | Verificar dimensões, gradientes finitos e pesos de atenção; teste causal não recebe informação de posições futuras; registrar variação entre execuções | Testar invariantes locais da implementação |
| **06 LLM Fundamentals** — tokens, embeddings; arquitetura, contexto; pretraining e fine-tuning | Experimento de tokenização e manifesto de modelo/tokenizer/configuração | Exercitar limite de contexto e tratamento de excesso; registrar versões e tokens; comparar conceitualmente pretraining e ajuste | Identificar configuração avaliada e limites de capacidade |
| **07 Prompt Engineering & APIs** — prompts, saída estruturada; funções e ferramentas; custo | Chatbot que produz resposta estruturada ou proposta de ferramenta | Saída malformada não executa ferramenta; impor teto de tokens e chamadas; registrar custo medido ou estimativa identificada | Modelo propõe pedido; aplicação independente valida e executa |
| **08 RAG & Vector Databases** — chunks, embeddings; busca vetorial/híbrida; avaliação | Recuperador com corpus sintético, ACL por tenant e referências | Em 20 consultas rotuladas, recall@5 >= 0,80 como alvo didático; zero documentos de outro tenant nos testes; medir recuperação e resposta separadamente | Snapshot de documentos e versões do índice; revalidar ACL antes do acesso/efeito |
| **09 Fine-Tuning & Optimization** — SFT, LoRA, QLoRA; quantização, GPU; comparação com RAG | Experimento controlado base vs RAG; ajuste/quantização opcional com orçamento declarado | Comparar qualidade, latência e memória no mesmo conjunto retido; promover somente se cumprir limites pré-definidos; não chamar planejamento de treino executado | Troca de modelo segue seu contrato; mudança de modelo não é automaticamente mudança de política |
| **10 AI Agents** — ferramentas e workflows; memória e estado; MCP e aprovação humana | Agente que propõe publicação com máquina de estados e adaptador de ferramenta | Sem aprovação não publica; aprovação vincula ação, recurso e revisão; testar revogação, replay, colisão e estado desatualizado | Correspondência direta com evaluate/apply, proveniência e OperationId |
| **11 AI Security & Evaluation** — alucinações e benchmarks; injeção e vazamento; guardrails e testes | Conjunto versionado de ataques, respostas esperadas e regressões | Testar instrução maliciosa em documento, tentativa de ferramenta não autorizada e acesso cruzado; zero efeitos proibidos nos casos executados; informar cobertura | Casos negativos e inspeção do estado, além do log BLOCKED |
| **12 MLOps & Deployment** — FastAPI, Docker, CI/CD; cloud; monitoramento e versões | API empacotada, pipeline de testes, manifesto e ensaio de rollback; deploy cloud em ambiente autorizado | CI barra regressões; ensaio comprova retorno à versão anterior; falha de avaliador impede efeito; verificar durabilidade antes de alegar prontidão operacional | Evoluir além da memória local: transações, evidência durável e recuperação |
| **13 Real-World Projects** — chatbot, RAG, agente e sistema operacional | Quatro incrementos do mesmo assistente, com relatório por versão | Cada incremento satisfaz os contratos abaixo; relatório inclui comando, ambiente, artefatos, métricas e falhas; só chamar produção após qualificação explícita | Reunir restrição, avaliação, aplicação e evidência ponta a ponta |

## Checkpoints operacionais por módulo (01–13)

Cada módulo abaixo concretiza as 4 cláusulas obrigatórias definidas na seção operacional. Qualquer `falso_aprovado` observado em revisão reinicia o item para `D+1`.

### Módulo 01 — Python & Fundamentals

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, reescrever de memória a CLI de leitura de documentos e o tratamento de erro sem mutação; em `D+3`, introduzir um caso inválido que tenta misturar leitura e escrita e validar rejeição; em `D+7`, explicar sem consulta o custo assintótico da busca usada; em `D+21`, reproduzir a execução em ambiente limpo e recalibrar a confiança pré-veredito.
- **Recordação ativa por `erro_nomeado`:** nomear sem consulta falhas como `limite trocado: <= virou <`, `indice deslocado: acessa a posicao seguinte`, `linha removida: faltou um passo` e `retorno fixo: devolve sempre 0`, gerando uma entrada mínima que exponha cada `falso_aprovado` antes de rodar o teste.
- **Checkpoint Feynman:** explicar a um iniciante por que separar leitura de escrita evita efeitos colaterais silenciosos e apresentar um contraexemplo em que uma função de consulta altera o estado em disco ao receber um caminho malformado.
- **Tensões e paradoxos arquiteturais:** rapidez de prototipação em script único vs. isolamento reproduzível por contrato; quando a conveniência domina, entradas inválidas corrompem estado local silenciosamente; fronteira verificável é o gate de erro sem mutação em ambiente limpo.

### Módulo 02 — Mathematics for AI

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, derivar no papel o gradiente analítico da regressão linear e a fórmula da similaridade de cosseno; em `D+3`, verificar por diferenças finitas com tolerância `<= 1e-5` sem consultar o notebook; em `D+7`, resolver um exercício de vetor nulo e passo de gradiente divergente; em `D+21`, revisar calibração de hipóteses probabilísticas em um novo conjunto de 10 casos fixos.
- **Recordação ativa por `erro_nomeado`:** catalogar e evocar `operacao trocada: + virou -`, `constante deslocada: 0 virou 1`, `divisao por norma nula` e `passo instavel na descida de gradiente`, priorizando qualquer `falso_aprovado` em que a perda pareça cair por erro de sinal.
- **Checkpoint Feynman:** explicar sem jargão o que significa um gradiente apontar a direção de maior crescimento e oferecer um contraexemplo de função não suave ou vetor nulo onde a derivada analítica ou a similaridade de cosseno falha.
- **Tensões e paradoxos arquiteturais:** rigor numérico e estabilidade vs. simplicidade algébrica; quando a simplicidade ignora condicionamento numérico, divisões por zero ou passos excessivos produzem `NaN` silenciosos; fronteira verificável é o erro absoluto `<= 1e-5` contra diferenças finitas e o tratamento explícito de vetor nulo.

### Módulo 03 — Data Engineering

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, reconstruir o schema de ingestão com origem, tenant e chave de idempotência; em `D+3`, injetar registros duplicados e campos obrigatórios ausentes para testar rejeição; em `D+7`, auditar a fronteira treino/teste em um novo lote sintético; em `D+21`, executar reingestão repetida e conferir invariância de contagem e snapshot.
- **Recordação ativa por `erro_nomeado`:** evocar `pertinencia invertida: in virou not in`, `vazamento de documento entre treino e teste`, `duplicacao em reingestao` e `tenant ausente no contrato`, exigindo entrada mínima de falha para cada `falso_aprovado`.
- **Checkpoint Feynman:** explicar em linguagem cotidiana por que a mesma identidade de documento não pode aparecer no treino e no teste e dar um contraexemplo em que uma métrica artificialmente alta desaba ao receber documentos inéditos.
- **Tensões e paradoxos arquiteturais:** ingestão permissiva para não perder dados vs. validação estrita de schema e isolamento; quando a permissividade domina, registros malformados contaminam splits e tenants; fronteira verificável é a rejeição fail-closed de campos ausentes e zero interseção de IDs entre treino e teste.

### Módulo 04 — Machine Learning

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, descrever o protocolo de congelamento de split e métrica antes do treino; em `D+3`, interpretar uma matriz de confusão com classes desbalanceadas sem consulta; em `D+7`, comparar o classificador com uma baseline trivial e justificar promoção ou bloqueio; em `D+21`, revisar um caso de sobreajuste em clustering e classificação com nova semente.
- **Recordação ativa por `erro_nomeado`:** recuperar `comparacao invertida: > virou <` na seleção de limiar, `vazamento de normalizacao antes do split`, `promocao sem ganho sobre baseline` e `predicao tratada como permissao`, registrando confiança pré-veredito para cada `falso_aprovado`.
- **Checkpoint Feynman:** explicar por que um classificador com 95% de acurácia pode ser inútil e construir um contraexemplo com classe rara (5% positivos) no qual prever sempre a classe majoritária atinge a mesma acurácia sem aprender nada.
- **Tensões e paradoxos arquiteturais:** complexidade do modelo (viés baixo) vs. generalização e auditabilidade (variância controlada); quando a complexidade domina sem baseline congelada, o modelo memoriza ruído e não melhora a decisão; fronteira verificável é o relatório com baseline, matriz de confusão e bloqueio de promoção sem ganho real.

### Módulo 05 — Deep Learning

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, desenhar o fluxo de dimensões dos tensores na atenção com máscara causal; em `D+3`, criar um teste que verifica se a posição `t` muda quando `t+1` é perturbada; em `D+7`, reproduzir a checagem de gradientes finitos e variação entre sementes; em `D+21`, depurar uma máscara causal invertida sem consultar anotações.
- **Recordação ativa por `erro_nomeado`:** nomear `comparacao invertida: <= virou >=` na máscara triangular, `vazamento de tokens futuros na atencao`, `gradiente nao finito (NaN/Inf)` e `dimensao silenciosamente transmitida por broadcast`, priorizando `falsos_aprovados` onde a perda de treino cai artificialmente.
- **Checkpoint Feynman:** explicar de forma acessível o que a máscara causal impede durante o treino de um Transformer e mostrar um contraexemplo no qual alterar o último token da entrada altera a saída da primeira posição, provando vazamento temporal.
- **Tensões e paradoxos arquiteturais:** capacidade expressiva profunda vs. estabilidade de gradientes e invariantes determinísticos; quando a profundidade cresce sem invariantes de máscara e norma, o treino converge para atalhos inválidos; fronteira verificável é o teste causal de zero dependência futura e registro de variação entre execuções.

### Módulo 06 — LLM Fundamentals

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, listar os campos obrigatórios do manifesto de modelo/tokenizer/configuração; em `D+3`, exercitar um texto acima da janela de contexto e inspecionar truncamento ou erro; em `D+7`, comparar conceitualmente pré-treino e ajuste fino sem consulta; em `D+21`, validar o impacto de troca de tokenizer na contagem de tokens em entradas multilíngues.
- **Recordação ativa por `erro_nomeado`:** evocar `truncamento silencioso de contexto`, `divergencia de versao de tokenizer`, `limite trocado: <= virou <` no teto de tokens e `confusao entre capacidade de pretraining e aderencia de ajuste`, exigindo caso mínimo para cada `falso_aprovado`.
- **Checkpoint Feynman:** explicar por que o mesmo texto consome quantidades diferentes de tokens em idiomas distintos e apresentar um contraexemplo em que uma regra crítica colocada no fim do prompt desaparece por truncamento silencioso da janela de contexto.
- **Tensões e paradoxos arquiteturais:** janela de contexto extensa vs. custo quadrático de atenção e degradação de recuperação no meio do contexto; quando se empilha texto sem política de excesso, instruções críticas são descartadas sem alerta; fronteira verificável é o manifesto versionado e o tratamento explícito de excesso de contexto.

### Módulo 07 — Prompt Engineering & APIs

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, reescrever o contrato de saída estruturada e o teto de tokens/chamadas; em `D+3`, submeter JSON malformado e argumentos fora do schema para provar que nenhuma ferramenta executa; em `D+7`, calcular o custo real e estimado de uma sessão do chatbot; em `D+21`, revisar a separação entre proposta do modelo e validação da aplicação com um novo schema de ferramenta.
- **Recordação ativa por `erro_nomeado`:** catalogar `negacao removida: caiu o not` na validação do schema, `execucao de ferramenta com saida malformada`, `ausencia de teto de chamadas` e `custo nao contabilizado`, tratando todo `falso_aprovado` com entrada reprodutível.
- **Checkpoint Feynman:** explicar a diferença entre um modelo propor uma chamada de ferramenta e a aplicação autorizar sua execução, apresentando um contraexemplo em que o modelo devolve um JSON válido sintaticamente, porém com ação ou parâmetro proibido pela política local.
- **Tensões e paradoxos arquiteturais:** flexibilidade conversacional do prompt vs. determinismo de contrato estruturado; quando o prompt assume papel de validador de segurança, variações de redação disparam chamadas indevidas; fronteira verificável é a rejeição fail-closed de saída malformada e o teto rígido de tokens e chamadas.

### Módulo 08 — RAG & Vector Databases

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, descrever o pipeline de chunking, versão do índice e filtro de ACL por tenant; em `D+3`, rodar uma consulta cruzada entre tenants para confirmar zero vazamento; em `D+7`, medir `recall@5` nas 20 consultas rotuladas separando recuperação de geração; em `D+21`, revalidar ACL após atualização simulada de permissão em snapshot anterior.
- **Recordação ativa por `erro_nomeado`:** evocar `pertinencia invertida: in virou not in` no filtro de tenant, `vazamento cross-tenant no indice vetorial`, `avaliacao misturada de recuperacao e resposta` e `ACL nao revalidada antes do efeito`, priorizando `falsos_aprovados` com citação aparentemente plausível.
- **Checkpoint Feynman:** explicar por que uma resposta bem escrita pode estar errada mesmo com o documento certo no banco e dar um contraexemplo em que o recuperador falha no `top-k` ou retorna um chunk de outro tenant, provando a necessidade de avaliar recuperação e ACL separadamente.
- **Tensões e paradoxos arquiteturais:** revocação semântica ampla (`recall@5`) vs. isolamento estrito de tenant e frescor de ACL; quando a busca vetorial filtra permissões apenas após o ranqueamento ou usa índice obsoleto, documentos revogados vazam; fronteira verificável é zero documentos de outro tenant e `recall@5 >= 0,80` medido isoladamente.

### Módulo 09 — Fine-Tuning & Optimization

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, distinguir sem consulta SFT, LoRA, QLoRA, quantização e RAG; em `D+3`, comparar qualidade, latência e memória entre modelo base e RAG no mesmo conjunto retido; em `D+7`, revisar critérios de promoção e orçamento declarado de GPU; em `D+21`, auditar um plano de ajuste para garantir que planejamento não seja relatado como treino executado.
- **Recordação ativa por `erro_nomeado`:** recordar `comparacao em conjuntos diferentes`, `promocao acima do orcamento de latencia/memoria`, `planejamento declarado como treino concluido` e `troca de pesos tratada como mudanca de politica`, registrando confiança antes da verificação.
- **Checkpoint Feynman:** explicar quando vale usar RAG em vez de fine-tuning para atualizar conhecimento factual e apresentar um contraexemplo em que um modelo ajustado por LoRA memoriza dados desatualizados e continua violando a política de autorização.
- **Tensões e paradoxos arquiteturais:** eficiência de memória/latência via quantização e adaptadores vs. fidelidade e estabilidade de calibração; quando se otimiza apenas custo de inferência, a degradação silenciosa eleva erros em casos de borda; fronteira verificável é a comparação controlada no mesmo conjunto retido sob limites pré-definidos.

### Módulo 10 — AI Agents

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, desenhar a máquina de estados de proposta, aprovação vinculada e execução; em `D+3`, testar revogação, replay e revisão desatualizada contra o adaptador de ferramenta; em `D+7`, mapear cada transição para `evaluate/apply`, proveniência e `OperationId`; em `D+21`, simular colisão concorrente de aprovações sem consultar o código.
- **Recordação ativa por `erro_nomeado`:** nomear `aprovacao desvinculada de recurso/revisao`, `replay aceito sem checagem de OperationId`, `estado desatualizado nao rejeitado` e `MCP confundido com autoridade de autorizacao`, priorizando qualquer `falso_aprovado` de publicação sem aprovação válida.
- **Checkpoint Feynman:** explicar por que MCP é apenas uma interface de transporte e não um mecanismo de autorização, trazendo um contraexemplo em que uma aprovação antiga é reaplicada sobre uma revisão alterada do documento caso o vínculo `(ação, recurso, revisão)` não seja verificado.
- **Tensões e paradoxos arquiteturais:** autonomia operacional do agente vs. aprovação humana vinculada e idempotência; quando a autonomia ignora estado e revogação, ações irreversíveis ocorrem fora de escopo; fronteira verificável é zero publicação sem aprovação vinculada e rejeição comprovada de replay, revogação e revisão obsoleta.

### Módulo 11 — AI Security & Evaluation

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, listar as classes de ataque do conjunto versionado (injeção indireta, ferramenta não autorizada, acesso cruzado); em `D+3`, executar um ataque embutido em documento e inspecionar o estado final além do log `BLOCKED`; em `D+7`, relatar cobertura e lacunas conhecidas sem extrapolar garantia global; em `D+21`, criar uma nova variante adversarial de regressão e testar calibração de detecção.
- **Recordação ativa por `erro_nomeado`:** evocar `injecao indireta em documento aceita como instrucao`, `efeito colateral apesar de log BLOCKED`, `cobertura omitida no relatorio` e `negacao removida: caiu o not` no guardrail, exigindo prova de estado inalterado em cada `falso_aprovado`.
- **Checkpoint Feynman:** explicar por que um log dizendo `BLOCKED` não basta para provar segurança e oferecer um contraexemplo em que o guardrail registra bloqueio na saída textual, mas uma chamada de ferramenta já alterou o banco de dados antes da checagem.
- **Tensões e paradoxos arquiteturais:** defesa em profundidade fail-closed vs. taxa de falsos positivos e utilidade do assistente; quando o bloqueio é superficial ou apenas lexical, ataques indiretos contornam o filtro; fronteira verificável é zero efeitos proibidos inspecionados diretamente no estado e declaração explícita de cobertura.

### Módulo 12 — MLOps & Deployment

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, revisar o empacotamento FastAPI/Docker, manifesto de versão e portões de CI; em `D+3`, executar um ensaio real de rollback para a versão anterior e validar integridade; em `D+7`, simular indisponibilidade do avaliador para provar bloqueio de efeito; em `D+21`, auditar evidência durável após reinício do serviço fora da memória local.
- **Recordação ativa por `erro_nomeado`:** recordar `falha de avaliador em modo fail-open`, `rollback nao ensaiado`, `estado critico apenas em memoria volatil` e `regressao nao barrada no CI`, exigindo evidência de recuperação para cada `falso_aprovado`.
- **Checkpoint Feynman:** explicar por que um serviço que funciona em memória local não está pronto para operação real e apresentar um contraexemplo em que o reinício do processo durante uma publicação apaga o histórico de autorização e permite duplicação ou perda de trilha de auditoria.
- **Tensões e paradoxos arquiteturais:** velocidade de entrega contínua vs. reversibilidade garantida e durabilidade de evidência; quando o deploy prioriza velocidade sem ensaio de rollback e sem falha fechada do avaliador, incidentes viram corrupção persistente; fronteira verificável é CI bloqueante, ensaio de rollback comprovado e falha de avaliador impedindo efeito.

### Módulo 13 — Real-World Projects

- **Cadência de repetição espaçada (D+1, D+3, D+7, D+21):** em `D+1`, revisar o mapeamento dos seis contratos (Dados, Modelo, Recuperação, Ação, Avaliação, Operação) nos quatro incrementos; em `D+3`, auditar um relatório de versão conferindo comando, ambiente, artefatos, métricas e falhas; em `D+7`, executar `examples/sde-publication` e apontar exatamente o que ela prova e o que não prova; em `D+21`, revisar critérios de qualificação antes de declarar qualquer incremento candidato a produção.
- **Recordação ativa por `erro_nomeado`:** evocar `alegacao de producao sem qualificacao explicita`, `contrato inconsistente entre modulos`, `demo local extrapolada como prova de RAG` e `falhas omitidas no relatorio de versao`, priorizando `falsos_aprovados` de escopo inflado.
- **Checkpoint Feynman:** explicar por que validar a demo `examples/sde-publication` em processo único não valida automaticamente o assistente RAG em produção e construir um contraexemplo onde o contrato de ação funciona localmente, mas falha sob concorrência, isolamento de tenant e dados externos maliciosos.
- **Tensões e paradoxos arquiteturais:** integração ponta a ponta de múltiplos subsistemas vs. verificabilidade independente de cada contrato; quando os seis contratos são fundidos em uma afirmação genérica de "sistema pronto", falhas de fronteira ficam invisíveis; fronteira verificável é o relatório versionado por incremento com evidência reproduzível e qualificação explícita de todos os gates.

## Sequência por dependências

- Base: 01; 02 e 03 podem avançar em paralelo após fundamentos suficientes de Python.
- Aprendizagem: 04 após 02/03; 05 após fundamentos de 02/04; 06 após introdução a 05.
- Aplicações: 07 após 01/06; 08 após 03/06/07; 10 após 07 e introdução ao 11.
- Experimentos de ajuste: 09 após 03/05/06 e uma baseline avaliada; não bloqueia um primeiro RAG.
- Segurança/testes do 11 começam no 01 e acompanham 07/08/10; não esperar terminar o currículo.
- Operação do 12 cresce com os projetos do 13. Os projetos começam pequenos no 07.

Essa ordem é um grafo de pré-requisitos, não uma sequência global imutável.

## Contratos do projeto integrado

| Contrato | Conteúdo versionado | Quem aplica | Evidência mínima |
|---|---|---|---|
| Dados | Schema, origem, retenção, tenant, split e regras de tratamento | Ingestão e armazenamento | IDs aceitos/rejeitados, versão e resumo do conjunto |
| Modelo | Modelo/tokenizer, contexto, configuração e capacidades avaliadas | Adaptador de inferência | Identificadores, configuração, consumo e falhas |
| Recuperação | Corpus, índice, chunking, ACL e critérios de relevância | Serviço de busca e acesso aos documentos | Referências autorizadas e métricas em consultas rotuladas |
| Ação | Identidade, recurso, ação, aprovação, snapshot e idempotência | Serviço proprietário da operação | Pedido, regra, decisão, efeito e estados comparáveis |
| Avaliação | Dataset, métricas, limiares e casos adversariais | Harness e gate de promoção | Resultados por caso, versão, regressões e limitações |
| Operação | Orçamento, prazo, disponibilidade, recuperação e rollback | Runtime e pipeline | Trace, versões, falhas e ensaios de recuperação |

Esses contratos podem referenciar-se; não precisam caber num JSON único. Sua
consistência precisa ser verificada, e não presumida pela metáfora de stencil.

## Quatro projetos e suas saídas

1. **Chatbot:** saída estruturada, erros e orçamento controlados. Evidência: pedidos
   de teste, validação da resposta e consumo. Não adicionar ferramentas de escrita ainda.
2. **RAG:** ingestão, busca e citações com isolamento de tenant. Evidência: consultas,
   documentos recuperados, métricas de recuperação e avaliação das respostas.
3. **Agente:** proposta de publicação integrada a uma autoridade independente.
   Evidência: autorização válida, negativa, indisponibilidade, revisão alterada,
   revogação de permissão e replay. MCP é uma interface, não a autorização.
4. **Sistema candidato a produção:** empacotamento, autenticação, evidência durável,
   concorrência, recuperação, monitoramento e rollback. Evidência: testes no ambiente
   alvo e resultados dos ensaios; aprovação de todos os gates definidos para o contexto.

## Liderança Epistêmica & Post-mortem sem Culpa

Revisões técnicas, decisões de arquitetura e análises de incidentes ou `falsos_aprovados` recorrentes seguem um protocolo verificável de liderança epistêmica sem culpa, focado em calibrar julgamento coletivo e preservar evidências (sem sobrepor métricas de fluxo ou DORA):

- **Separação fato vs. hipótese:** todo relato de incidente, revisão de gate ou decisão técnica distingue explicitamente fatos observáveis e reproduzíveis (comandos, entradas, saídas, digests e estados) de hipóteses causais ainda não testadas, proibindo apresentar inferência como prova.
- **Registro de dissenso produtivo e alternativa minoritária:** quando houver divergência técnica relevante sobre tradeoffs, limiares ou segurança, a alternativa minoritária, seus argumentos mais fortes (*steelman*) e as condições que a fariam prevalecer devem ser registrados no artefato da decisão antes do encerramento.
- **Dono de mitigação e risco residual explícito:** toda falha sistêmica ou exceção aceita nomeia um único responsável pela ação de mitigação, o prazo ou critério de encerramento verificável e o risco residual que permanece aberto após a mitigação.
- **Gatilho de escalonamento:** definir de antemão o limiar objetivo que interrompe a autonomia local e aciona escalonamento imediato (por exemplo: reincidência de `falso_aprovado` em gate crítico, violação de isolamento entre tenants, regressão de invariante ou falha do avaliador).

## Ponto de partida executado

A demo `examples/sde-publication` já exercita a parte de publicação no mesmo
processo. Não inclui LLM, RAG, autenticação real ou armazenamento durável.

```powershell
node --test examples/sde-publication/publication.test.mjs
node examples/sde-publication/demo.mjs
```

Sua validade não demonstra automaticamente a validade de um RAG: o RAG acrescenta
qualidade de recuperação, correção de resposta, isolamento e dados externos.
A demo serve como referência local para o contrato de ação e seu registro.
