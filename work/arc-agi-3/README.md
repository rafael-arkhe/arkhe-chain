## Proposer com JSON Schema

134 testes passaram. 3 respostas completas válidas/tipadas chegaram ao replay; 3 falharam por retornar identidade. 1 erro operacional CUDA. Veja [LOCAL-PROPOSER-SCHEMA-v1.md](LOCAL-PROPOSER-SCHEMA-v1.md).

## Proposer local: exemplos genéricos

129 testes passaram. Nova condição de prompt: 4 respostas reais, 4 rejeições estruturais, 0 replay. Veja [LOCAL-PROPOSER-EXAMPLES-v1.md](LOCAL-PROPOSER-EXAMPLES-v1.md).

## Proposer real local

Ollama conectado ao ciclo DSL: 4 chamadas, 3 respostas rejeitadas no parser e 1 erro operacional; nenhum replay PASS. 127 testes passaram. Veja [LOCAL-PROPOSER-v1.md](LOCAL-PROPOSER-v1.md).

## Interface de propostas DSL

Parser e ciclo de reparo pelo treino implementados; 125 testes passaram. Controle com fixture conhecida, sem chamadas LLM. Veja [DSL-PROPOSAL-INTERFACE-v1.md](DSL-PROPOSAL-INTERFACE-v1.md).

## Busca tipada do DSL

117 testes passaram. Dois controles de síntese executados: busca incompleta na geração, até tamanho 5 concluído; nenhum programa recuperado. Veja [FINITE-DSL-SEARCH-v1.md](FINITE-DSL-SEARCH-v1.md).

## Interpretador do DSL: controles dinâmicos

Add saturado e interpretador restrito implementados. 113 testes passaram; controles de clique, movimento e memória executados manualmente. Busca ainda não implementada. Veja [FINITE-DSL-RUNTIME-v1.md](FINITE-DSL-RUNTIME-v1.md).

## Probe de transição com contexto local

Variante offline e controles de movimento/bloqueio e modo oculto. Veja [CONTEXT-PROBE-v1.md](CONTEXT-PROBE-v1.md).

## Diagnóstico de máscaras v3

Resumo exploratório com alvos fixos, perda seletiva e quatro controles sintéticos. 57 testes passaram. Veja [MASK-DIAGNOSTIC-v3.md](MASK-DIAGNOSTIC-v3.md). Nenhuma máscara promovida à política ativa.

# ARC-AGI-3: preparação da linha de base local

## Diagnóstico agrupado OOF de máscaras v2

[MASK-DIAGNOSTIC-v2.md](MASK-DIAGNOSTIC-v2.md) adiciona dobras agrupadas, bootstrap condicional
pareado, alvos fixos completo/núcleo e controles positivo/negativo. O controle negativo
mostra uma interseção comum aprendida ocultando um erro genuíno de predição,
portanto esse alvo é auxiliar e nunca agregado. Resultados em cinco dobras no arquivo existente
mostram ganhos de núcleo fixo em `vc33`, mas perdas de quadro completo para `border-2`; `ls20` permanece inalterado.
Nenhuma máscara ou nova política foi promovida. Cinquenta e dois testes Python passam.

## Diagnóstico agrupado de máscaras por script do usuário

[MASK-DIAGNOSTIC-v1.md](MASK-DIAGNOSTIC-v1.md) documenta a adaptação corrigida
do script JSONL fornecido: transições consecutivas, ações seguras por coordenadas,
holdouts de episódio/nível, prevenção de vazamento de fronteira, máscaras de variância apenas no treino,
atribuição de conflito específica por ação e separação de alvos completo/retido.
Asserções sintéticas passam e o arquivo existente de cinco seeds foi analisado sem
novas ações no ambiente. A política ao vivo permanece inalterada; 47 testes passam.

## Controle positivo de translação e inspeção de extração

Veja [TRANSLATION-DIAGNOSIS-v1.md](TRANSLATION-DIAGNOSIS-v1.md). O controle medido 10x10
prediz 8/8 transições de treino e 16/16 em posições não vistas. Adicionar um
movimento bloqueado produz abstenção mesmo com extração estável. Modelos originais `ls20`
abstêm-se em toda consulta de treino e teste; pares selecionados de quadros arquivados
mostram a mesma região candidata movendo +5 ou permanecendo parada para a ação 4. Isso
sustenta testar dinâmica condicional sem reivindicar precisão global do extrator.
A execução bem-sucedida é `output/arc3-translation-diagnosis-20261027-r2`; 39 testes
passam. O agente ao vivo, os modelos congelados originais e o estado no Kaggle permanecem inalterados.

## Ablação offline de máscara de borda

Veja [BORDER-MASK-PROBE-v1.md](BORDER-MASK-PROBE-v1.md) para as verificações de fonte
primária, 24 resultados de configuração em traços longos e 120 em traços curtos e controle
de persistência na mesma consulta. Uma máscara de borda de duas linhas mal comprime `ls20` e comprime
fortemente `vc33`; melhorias de predição em alvo retido não estabelecem
equivalência de estado completo nem ganhos de política. Fragmentação lógica permanece indefinida.
Nenhuma política ao vivo, gate ou notebook Kaggle foi alterado. Trinta testes Python passam.

## Sonda offline de modelo de regiões

Veja [OBJECT-PROBE-v1.md](OBJECT-PROBE-v1.md) para o modelo candidato executado de prefixo
congelado de translações de regiões de paleta. Ele não emitiu predições em
9864 consultas de sufixo: `ls20` não tinha regras consistentes e suficientemente suportadas de
translação não nula, e ações de clique em `vc33` não eram suportadas. Este é um resultado
negativo de modelo candidato, não uma mudança de política ao vivo, validação semântica de objetos,
medição de fragmentação ou benchmark privado. As saídas estão em
`output/arc3-object-probe-v1-20261027`; 26 testes Python passam.

## Perfil atual do gravador

O agente ao vivo agora é `arc-observation-explorer-v2-recorder`. Veja
[RECORDER-v2.md](RECORDER-v2.md) para a separação implementada política/modelo/gravador,
journal de predição pré-despacho, snapshots recuperáveis de pixels com hash, denominadores
explícitos de métricas, sonda nativa de vínculo e matriz concluída de orçamentos 80/200/1000/5000.
Este perfil mais recente é preparado localmente, não enviado nem submetido ao
Kaggle. A versão 1 privada histórica no Kaggle permanece o perfil anterior.

## Integração experimental Arkhe (2026-10-27)

O primeiro explorador apenas por observação é `arkhe_agent.py`, independente da
linha de base oficial histórica abaixo. Ele constrói um grafo de transições observadas de
estado de pixel, escolhe ações legais não tentadas e busca arestas aprendidas em direção a
ações inexploradas. Candidatos de clique vêm de componentes visíveis de paleta mais
uma grade grossa. Não contém estratégia por ID de jogo, rotas resolvidas, introspecção de motor
ou LLM. Ainda não implementa descoberta aprendida de objetivos, abstração causal
nem os módulos de modelo de mundo/aprendizado das crates cognitivas existentes do Arkhe.

`arc_action_gate.rs` é um adaptador nativo real para `ContainmentGate` com
`DevPolicyResolver`, `WorkIntent` canônico e `WorkerExecutionRecord` não assinado,
seguido de releitura em `WormGraph` em memória. Preflight é obrigatório antes do despacho;
`record` vincula o desfecho reportado pelo host. Falha na ponte é fatal, sem fallback
silencioso. Trata-se de política de simulação não protegida, não sandbox de produção,
trajetória assinada, admissão durável, checkpoint externo ou atestação de execução.
A cadeia de hash JSONL em Python é gerada pelo host e não assinada.

`evaluate_arkhe.py` compara um controle aleatório com seed usando as mesmas ações candidatas
anunciadas com a política de fronteira, e a política de fronteira com o
observador nativo. Cada agente/jogo recebe memória limpa e um orçamento exato de despacho.
A seed controla a política, não uma seed do motor verificada de forma independente.
O controle aleatório não é o starter aleatório oficial histórico.

Smoke público real: `output/arc3-arkhe-paired-20261027-r2/report.json`.
Seis execuções concluídas, cada uma com exatamente 80 ações. Aleatório: `ls20=0` níveis, `vc33=1`;
fronteira: ambos 0; fronteira+nativo: ambos 0. As duas trajetórias de fronteira coincidem
exatamente com observador ligado/desligado. Este resultado de desenvolvimento com uma única seed e dois jogos
não mostra vantagem de política. A identidade por estado de pixel é excessivamente granular para muitas
revisitas (80 estados observados em `ls20`), limitando a utilidade do grafo.
A primeira execução está retida separadamente como `FAILED` porque a construção numérica de `GameAction`
era incompatível com o SDK; a versão corrigida resolve por nome.

Sete testes Python e dois testes de exemplo nativo passaram. A verificação de traços verifica
continuidade de hash do host, orçamentos de passos e consistência de entrada intent/worker; não
atesta o ambiente de forma independente, não verifica assinaturas nem avalia semântica.

Ponte Linux compilada em WSL Ubuntu com Rust 1.96.0, `cargo build --locked`, diretório
target separado `/home/arkhen/.cache/arkhe-arc3-target` e depois stripped. Depende
de `glibc`/`libm`/`libgcc`, logo execução no Kaggle é necessária para validação de compatibilidade.
`build_arkhe_notebook.py` embute o binário comprimido com XZ (o notebook inicial com gzip
excedeu o limite de 1 MB de código-fonte do Kaggle). O notebook privado CPU/offline
executa autotestes nativos de allow/record/emergency-stop mesmo em modo commit; o jogo real
permanece no caminho de reexecução do gateway da competição. Nenhuma assinatura de produção
ou Ollama local está embutido. A submissão histórica da linha de base é `57682958`,
`COMPLETE` com pontuação pública `0.00`; ela não continha esta integração nativa.

O notebook privado `henark/arkhe-arc3-native-explorer`, versão 1, concluiu
com sucesso no Kaggle. O `native-selftest.json` baixado reporta `PASS` e o
hash esperado do binário. Digests de intent/worker em fixture fixa coincidem no Windows, Linux
e Kaggle. A evidência está em `output/arc3-native-kaggle-v1/integration-receipt.json`.
Isso confirma compatibilidade do runtime nativo e verificações de bootstrap, não jogo
oculto. Nenhuma submissão de competição deste novo perfil foi enviada: vantagem local de política
não foi demonstrada. O novo agente não é a arquitetura cognitiva completa do Arkhe,
e o papel de observador do gate não melhora sua política por si só.

### Auditoria pós-hoc de exploração

`analyze_exploration.py` analisa traços existentes sem alterar a política nem
despachar mais ações. Dois testes diagnósticos passaram. Os resultados estão em
`output/arc3-arkhe-paired-20261027-r2/exploration-diagnostics.json`.
A taxa de repetição (pares exatos repetidos estado-origem/ação divididos por ações não-reset)
é 0 em todos os seis traços, incluindo o controle aleatório. Coordenadas fazem
parte da identidade do clique. `ls20` tem 80 hashes distintos de origem em 80 ações para ambas as
políticas. `vc33` tem 77 hashes de origem em 79 ações não-reset na fronteira e 78 para
o controle aleatório. O `vc33` aleatório completa um nível pela primeira vez no despacho 60.

Logo colapso por repetição exata de estado não é observado, e repetição zero não
é evidência suficiente de exploração útil. Repetição semântica pode permanecer
oculta pela identidade excessivamente fina de estado de pixel; nenhuma atribuição causal a HUD/animação
foi estabelecida porque esses traços retêm hashes, não quadros completos.
O explorador atual já possui um grafo de transições observadas e BFS de fronteira.
Capacidades ausentes incluem abstração validada de estado, dinâmica de objetos,
inferência de objetivos e predição em transições não vistas. Uma seed pública não
estabelece superioridade ou inferioridade estatística de nenhuma política. A sobrecarga nativa de tempo
está medida (aproximadamente 27/29 s contra 0,8/1,4 s), de modo que integração funcional
não estabelece que ela não possa virar gargalo de tempo de parede.

Validação futura de modelos deve distinguir ajustar/reproduzir transições observadas
de predizer transições held-out. Exigir predição precisa para cada
ação exploratória impediria sondar dinâmicas desconhecidas; exploração delimitada
deve ter uma política explícita em vez de tratar confiança como prova.

O analisador expandido agora grava `exploration-diagnostics-v2.json`, retendo
o primeiro relatório. Seis testes diagnósticos passam. Ele separa pares repetidos origem/ação,
triplas exatas repetidas de transição, novos desfechos para pares já vistos,
cobertura de estado-origem, novidade de pares e níveis normalizados por 100 despachos totais.
Repetir uma tripla conhecida não é classificado como estar travado: pode ser navegação
ou confirmação. Sob essas definições, repetições de mesmo desfecho são um subconjunto de
repetições de par, e novidade de pares iguala um menos a taxa de repetição de pares. Essas métricas
não podem ser tratadas como evidência independente de aprendizado.

Um `TransitionModel` empírico apenas diagnóstico prediz antes de incorporar cada
desfecho atual, abstendo-se em pares desconhecidos ou modas empatadas. Todos os seis traços reais
têm novidade de pares 1,0 e cobertura de predição 0,0, logo o erro de predição é nulo
(não zero). Trata-se de diagnóstico por consulta exata sem generalização para pares não vistos,
não de uma nova política ao vivo, abstração de estado held-out ou modelo semântico verificado.
Níveis normalizados/100 ações são 1,25 para `vc33` aleatório e zero para as demais execuções;
isto é normalização aritmética de execuções de 80 ações, não medição de 100 ações.
Nenhuma política, binário nativo ou notebook Kaggle foi alterado para esta análise.

Fronteiras arquiteturais permanecem explícitas: o grafo Python aprende a partir dos resultados
observados de quadros em processo; o WER nativo vincula digests de entradas/desfechos reportados pelo host.
O `WormGraph` nativo é recriado a cada requisição da ponte e não acumula um
conjunto durável de transições entre passos. O gate impõe sua política de desenvolvimento;
ele não aprende dinâmica nem registra exploração por si só.

Preparado em 2026-10-26 após o usuário confirmar inscrição na competição.
Este workspace é independente do workspace Rust ativo do Arkhe. Ele atualmente
captura o starter aleatório OFICIAL, não um solucionador cognitivo Arkhe.

## Linha de base real

O starter oficial executou pelo SDK real nos jogos públicos `ls20` e `vc33` com
`arc-agi 0.9.9`, `arcengine 0.9.3`, Python 3.12.13 e um virtualenv local isolado.
Ambos concluíram o processo com zero níveis concluídos e pontuação reportada `0.0`.
Trata-se de smoke público local, não avaliação no Kaggle nem evidência de AGI. O starter
usa semeadura aleatória baseada em tempo/hash; trajetórias não são semeadas de forma reproduzível.

O loop oficial usa `action_counter <= MAX_ACTIONS`: o smoke solicitado de 50 passos
produziu 51 ações por jogo. Foi mantido inalterado como linha de base upstream.
Qualquer orçamento futuro de ações do Arkhe deve contar ações efetivamente despachadas e encerrar
antes do despacho, em vez de herdar essa fronteira sem verificação.

Execute novamente em um novo diretório:

```powershell
.\.venv\Scripts\python.exe verify_local.py --output-dir D:\arkhe\output\arc-official-baseline-new
```

Pins de código-fonte vivem em `source-pins.json`; versões de pacotes em `requirements.lock` e
no `requirements.freeze.txt` de cada execução. São pins de versão, não atestação criptográfica
de build nem lock de wheels independente de plataforma. Os repositórios de referência são
clonados localmente, não publicados nem absorvidos no Arkhe. O init do framework é
modificado apenas pelo `slim_framework.py` do starter oficial; seu hash está registrado.

`verify_local.py` captura logs, hashes de código-fonte, níveis/ações reais e status do
processo. Também gera um notebook CPU usando o construtor oficial e verifica
a AST da célula do agente e metadados com internet desabilitada. Ele NÃO executa o
notebook/gateway, não qualifica o parquet de saída nem consome uma submissão do Kaggle.
O agente oficial permanece aleatório e sem modificação. Sua integração nativa Arkhe,
caminho de ação `WorkIntent`/`ContainmentGate`, trajetória WER e checkpoints assinados
NÃO ESTÃO IMPLEMENTADOS neste perfil de competição.

## Contrato verificado e roteiro

O framework oficial herda de `agents.agent.Agent` e espera
`is_done(frames, latest_frame)` e `choose_action(frames, latest_frame)` retornando
`GameAction`. A assinatura de observação/histórico do desenho anexado não é essa API.
Nenhum modelo de linguagem é necessário: o starter de referência não usa ML e suporta CPU.
A avaliação do Kaggle desabilita internet externa; o serviço desktop Ollama não pode
ser tratado como provedor disponível de competição. Qualquer modelo escolhido deve ser
empacotado para o runtime offline permitido e avaliado sob seus limites.

Priorize um solucionador com exploração apenas por observação, predição de transição,
descoberta de objetivos e planejamento. Primeiro compare um agente com seed reproduzível sem
o observador Arkhe contra o mesmo agente com ele, sob as mesmas ações/tempo
e interface permitida de observação. Meça níveis concluídos e RHAE oficial,
não o número de registros assinados. Nunca inspecione internos ocultos do ambiente para
uma estratégia. Mantenha desenvolvimento em jogos públicos e avaliação privada distintos.

A linguagem `.ark` permanece uma proposta separada de design. Um frontend de compilador
não é necessário para validar um agente de jogo e não pode criar assinaturas confiáveis nem
checkpoints externos apenas por compilação. Nenhuma gramática/compilador foi implementada
aqui. Artefatos tipados existentes e contratos de runtime devem ser verificados individualmente
antes de alegar que uma nova DSL emite objetos compatíveis.

## Fontes primárias consultadas

- https://www.kaggle.com/competitions/arc-prize-2026-arc-agi-3
- https://www.kaggle.com/competitions/arc-prize-2026-arc-agi-3/overview/evaluation
- https://arcprize.org/competitions/2026/arc-agi-3
- https://github.com/arcprize/ARC-AGI-3-Kaggle-Starter
- https://github.com/arcprize/ARC-AGI-3-Agents

A página indexada do Kaggle lista submissão final em 2 de novembro de 2026, 23:59 UTC
(20:59 São Paulo), e limites de nove horas para notebooks CPU/GPU. Regras da competição e
ativos montados do SDK devem ser reverificados antes de uma submissão real. Elegibilidade oficial
a prêmios exige código aberto; as regras gerais especificam CC0/MIT-0 para
código de autoria do participante e licenças compartilháveis publicamente para código de terceiros.
O framework inclui sua licença MIT upstream. O workspace de referência atual
é preparação local privada, não uma solução publicada ou qualificada a prêmios.
