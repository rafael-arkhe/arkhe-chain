# Gravador ARC3 v2: contrato implementado

Este perfil representa validação pública de desenvolvimento, não evidência de AGI
nem avaliação em jogos ocultos. A ponte nativa ainda usa `DevPolicyResolver`, WER
não assinado e WormGraph efêmero. Nenhuma âncora durável nem assinatura de produção
foi adicionada.

## Separação e ordenação

`ExplorationPolicy` seleciona um candidato válido usando `StateGraph`. Ela nunca
chama o portão nem o ambiente. `StateGraph` prevê apenas transições exatas
previamente observadas e não contraditórias; arestas conflitantes causam abstenção.
`TransitionRecorder` acumula contadores de eventos e não possui autoridade de
seleção. O runtime congela uma previsão, arquiva o snapshot de origem, obtém
aprovação nativa de preflight, grava um diário de proposta e despacha a ação. Em
seguida, arquiva o desfecho, obtém a evidência nativa de registro, avalia a
previsão congelada e atualiza o gravador e o grafo. Um desfecho atual não consegue
entrar em sua própria previsão pré-despacho por esse caminho.

O preflight nativo vincula a previsão na carga útil de observação. O WER
subsequente vincula a mesma intenção e o desfecho reportado pelo host. A sonda de
vinculação demonstra que alterar uma previsão altera o digest nativo de intenção.
Isso não atesta o relógio, a ordenação, o ambiente nem as observações do host.

Falha no preflight é fatal e registrada como evento operacional, não como transição.
`ARKHE_ARC_EMERGENCY_STOP=1` é passado ao portão nativo; nenhum laço de ação
alternativa contorna uma rejeição. A API real `AuthorizationDecision` possui
`Allow`/`Reject`; o proposto `gate.authorize(action,state)` e o ramo `Escalate`
eram pseudocódigo, não a API nativa do repositório. Com o modo nativo desligado, a
autorização nativa está explicitamente ausente; esse modo é usado igualmente nos
dois braços de comparação de políticas.

## Dados e métricas

Todas as identidades de ação incluem coordenadas de clique. Snapshots antes/depois
contêm todas as camadas visíveis de quadro, estado do jogo, contagem de níveis e
ações legais anunciadas. Eles são JSON canônico comprimido com gzip em
`frames/<sha256>.json.gz`. O SHA-256 cobre os bytes descomprimidos. As trilhas
referenciam esses snapshots e incluem a previsão congelada e a avaliação da
previsão. Diários de proposta e cadeias de hash de desfechos são arquivos de host
não assinados.

As métricas contabilizam eventos de previsão em vez de pares únicos previstos. As
razões de exploração excluem `RESET`; a eficiência de nível contabiliza todos os
despachos bem-sucedidos, incluindo `RESET`, e registra a contagem inicial de níveis
em vez de presumir que níveis cumulativos são progresso. Zero previsões produzem
cobertura de previsão 0 e erro nulo; nenhuma ação observada produz razões
indefinidas, não evidência fabricada de sucesso. O gravador mede pares repetidos,
triplas repetidas com mesmo desfecho, cobertura de estado de origem, novidade de
pares, cobertura/erro de previsão e níveis normalizados por 100 despachos.
`stuck_repeat_ratio` permanece nulo: transições duplicadas não conseguem, por si
sós, identificar um laço inútil. Repetições com mesmo desfecho são um subconjunto
de repetições de pares, e a novidade de pares é o complemento da repetição de pares
sob o mesmo denominador.

A cobertura de previsão por si só não distingue generalização de memorização. Um
modelo de tabela de consulta pode prever perfeitamente cada par revisitado e ainda
não prever nenhum par não visto. Esta implementação rotula explicitamente a
generalização como não estabelecida. Nenhum objeto, abstração semântica de estado
nem modelo inferido de objetivo foi implementado.

## Artefatos de validação

- `output/arc3-recorder-native-20261027`: seis execuções de 80 ações com/sem modo
  nativo, snapshots, diários de proposta, verificação de trilha e sonda de
  vinculação de previsão. As trajetórias de frontier com/sem modo nativo coincidem
  nos dois jogos.
- `output/arc3-budget-matrix-20261027/plan.json`: orçamentos declarados de
  80/200/1000/5000, semente 0, ls20/vc33, random/frontier, modo nativo desligado
  para ambos. Todas as contagens reais, níveis, métricas, erros e tempo de parede
  são mantidos nos relatórios correspondentes.
- `submission-native-recorder-v2`: apenas notebook CPU preparado offline. O
  notebook validado anteriormente no Kaggle continua sendo a versão 1 do agente
  antigo.

A varredura de orçamento testa a mesma política sob tetos diferentes; ela não isola
por que uma política tem sucesso ou falha. Concluir um nível não valida por si só
um modelo de mundo; falhar em 5000 não prova que o orçamento seja irrelevante. O
suporte de modelo deve vir de previsões congeladas avaliadas contra desfechos
futuros, com testes separados para transições não vistas e qualquer abstração de
estado.

## Matriz de orçamento concluída para a semente 0

Todas as 16 execuções concluíram com suas contagens exatas de ações solicitadas,
totalizando 25.120 despachos. Cada célula abaixo é o número final de níveis
concluídos, não RHAE.

| Teto de ações | ls20 random | ls20 frontier | vc33 random | vc33 frontier |
|---|---:|---:|---:|---:|
| 80 | 0 | 0 | 1 | 0 |
| 200 | 0 | 0 | 1 | 1 |
| 1000 | 0 | 0 | 1 | 1 |
| 5000 | 0 | 0 | 1 | 1 |

São execuções novas em cada teto com a mesma semente de política. Não são múltiplas
sementes independentes, e nenhuma alegação de significância ou generalização decorre
disso. O observador nativo foi testado separadamente em 80 ações nos dois jogos;
nenhuma comparação de custo nativo em 5000 ações foi realizada. Dezesseis testes
Python passam, incluindo contagem de eventos de previsão, ordenação do diário
pré-despacho, adulteração de snapshot, adulteração de proposta, limites exatos de
ações e ausência de despacho após rejeição do portão.

Todas as 16 trilhas da matriz passaram nas verificações internas de hash, snapshot
e proposta. O hash atual do código-fonte do agente ainda corresponde ao plano
declarado da matriz. Todas as seis trajetórias v2 de 80 ações também correspondem
exatamente às trajetórias históricas v1, confirmando ausência de mudança observada
de política decorrente dessa instrumentação nessas execuções.

Em 5000 ações, a cobertura exata de previsão é 20,37%/15,17% para random ls20/vc33
e 3,81%/1,33% para frontier. O erro sobre previsões emitidas é zero nessas execuções.
Trata-se de previsões de pares exatos observados anteriormente: replay correto e
cobertura não estabelecem generalização para transições não vistas nem inferência
de objetivos. A maior cobertura de consulta da política random não a torna um
modelo de mundo melhor.

## Auditoria de escopo de previsão e limites causais

`analyze_prediction_scope.py` separa a frequência de previsões emitidas sobre
consultas bem-sucedidas sem reset da cobertura de pares distintos visitados de
estado/ação. Ele lê as previsões gravadas e congeladas, sem reajustar modelo. Em
5000 ações, a frequência de frontier é 3,81%/1,33% em ls20/vc33, enquanto a
cobertura de pares visitados é 0,88%/0,062%. Nenhum par de primeira visita recebeu
previsão em qualquer trilha da matriz. A cobertura de todo o espaço desconhecido de
estado/ação é indefinida. O gravador ativo agora expõe ambos os nomes explícitos de
métrica; o campo histórico `prediction_coverage` permanece como alias documentado
para frequência. Relatórios mais antigos e notebooks preparados mantêm seus hashes
originais de fonte e não são reetiquetados como a implementação mais nova.

`fragmentation_rate = distinct_hashes / logical_states` não pode ser medido a partir
desses snapshots sem rótulos de estado lógico justificados de forma independente.
Pixels diferentes podem codificar dinâmicas relevantes; mesclá-los é uma hipótese,
não prova de redundância. A auditoria reporta contagem de estados lógicos e taxa de
fragmentação como nulas. Nenhuma máscara de UI, abstração de objeto ou causa-raiz
causal foi validada. Uma máscara deve ser avaliada quanto a mesclagens falsas e
qualidade de previsão futura, não escolhida por um limiar sem suporte como 2--3
versus 50--100 hashes por estado lógico.

A API nativa existente é `AuthorizationDecision::Reject { reason: String }`, com
ramo de parada de emergência implementado. Nenhuma variante ausente `EmergencyStop`
no enum impede compilação. Os dois testes nativos da ponte passaram novamente em
2026-10-27. Motivos tipados de rejeição são uma alteração opcional de API, não
exigida pelo adaptador fail-closed atual. O roteamento frontier existente e o
fallback por menor número de visitas já consultam o grafo; uma ação não tentada
não tem sucessor conhecido neste modelo de consulta.

O rótulo local de maturidade é `LEMMA` segundo `docs/MATURITY-CRITERIA.md`, não
`THEOREM`. A paridade observada de trajetórias restringe-se aos jogos, semente e
teto de 80 ações testados; a sobrecarga nativa foi medida e pode importar sob
limites de tempo de parede. O resultado negativo observado nem identifica uma causa
única nem refuta uma alternativa estatística. Pelo menos cinco sementes são uma
escolha de amostragem, não um teorema nem garantia de poder estatístico adequado.

## Acompanhamento de cinco sementes com teto fixo de 200 ações

As sementes 0/1/2/3/4 foram declaradas antes da execução em
`output/arc3-five-seeds-200-20261027/plan.json`. Vinte execuções foram concluídas
sem falha, totalizando 4000 despachos, com o portão nativo desligado igualmente
para ambas as políticas. Cinco sementes foram avaliadas apenas no teto de 200; os
outros tetos de ações ainda possuem apenas a evidência anterior de semente única.
As sementes do motor SDK não foram controladas de forma independente. Uma frase
descritiva desatualizada no harness de execução mencionava uma única semente; sua
correção foi registrada em metadados sem alterar o vetor declarado de sementes, os
resultados medidos nem o hash do agente.

| Jogo | Sementes random atingindo >=1 nível | Sementes frontier atingindo >=1 nível |
|---|---:|---:|
| ls20 | 0/5 | 0/5 |
| vc33 | 3/5 | 4/5 |

Em vc33, as contagens pareadas de níveis dão a frontier 2 vitórias, 2 empates e
1 derrota. Essa pequena diferença descritiva não estabelece superioridade
populacional, não identifica o gargalo causal nem valida uma abstração de estado.
Os artefatos primários são `five-seed-summary.json`, `trace-verification.json` e
`prediction-scope-audit.json` nesse diretório de saída. Nenhuma nova execução ou
submissão no Kaggle foi realizada.
