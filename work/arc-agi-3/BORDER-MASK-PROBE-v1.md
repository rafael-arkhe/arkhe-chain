# Ablação de máscara de borda: implementação e evidências

Este é um diagnóstico offline de desenvolvimento público. Ele lê apenas os quadros
visíveis arquivados e nunca executa um ambiente, notebook externo ou código-fonte
de jogo. Nem o agente ativo nem o portão foram alterados. Nenhuma máscara foi
promovida.

## Verificações de fontes primárias

- O OPINE-World reporta 20/25 jogos públicos e pontuação 78,4. Suas regras
  programáticas de objeto dependem de contexto observável; cor/forma mais ação
  não constituem seu modelo completo. O artigo descreve pareamento heurístico e
  potencialmente ambíguo de objetos.
  Fontes: https://arxiv.org/abs/2607.01531 e
  https://david-courtis.github.io/opine-world/
- O notebook URAD 0.6 baixado contém `stable_picture_key`, que zera as duas
  primeiras e as duas últimas linhas em tabuleiros de 64 linhas. Isso verifica a
  implementação da heurística, não uma ablação que comprove sua eficácia ou
  segurança no Arkhe. O notebook não foi executado nem copiado para o agente.
  Os bytes/hash da fonte e o auxiliar extraído são mantidos em `references/urad06/`.
  Fonte: https://www.kaggle.com/code/boristown/arc-agi-3-urad-0-6-candidate
- O Twin reporta validação de replay e 179/183 níveis. A consistência de replay
  é uma verificação de aceitação de modelo, não prova de correção em uma
  transição não vista.
  Fonte: https://arxiv.org/abs/2608.14490
- O AnyGoal estuda recombinações de fatores dentro do suporte marginal de treino.
  Um novo hash de pixels brutos por si só não estabelece generalização composicional.
  Fonte: https://arxiv.org/abs/2610.26844

Esses são resultados públicos externos sob suas próprias configurações. Eles não
estabelecem transferência para este agente, desempenho em jogos privados nem AGI.
As alegações do Grid-JEPA e do Tycho não foram necessárias para esta sonda e não
foram verificadas de forma independente aqui. Nenhuma arquitetura foi adotada
apenas com base na pontuação de manchete de um artigo.

## Protocolo

Seis identidades declaradas são comparadas: identidade de todos os quadros,
apenas o último quadro e zeramento de 1/2/4/8 linhas em ambas as extremidades do
último quadro. Estado, contagem de níveis concluídos e ações disponíveis permanecem
na chave. Coordenadas de clique permanecem absolutas. Essas são máscaras candidatas
de borda, não anotações de verdade-base de HUD.

Cada trilha tem sua própria tabela de consulta construída no prefixo de treino.
Observações de treino com alvos conflitantes causam abstenção. Os mapas ajustados
são congelados durante o sufixo de teste e seus hashes são verificados ao final.
Trata-se de uma divisão cronológica retrospectiva, não de um conjunto retido cego
ou privado. As previsões são avaliadas contra dois alvos: a próxima renderização
retida/mascarada com metadados de estado e a próxima renderização completa não
mascarada com metadados.

Os relatórios distinguem frequência de previsões emitidas, acurácia sobre
previsões emitidas e previsões corretas divididas por todas as consultas elegíveis
de pares não vistos. Pares brutos não vistos são particionados ainda em casos cujo
estado bruto e cuja ação foram vistos separadamente no treino. Toda previsão por
tabela de consulta ainda usa um par estado/ação abstrato observado no treino: não
há regra de transição recém-sintetizada nem previsão para um par abstrato não visto.

A compressão de hashes é reportada como hashes distintos de origem bruta por grupo
abstrato de treino, com contagens de grupos de alias e conflitos de próximo alvo.
Isso não é fragmentação lógica. A contagem de estados lógicos e `fragmentation_rate`
permanecem nulas porque não existe equivalência de estado lógico validada de forma
independente. Limiares como 2, 3 ou 10 hashes por estado lógico não são adotados
sem justificativa.

O diagnóstico grande usa as quatro trilhas de 5000 ações da semente 0, com prefixo
2500 e sufixo 2500. Um acompanhamento separado usa todas as 20 trilhas de cinco
sementes e 200 ações com prefixo/sufixo 100. São dois escopos distintos, não cinco
sementes em 5000 ações.

## Achados de 5000 ações na semente 0 para border-2

| Trilha | Hashes de origem bruta | Hashes de origem mascarada | Cobertura correta em pares brutos não vistos, alvo retido | Alvo completo |
|---|---:|---:|---:|---:|
| frontier ls20 | 1804 | 1798 | 1/2348 (0.043%) | 1/2348 |
| random ls20 | 1704 | 1697 | 0/1896 | 0/1896 |
| frontier vc33 | 879 | 36 | 1810/2402 (75.35%) | 0/2402 |
| random vc33 | 906 | 37 | 1643/2041 (80.50%) | 0/2041 |

Em pares brutos não vistos de vc33 nos quais a tabela mascarada emitiu previsões,
a acurácia é de 97,89% (frontier) e 97,68% (random). A persistência exatamente
nessas mesmas consultas é de 86,37% e 85,97%. O modelo prevê corretamente 216/252
e 199/236 consultas emitidas com mudanças observadas no alvo retido, portanto o
ganho condicional não decorre apenas de renderizações inalteradas. Ainda assim, a
persistência prevê em todas as consultas, enquanto a tabela de consulta se abstém;
cobertura sobre a população completa e acurácia condicional não devem ser trocadas
uma pela outra.

A máscara mescla grupos de treino com desfechos retidos conflitantes (37/36 nas
trilhas vc33; consulte o relatório para as contagens exatas) e muito mais desfechos
completos conflitantes. O mascaramento, portanto, não prova remoção inofensiva de
informação nem estado de Markov suficiente. Para ls20, a máscara de duas linhas
quase não altera a contagem de estados. O experimento não mostra que uma máscara
genérica de HUD corrija o agente observado.

## Artefatos e limites

- `output/arc3-border-mask-probe-v1-20261027/`: plano declarado, diagnósticos de
  modelo congelado e controle de persistência nas mesmas consultas.
- `output/arc3-border-mask-five-seeds-20261027/`: acompanhamento de execução curta.
- `border_mask_probe.py` e `compare_mask_persistence.py`: somente análise.
- Trinta testes Python passam, incluindo comportamento de borda, metadados retidos,
  abstenção por conflito, previsões congeladas e os testes anteriores do gravador
  e do modelo.

O próximo portão para adoção é uma comparação de políticas que preserve acesso às
informações omitidas de recurso/objetivo, com escolha fixa de máscara e conjunto de
validação distinto. Compressão e acurácia em renderização mascarada por si sós não
estabelecem melhor planejamento, níveis concluídos, dinâmica completa, segurança ou
generalização privada.

## Acompanhamento de cinco sementes em trilhas curtas

Todas as 20 trilhas concluíram as seis configurações (120 resultados trilha/configuração).
Para border-2, as contagens agregadas de sufixo resultam em cobertura correta de
alvo retido em pares brutos não vistos de 120/490 (24,49%) para frontier vc33 e
129/484 (26,65%) para random vc33. Ambas as políticas de ls20 têm zero previsões
corretas de alvo retido em seus pares brutos não vistos. A cobertura correta de
alvo completo é zero nos quatro grupos. Essas contagens agregadas de consultas não
constituem episódios independentes nem teste de significância. São cinco sementes
de política com teto de 200 ações e prefixo/sufixo 100, distintas do resultado de
semente 0 com prefixo/sufixo 2500 acima.
