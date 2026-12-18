# Ablação de máscara de borda: implementação e evidências

Este é um diagnóstico offline de desenvolvimento público. Ele lê os quadros visíveis arquivados e nunca executa um ambiente, notebook externo ou código-fonte de jogo. Nem o agente ativo nem o portão foram alterados. Nenhuma máscara foi promovida.

## Verificações em fontes primárias

- O OPINE-World reporta 20/25 jogos públicos e pontuação 78,4. Suas regras programáticas de objetos dependem de contexto observável; cor/forma somadas à ação não constituem seu modelo completo. O artigo descreve pareamento heurístico de objetos potencialmente ambíguo.
  Fontes: https://arxiv.org/abs/2607.01531 e
  https://david-courtis.github.io/opine-world/
- O notebook baixado URAD 0.6 contém `stable_picture_key`, que zera as duas primeiras e as duas últimas linhas em tabuleiros de 64 linhas. Isso verifica a implementação da heurística, não uma ablação que prove sua eficácia ou segurança no Arkhe. O notebook não foi executado nem copiado para o agente. Os bytes/hash da fonte e o auxiliar extraído são mantidos em `references/urad06/`.
  Fonte: https://www.kaggle.com/code/boristown/arc-agi-3-urad-0-6-candidate
- O Twin reporta validação de replay e 179/183 níveis. Consistência de replay é uma verificação de aceitação de modelo, não prova de correção em uma transição nunca vista.
  Fonte: https://arxiv.org/abs/2608.14490
- O AnyGoal estuda recombinações de fatores dentro do suporte marginal de treinamento. Um novo hash de pixel bruto, por si só, não estabelece generalização composicional.
  Fonte: https://arxiv.org/abs/2610.26844

Estes são resultados públicos externos sob suas próprias configurações. Eles não estabelecem transferência para este agente, desempenho em jogos privados ou AGI. As afirmações de Grid-JEPA e Tycho não foram necessárias para esta sonda e não foram verificadas de forma independente aqui. Nenhuma arquitetura foi adotada apenas com base na pontuação de destaque de um artigo.

## Protocolo

Seis identidades declaradas são comparadas: identidade de todos os quadros, apenas o último quadro e zeramento de 1/2/4/8 linhas em ambas as extremidades do último quadro. Estado, contagem de níveis concluídos e ações disponíveis permanecem na chave. Coordenadas de clique permanecem absolutas. Estas são máscaras de borda candidatas, não anotações de referência (*ground-truth*) de HUD.

Cada traço possui sua própria tabela de consulta construída no prefixo de treinamento. Observações de treinamento com alvos conflitantes causam abstenção. Os mapas ajustados são congelados durante o sufixo de teste, e seus hashes são verificados posteriormente. Trata-se de uma divisão cronológica retrospectiva, não de um *holdout* cego ou privado. As previsões são avaliadas contra dois alvos: a próxima renderização retida/mascarada com metadados de estado e a próxima renderização completa sem máscara com metadados.

Os relatórios distinguem a frequência de previsões emitidas, a acurácia nas previsões emitidas e as previsões corretas divididas por todas as consultas elegíveis de pares nunca vistos. Pares brutos nunca vistos são particionados ainda em casos cujo estado bruto e cuja ação foram ambos vistos separadamente durante o treinamento. Toda previsão por tabela de consulta ainda utiliza um par estado/ação abstrato observado durante o treinamento: não há regra de transição recém-sintetizada nem previsão sobre um par abstrato nunca visto.

A compressão de hash é reportada como hashes brutos distintos de origem por grupo abstrato de treinamento, com contagens de grupos de alias e conflitos de próximo alvo. Isso não é fragmentação lógica. A contagem de estados lógicos e `fragmentation_rate` permanecem nulos porque não existe equivalência de estado lógico validada de forma independente. Limiares como 2, 3 ou 10 hashes por estado lógico não são adotados sem justificativa.

O diagnóstico amplo utiliza os quatro traços de 5000 ações com semente 0, prefixo 2500 e sufixo 2500. Um acompanhamento separado usa todos os 20 traços de cinco sementes com 200 ações e prefixo/sufixo 100. São dois escopos distintos, não cinco sementes em 5000 ações.

## Achados da semente 0 em 5000 ações para border-2

| Traço | Hashes brutos de origem | Hashes mascarados de origem | Cobertura correta em pares brutos nunca vistos, alvo retido | Alvo completo |
|---|---:|---:|---:|---:|
| frontier ls20 | 1804 | 1798 | 1/2348 (0.043%) | 1/2348 |
| random ls20 | 1704 | 1697 | 0/1896 | 0/1896 |
| frontier vc33 | 879 | 36 | 1810/2402 (75.35%) | 0/2402 |
| random vc33 | 906 | 37 | 1643/2041 (80.50%) | 0/2041 |

Em pares brutos nunca vistos de vc33 nos quais a tabela mascarada emitiu previsões, a acurácia é de 97,89% (frontier) e 97,68% (random). A persistência exatamente nessas mesmas consultas é de 86,37% e 85,97%. O modelo prevê corretamente 216/252 e 199/236 consultas emitidas com mudanças observadas no alvo retido, portanto a melhoria condicional não decorre apenas de renderizações inalteradas. A persistência, contudo, prevê em todas as consultas, enquanto a consulta por tabela se abstém; cobertura sobre toda a população e acurácia condicional não devem ser intercambiadas.

A máscara mescla grupos de treinamento com resultados retidos conflitantes (37/36 nos traços vc33; consulte o relatório para as contagens exatas) e muito mais resultados completos conflitantes. Portanto, o mascaramento não prova remoção inofensiva de informação nem estado de Markov suficiente. Para ls20, a máscara de duas linhas praticamente não altera as contagens de estado. O experimento não demonstra que uma máscara genérica de HUD corrija o agente observado.

## Artefatos e limites

- `output/arc3-border-mask-probe-v1-20261027/`: plano declarado, diagnósticos de modelo congelado e controle de persistência nas mesmas consultas.
- `output/arc3-border-mask-five-seeds-20261027/`: acompanhamento de curta duração.
- `border_mask_probe.py` e `compare_mask_persistence.py`: apenas análise.
- Trinta testes Python passam, incluindo comportamento de borda, metadados retidos, abstenção em conflito, previsões congeladas e os testes anteriores de gravador/modelo.

O próximo portão para adoção é uma comparação de política que preserve acesso às informações omitidas de recursos/objetivos, com escolha fixa de máscara e um conjunto distinto de validação. Compressão e acurácia de renderização mascarada, por si sós, não estabelecem melhor planejamento, níveis concluídos, dinâmica completa, segurança ou generalização privada.

## Acompanhamento de traços curtos com cinco sementes

Todos os 20 traços concluíram todas as seis configurações (120 resultados de traço/configuração). Para border-2, contagens agrupadas de sufixo produzem cobertura correta de alvo retido em pares brutos nunca vistos de 120/490 (24,49%) para frontier vc33 e 129/484 (26,65%) para random vc33. Ambas as políticas em ls20 têm zero previsões corretas de alvo retido em seus pares brutos nunca vistos. A cobertura correta de alvo completo é zero nos quatro grupos. Essas contagens agrupadas de consultas não são episódios independentes nem um teste de significância. Elas representam cinco sementes de política com limite de 200 ações e prefixo/sufixo 100, distintas do resultado de semente 0 com prefixo/sufixo 2500 acima.
