# Sonda de translação: controles, ajuste treino/teste e pares visuais selecionados

Este diagnóstico implementa o controle positivo solicitado e a inspeção do extrator
usando o `TranslationModel` original e os quadros visíveis arquivados. Nenhum
código-fonte de jogo ARC foi inspecionado, nenhum passo de ambiente ARC foi
despachado, nenhuma política ativa foi alterada e nenhuma operação no Kaggle foi
realizada.

## Controle positivo e explicação concorrente

`SpriteWorld` é uma grade sintética explícita de 10x10 contendo um sprite 2x2.
Cada ação cardeal o move em uma célula quando livre. Oito transições de treino em
duas posições produzem 8/8 previsões exatas de treino. Dezesseis testes em quatro
outras posições produzem 16/16 previsões exatas de renderização completa, sem
nenhum par bruto estado/ação de teste no treino. O modelo permanece congelado
durante a avaliação.

Assim, o mesmo aprendiz consegue recuperar translação simples e transferi-la para
novas posições sob esse fenômeno controlado. Isso não exclui todo bug possível de
implementação ou caminho de dados nem valida desempenho em ARC. Um teste unitário
positivo menor já existia; este trabalho o expande em um artefato de controle medido.

Um segundo controle adiciona um movimento bloqueado para a direita na borda da tela.
A segmentação do sprite e a assinatura permanecem estáveis, mas o deslocamento para
a direita torna-se condicional: os dados de treino contêm tanto `+1` quanto `0`. O
modelo incondicional original, consequentemente, abstém-se em todas as previsões
para a direita: 3/9 consultas de treino e 4/16 consultas de teste. Isso reproduz a
abstenção sem um extrator instável. Demonstra que H1/H2/H3 não devem ser tratadas
como mutuamente exclusivas nem exaustivas, e que um extrator estável por si só não
torna esse modelo adequado.

## Ajuste congelado nas trilhas ARC originais

Os modelos originais exportados são restaurados com seu suporte mínimo original e
seus digests de exportação são conferidos contra o relatório anterior da sonda.
Eles não são reajustados nem calibrados para este diagnóstico. Cada trilha usa
prefixo/sufixo 2500.

| Trilha | Consultas de treino | Previsões de treino | Consultas de teste | Previsões de teste |
|---|---:|---:|---:|---:|
| frontier ls20 | 2481 | 0 | 2481 | 0 |
| random ls20 | 2481 | 0 | 2481 | 0 |
| frontier vc33 | 2452 | 0 | 2451 | 0 |
| random vc33 | 2452 | 0 | 2451 | 0 |

Para ls20, toda consulta abstém-se por falta de uma translação não nula consistente
e suportada. Para vc33, toda consulta é uma ação de clique não suportada. A
reprodução exata sobre todas as consultas é 0; a acurácia condicional de previsão é
nula, não zero nem perfeita. Trata-se de falha em reproduzir os quadros de treino
observados, não apenas falha em entradas futuras. O modelo aprendeu efeitos
estacionários e conflitantes de região/ação, mas suas regras de aceitação/previsão
não produzem uma previsão suportada de quadro completo. O alvo inclui alterações
visíveis de UI.

## Três pares selecionados, inspecionados visualmente

A seleção é determinística e retrospectiva: localizar a primeira região móvel
pareada de forma única cuja chave ação/assinatura ajustada tenha desfechos
conflitantes, depois o primeiro exemplo estacionário e outro exemplo em movimento
para essa mesma chave. Não se trata de uma amostra aleatória para estimar acurácia
de rastreamento. Parear por assinatura torna a igualdade de assinatura uma condição
de seleção, não evidência independente de identidade.

A região selecionada em frontier-ls20 possui índice de cor 9, área normalizada 15
e aparece como parte de um bloco multicolorido nas observações exibidas:

| Passo | ID da ação | Posição anterior | Posição posterior | Deslocamento |
|---|---:|---|---|---|
| 1 | 4 | (34,47) | (39,47) | (+5,0) |
| 78 | 4 | (24,37) | (24,37) | (0,0) |
| 2 | 4 | (39,47) | (44,47) | (+5,0) |

Todas as seis observações antes/depois contêm uma camada de quadro. A aparência e a
localização do componente são visualmente compatíveis com as associações
selecionadas. Isso constitui evidência contra presumir que toda regra conflitante
seja causada por perda de identidade de forma. Movimento condicional ao entorno
visível é uma próxima hipótese plausível, não uma lei de colisão estabelecida nem
garantia global de rastreamento. Não existem IDs semânticos independentes de objeto;
H2 permanece em aberto globalmente. A ilustração usa cores de exibição baseadas em
índice, não rótulos semânticos de cor.

## Fronteira do próximo experimento

Manter esses controles. Adicionar layouts bloqueados/livres com IDs de sprite
conhecidos de forma independente, distratores, aparências duplicadas e mudanças de
forma para medir erros de pareamento. Testar uma hipótese de deslocamento
condicional usando contexto local derivado do treino, incluindo deslocamento zero
como efeito legítimo. Congelar esse modelo antes da validação em novas posições e
layouts de obstáculos e reportar o ajuste de movimento de região separadamente do
ajuste de renderização completa/UI. Não inferir previsão de mundo completo ou de
objetivo a partir do pareamento de uma região. Manter a extração fixa na primeira
ablação de modelo para que um pacote política/representação/modelo não confunda o
resultado.

Nem redes neurais nem síntese de programas por LLM decorrem como necessidade dos
controles presentes. Uma tabela de consulta permanece útil como linha de base; este
experimento não substitui nem qualifica o solucionador ativo.

## Artefatos e histórico de correções

A execução bem-sucedida é `output/arc3-translation-diagnosis-20261027-r2/`:
`synthetic-controls.json`, `report.json`, `ls20-pair-inspection.json` e PNG. A
primeira execução é mantida com recibo de falha: ocorreu um bug de coordenadas de
plotagem após o controle positivo e a primeira medição de ajuste. Ele foi corrigido
e coberto por um teste sintético ponta a ponta de plotagem antes da execução r2
separada. Trinta e nove testes Python passam. Isto permanece `LEMMA` local, não
`THEOREM` de CI remoto.
