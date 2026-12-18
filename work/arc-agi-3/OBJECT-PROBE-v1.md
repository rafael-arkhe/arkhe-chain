# Modelo candidato de transição por regiões de paleta: escopo

`object_transition_probe.py` é um diagnóstico offline, separado do agente ativo,
do portão, do gravador e do notebook do Kaggle. Ele lê apenas observações
arquivadas. Não lê código-fonte de jogos nem despacha ações no ambiente.

A representação candidata de cena extrai regiões 4-conexas da mesma cor a partir da
última grade renderizada. A cor mais frequente é o fundo candidato. Cada região
restante possui cor, forma normalizada exata e posição. Um teste sintético verifica
a reconstrução exata de pixels, incluindo formas irregulares. Essas regiões não são
objetos semânticos validados, elementos de UI, objetivos nem entidades causais. Essa
representação não fornece rótulos de verdade-base de estado lógico nem torna
identificável a taxa de fragmentação lógica.

O modelo aprende contagens de deslocamento para `(action id, color/shape signature)`.
Ele associa uma região entre quadros apenas se a assinatura for única em cada cena.
Deslocamentos observados conflitantes, suporte insuficiente, colisões e limites da
tela causam abstenção. Ações de clique não são suportadas de forma deliberada:
tratar todos os cliques como a mesma ação descartaria suas coordenadas. Nenhuma
ramificação por ID de jogo, modelo pré-treinado, detalhe interno do motor ou solução
manual é utilizada.

Para cada uma das quatro trilhas de 5000 ações da semente 0, os primeiros 2500
despachos formam o prefixo de treino e os últimos 2500 formam o sufixo de avaliação.
Os modelos são separados por trilha e congelados antes da avaliação do sufixo. Ações
de reset são excluídas das consultas de previsão. O hash exportado do modelo é
verificado após a avaliação. O plano registra hashes de fonte e de trilhas antes do
ajuste. Trata-se de uma divisão cronológica retrospectiva de desenvolvimento escolhida
após observar resultados agregados de benchmark, não de um conjunto retido
confirmatório cego ou avaliação em jogos privados.

Os alvos são os pixels completos da última renderização. As linhas de base são a
consulta exata congelada e a cópia da renderização atual (persistência). Os relatórios
distinguem frequência geral de previsão, previsões em pares brutos estado/ação
ausentes do prefixo de treino, acurácia de renderização exata e erro de pixel nas
mesmas consultas com previsão emitida. Abstenção gera cobertura zero e acurácia
indefinida, não erro zero ou sucesso. O movimento correto de objetos por si só não
estabeleceria inferência correta de objetivos, planejamento ou previsão de quadro
completo. O mesmo par objeto/ação não tem necessariamente o mesmo efeito sob
diferentes obstáculos, recursos, interações ou estado latente.

Cinco novos testes cobrem reconstrução de cena, translação independente de posição em
tabuleiros sintéticos, observações conflitantes, comportamento de congelamento/limites
e abstenção de cliques. Junto com a suíte existente, 26 testes Python passam. Testes
sintéticos de transferência validam a implementação, não a generalização ARC.

O diretório de saída é `output/arc3-object-probe-v1-20261027`. A política ativa e
todos os relatórios anteriores permanecem inalterados. Nenhuma execução ou submissão
no Kaggle faz parte desta sonda.

## Resultado executado

Todas as quatro sondas cronológicas foram concluídas. O treino usa 2481 transições
sem reset por trilha de ls20 e 2452 por trilha de vc33. O teste contém 2481 consultas
sem reset por trilha de ls20 e 2451 por trilha de vc33: 9864 no total, incluindo 8687
pares brutos estado/ação ausentes do respectivo prefixo de treino.

Nenhuma previsão do modelo de objetos foi emitida. Portanto, a frequência de previsão
é zero e a acurácia/erro são indefinidos, não perfeitos. Para ls20, o modelo frontier
tem 134 chaves apenas estacionárias e 12 chaves de desfecho conflitante; o modelo
random tem 138 chaves apenas estacionárias e 12 chaves de desfecho conflitante.
Nenhum deles possui uma regra consistente e suportada de translação não nula. Para
vc33, todas as consultas são ações de clique não suportadas; esse candidato não
consegue avaliar a dinâmica de cliques nem estabelecer sua aprendibilidade. A linha
de base de consulta congelada prevê apenas pares brutos já treinados.

Esse resultado rejeita o uso desse modelo simples, conservador e independente de
contexto de translação de regiões como preditor útil nessas trilhas. Ele não rejeita
a modelagem centrada em objetos em geral nem estabelece fragmentação de estado como
causa. Assinaturas de cor/forma são identidades candidatas e o pareamento pode ser
ambíguo. Dinâmica condicional, ocupação, interação entre objetos, hipóteses de
objetivo e efeitos de clique permanecem não implementados. Nenhuma promoção de
política ou benchmark mais amplo se justifica por esse resultado. Os hashes de
fonte/trilhas e os hashes de modelo congelado foram verificados.
