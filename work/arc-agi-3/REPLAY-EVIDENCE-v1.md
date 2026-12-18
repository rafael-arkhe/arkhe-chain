# Evidência de replay e escopo estatístico

A proposta do anexo deve separar três tipos de evidência:

1. Um modelo ajustado executa sobre uma entrada de treino armazenada e coincide com
   seu alvo registrado. Isso é consistência de replay do modelo, não uma nova
   observação do ambiente.
2. Um modelo congelado prevê uma transição futura antes de ver esse alvo. Isso é
   validação prospectiva, delimitada pela representação do alvo e pela divisão de
   dados.
3. O ambiente é reiniciado, um caminho é executado novamente e o estado inicial, as
   ações reais e os desfechos coincidem. Isso é um replay controlado do ambiente, e
   todo despacho de `RESET`, navegação ou sonda deve consumir o orçamento de ações.

`ModelEvidence` em `replay_evidence_audit.py` registra separadamente os contadores
de replay de modelo e de futuro congelado. O replay controlado de ambiente permanece
`NOT_PERFORMED`. Nenhum booleano genérico `confirmed` nem confirmação causal é
derivado de um modelo reproduzindo seus próprios dados de treino. Observações
permanecem registradas mesmo que um modelo não consiga explicá-las. Uma falha no
replay de modelo não invalida a observação. Nenhuma nova política, orçamento de
ações, portão ou comportamento do gravador ativo foi introduzido.

## Execução real

A auditoria ajusta a tabela de consulta de cada trilha no prefixo 2500 e a congela
para o sufixo 2500, usando quatro trilhas de 5000 ações da semente 0. Ela compara
a identidade de entrada de todos os quadros com a identidade de entrada border-2,
cada uma contra alvos retidos e completos da última renderização. Trata-se de um
diagnóstico público retrospectivo de desenvolvimento, não de um conjunto retido
cego.

Todas as consultas sem máscara reproduzem cada alvo de treino sem reset: 2481/2481
em cada trilha de ls20 e 2452/2452 em cada trilha de vc33. Nenhuma prevê um par
bruto ausente de seu prefixo de treino. Assim, replay ajustado perfeito é compatível
com cobertura zero de previsão em pares não vistos. Testes sintéticos demonstram
adicionalmente que replay perfeito pode coexistir com uma previsão subsequente
errada.

Para vc33 mascarado, o replay do alvo retido abstém-se em 264/2452 observações na
trilha frontier e em 175/2452 na trilha random. O treino contém desfechos retidos
conflitantes, de modo que a tabela mascarada determinística não consegue reproduzir
todas as transições de treino. Tanto a verificação de replay do alvo retido quanto
a do alvo completo falham. O sucesso futuro anterior no alvo retido é, portanto,
utilidade preditiva parcial, não um estado validado globalmente nem um modelo
totalmente consistente. Nenhum candidato prevê um par abstrato estado/ação ausente
de seu próprio prefixo.

## Acompanhamento estatístico

`paired_seed_analysis.py` analisa as cinco sementes de política existentes no teto
de 200. Ele reamostra vetores inteiros de sementes entre os dois jogos fixos e ambas
as políticas, em vez de tratar transições individuais ou episódios duplicados como
independentes. Todos os `5^5=3125` sorteios bootstrap ordinários são enumerados. A
diferença média pareada observada é `+0.10` níveis concluídos por jogo, com
intervalo descritivo de percentis `[-0.20,+0.40]`. Isso é post-hoc e pressupõe
blocos permutáveis de sementes de política. Não é inferência populacional entre
jogos, evidência de equivalência nem pré-registro retrospectivo. Com apenas dois
jogos, nenhum erro padrão robusto por agrupamento de jogo é reportado. As sementes
do motor não foram controladas de forma independente.

O anexo alterna entre vinte episódios no total e vinte por semente. Nenhuma dessas
contagens é uma regra estatística universal. Dois acertos em duas sementes não são
um teste inferencial nem critério suficiente de aceitação. Tamanho amostral, tamanho
de efeito, dependência, testes múltiplos de candidatos e população-alvo devem ser
declarados.

## Verificações de fontes

- A página de autor de Saadati lista o pôster não-LLM de novidade e memória de
  casos. O PDF vinculado não pôde ser obtido aqui, portanto suas alegações
  detalhadas de separação de UI e desempenho não foram verificadas de forma
  independente a partir do pôster.
  https://mohammadsaadati80.github.io/
- Um artigo separado de exploração de grafos é de Rudakov, Shock e Cowley e reporta
  mediana de 30/52 níveis em seis jogos de prévia. Ele não deve ser reetiquetado
  como trabalho de Saadati nem comparado diretamente com o benchmark atual de 25
  jogos.
  https://arxiv.org/abs/2512.24156
- As alegações de 57,60% e 17/25 do Occam apareceram em uma publicação secundária.
  O endpoint do GitHub citado retornou 404 e o registro no Zenodo estava inacessível
  pela ferramenta web. Esses números permanecem não verificados aqui, não refutados.
  Nenhum código do Occam foi instalado, executado ou adotado como linha de base
  local estabelecida.
- O repositório ztare foi encontrado, mas a citação exata fornecida sobre
  replay/holdout e o protocolo estatístico v600 não foram localizados no conteúdo
  primário acessível. A regra de um projeto não constituiria, de todo modo, um
  padrão estatístico universal.
  https://github.com/sparckix/ztare

A API nativa existente permanece `Allow`/`Reject` com uma string de motivo e um
caminho funcional de parada de emergência. Todas as rejeições nativas atuais são
terminais neste adaptador; o proposto `Reject(_) => continue` enfraqueceria esse
contrato. Grafia ausente de enum não é falha de compilação nem ausência de
comportamento de parada de emergência.

## Artefatos

- `output/arc3-replay-evidence-20261027/report.json`
- `output/arc3-five-seeds-200-20261027/paired-seed-analysis.json`
- `next-policy-protocol-draft.json`: desenho prospectivo, ainda não pronto para
  execução nem pré-registrado externamente. Implementação candidata e justificativa
  de tamanho amostral permanecem em aberto. Nenhum novo episódio de ambiente nem
  ação no Kaggle foi executado.

Trinta e cinco testes Python passam. Novos testes distinguem replay ajustado de
erro futuro, abstenção de verificação bem-sucedida, contagens de eventos de
contagens de pares, reamostragem por bloco de semente de reamostragem por transição,
além de episódios ausentes ou duplicados.
