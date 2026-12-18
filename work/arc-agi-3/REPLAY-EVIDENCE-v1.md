# Evidência de replay e escopo estatístico

A proposta do anexo deve separar três tipos de evidência:

1. Um modelo ajustado executa sobre uma entrada de treinamento armazenada e coincide com seu alvo registrado. Isso é consistência de replay do modelo, não uma nova observação do ambiente.
2. Um modelo congelado prevê uma transição futura antes de ver esse alvo. Isso é validação prospectiva (*forward validation*), restrita à representação de alvo e à divisão de dados.
3. O ambiente é reiniciado, um caminho é executado novamente e o estado inicial, as ações reais e os resultados coincidem. Isso é um replay controlado de ambiente, e todo despacho de `RESET`/navegação/sonda deve consumir o orçamento de ações.

`ModelEvidence` em `replay_evidence_audit.py` registra separadamente os contadores de replay do modelo e de futuro congelado. O replay controlado de ambiente permanece `NOT_PERFORMED`. Nenhum booleano genérico `confirmed` nem confirmação causal é derivado de um modelo reproduzindo seus próprios dados de treinamento. Observações permanecem registradas mesmo se um modelo não puder explicá-las. Uma falha de replay do modelo não invalida a observação. Nenhuma nova política, orçamento de ações, portão ou comportamento do gravador ativo foi introduzido.

## Execução real

A auditoria ajusta a tabela de consulta de cada traço no prefixo 2500 e a congela para o sufixo 2500, usando quatro traços de 5000 ações com semente 0. Ela compara a identidade de entrada de todos os quadros com a identidade de entrada `border-2`, cada uma contra os alvos retido e completo da última renderização. Trata-se de um diagnóstico retrospectivo de desenvolvimento público, não de um *holdout* cego.

Todas as consultas sem máscara reproduzem cada alvo de treinamento sem reset: 2481/2481 em cada traço ls20 e 2452/2452 em cada traço vc33. Nenhuma prevê um par bruto ausente de seu prefixo de treinamento. Assim, replay ajustado perfeito é compatível com cobertura zero de previsão em pares nunca vistos. Testes sintéticos demonstram adicionalmente que replay perfeito pode coexistir com uma previsão subsequente incorreta.

Para vc33 mascarado, o replay do alvo retido se abstém em 264/2452 observações no traço frontier e em 175/2452 no traço random. O treinamento contém resultados retidos conflitantes, de modo que a consulta mascarada determinística não consegue reproduzir todas as transições de treinamento. Tanto as verificações de replay de alvo retido quanto de alvo completo falham. O sucesso futuro anterior no alvo retido representa, portanto, utilidade preditiva parcial, não um estado globalmente validado nem um modelo totalmente consistente. Nenhum candidato prevê um par estado/ação abstrato ausente de seu próprio prefixo.

## Acompanhamento estatístico

`paired_seed_analysis.py` analisa as cinco sementes de política existentes no limite 200. Ele reamostra vetores inteiros de sementes em ambos os jogos fixos e ambas as políticas, em vez de tratar transições individuais ou episódios duplicados como independentes. Todas as 5^5=3125 amostras comuns de *bootstrap* são enumeradas. A diferença pareada média observada é de +0,10 níveis concluídos por jogo, com intervalo percentil descritivo [-0,20,+0,40]. Isso é *post-hoc* e pressupõe blocos intercambiáveis de semente de política. Não é inferência populacional entre jogos, evidência de equivalência nem pré-registro retrospectivo. Com apenas dois jogos, nenhum erro-padrão robusto agrupado por jogo é reportado. As sementes do motor não foram controladas de forma independente.

O anexo alterna entre vinte episódios no total e vinte por semente. Nenhuma das contagens é uma regra estatística universal. Dois acertos em duas sementes não constituem teste inferencial nem critério suficiente de aceitação. Tamanho amostral, tamanho de efeito, dependência, testes de múltiplos candidatos e população-alvo devem ser declarados.

## Verificações de fontes

- A página de autor de Saadati lista o pôster sem LLM sobre novidade/memória de casos. O PDF vinculado não pôde ser obtido aqui, de modo que suas afirmações detalhadas de separação de UI e desempenho não foram verificadas de forma independente a partir do pôster.
  https://mohammadsaadati80.github.io/
- Um artigo separado de exploração em grafos é de autoria de Rudakov, Shock e Cowley e reporta mediana de 30/52 níveis em seis jogos de prévia. Ele não deve ser rotulado novamente como trabalho de Saadati nem comparado diretamente com o benchmark atual de 25 jogos.
  https://arxiv.org/abs/2512.24156
- As afirmações de 57,60% e 17/25 do Occam apareceram em uma publicação secundária. O endpoint GitHub citado retornou 404 e o registro no Zenodo ficou inacessível pela ferramenta web. Esses números permanecem não verificados aqui, não refutados. Nenhum código do Occam foi instalado, executado ou adotado como baseline local estabelecido.
- O repositório ztare foi encontrado, mas a citação exata fornecida sobre replay/holdout e o protocolo estatístico v600 não foram localizados em conteúdo primário acessível. A regra de um projeto, em qualquer caso, não constituiria um padrão estatístico universal.
  https://github.com/sparckix/ztare

A API nativa existente permanece `Allow`/`Reject` com string de motivo e caminho funcional de parada de emergência. Todas as rejeições nativas atuais são terminais neste adaptador; a proposta `Reject(_) => continue` enfraqueceria esse contrato. Grafia ausente de enum não representa falha de compilação nem ausência de comportamento de parada de emergência.

## Artefatos

- `output/arc3-replay-evidence-20261027/report.json`
- `output/arc3-five-seeds-200-20261027/paired-seed-analysis.json`
- `next-policy-protocol-draft.json`: desenho prospectivo, ainda não pronto para execução nem pré-registrado externamente. Implementação candidata e justificativa de tamanho amostral permanecem em aberto. Nenhum novo episódio de ambiente ou ação no Kaggle foi executado.

Trinta e cinco testes Python passam. Novos testes distinguem replay ajustado de erro futuro, abstenção de verificação bem-sucedida, contagens de eventos de contagens de pares, reamostragem por bloco de semente de reamostragem de transições, e episódios ausentes/duplicados.
