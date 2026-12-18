# Adaptação do script do usuário: diagnóstico offline agrupado de máscaras

`mask_diagnostic.py` adapta o script fornecido; o original é mantido em
`references/user-mask-diagnostic/` com seu SHA-256 e não foi executado. Este
diagnóstico não altera o agente ativo, o portão nem o notebook do Kaggle.

## Contratos corrigidos

- Os quadros de entrada devem ser matrizes inteiras 64x64 em [0,255]. Valores ou
  formatos inválidos são rejeitados antes da conversão para uint8, em vez de sofrer
  wrap ou truncamento silencioso.
- As ações são chaves JSON canônicas, incluindo coordenadas de clique. Ações em
  dicionário não falham mais como não hasháveis nem colapsam cliques distintos.
- Linhas legadas pré-ação criam uma transição apenas para valores consecutivos de `t`
  no mesmo episódio/nível. Valores duplicados de `t` são rejeitados. Lacunas e
  últimas linhas sem sucessores são contabilizadas. Dados legados não conseguem
  reconstruir transições terminais omitidas entre níveis.
- O adaptador de arquivo usa cada par explícito antes/depois armazenado, preservando
  os desfechos reais e os metadados visíveis de estado, nível e ações disponíveis.
  `RESET` é excluído apenas quando marcado explicitamente; a ação genérica 0 no
  teste sintético é um movimento legítimo, não um reset ARC presumido.
- Divisões por episódio mantêm episódios inteiros disjuntos. Divisões por nível
  retêm ordinais de nível em todos os episódios, em vez de instâncias episódio/nível.
  Tais divisões podem compartilhar episódios e não são testes independentes de
  episódio. Transições de fronteira entre níveis são excluídas no modo de nível para
  que um alvo de treino não importe um nível retido. Unidades insuficientes de
  divisão são reportadas explicitamente.
- Máscaras de variância usam apenas transições de treino e um contador em fluxo de
  mudanças. Os limiares .01/.05/.1/.5 são declarados antes da avaliação, sem seleção
  automática baseada no conjunto retido. Máscaras totalmente apagadas são marcadas
  como degeneradas.
- Conflitos projetados observados são particionados pela mesma origem bruta E ação.
  Conflito na ação A não contamina a ação B. O relatório distingue conflitos dentro
  do mesmo par bruto de discordâncias apenas entre origens brutas mescladas; nenhum
  dos rótulos prova estocasticidade física ou equivalência semântica.
- Tanto a consulta de alvo único (abstém-se em conflitos) quanto a consulta por moda
  empírica são reportadas. Empates de moda usam ordem determinística de hash declarada,
  não confiança. Todas as razões de previsão trazem contagens de consultas, emissões,
  acertos e pares não vistos. Sucesso no alvo retido e sucesso no alvo completo
  permanecem separados. A fragmentação lógica permanece indefinida sem rótulos
  independentes.

## Controle sintético

Dois episódios contêm o mesmo mecanismo conhecido de movimento de sprite e uma linha
superior mutável com cor de HUD diferente entre episódios. A divisão por episódio
fornece 177 transições de treino e 177 de teste. A consulta bruta tem cobertura zero
no teste; a consulta border-2 prevê corretamente todos os 177 alvos retidos. A
cobertura correta de quadro completo em pares não vistos é zero. Essas asserções são
executadas por `--selftest`.

A máscara variance-.1 remove as seis posições ocupadas pelo sprite em movimento ao
longo de três níveis enquanto mantém o indicador móvel de HUD de baixa frequência.
Assim, a frequência de mudança por si só não é um oráculo identificador de UI. A
máscara variance-.5 não remove nenhuma célula nesse conjunto de teste. Nenhuma
promoção automática de máscara decorre daqui.

## Arquivo real: divisão por episódio

A entrada é o arquivo existente de cinco sementes e 200 ações: 4000 linhas, 40 resets
marcados excluídos e 3960 transições explícitas observadas. Por política/jogo, as
sementes 0/1 são episódios de treino e as sementes 2/3/4 são episódios de teste.
Trata-se de validação pública retrospectiva de desenvolvimento, não de um novo
experimento aleatorizado nem de avaliação privada.

| Jogo/política | Consultas de teste | Alvo retido correto: sem máscara | Alvo retido correto: border-2 |
|---|---:|---:|---:|
| ls20 frontier | 597 | 36 | 36 |
| ls20 random | 597 | 40 | 40 |
| vc33 frontier | 591 | 30 | 305 |
| vc33 random | 591 | 22 | 283 |

Para pares brutos não vistos, border-2 obtém 277/561 alvos retidos corretos para
frontier vc33 e 263/569 para random vc33. Os alvos completos corretos são apenas
2/561 e 2/569. Há respectivamente 5 e 4 pares de treino conflitantes apenas entre
origens brutas distintas, e zero dentro do mesmo par bruto origem/ação observado
nesses dados. Esses resultados delimitam a projeção útil; não estabelecem estado de
mundo suficiente, vantagem de política nem causa para o resultado em ls20.

## Divisão por nível e proveniência

O relatório em modo de nível é parcial: ls20 possui apenas um nível observado e não
consegue fornecer um nível retido. vc33 consegue fornecer uma divisão, com transições
de fronteira excluídas e identidades de episódio compartilhadas divulgadas. Uma divisão
parcial ou inválida agora produz código de saída diferente de zero, preservando seu
relatório.

Os primeiros relatórios sintético e de episódio mantêm o código-fonte exato executado
como `source-used-in-first-reports.py`. O relato agregado de status de saída foi
adicionado depois. Um relatório inicial de nível é mantido com sua fonte executada,
mas substituído por `level-report-r2.json`, que exclui desfechos entre níveis. Essas
correções não reescrevem medições históricas nem alteram rótulos de hashes de fonte.

Saídas: `output/arc3-grouped-mask-diagnostic-20261027/`, incluindo
`synthetic-report.json`, `episode-report.json`, `episode-summary.json` e
`level-report-r2.json`. Quarenta e sete testes Python passam, cobrindo
descontinuidades, ações com coordenadas, disjunção real de unidades, vazamento em
fronteira de nível, insuficiência de divisão, atribuição de conflito por ação e
máscaras degeneradas.

## Uso a partir da raiz do workspace

```powershell
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic.py --selftest --out output/new-synthetic-report.json
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic.py --archive-dir output/arc3-five-seeds-200-20261027 --split episode --out output/new-episode-report.json
```

Para JSONL do usuário, passe o caminho posicional de entrada com `--split episode`
ou `level`. As saídas são criadas de modo exclusivo para não sobrescrever um
relatório existente.
