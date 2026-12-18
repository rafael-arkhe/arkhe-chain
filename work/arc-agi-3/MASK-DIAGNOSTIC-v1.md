# Adaptação de script de usuário: diagnóstico offline agrupado de máscaras

`mask_diagnostic.py` adapta o script fornecido; o original é mantido em `references/user-mask-diagnostic/` com seu SHA-256 e não foi executado. Este diagnóstico não altera o agente ativo, o portão nem o notebook Kaggle.

## Contratos corrigidos

- Os quadros de entrada devem ser matrizes inteiras 64x64 no intervalo [0,255]. Valores ou formatos inválidos são rejeitados antes da conversão para uint8, em vez de sofrerem overflow silencioso ou truncamento.
- As ações são chaves JSON canônicas, incluindo coordenadas de clique. Ações em formato de dicionário não falham mais por não serem hasheáveis nem colapsam cliques distintos.
- Linhas legadas pré-ação criam uma transição apenas para valores consecutivos de `t` dentro do mesmo episódio/nível. Valores duplicados de `t` são rejeitados. Lacunas e últimas linhas sem sucessores são contabilizadas. Dados legados não conseguem reconstruir transições terminais entre níveis que foram omitidas.
- O adaptador de arquivo histórico utiliza cada par explícito antes/depois armazenado, preservando resultados reais e metadados visíveis de estado/nível/ações disponíveis. `RESET` é excluído apenas quando explicitamente marcado; a ação genérica 0 no teste sintético é um movimento legítimo, não um reset ARC presumido.
- Divisões por episódio mantêm episódios inteiros disjuntos. Divisões por nível reservam ordinais de nível em todos os episódios, em vez de instâncias episódio/nível. Tais divisões podem compartilhar episódios e não constituem testes independentes de episódios. Transições de fronteira entre níveis são excluídas no modo nível para que um alvo de treinamento não importe um nível reservado. Unidades insuficientes para divisão são reportadas explicitamente.
- Máscaras de variância utilizam apenas transições de treinamento e um contador incremental de mudanças. Os limiares .01/.05/.1/.5 são declarados antes da avaliação, sem seleção automática baseada em *holdout*. Máscaras completamente apagadas são sinalizadas como degeneradas.
- Conflitos projetados observados são particionados pelo mesmo par de origem bruta E ação. Conflito na ação A não contamina a ação B. O relatório distingue conflitos dentro do mesmo par bruto de discordâncias ocorridas apenas entre origens brutas mescladas; nenhum dos rótulos prova estocasticidade física ou equivalência semântica.
- Tanto a consulta por alvo único (que se abstém em conflitos) quanto a consulta por moda empírica são reportadas. Empates de moda usam uma ordem determinística de hash declarada, não confiança. Todas as razões de previsão trazem contagens de consultas/emitidas/corretas/nunca vistas. Sucesso em alvo retido e sucesso em alvo completo permanecem separados. A fragmentação lógica permanece indefinida sem rótulos independentes.

## Controle sintético

Dois episódios contêm o mesmo mecanismo conhecido de movimento de sprite e uma linha superior variável com cor de HUD diferente entre os episódios. A divisão por episódio gera 177 transições de treinamento e 177 de teste. A consulta bruta tem cobertura zero no teste; a consulta border-2 prevê corretamente todos os 177 alvos retidos. A cobertura correta de quadro completo em pares nunca vistos é zero. Essas asserções são executadas por `--selftest`.

A máscara `variance-.1` remove as seis posições ocupadas pelo sprite em movimento ao longo de três níveis, mantendo o indicador móvel de HUD de baixa frequência. Assim, frequência de mudança por si só não é um oráculo para identificar UI. A máscara `variance-.5` não remove células nesta fixture. Nenhuma promoção automática de máscara decorre disso.

## Arquivo real: divisão por episódio

A entrada é o arquivo existente de cinco sementes e 200 ações: 4000 linhas, 40 resets marcados excluídos, 3960 transições explícitas observadas. Por política/jogo, as sementes 0/1 são episódios de treinamento e as sementes 2/3/4 são episódios de teste. Trata-se de validação retrospectiva de desenvolvimento público, não de um novo experimento randomizado nem de avaliação privada.

| Jogo/política | Consultas de teste | Corretas retidas: sem máscara | Corretas retidas: border-2 |
|---|---:|---:|---:|
| ls20 frontier | 597 | 36 | 36 |
| ls20 random | 597 | 40 | 40 |
| vc33 frontier | 591 | 30 | 305 |
| vc33 random | 591 | 22 | 283 |

Para pares brutos nunca vistos, border-2 produz 277/561 alvos retidos corretos para frontier vc33 e 263/569 para random vc33. Os alvos completos corretos são apenas 2/561 e 2/569. Há respectivamente 5 e 4 pares de treinamento conflitantes apenas entre origens brutas distintas, e zero dentro da mesma origem bruta/ação observada nesses dados. Esses resultados delimitam a projeção útil; eles não estabelecem um estado de mundo suficiente, vantagem de política nem uma razão causal para o resultado em ls20.

## Divisão por nível e proveniência

O relatório no modo nível é parcial: ls20 possui apenas um nível observado e não pode fornecer um nível reservado. vc33 pode fornecer uma divisão, com transições de fronteira excluídas e identidades compartilhadas de episódios divulgadas. Uma divisão parcial/inválida agora produz código de saída diferente de zero, preservando seu relatório.

Os primeiros relatórios sintético/episódio preservam seu código-fonte exato executado como `source-used-in-first-reports.py`. O relato agregado de status de saída foi adicionado posteriormente. Um relatório inicial de nível é mantido com seu código-fonte executado, mas substituído por `level-report-r2.json`, que exclui resultados entre níveis. Essas correções não reescrevem medições históricas nem rotulam novamente hashes de origem.

Saídas: `output/arc3-grouped-mask-diagnostic-20261027/`, incluindo `synthetic-report.json`, `episode-report.json`, `episode-summary.json` e `level-report-r2.json`. Quarenta e sete testes Python passam, cobrindo descontinuidades, ações com coordenadas, disjunção real de unidades, vazamento na fronteira entre níveis, insuficiência de divisão, atribuição de conflito específica por ação e máscaras degeneradas.

## Uso a partir da raiz do workspace

```powershell
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic.py --selftest --out output/new-synthetic-report.json
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic.py --archive-dir output/arc3-five-seeds-200-20261027 --split episode --out output/new-episode-report.json
```

Para JSONL de usuário, informe o caminho posicional de entrada com `--split episode` ou `level`. As saídas são criadas de forma exclusiva para que um relatório existente não seja sobrescrito.
