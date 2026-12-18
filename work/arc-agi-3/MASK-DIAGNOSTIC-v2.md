# V2: avaliação OOF agrupada com alvos fixos

`mask_diagnostic_v2.py` adapta o segundo script fornecido sem modificar o script v1,
o agente ativo, o portão nem o notebook do Kaggle. Ele reutiliza a validação de
entrada da v1, ações seguras para coordenadas, transições explícitas do arquivo e
filtragem de fronteira.

## Correção de alvos e controles

Um alvo comum é necessário para comparar máscaras de atributos, mas uma interseção
aprendida no conjunto de treino pode apagar o fenômeno previsto. Além disso, ela
varia entre folds. Por isso, dois alvos são fixados antes da avaliação e mantidos
constantes entre máscaras de atributos e folds:

- Última renderização completa acrescida do contexto visível fornecido.
- 56 linhas centrais (linhas 4..59), com o mesmo contexto visível.

A interseção aprendida é mantida apenas como diagnóstico auxiliar por fold. Seu
hash e a contagem de células mantidas são registrados. Seus erros nunca são
agregados em um único bootstrap de alvo fixo. A área central fixa é uma projeção
de coordenadas, não uma anotação de jogabilidade nem garantia de que as linhas
removidas contenham apenas UI.

O controle sintético de HUD independente usa seis episódios e dois níveis. Na
avaliação OOF de episódios em três folds, border-2 e border-4 preveem corretamente
todos os 708 alvos de núcleo fixo. A consulta bruta não encontra entradas retidas
correspondentes. A consulta mascarada não reproduz corretamente os quadros retidos
completos com cores diferentes de HUD.

O controle negativo codifica um sinalizador de inversão de direção na linha 0. Com
a entrada não mascarada, a previsão do núcleo fixo acerta 354/354. O mascaramento de
borda perde o sinalizador e resulta em 234/354: erro de 33,90%. Ainda assim, a
interseção derivada do treino exibe erro aparente zero para esse mesmo preditor com
borda mascarada, porque apaga os pixels mutáveis do ator. Suas 3578 células mantidas
não a tornam semanticamente adequada. Isso demonstra por que interseções comuns não
vazias não devem ser tratadas automaticamente como alvo justo ou útil de previsão.

Essas asserções são executadas por `--selftest`, incluindo a separação exata entre
alvo completo e alvo de núcleo. Elas validam o diagnóstico em mecanismos sintéticos
conhecidos, não a generalização ARC nem uma abstração de estado latente.

## Divisões, entradas e incerteza

- Os IDs de episódio recebem namespace pelo nome do arquivo de entrada por padrão.
  A flag explícita `--merge-file-episodes` permite episódios fragmentados, enquanto
  passos duplicados continuam falhando. IDs originais em string são preservados em
  vez de convertidos para inteiros.
- Tanto `frame` quanto `next_frame` são validados. Desfechos explícitos e inferidos
  podem coexistir, mas sucessores inferidos devem ser consecutivos dentro da mesma
  unidade.
- `--split level` significa ordinal de nível entre episódios, não instância
  episódio/nível. Desfechos de fronteira entre níveis são removidos, preservando a
  proteção contra vazamento da v1.
- O K-fold agrupado atribui cada grupo a exatamente um fold de teste e nunca o
  inclui no treino desse fold. Folds insuficientes ou vazios são reportados, não
  descartados. Máscaras e tabelas de consulta são ajustadas apenas nos dados de
  treino de cada fold.
- Os hashes de modelo por máscara são verificados como inalterados no teste. As
  métricas de treino permanecem valores descritivos por fold; sua variância entre
  folds não é reportada como erro padrão (SE).
- Classes observadas de suporte de conflito preservam origem bruta E ação. Elas não
  são interpretadas como aleatoriedade física nem decomposição causal de aliasing.
- Tanto a consulta por moda empírica quanto a consulta com abstenção em conflito são
  reportadas. As amostras bootstrap reamostram os mesmos IDs de grupo de episódio
  para todas as máscaras, produzindo contrastes pareados de cobertura correta.
  Sorteios de erro indefinido e suas contagens são explícitos. Denominador de
  previsão igual a zero nunca vira erro zero.

Os intervalos bootstrap são intervalos descritivos condicionais sobre as previsões
OOF ajustadas. Modelos e máscaras não são reajustados dentro do bootstrap; a
incerteza do conjunto de treino e a dependência de treinos sobrepostos entre folds
não são totalmente modeladas. Cinco grupos por política/jogo continuam sendo uma
amostra pequena. O alerta de menos de 20 grupos é um aviso heurístico, não um
cálculo de poder estatístico nem um limiar de aceitação. Os resultados não implicam
inferência populacional sobre jogos não vistos nem ganhos oficiais de RHAE.

## Resultado real de cinco folds no arquivo

As cinco sementes de política existentes no teto de 200 são reutilizadas, sem novas
ações ARC. São 4000 linhas de entrada e 3960 transições sem reset. Cada transição é
avaliada uma vez em OOF. Quatro grupos política/jogo completam todos os cinco folds
de episódio. O limiar de variância é fixado em .5, as amostras bootstrap em 1000 e
a semente de divisão em 0.

Para a consulta por moda empírica, as contagens são previsões corretas divididas por
todas as consultas (abstenções não desaparecem desse denominador):

| Política vc33 | Consultas | Núcleo fixo, bruto | Núcleo fixo, border-2 | Alvo completo, bruto | Alvo completo, border-2 |
|---|---:|---:|---:|---:|---:|
| frontier | 985 | 66 | 683 | 66 | 31 |
| random | 985 | 58 | 574 | 58 | 26 |

Border-2 eleva a cobertura correta de núcleo fixo em 62,64 e 52,39 pontos percentuais,
mas reduz a cobertura correta de alvo completo em 3,55 e 3,25 pontos. O erro
condicional de alvo completo sobre suas previsões emitidas é de cerca de 95,5%.
Trata-se de alvos distintos que não devem ser substituídos um pelo outro. Border-2
não altera as contagens de ls20: 103/995 para frontier e 106/995 para random em
qualquer um dos alvos.

O resultado sustenta uma projeção visual limitada em vc33, não um modelo completo de
mundo, equivalência semântica, seleção de ação melhorada nem promoção automática de
máscara. O modelo continua sendo tabela de consulta sobre pares abstratos treinados;
nenhuma regra de transição abstrata não vista é sintetizada. A taxa lógica
`fragmentation_rate` permanece indefinida.

## Artefatos

`output/arc3-mask-diagnostic-v2-20261027/` contém as asserções sintéticas, o
relatório OOF completo de episódios e o resumo. O script original do usuário é
mantido em `references/user-mask-diagnostic-v2/`, sem execução. Os hashes de fonte,
auxiliares e entradas são registrados. Cinquenta e dois testes Python passam;
nenhuma nova execução de ambiente ou Kaggle foi realizada.

```powershell
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic_v2.py --selftest --out output/new-v2-selftest.json
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic_v2.py --archive-dir output/arc3-five-seeds-200-20261027 --split episode --folds 5 --boot 1000 --out output/new-v2-oof.json
```
