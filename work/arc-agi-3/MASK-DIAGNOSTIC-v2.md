# V2: avaliação OOF agrupada com alvos fixos

`mask_diagnostic_v2.py` adapta o segundo script fornecido sem modificar o script v1, o agente ativo, o portão nem o notebook Kaggle. Ele reutiliza a validação de entrada da v1, ações seguras para coordenadas, transições explícitas de arquivo e filtragem de fronteira.

## Correção de alvo e controles

Um alvo comum é necessário para comparar máscaras de atributos, mas uma interseção aprendida a partir do conjunto de treinamento pode remover o fenômeno que está sendo previsto. Ela também varia entre os *folds*. Portanto, dois alvos são fixados antes da avaliação e mantidos constantes entre máscaras de atributos e *folds*:

- Última renderização completa somada ao contexto visível fornecido.
- 56 linhas centrais (linhas 4..59), com o mesmo contexto visível.

A interseção aprendida é mantida apenas como diagnóstico auxiliar por *fold*. Seu hash e a contagem de células mantidas são registrados. Seus erros nunca são agrupados em um único *bootstrap* de alvo fixo. A área central fixa é uma projeção de coordenadas, não uma anotação de jogabilidade nem garantia de que as linhas removidas contenham apenas UI.

O controle sintético de HUD independente utiliza seis episódios e dois níveis. Na avaliação OOF por episódio em três *folds*, `border-2` e `border-4` preveem corretamente todos os 708 alvos do núcleo fixo. A consulta bruta não encontra entradas correspondentes no conjunto reservado. A consulta mascarada não reproduz corretamente os quadros completos reservados com cores diferentes de HUD.

O controle negativo codifica um sinalizador que inverte a direção na linha 0. Com a entrada sem máscara, a previsão do núcleo fixo é de 354/354 corretas. O mascaramento de borda perde o sinalizador e produz 234/354: 33,90% de erro. Ainda assim, a interseção derivada do treinamento apresenta erro aparente zero para esse mesmo preditor com máscara de borda, porque remove os pixels variáveis do ator. Suas 3578 células mantidas não a tornam semanticamente adequada. Isso demonstra por que interseções comuns não vazias não devem ser tratadas automaticamente como alvo justo ou útil de previsão.

Essas asserções são executadas por `--selftest`, incluindo a separação exata entre alvo completo e alvo central. Elas validam o diagnóstico sobre mecanismos sintéticos conhecidos, não generalização em ARC nem abstração de estado latente.

## Divisões, entradas e incerteza

- Os IDs de episódio recebem namespace pelo nome do arquivo de entrada por padrão. A opção explícita `--merge-file-episodes` permite episódios fragmentados, enquanto passos duplicados continuam falhando. IDs originais em string são preservados em vez de convertidos para inteiros.
- Tanto `frame` quanto `next_frame` são validados. Resultados explícitos e inferidos podem coexistir, mas sucessores inferidos devem ser consecutivos dentro da mesma unidade.
- `--split level` significa ordinal de nível entre episódios, não instância episódio/nível. Resultados de fronteira entre níveis são removidos, preservando a proteção contra vazamento da v1.
- O K-fold agrupado atribui cada grupo a exatamente um *fold* de teste e nunca o inclui no treinamento desse *fold*. *Folds* insuficientes ou vazios são reportados, não descartados. Máscaras e tabelas de consulta são ajustadas apenas nos dados de treinamento de cada *fold*.
- Os hashes de modelo por máscara são verificados inalterados no teste. Métricas de treinamento permanecem valores descritivos por *fold*; sua variância entre *folds* não é reportada como erro-padrão (SE).
- Classes de suporte de conflito observadas preservam origem bruta E ação. Elas não são interpretadas como aleatoriedade física nem decomposição causal de *aliasing*.
- Tanto a consulta por moda empírica quanto a consulta que se abstém em conflitos são reportadas. As amostras de *bootstrap* reamostram os mesmos IDs de grupo de episódio para todas as máscaras, produzindo contrastes pareados de cobertura correta. Amostras com erro indefinido e suas contagens são explícitas. Um denominador de previsão igual a zero nunca vira erro zero.

Intervalos de *bootstrap* são intervalos descritivos condicionais sobre as previsões OOF ajustadas. Modelos e máscaras não são reajustados dentro do *bootstrap*; a incerteza do conjunto de treinamento e a dependência decorrente da sobreposição de treinamento entre *folds* não são totalmente modeladas. Cinco grupos por política/jogo continuam sendo uma amostra pequena. O aviso de menos de 20 grupos é um alerta heurístico, não um cálculo de poder estatístico nem limiar de aceitação. Os resultados não implicam inferência populacional sobre jogos nunca vistos nem ganhos oficiais de RHAE.

## Resultado real no arquivo com cinco folds

As cinco sementes de política existentes com limite 200 são reutilizadas, sem novas ações ARC. Há 4000 linhas de entrada e 3960 transições sem reset. Cada transição é avaliada uma vez OOF. Quatro grupos de política/jogo completam todos os cinco *folds* de episódio. O limiar de variância é fixado em .5, as amostras de *bootstrap* em 1000 e a semente de divisão em 0.

Para a consulta por moda empírica, as contagens representam previsões corretas divididas por todas as consultas (abstenções não desaparecem desse denominador):

| Política vc33 | Consultas | Núcleo fixo, bruto | Núcleo fixo, border-2 | Alvo completo, bruto | Alvo completo, border-2 |
|---|---:|---:|---:|---:|---:|
| frontier | 985 | 66 | 683 | 66 | 31 |
| random | 985 | 58 | 574 | 58 | 26 |

`border-2` eleva a cobertura correta do núcleo fixo em 62,64 e 52,39 pontos percentuais, mas reduz a cobertura correta do alvo completo em 3,55 e 3,25 pontos. O erro condicional de alvo completo nas previsões emitidas é de cerca de 95,5%. Trata-se de alvos distintos que não devem ser substituídos um pelo outro. `border-2` não altera as contagens de ls20: 103/995 para frontier e 106/995 para random em qualquer um dos alvos.

O resultado sustenta uma projeção visual limitada em vc33, não um modelo completo de mundo, equivalência semântica, seleção aprimorada de ações ou promoção automática de máscara. O modelo permanece uma tabela de consulta sobre pares abstratos treinados; nenhuma regra de transição abstrata nunca vista é sintetizada. `fragmentation_rate` lógico permanece indefinido.

## Artefatos

`output/arc3-mask-diagnostic-v2-20261027/` contém asserções sintéticas, o relatório completo de OOF por episódio e o resumo. O script original do usuário é mantido em `references/user-mask-diagnostic-v2/`, sem execução. Hashes de código-fonte, auxiliares e entradas são registrados. Cinquenta e dois testes Python passam; nenhuma nova execução de ambiente ou Kaggle foi realizada.

```powershell
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic_v2.py --selftest --out output/new-v2-selftest.json
.\work\arc-agi-3\.venv\Scripts\python.exe work/arc-agi-3/mask_diagnostic_v2.py --archive-dir output/arc3-five-seeds-200-20261027 --split episode --folds 5 --boot 1000 --out output/new-v2-oof.json
```
