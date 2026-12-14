# `measure_J.py` — status: PROPOSTA, com a matemática da grade verificada

`J = (1 - f) * p_tail` continua sendo uma **CONJECTURA** (`J ~ 0.12-0.25`).
Fechá-la exige dois modelos, que esta máquina não possui. O que *foi* fechado aqui
é tudo o que não precisa de GPU: as três correções foram aplicadas, e a grade de
pontuação está coberta por um autoteste que executa sem acesso a modelos.

```bash
python test_measure_J.py      # ALL CHECKS PASSED, exit 0
```

## As três correções

**1. O juiz é reportado nas duas modalidades, sendo `exact` a primária.**
O primeiro rascunho julgava correção por contenção, pontuando
*"The capital is Paris, France"* como correta para o gabarito *"Paris"*. Isso
infla a correção medida do modelo barato, reduzindo `p_tail`, reduzindo `J` e,
consequentemente, **inflando** a taxa de auditoria de equilíbrio
`q* = delta / (k * J)`. Um `q*` inflado faz a trapaça parecer mais difícil de
dissuadir do que realmente é, de modo que o erro era conservador para o defensor —
porém silencioso, que é o verdadeiro problema. Agora ambos os juízes executam em
cada célula: `exact` fornece o limite inferior de `q*` e `contains` o limite
superior. A afirmação honesta é o intervalo.

O teste `[2]` afirma essa direção em vez de presumi-la: em uma amostra construída,
confirma que `contains` reduz `p_tail` (1.000 → 0.750), reduz `J` (0.500 → 0.375)
e infla `q*`.

**2. A temperatura é varrida, não fixada em 0.7.**
A Parte 1 do protocolo pressupõe temperatura 0; 0.7 estava fixado em código.
Amostrar em 0.7 fornece a variância que torna `theta` calibrável, mas adiciona
ruído à similaridade honesto-vs-barato, que é justamente o que `f` mede.
`--temps 0.0,0.7` executa ambas. Na temperatura 0, as duas amostras honestas
costumam colapsar em strings idênticas, de modo que `S_HH` não tem dispersão e
`theta` fica preso em ~1.0; o script detecta isso (`degenerate_theta`) e rotula
essa coluna como uma verificação de determinismo em vez de reportar um `f` sem
significado.

**3. `delta = Delta / c_H` é varrido em {0.8, 0.9, 0.95}.**
Trata-se de uma hipótese sobre a diferença de custo entre o modelo honesto e o
modelo barato, não de uma medição.

## Outras alterações

- **`alpha` é varrido sem custo adicional.** Tudo o que ocorre após a geração
  (`theta`, `f`, `p_tail`, `J`, `q*`) é calculado post-hoc sobre saídas fixas,
  portanto toda a grade `alpha x temp x judge x delta x k` custa apenas uma
  execução de geração.
- **Gerações são armazenadas em cache** (`--cache`), e `--reuse` recalcula toda a
  grade sem acesso a modelos. Reexecutar a análise nunca refatura inferência.
- **A geração é paralela** (`--concurrency`, retentativas). O rascunho emitia uma
  requisição HTTP serial por prompt: com `n=1000` e duas temperaturas, isso
  representa 6.000 viagens de ida e volta sequenciais.
- **O intervalo de confiança bootstrap é rotulado pelo que de fato é** —
  `J_CI95_prompt_resample`. Ele reamostra apenas prompts. Não cobre a
  estocasticidade do modelo (uma amostra por prompt) nem o fato de `theta` ser
  estimado a partir dos mesmos dados aos quais é aplicado em seguida.

## Um ponto substantivo exposto pelo autoteste

O teste `[5]` varre `alpha` sobre distribuições contínuas de similaridade, e `f`
varia fortemente: `0.92 → 0.83 → 0.71 → 0.60` conforme `alpha` vai de
`0.001 → 0.1`. Como `J = (1 - f) * p_tail`, `J` é dominado por `f`, e `f` é
determinado pelo limiar escolhido, não pelo modelo barato. Em um `alpha = 0.01`
defensável, `f ≈ 0.83` deixa `1 - f ≈ 0.17`, de modo que atingir o valor
conjecturado `J ≈ 0.12-0.25` exige `p_tail ≈ 0.7-1.0` — quase toda resposta
divergente precisando estar categoricamente errada.

Essa é a hipótese estrutural de todo o argumento de dissuasão, e ela diz respeito
ao *perfil de erro do modelo barato*, não à auditoria. Se o modelo 8B for apenas
mais verboso que o 70B em vez de errar mais, ele falha na checagem de
similaridade continuando correto, `p_tail` colapsa e `q*` torna-se inviável para
qualquer `k` plausível. Vale a pena executar a medição principalmente para
descobrir qual desses dois cenários corresponde à realidade.

(Esses números vêm de distribuições sintéticas no autoteste. Não são medições de
nenhum modelo — mostram a qual entrada o resultado é sensível.)

## Executando de verdade

```bash
pip install datasets sentence-transformers numpy requests
python measure_J.py --endpoint http://localhost:8000/v1 \
    --ref-model llama-3.1-70b-instruct --cheat-model llama-3.1-8b-instruct \
    --n 1000 --temps 0.0,0.7 --concurrency 16
```

Em seguida, sem GPU:

```bash
python measure_J.py --reuse J_generations.json --out J_result.json
```

A saída da execução real é o que transforma `J` de `CONJECTURE` em um `LEMMA`
empírico com intervalo de confiança, fornecendo a entrada de que `q*` precisa na
Parte 1. Até lá, este artefato permanece como `PROPOSAL`.
