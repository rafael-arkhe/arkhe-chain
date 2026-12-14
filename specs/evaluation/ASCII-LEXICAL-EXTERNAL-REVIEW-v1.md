# LEX-ASCII-1: revisão externa de conformidade e conceitual

Idioma: Português (canônico) | [English](../../docs/en/evaluation/ASCII-LEXICAL-EXTERNAL-REVIEW-v1.md)

Implemente este contrato apenas a partir deste documento. Não consulte implementações anteriores do organizador, respostas de teste, repositório ou conversas. Divulgue qualquer acesso prévio em vez de declarar independência em sala limpa (*clean-room*). Escolha sua própria linguagem, técnica de implementação e testes. Retorne o código-fonte e o JSONL de resultados; não envie apenas uma pontuação declarada. Não é necessário acesso à rede nem a modelos.

## Escopo

Trata-se de uma heurística léxica, não de implicação lógica (*entailment*), verdade, autorização, assinaturas, recuperação, atestado de runtime ou inteligência geral. Conformidade e adequação são questões distintas. O contrato foi documentado a partir de um perfil existente; concordância com ele não comprova que seu design seja sólido. Relate defeitos mesmo que implementá-los seja necessário para conformidade.

## Entrada e saída

Cada linha JSONL de entrada contém `case_id`, `claim` (`text` e `evidence_id`) e um array `evidence` de objetos com `id` e `text`. Os IDs são únicos, não vazios e utilizam letras ASCII, dígitos, sublinhado, ponto, dois-pontos ou hífen. Cada texto possui no máximo 32768 caracteres. O alfabeto de texto suportado é ASCII imprimível mais tabulação, retorno de carro e quebra de linha. Uma alegação (*claim*) não pode estar vazia após remoção de espaços nas extremidades. Os casos são independentes.

Retorne exatamente uma linha JSONL por caso, em qualquer ordem. Cada linha contém `case_id` e `verdict`. `verdict` possui exatamente estes seis campos:

- `status`: `PASS_LEXICAL`, `FAIL_LEXICAL` ou `UNSUPPORTED`.
- `error_kind`: `null`, `UnknownEvidence`, `EntityNotInEvidence`, `InsufficientSupport` ou `UnsupportedProfile`.
- `evidence_id`: o `evidence_id` da alegação de entrada.
- `entity`: o primeiro token de entidade ausente; caso contrário, `null`.
- `jaccard_numerator`: cardinalidade bruta da interseção, ou `null` se não calculada.
- `jaccard_denominator`: cardinalidade bruta da união, ou `null` se não calculada.

Não reduza as cardinalidades como fração nem as substitua por uma pontuação arredondada. Se um caso estiver fora do perfil suportado, retorne `UNSUPPORTED` com `UnsupportedProfile` e `entity`/cardinalidades iguais a `null`. Não inspecione outros casos.

## Fronteiras de tokens

Varra da esquerda para a direita. Em um dígito ASCII, ou em um hífen imediatamente seguido por um dígito ASCII, inicie um numeral. Consuma dígitos e quaisquer sequências repetidas de ponto ou vírgula seguidos de grupos de dígitos. O sinal, pontos e vírgulas permanecem no numeral. Caso contrário, em uma letra ASCII ou sublinhado, inicie uma palavra e consuma letras ASCII, dígitos e sublinhados subsequentes. Todo caractere restante é pontuação ou espaço em branco; ele separa tokens e é ignorado. Um dígito dentro de uma palavra permanece nessa palavra. Um token iniciado por dígito não absorve letras subsequentes.

## Verificações ordenadas

1. Valide o perfil suportado. Resolva `evidence_id` por igualdade exata de ID. Se ausente: `FAIL_LEXICAL`, `UnknownEvidence`, `entity` e cardinalidades `null`.
2. Em ordem de tokens, todo numeral e toda palavra iniciada por `A-Z` é uma entidade, exceto as exceções capitalizadas abaixo. Para cada entidade, exija que sua sequência exata de caracteres sensível a maiúsculas/minúsculas apareça em algum ponto do texto citado. A presença é uma verificação de substring, NÃO igualdade de token. A primeira entidade ausente produz `FAIL_LEXICAL`, `EntityNotInEvidence` e esse token; as cardinalidades são `null`.
3. Crie um conjunto de tokens de palavras em minúsculas na alegação e um conjunto na evidência citada. Ignore tokens numerais e remova as stopwords em minúsculas abaixo. Palavras duplicadas contam apenas uma vez. Seja `n` o tamanho da interseção e `d` o tamanho da união.
4. Se `d` for zero, a pontuação é definida como zero e o resultado é `FAIL_LEXICAL` com `InsufficientSupport` e cardinalidades `0,0`. Caso contrário, `PASS_LEXICAL` se, e somente se, `2*n >= d`; abaixo do limiar, retorne `FAIL_LEXICAL` com `InsufficientSupport`. `entity` é `null`. Um veredito aprovado tem `error_kind` igual a `null`.

Exceções de entidades capitalizadas (grafia exata):

```text
The This That These Those However Therefore In On At For But And Or A An It We
They He She I You If When While Although Because Since After Before During As
By Of To With From Not No Yes
```

Stopwords de palavras-chave em minúsculas:

```text
the a an is are was were be been being of to in on at for with by from as and or
but not no if then than that this it its we they he she i you his her their our
your my me us them him
```

## Revisão obrigatória junto à conformidade

Descreva as consequências da remoção de negação, presença de numerais por substring, capitalização e comprimento de parágrafo para falsos aceites e falsas rejeições. Proponha contraexemplos e alterações separadamente; não altere silenciosamente este contrato para melhorar seu resultado de conformidade. Indique quais afirmações sobre suporte semântico seriam injustificadas mesmo que todos os casos coincidam.

## Proveniência e independência

Preencha o manifesto de submissão honestamente, identifique o autor/equipe e organização (um identificador estável de revisor é suficiente), divulgue acesso ao código-fonte e forneça o SHA-256 do código/arquivo real. Declarações de independência são afirmações a serem verificadas por um organizador humano; elas não a estabelecem automaticamente. A concordância de uma terceira implementação isoladamente não autoriza promoção de confiança em produção, não prova validade semântica nem altera qualquer classificação de AGI/capacidade.
