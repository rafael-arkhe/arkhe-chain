# Portão de merge somente leitura AACA (F1–F5)

> Versão de referência em inglês: [`F1-F5-IMPLEMENTATION.en.md`](./F1-F5-IMPLEMENTATION.en.md).

Status: `DRAFT` / `NOT_FROZEN` / `NOT_IMPLEMENTED_AS_PRODUCTION_CONTROL`.

Este pacote fornece quatro contratos em JSON Schema Draft 2020-12 e um avaliador de
preflight somente leitura. Ele lê quatro documentos JSON, valida seus schemas e a
consistência cruzada entre documentos, e escreve um único resultado JSON na saída
padrão (`stdout`).

Ele **não** chama APIs do GitHub, não altera refs, não cria nem fecha PRs, não faz
merge, não remove, não arquiva, não realiza deploy, não executa subprocessos e não
grava arquivos de evidência. Ele não é um serviço de autorização. Mesmo
`ELIGIBLE_FOR_HUMAN_MERGE_DECISION` é apenas um resultado de preflight e nunca
executa uma ação.

O portão verifica a presença de um registro de proveniência verificado externamente;
ele não reverifica assinaturas Cosign/Sigstore nem atestações SLSA. Sua saída
reporta explicitamente `external_attestation_reverified: false`.

## Entradas

- `merge-readiness-manifest.schema.json`
- `invariant-impact-matrix.schema.json`
- `authorization-record.schema.json`
- `merge-decision-record.schema.json`

## Execução

Instale `jsonschema==4.26.0` e, em seguida, execute:

```bash
python ops/merge_gate/action_gate.py \
  --manifest manifest.json \
  --impact-matrix impact-matrix.json \
  --authorization authorization.json \
  --decision decision.json
```

O código de saída `2` significa `BLOCKED`; o código de saída `0` significa que os
documentos atingiram um estado de preflight não bloqueado para a próxima decisão
humana. Nenhum dos códigos de saída representa uma operação de merge.

## Testes

```bash
python -m unittest scripts.tests.test_aaca_merge_action_gate -v
```

Os testes incluem validação de schema e casos negativos para campos ausentes ou
desconhecidos, SHAs divergentes, autorização expirada, revogada ou com escopo
incorreto, evidência ausente ou com falha, impacto em invariante desconhecido,
conflitos de revisores e aprovação de revisão vinculada ao SHA.
