# AACA Merge Gate Somente Leitura (F1–F5)

> Versão de referência em inglês: [`F1-F5-IMPLEMENTATION.en.md`](./F1-F5-IMPLEMENTATION.en.md).

Status: `DRAFT` / `NOT_FROZEN` / `NOT_IMPLEMENTED_AS_PRODUCTION_CONTROL`.

Este pacote consolida os quatro contratos JSON Schema Draft 2020-12 em
`schemas/merge-protocol/` e o avaliador canônico somente leitura em
`ops/merge_gate/readonly_actiongate.py` (`evaluate_merge_gate`,
`evaluate_delete_gate`, `validate_authorization_record`, `canonical_sha256` e
`REQUIRED_GATES = AG-01..AG-10`).

Ele **não** chama APIs do GitHub, não altera refs, não cria ou fecha PRs, não
executa merge, delete, archive, deploy, subprocessos ou gravação de arquivos.
Mesmo o estado `ELIGIBLE_PENDING_EXECUTION` é apenas um resultado de preflight
e nunca executa mutação nem promove competência AGI (`executes_merge: false`,
`capability_promotion: false`).

A verificação de proveniência é explicitamente declarativa e reporta
`signature_verification_mode: "DECLARATION_ONLY_NOT_CRYPTOGRAPHICALLY_VERIFIED"`.

## Schemas Canônicos (`schemas/merge-protocol/`)

- `schemas/merge-protocol/merge-readiness-manifest.schema.json`
- `schemas/merge-protocol/invariant-impact-matrix.schema.json`
- `schemas/merge-protocol/authorization-record.schema.json`
- `schemas/merge-protocol/merge-decision-record.schema.json`

## Uso (API Python Somente Leitura)

Instale `jsonschema==4.26.0` e utilize as funções puras de
`ops/merge_gate/readonly_actiongate.py`:

- `evaluate_merge_gate(...)` — avalia manifesto, matriz de impacto de invariantes,
  gates `AG-01..AG-10`, revisão independente e registro `MERGE_AUTHORIZED`
  (validado contra `authorization-record.schema.json`).
- `evaluate_delete_gate(...)` — avalia elegibilidade fail-closed de exclusão de
  branch usando allowlist fechada (`ELIGIBLE_DELETE_CATEGORIES`) e registro
  `DELETE_AUTHORIZED` (validado contra `authorization-record.schema.json`).

## Testes

```bash
python -m unittest scripts.tests.test_merge_protocol_f1_f5 -v
```

Ou via `uv` + `pytest` e `ruff`:

```bash
uv run --no-project --with pytest --with jsonschema pytest scripts/tests/test_merge_protocol_f1_f5.py -v
uv run --no-project --with ruff ruff check ops/merge_gate/ scripts/tests/test_merge_protocol_f1_f5.py
```

A suíte valida os quatro schemas Draft 2020-12, a unicidade do gate canônico
(sem duplicatas em `ops/merge_gate/` ou na raiz de `schemas/`), separação tripla
de papéis, vínculo de escopo de autorização, invariantes `AFFECTED`/`UNKNOWN`,
allowlist fechada de exclusão e rejeição fail-closed de timestamps inválidos.
