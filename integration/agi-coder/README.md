# Ponte SDK `agi-coder` (`integration/agi-coder`)

Superfície fonte desempacotada e verificável correspondente ao pacote congelado `output/agi-coder-sdk-0.1.0.tgz` (`attestation`, `cost` e `mmr`), operando sem autoridade de admissão (`authority: false`).

## Estrutura

- `src/index.mjs`: utilitários determinísticos de resumo de atestação, orçamento aritmético estrito e verificação de folha MMR.
- `tests/sdk_contract.test.mjs`: suíte de conformidade determinística (`node --test`).
- `output/agi-coder-sdk-0.1.0.tgz`: artefato histórico empacotado preservado.
