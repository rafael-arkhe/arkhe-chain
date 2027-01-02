# Fixtures Canônicas de Verificação MMR (`E01`)

- `A.json`: prova positiva de inclusão MMR de 3 folhas (`PROOF_VALID`, código de saída `0`).
- `B.json`: controle negativo com folha adulterada `0xff` (`PROOF_INVALID`, código de saída `1`).

Referenciadas por [`config/e01-onboarding-cohort.json`](../config/e01-onboarding-cohort.json) e geradas a partir dos vetores dourados de `verification/vectors/mmr/3-leaves.json`. Não possuem autoridade de execução (`authority: false`).
