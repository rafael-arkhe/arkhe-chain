# Catálogo e Verificador Estrutural de Circuitos ZK (`circuits/`)

Contém os descritores normativos de esquemas criptográficos de prova de conhecimento zero (`BLS12-381 Groth16`, `BN254 Groth16 Juno v30`, `PQ Hash STARK` e `validity_slash`) consumidos pelo roteador de esquemas (`proof-scheme-router`) e verificadores on-chain/off-chain.

## Estrutura

- `schemes/`: perfis JSON dos esquemas criptográficos e vetores de teste (`test_vectors.json`).
- `validity_slash.json`: especificação de restrições públicas para corte por invalidade (*validity slashing*).
- `src/scheme_verifier.py`: verificador determinístico offline de integridade estrutural, curvas, entradas públicas e vetores dos circuitos.
- `tests/test_scheme_verifier.py`: suíte de testes unitários positivos e negativos.
