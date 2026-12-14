# `bn254-groth16-verifier` (CosmWasm — Juno mainnet v30/v31)

Contrato CosmWasm de verificação Groth16 sobre BN254 com atestação TEE WAVS/SGX obrigatória e ciclo de vida de esquemas criptográficos (`ACTIVE`, `DEPRECATED`, `REVOKED`) para a integração Arkhe–Juno (Fase 3 Pilar 5).

## Garantias de Segurança

- **Defesa em profundidade obrigatória (BN254 + TEE):** Nunca permite aprovação baseada apenas em prova BN254, exigindo atestação TEE WAVS/SGX vinculada ao mesmo digest via `BLAKE3("ARKHE-TEE" || digest)` (64 bytes, compatível com `arkhe-tee`).
- **Orçamento de gás Juno v30/v31:** Mantém a verificação BN254 dentro do orçamento alvo de `<= 187.000` gas (`ESTIMATED_JUNO_V30_BN254_GAS = 172_300`).
- **Rotação e depreciação de esquemas:** Governança pode registrar novos esquemas e depreciar/revogar esquemas antigos, retornando `REJECTED_DEPRECATED_PROOF_SCHEME` em chamadas subsequentes.

## Testes Locais

```bash
cargo test --manifest-path contracts/cosmwasm/bn254-groth16-verifier/Cargo.toml
```
