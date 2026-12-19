# `bn254-groth16-verifier` (CosmWasm — Juno mainnet v30/v31)

Contrato CosmWasm de verificação Groth16 sobre BN254 com atestação TEE WAVS/SGX obrigatória e ciclo de vida de esquemas criptográficos (`ACTIVE`, `DEPRECATED`, `REVOKED`) para a integração Arkhe–Juno (Fase 3 Pilar 5).

## Garantias de Segurança

- **Defesa em profundidade obrigatória (BN254 + TEE) com vínculo de `workload_id`:** Nunca permite aprovação baseada apenas em prova BN254 e exige igualdade criptográfica simultânea do mesmo `workload_id` entre `public_inputs[1]` (mod `Fr`) da prova Groth16 BN254, o campo `workload_id` da atestação TEE WAVS/SGX, o `report_data` (`BLAKE3("ARKHE-TEE" || digest || workload_id)` de 64 bytes) e o hash assinado pelo quórum WAVS/SGX. Divergência ou ausência falha fechado com `REJECTED_WORKLOAD_ID_MISMATCH` / `REJECTED_MISSING_WORKLOAD_ID`.
- **Orçamento de gás Juno v30/v31:** Mantém a verificação BN254 dentro do orçamento alvo de `<= 187.000` gas (`ESTIMATED_JUNO_V30_BN254_GAS = 172_300`).
- **Rotação e depreciação de esquemas:** Governança pode registrar novos esquemas e depreciar/revogar esquemas antigos, retornando `REJECTED_DEPRECATED_PROOF_SCHEME` em chamadas subsequentes.

## Testes Locais

```bash
cargo test --manifest-path contracts/cosmwasm/bn254-groth16-verifier/Cargo.toml
```
