# `bn254-groth16-verifier` (CosmWasm — Juno mainnet v30/v31)

Contrato CosmWasm de verificação Groth16 sobre BN254 com atestação TEE WAVS/SGX obrigatória e ciclo de vida de esquemas criptográficos (`ACTIVE`, `DEPRECATED`, `REVOKED`) para a integração Arkhe–Juno (Fase 3 Pilar 5).

## Garantias de Segurança

- **Defesa em profundidade obrigatória (BN254 + TEE) com vínculo de `workload_id` e separação de replicador:** Nunca permite aprovação baseada apenas em prova BN254 e exige o layout canônico de 4 sinais públicos (`[0]=digest`, `[1]=workload_id`, `[2]=publisher_id_hash`, `[3]=replicator_id_hash`). Impõe igualdade criptográfica simultânea do mesmo `workload_id` entre `public_inputs[1]` (mod `Fr`), o campo `workload_id` da atestação TEE WAVS/SGX, o `report_data` (`BLAKE3("ARKHE-TEE" || digest || workload_id)` de 64 bytes) e o hash assinado pelo quórum WAVS/SGX (`REJECTED_WORKLOAD_ID_MISMATCH` / `REJECTED_MISSING_WORKLOAD_ID`). Além disso, exige `publisher_id_hash` e `replicator_id_hash` não-nulos e estritamente distintos (`publisher_id_hash != replicator_id_hash`), rejeitando fail-closed qualquer tentativa de auto-atestação com `REJECTED_SELF_REPLICATION`.
- **Orçamento de gás Juno v30/v31:** Mantém a verificação BN254 dentro do orçamento alvo de `<= 187.000` gas (`ESTIMATED_JUNO_V30_BN254_GAS = 172_300`).
- **Rotação e depreciação de esquemas:** Governança pode registrar novos esquemas e depreciar/revogar esquemas antigos, retornando `REJECTED_DEPRECATED_PROOF_SCHEME` em chamadas subsequentes.

## Testes Locais

```bash
cargo test --manifest-path contracts/cosmwasm/bn254-groth16-verifier/Cargo.toml
```
