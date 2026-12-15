# `metacognitive-gate` CosmWasm (Adaptador Espelho Autenticado do Hub EVM)

Contrato CosmWasm que atua estritamente como **espelho autenticado (read-only mirror)** das decisões canônicas finalizadas pelo hub EVM (`contracts/agievm/src/MetacognitiveGate.sol`).

> **Importante:** Este contrato **não** executa os invariantes MG-1 a MG-7 localmente. Toda avaliação canônica off-chain ocorre no núcleo Rust (`arkhe-metacognition`) e é verificada criptograficamente no hub EVM via `ITransitionProofVerifier` + mandato conjunto DAODAO e Agents DAO. Este contrato apenas sincroniza e registra em ledger append-only os snapshots finais atestados por **quórum M-de-N de validadores**.

## Garantias de Segurança (Fail-Closed)

1. **Quórum M-de-N de validadores (`quorum_threshold >= 2`)**:
   - A instanciação rejeita conjuntos com menos de 2 validadores, limiares fora de `[2, N]`, chaves com tamanho diferente de 32 bytes ou chaves duplicadas (`InvalidQuorumConfig`, `InvalidSignerPubkey`).
   - Cada chamada `ExecuteMsg::SyncEvmSnapshot` exige ao menos `quorum_threshold` assinaturas Ed25519 válidas de validadores distintos e autorizados sobre o digest canônico `ARKHE-EVM-HUB-METACOGNITIVE-SNAPSHOT-V1` (`UnauthorizedSigner`, `DuplicateSigner`, `InvalidSignature`, `InsufficientQuorum`).
2. **Separação estrita de domínio**:
   - Rejeita qualquer snapshot cujo `evm_hub_chain_id`, `evm_hub_contract` ou `target_chain_id` divirja da configuração e da cadeia atual (`OutOfDomainSnapshot`).
3. **Anti-replay e janela de validade**:
   - Exige `snapshot_nonce` estritamente monotônico (`StaleSnapshotNonce`) e `issued_at <= expires_at` com `expires_at > block.time` (`ExpiredSnapshot`).
   - Rejeita qualquer envio inesperado de fundos (`UnexpectedFunds`).

## Testes e Lint Locais

```bash
cargo test --manifest-path contracts/cosmwasm/metacognitive-gate/Cargo.toml
cargo clippy --manifest-path contracts/cosmwasm/metacognitive-gate/Cargo.toml --all-targets -- -D warnings
```
