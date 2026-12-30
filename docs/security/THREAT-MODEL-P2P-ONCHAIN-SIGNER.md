# Threat Model STRIDE — P2P, Consenso On-Chain, Bridges e Signatários

**Status:** Artefato canônico verificado mecanicamente em CI (`ops/multicloud/scripts/check_stride_threat_models.py` + `docs/security/security-boundaries.manifest.json`).  
**Escopo:** `p2p/crates/*` (`arkhe-afir`, `arkhe-openclaw`, `arkhe-omninode-client`, `arkhe-hyperspace-sdk` com `payment.rs::PaymentChannel` pós-remoção de `k256`, `arkhe-p2p-core` com `canonical/mod.rs::from_strict_json_slice`, `arkhe-governance-journal`, `arkhe-tee` com `compute_attestation::WindowClosingAlert`/`evaluate_window_closing_alert`), `p2p/services/*` (`hyperspace-node`, `omninode`, `l4-governance-gateway` com `http.rs::StrictJson`), `cognition/arkhe-runtime` (`ExternalLevel4Attestation`), `orchestration/arkhe-attestation-daemon` (`verifier.rs::IsolatedAttestationService`), `orchestration/arkhe-runtime` (`WalSeamS7AuthorityStore`, `emergent_aggregator.rs::resume_chain_state`, `cascade_revoke_seam_s7_authorities`, `SeamS7RevocationSlaExceeded`, `try_new_production`, `with_local_workload_identity`), `integration/arkhe-federation-proto` (`PersistentHubClientRegistry`), `governance/arkhe-governance` (`authority_snapshot.rs::GovernanceAuthoritySnapshot`), `kernel/arkhe-core` (`workload_identity.rs::SessionIdentityBinding`), `kernel/arkhe-chain`, `kernel/arkhe-kernel` (`GovernanceGateVerifier`), `contracts/ArkheValidityBridge.sol`, `contracts/agievm` (`ActionGate.sol`, `IGuardianHierarchy.sol`, `SafetyPlane.sol`, `AegisPolicyRegistry.sol`, `ECDSAVerifier.sol`), `contracts/cosmwasm/xclock-heartbeat-supervisor`, `orchestration/arkhe-safety-gateway`, `integration/arkhe-crm-bridge`, políticas declarativas OPA/Rego Conftest (`ops/multicloud/policies/{kubernetes,terraform}.rego`), portão de merge somente-leitura (`ops/merge_gate/readonly_actiongate.py::evaluate_merge_gate`) e superfícies cliente/relayer/verificador/recibos/KMS/raiz de confiança em `rafael-arkhe/quadratic-agi` (`packages/agievm-client`, `packages/arkhe-juno-relayer` com `HttpMcpTransport`/`UrllibUni7HttpTransport`/`juno_skill_codec.py::strict_json_loads`, `tools/agievm_verifier` com `rpc.py::JsonRpcClient`/`_validate_rpc_url`, `arkhe-jules/crates/arkhe-jules-kernel/src/trust_root.rs::TrustRootManifest`, `arkhe-jules/crates/arkhe-jules-daemon/src/l10_audit_store.rs`, `arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs`, `arkhe-jules/crates/arkhe-jules-client/src/lib.rs` e `packages/agi-core/src/agi_core/receipt_kernel.py`).  
**Referências relacionadas:** [`docs/P2P-ARCHITECTURE-REVIEW.md`](../P2P-ARCHITECTURE-REVIEW.md) | [`docs/seguranca_chaves.md`](../seguranca_chaves.md) | [`docs/security/THREAT-MODEL-API-RAG-HTTP.md`](THREAT-MODEL-API-RAG-HTTP.md)

## 1. Superfície, Ativos e Fronteiras de Confiança

Este threat model consolida a superfície distribuída P2P, consenso e liquidação do kernel `arkhe-chain`, contratos inteligentes EVM/CosmWasm e a custódia/operação de signatários, clientes e relayers cross-chain.

- **Ativos protegidos:**
  - Chaves de assinatura Ed25519 (proponente/validador, transporte persistido em modo `0600` fora do SQLite no `hyperspace-node` e remetente), chaves pós-quânticas ML-DSA-65 (`arkhe-afir`), atestações externas Ed25519/COI de nível 4 (`ExternalLevel4Attestation`) e chaves de governança/multisig EVM (`ArkheValidityBridge.sol` e `contracts/agievm`).
  - Integridade do estado canônico da cadeia (`kernel/arkhe-chain`), tip de consenso BFT, comitê Mysticeti carregado em modo fail-closed no `hyperspace-node` (`CommitteeManifest` / `HYPERSPACE_COMMITTEE_PATH` e `open_with_key_providers_and_validators`), snapshots (`AKGCHNS7`), snapshots anti-Sybil de admissão de peers e roteador AFiR fail-closed no `omninode` (`ReputationStakeAdmissionPolicy`, `AdmissionSnapshotFile`, `OMNINODE_TRUSTED_AFIR_KEYS_HEX`, `parse_trusted_afir_keys_hex`, `OmniNodeRouterConfig`) e provas de inclusão MMR.
  - Recibos criptográficos `AFIR` (`arkhe-afir`), recibos atestados com `workload_id` obrigatório e isolamento de TCB (`quadratic-agi/.../receipt_kernel.py::WorkloadAttestedReceipt`, `verify_workload_receipt`) e integridade de chunks de tensores/artefatos (`arkhe-omninode-client`, CIDv1/BLAKE3).
  - Decisões fail-closed e hierarquia L7 dos contratos on-chain (`ActionGate.sol`, `IGuardianHierarchy.sol`, `SafetyPlane.sol` com domínios `GuardianRole` `ALPHA`/`BETA`/`GAMMA` e quórum administrativo 2-de-3 do `Warden Triumvirate` pós-bootstrap, `ECDSAVerifier.sol`, `AegisPolicyRegistry.sol`, `ArkheValidityBridge.sol` e `xclock-heartbeat-supervisor`) e políticas de admissão OPA/Rego Conftest para workloads Kubernetes e IaC Terraform (`ops/multicloud/policies/{kubernetes,terraform}.rego`).
  - Monotonicidade de checkpoints e proteção anti-rollback fail-closed do CRM Bridge (`integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness`).
  - Consistência de ancoragem, recuperação de envelope (`SafetyPlaneClient`, `EnvelopeRecoveryProof`), persistência durável WAL das autoridades Seam S7 (`WalSeamS7AuthorityStore`), pool persistente mTLS HTTP/2 de fan-out federado com rotação atômica (`PersistentHubClientRegistry`), persistência de vinculação de identidade de workload em quarentena L10 (`PersistedWorkloadIdentityBinding`), validação anti-SSRF/metadata/no-redirect de URLs RPC/LCD (`_validate_rpc_url`), reconciliação de falhas e resiliência RPC fail-closed nos clientes/relayers (`orchestration/arkhe-safety-gateway/src/relayer.rs`, `quadratic-agi/packages/agievm-client`, `quadratic-agi/packages/arkhe-juno-relayer` e `quadratic-agi/tools/agievm_verifier`).
- **Fronteiras de confiança:**
  1. Peers remotos não confiáveis -> `p2p/crates/l1-distribution/arkhe-omninode-client` (busca de chunks e verificação de CIDv1/BLAKE3).
  2. Provedores de inferência/dados -> `p2p/crates/l2-provenance/arkhe-afir` (recibos ML-DSA-65, separação de domínios e blindagem de salt).
  3. Validadores bizantinos -> `p2p/crates/l4-governance/arkhe-openclaw` e `kernel/arkhe-chain` (quórum BFT > 2/3, detecção de equivocação e parada `emergency.halt`).
  4. Relayers e clientes externos (`orchestration/arkhe-safety-gateway/src/relayer.rs`, `quadratic-agi/packages/arkhe-juno-relayer` e `quadratic-agi/packages/agievm-client`) -> contratos on-chain (`contracts/ArkheValidityBridge.sol`, `contracts/agievm`, `contracts/cosmwasm/xclock-heartbeat-supervisor`).
  5. Processo do nó / operador / armazenamento local -> material criptográfico de assinatura, testemunha anti-rollback fail-closed do CRM Bridge (`FileCheckpointWitness`) e política de contingência ZK (`hold_for_absent_verifier`).

## 2. Matriz STRIDE Verificável

| ID | Categoria STRIDE | Ponto de entrada | Mitigação / controle principal | Teste executável | Responsável |
|---|---|---|---|---|---|
| `P2P-S-01` | `Spoofing` | Mensagens de assinatura ECDSA/EIP-1271 (`contracts/agievm`), recibos `AFIR` ML-DSA-65 (`arkhe-afir`), canais de pagamento L1 pós-quânticos (`arkhe-hyperspace-sdk::PaymentChannel`, após remoção de `k256`), handshake binário P2P v2 e comitê Mysticeti (`hyperspace-node`), anti-replay persistido em disco (`quadratic-agi/arkhe/crates/arkhe-crypto/src/nonce_store.rs::FileNonceStore`) e emissão de desafios de atestação com TTL e capacidade limitada (`quadratic-agi/arkhe/crates/arkhe-crypto/src/challenge.rs::ChallengeIssuer`), contingência SLH-DSA L4 (`l4-governance-gateway`) e certificados de quórum BFT / transações e blocos (`kernel/arkhe-consensus-core/src/quorum_cert.rs::ValidatorSet`, `kernel/arkhe-chain`) | Verificação estrita de assinatura com low-s/v (`ECDSAVerifier.sol`), separação de domínio em `arkhe-afir`, canais de pagamento L1 estritamente ML-DSA-65 com `sender_pubkey_hash` BLAKE3, vinculação SNARK a `PaymentChannel.sol` e `#[serde(deny_unknown_fields)]` sem `k256` (`p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::PaymentChannel`), cache anti-replay limitado (`HandshakeNonceCache`) e persistido em disco (`FileNonceStore`), carregamento fail-closed do comitê Mysticeti com verificação de chave local (`CommitteeManifest`, `open_with_key_providers_and_validators`), verificação canônica de `QuorumCertificate` e transição atômica de conjunto de validadores (`kernel/arkhe-consensus-core/src/quorum_cert.rs::ValidatorSet`), política fail-closed de signatários SLH-DSA (`SlhDsaContingencyTrustPolicy`) e rejeição de proponente/remetente não autorizado em `kernel/arkhe-chain` | `contracts/agievm/test/EIP1271Verifier.t.sol`, `p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs`, `p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::test_streaming_payment_signed_and_verified_offline`, `p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::test_channel_id_matches_payment_channel_sol_and_rejects_unknown_fields`, `p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_rejects_replay_and_prunes_after_expiry`, `p2p/services/hyperspace-node/src/consensus.rs::test_open_with_key_providers_and_validators_loads_committee_and_enforces_match`, `p2p/services/hyperspace-node/tests/consensus_wal_recovery.rs::hyperspace_binary_accepts_multinode_dag_block_broadcast_from_committee_env`, `p2p/services/l4-governance-gateway/tests/gateway_integration.rs`, `kernel/arkhe-consensus-core/src/quorum_cert.rs::quorum_certificate_seals_verifies_and_rejects_tampering`, `kernel/arkhe-consensus-core/src/quorum_cert.rs::validator_set_next_epoch_excludes_jailed_validators_atomically`, `kernel/arkhe-chain/tests/c2_canonical_vote.rs`, `quadratic-agi/.../nonce_store.rs::file_nonce_store_persists_nonce_across_reopen_for_key_release_gate`, `quadratic-agi/.../challenge.rs::challenge_valid_within_ttl` | Engenharia de Protocolo / Criptografia |
| `P2P-S-02` | `Spoofing` | Atestação externa de nível 4 (`ExternalLevel4Attestation` em `cognition/arkhe-runtime`), admissão de peers Sybil/snapshot adulterado e roteamento AFiR sem chaves confiáveis ou replay em `p2p/services/omninode` | Verificação criptográfica Ed25519 + registro de chaves externo + ausência de conflito de interesses COI fail-closed (`ExternalLevel4Attestation`), admissão anti-Sybil baseada em snapshot CBOR (`ReputationStakeAdmissionPolicy`, `AdmissionSnapshotFile`) e roteador AFiR fail-closed com chaves ML-DSA-65 confiáveis (`OMNINODE_TRUSTED_AFIR_KEYS_HEX`, `parse_trusted_afir_keys_hex`, `OmniNodeRouterConfig`) e anti-replay persistido em SQLite WAL | `cognition/arkhe-runtime/tests/test_agi_eval_protocol.py::test_patchwork_scorecard_rejects_forged_hex_level4_attestation_and_tracks_all_36_items`, `p2p/services/omninode/tests/lifecycle_guard.rs::omninode_admission_prevalidates_snapshot_and_rejects_future_timestamp`, `p2p/services/omninode/src/server.rs::parse_trusted_afir_keys_hex_rejects_malformed_entries_fail_closed`, `p2p/services/omninode/tests/wal_recovery.rs::omninode_binary_routes_trusted_afir_from_env_and_rejects_replay`, `p2p/services/omninode/tests/wal_recovery.rs::omninode_persists_inference_chain_and_blocks_afir_replay_across_restart` | Engenharia P2P / Governança |
| `P2P-S-03` | `Spoofing` | Fan-out federado gRPC/mTLS entre hubs (`integration/arkhe-federation-proto`) durante rotação de certificados, inicialização produtiva Zero-Trust de identidade de workload federada (`orchestration/arkhe-runtime/src/federation.rs`), vínculo criptográfico de identidade de sessão Ring 0/2 (`kernel/arkhe-core/src/workload_identity.rs::SessionIdentityBinding`), egresso HTTP/RPC do kernel (`kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint`), resposta HTTP sem limite no distribuidor de leases (`orchestration/arkhe-lease-distributor/src/lib.rs::MAX_LEASE_HTTP_RESPONSE_BYTES`) e configuração maliciosa de URLs RPC/LCD/MCP/Uni7/KMS/Jules ou payload RPC excedente (SSRF para metadata/link-local `169.254.169.254`, HTTP não-loopback, credenciais embutidas ou redirecionamentos HTTP 3xx) em `arkhe-juno-relayer`, `agievm_verifier` (`JsonRpcClient`), `arkhe-jules-daemon` e `arkhe-jules-client` (`quadratic-agi`) | Pool persistente de canais HTTP/2 mTLS com validação fail-closed e rotação atômica de `MtlsMaterials` (`PersistentHubClientRegistry`), inicialização produtiva fail-closed vinculando identidade atestada de workload e conjunto de workloads confiáveis (`try_new_production`, `with_local_workload_identity`), vínculo imutável de sessão comprometido no digest do `WorkIntent` (`SessionIdentityBinding`), guarda Ring 6 anti-SSRF/userinfo/loopback em egresso RPC/HTTP (`kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint`), limite estrito de resposta HTTP 2 MiB + validação anti-SSRF no distribuidor de leases (`orchestration/arkhe-lease-distributor/src/lib.rs::MAX_LEASE_HTTP_RESPONSE_BYTES`) e validação fail-closed de URLs e payloads RPC/LCD/MCP/Uni7/KMS/Jules bloqueando SSRF/metadata, HTTP em texto claro não-loopback, redirects 3xx e payloads excedentes (`_validate_rpc_url`, `validate_rpc_url` em `transport.py`, `HttpMcpTransport` em `juno_skill_mcp.py`, `UrllibUni7HttpTransport` em `uni7_client.py`, `_validate_rpc_url` e `JsonRpcClient` em `agievm_verifier/rpc.py`, `validate_kms_endpoint_url` em `kms.rs` e `validate_jules_base_url` em `arkhe-jules-client/src/lib.rs`) | `integration/arkhe-federation-proto/src/lib.rs::hub_client_registry_contract_validates_defaults_and_generation`, `integration/arkhe-federation-proto/src/lib.rs::mtls_channel_pool_enforces_fail_closed_validation_and_reuses_keys`, `integration/arkhe-federation-proto/src/lib.rs::mtls_server_resilience_config_and_apply_enforce_canonical_defaults_and_fail_closed`, `kernel/arkhe-core/src/workload_identity.rs::validate_rejects_empty_malformed_or_zero_fields_fail_closed`, `kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint_enforces_scheme_userinfo_ssrf_and_loopback`, `kernel/arkhe-core/src/egress.rs::validate_outbound_ip_blocks_private_metadata_and_loopback`, `orchestration/arkhe-lease-distributor/src/lib.rs::http_clients_reject_oversized_json_responses_above_2mib`, `orchestration/arkhe-lease-distributor/src/lib.rs::http_clients_reject_ssrf_and_insecure_urls`, `kernel/arkhe-kernel/tests/constitutional_enforcement.rs::test_m0_authority_snapshot_rejects_mandate_widening_and_binds_workload_identity`, `orchestration/arkhe-runtime/tests/federation_e2e.rs::test_production_coordinator_wires_attested_workload_identity_and_trusted_workloads_fail_closed`, `quadratic-agi/.../test_relayer_transports.py::test_validate_rpc_url_public_contract_fail_closed`, `quadratic-agi/.../test_cli.py::test_httpx_transports_enforce_ssrf_no_redirect_and_response_size_limits`, `quadratic-agi/.../test_independent_replay_replication.py::test_json_rpc_client_rejects_ssrf_redirects_and_oversized_payloads_without_runtime`, `quadratic-agi/.../kms.rs::rejects_plaintext_http_endpoint`, `quadratic-agi/.../kms.rs::rejects_http_302_redirect_without_forwarding_authorization`, `quadratic-agi/.../arkhe-jules-client/src/lib.rs::rejects_http_302_redirect_without_forwarding_api_key` | Engenharia de Federação / Relayers |
| `P2P-T-01` | `Tampering` | Chunks de rede (`arkhe-omninode-client`), propostas BFT (`arkhe-openclaw`), JSON key smuggling / chaves duplicadas ou escapes Unicode em `l4-governance-gateway`, `arkhe-p2p-core` e fronteiras JSON do `arkhe-juno-relayer` (`quadratic-agi`), envelopes de contingência SLH-DSA L4 (`arkhe-governance-journal`), chaves de cache de colateral TEE (`arkhe-tee::collateral_cache`), deriva de ABI/seams AGIEVM (`quadratic-agi/scripts/check_agievm_abi_drift.py::check_parity`), blocos/forks (`kernel/arkhe-chain`), liquidação ZK (`ArkheValidityBridge.sol`) e rollback/adulteração de checkpoints SQLite no CRM Bridge (`integration/arkhe-crm-bridge`) | Verificação content-addressed BLAKE3/CIDv1, extrator HTTP JSON estrito após middleware Bearer (`l4-governance-gateway/src/http.rs::StrictJson`) respaldado por `arkhe-p2p-core/src/canonical/mod.rs::from_strict_json_slice` rejeitando chaves duplicadas recursivamente e escapes Unicode, desserialização estrita F0.1 rejeitando chaves duplicadas/NFC e `NaN`/`Infinity` no relayer (`juno_skill_codec.py::strict_json_loads`), validação estrita de chaves do cache de colateral TEE contra path traversal (`p2p/crates/common/arkhe-tee/src/collateral_cache.rs::validate_cache_key`), verificação de paridade de ABI/seams/reason codes AGIEVM (`quadratic-agi/scripts/check_agievm_abi_drift.py::check_parity`), quórum BFT estrito sem substituição silenciosa de fork, amarração de payload canônico SLH-DSA (`SlhDsaContingencyCanonicalPayload`), verificação de prova Groth16 antes de registrar `settledBlocks` e testemunha anti-rollback fail-closed (`FileCheckpointWitness` / `ERR_ROLLBACK_DETECTED`) | `p2p/crates/l1-distribution/arkhe-omninode-client/tests/libp2p_fetch.rs`, `p2p/crates/l4-governance/arkhe-openclaw/tests/golden_vectors.rs`, `p2p/crates/common/arkhe-p2p-core/src/canonical/mod.rs::strict_json_rejects_duplicate_keys_recursively_and_unicode_escapes`, `p2p/crates/common/arkhe-tee/tests/integration.rs::a_corrupt_cache_is_reported_rather_than_ignored`, `p2p/services/l4-governance-gateway/tests/gateway_integration.rs::test_authenticated_duplicate_json_keys_rejected_fail_closed`, `quadratic-agi/.../test_contract_alignment.py::test_f01_strict_json_rejects_duplicate_keys_and_non_finite_across_relayer_boundaries`, `quadratic-agi/.../test_independent_replay_replication.py::test_check_agievm_abi_drift_detects_seams_sha256_and_reason_codes_mismatch`, `kernel/arkhe-chain/tests/c1_reorg.rs`, `kernel/arkhe-chain/tests/validity_bridge.rs`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs` | Engenharia P2P / Smart Contracts |
| `P2P-R-01` | `Repudiation` | Submissão de recibos `AFIR`, atestação de computação Ring 0 M-TACE / COMP-G4 (`arkhe-tee::compute_attestation`) e vinculação `model_digest`/`compute_receipt_digest` no daemon isolado fora do processo (`orchestration/arkhe-attestation-daemon::IsolatedAttestationService`), pacotes de auditoria de cadeia, envelopes de contingência SLH-DSA L4 (`arkhe-governance-journal` / `l4-governance-gateway`), recibos atestados `receipt_kernel` (`workload_id` em `quadratic-agi`), manifesto de raiz de confiança Ring 5 (`trust_root.rs::TrustRootManifest` em `quadratic-agi`), raiz de confiança offline sem rede do verificador host (`quadratic-agi/arkhe-linux/verify/arkhe-verify-host/src/lib.rs::OfflineTrustRoot`), isolamento estrito de TCB no verificador externo de recibos AGI-N1 (`quadratic-agi/scripts/verify_agi_n1_receipts.py::assert_tcb_isolated`) e eventos de reconciliação/replay (`kernel/arkhe-chain` e `arkhe-juno-relayer`) | Recibos assinados em domínio canônico (`arkhe-afir`), avaliação fail-closed de atestação M-TACE e emissão automática de alerta `WINDOW_CLOSING` (`WindowClosingAlert`, `evaluate_window_closing_alert`), verificador isolado fora do processo com chave Ed25519 dedicada, validação de divergência `model_digest`, assinatura de `compute_receipt_digest`, `ModelAttestationPolicy`, `ComputeAttestationPolicy` (M-TACE), OCSP/C2PA e diário durável anti-replay `INV-ARKHE-07` (`orchestration/arkhe-attestation-daemon/src/verifier.rs::IsolatedAttestationService`), registro atômico e anti-replay persistido de contingência SLH-DSA (`verify_and_record_slh_dsa_contingency_atomic`, `with_slh_dsa_trust_policy`), vinculação criptográfica obrigatória de `workload_id` + isolamento de TCB (`WorkloadAttestedReceipt`, `verify_workload_receipt`), validação fail-closed do manifesto de raiz de confiança rejeitando campos desconhecidos e chaves duplicadas (`TrustRootManifest`) e raiz de confiança offline sem rede com limite de tamanho e schema fechado (`OfflineTrustRoot`), validação unificada fail-closed de sidecars de âncora (`cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/ledger_v0616.py::validate_anchor_entry_v0616`), `audit_bundle` verificável e `replay_log` determinístico com detecção de divergência | `p2p/crates/l2-provenance/arkhe-afir/tests/invariant_receipt_proofs.rs`, `p2p/crates/common/arkhe-tee/src/compute_attestation.rs::rejects_duplicate_mechanism_trl_below_minimum_and_invalid_bps`, `p2p/crates/common/arkhe-tee/tests/integration.rs::test_mtace_rejects_missing_flops_and_proof_of_training`, `orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs::attest_rejects_invalid_model_attestation_fail_closed_without_consuming_replay_and_accepts_valid`, `orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs::ipc_attest_rejects_compute_receipt_model_digest_mismatch_with_model_attestation_fail_closed`, `orchestration/arkhe-attestation-daemon/tests/ipc_strict_schema.rs::rejects_unknown_fields_in_attestation_ipc_command`, `p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::test_slh_dsa_contingency_journal_blocks_replay_across_restarts`, `cognition/arkhe-runtime/tests/test_ledger_v0616.py::test_verify_chain_rejects_missing_or_forged_approval_and_sidecar_drift`, `kernel/arkhe-chain/tests/audit_bundle.rs`, `kernel/arkhe-chain/tests/replay_log.rs`, `quadratic-agi/.../test_receipt_kernel_workload_id.py::test_rejects_receipt_without_workload_id_and_enforces_tcb_isolation`, `quadratic-agi/.../trust_root.rs::trust_root_manifest_rejects_unknown_fields_and_duplicate_keys`, `quadratic-agi/.../arkhe-verify-host/tests/negative_tests.rs::trust_root_rejects_unknown_fields_and_oversized_inputs`, `quadratic-agi/tests/test_agi_n1_governance_compliance.py::test_external_verifier_detects_tampering_and_enforces_isolation` | Engenharia de Protocolo / Auditoria |
| `P2P-R-02` | `Repudiation` | Reinício/crash ou latência excessiva na revogação em cascata de autoridades Seam S7 em `orchestration/arkhe-runtime` (SLA 500ms), retomada adulterada de WAL/cadeia de hashes emergente (`emergent_aggregator.rs::resume_chain_state`) e reidratação em disco de atestações de quarentena L10 sem vinculação íntegra de identidade de workload (`l10_audit_store.rs::PersistedWorkloadIdentityBinding` em `quadratic-agi/arkhe-jules-daemon`) | Persistência durável em WAL NDJSON append-only com `flush` + `sync_data` e reidratação fail-closed contra corrupção (`WalSeamS7AuthorityStore`), retomada verificada da cadeia de hashes WAL rejeitando registros de auditoria forjados e campos desconhecidos (`emergent_aggregator.rs::resume_chain_state`), revogação paralela em cascata com orçamento de SLA 500ms fail-closed (`cascade_revoke_seam_s7_authorities`, `SeamS7RevocationSlaExceeded`) e serialização estrita `#[serde(deny_unknown_fields)]` preservando `workload_id`, `binary_sha256` e `trusted_base_manifest_digest` na reidratação de quarentena L10 (`l10_audit_store.rs::PersistedWorkloadIdentityBinding`) | `orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_persists_publish_and_revoke_across_reopen`, `orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_fails_closed_on_corrupted_line`, `orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_prune_expired_preserves_unexpired_tokens`, `orchestration/arkhe-runtime/src/emergent_aggregator.rs::federation_coordinator_resume_chain_state_rejects_forged_audit_record_and_unknown_fields_fail_closed`, `orchestration/arkhe-runtime/tests/federation_e2e.rs::cascade_revoke_seam_s7_enforces_parallel_sla_budget_and_fails_closed_on_timeout`, `quadratic-agi/.../l10_quarantine.rs::persisted_attestation_preserves_and_enforces_workload_identity_binding` | Engenharia de Runtime / Federação |
| `P2P-I-01` | `Information Disclosure` | Parâmetros de query string e metadados de requisição/resposta em `arkhe-afir::afir_retrieval` e exposição em disco/SQLite ou via symlinks/permissões frouxas de chaves Ed25519/ML-DSA-65 em `p2p/services/hyperspace-node` e `p2p/crates/common/arkhe-crypto/src/key_custody.rs` | Rejeição fail-closed de parâmetros de credencial (`token`, `apikey`, `api_key`, `access_token`), blindagem por salt BLAKE3 de 32 bytes, custódia fail-closed de pares ML-DSA-65 rejeitando symlinks, bits de execução, permissões > `0600` e arquivos > 64 KiB (`p2p/crates/common/arkhe-crypto/src/key_custody.rs::load_mldsa65_keypair_file`) e persistência isolada de chaves de transporte/validador em arquivo dedicado com permissão estrita `0600` (`FileTransportKeyProvider`, `FileValidatorKeyProvider`) rejeitando permissões permissivas (`0644`) | `p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs`, `p2p/crates/common/arkhe-crypto/src/key_custody.rs::mldsa65_keypair_file_roundtrip_and_permission_enforcement`, `p2p/crates/common/arkhe-crypto/src/key_custody.rs::key_custody_rejects_symlink_exec_bits_and_oversized_file`, `p2p/services/hyperspace-node/src/keystore.rs::test_file_transport_key_provider_creates_0600_and_reloads_identical_identity`, `p2p/services/hyperspace-node/src/keystore.rs::test_file_validator_key_provider_creates_0600_and_reloads_identical_identity` | Engenharia de Criptografia / Segurança |
| `P2P-D-01` | `Denial of Service` | Saturação de mempool/limites de bloco (`kernel/arkhe-chain`), indisponibilidade ou lentidão de endpoints RPC/verificador ZK (`agievm-client` / `arkhe-juno-relayer`), e exaustão de gás ou ausência de heartbeat em `xclock-heartbeat-supervisor` | Limites determinísticos de mempool/bloco (`limits`), parada de emergência fail-closed (`emergency.halt`), contingência `hold_for_absent_verifier`, failover multi-endpoint com SLA de timeout (`RpcResiliencePolicy` 5s AGIEVM / `fallback_nodes` 10s Juno, zero retries em `REJECTED_*`/`SAFETY_VETO`/`WARDEN_HOLD`/`G_FAIL` via `_is_transient_rpc_error`) e `ClockEndBlock` O(1) com jail por TTL expirado | `kernel/arkhe-chain/tests/limits.rs`, `kernel/arkhe-chain/tests/halt.rs`, `kernel/arkhe-chain/tests/contingency.rs`, `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs`, `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/ttl_jail_envelope.rs`, `quadratic-agi/.../agievm-client/tests/test_rpc_resilience.py`, `quadratic-agi/.../arkhe-juno-relayer/tests/test_relayer_transports.py` | Engenharia de Protocolo / SRE |
| `P2P-E-01` | `Elevation of Privilege` | Chamadas privilegiadas em `ArkheValidityBridge.sol` (`setVerifier`), bypass de `ActionGate.sol` / `AegisPolicyRegistry.sol`, alargamento indevido de mandato sobre snapshot de autoridade GOV1/F4 M0 (`GovernanceAuthoritySnapshot`) ou Camada 0 (`GovernanceTrustRegistry`, `mandate_within_constitution`), violação da fronteira constitucional `Phi_C` (Gap-1), de política fotônica assinada (`kernel/arkhe-kernel/src/photonic_policy.rs::PhotonicPolicyBundleView`) e Camada 0 não-predatória em `kernel/arkhe-kernel`, contenção cross-domain ou mutação/desescalada sem quórum 2-de-3 pós-bootstrap em `SafetyPlane.sol` / `arkhe-safety-gateway` / `agievm-client` e tentativa de `unjail` indevido no supervisor `x/clock` | `governance` imutável em `ArkheValidityBridge.sol`, portão fail-closed `ActionGate.sol` (`REJECTED_INDETERMINATE`), política `AegisPolicyRegistry.sol`, registro de confiança Camada 0 e verificação constitucional de mandatos fail-closed (`governance/arkhe-governance/src/policy_bundle.rs::GovernanceTrustRegistry`, `governance/arkhe-governance/src/mandate.rs::mandate_within_constitution`), snapshot imutável de autoridade GOV1/F4 M0 bloqueando alargamento de mandato (`governance/arkhe-governance/src/authority_snapshot.rs::GovernanceAuthoritySnapshot`), verificador constitucional fail-closed `GovernanceGateVerifier` (`INV-ARKHE-14`/`15`/`17`, banda `Phi_C` Gap-1 e Camada 0 não-predatória), verificação obrigatória `SignaturePolicy::Required` e piso anti-rollback `min_version` de bundles fotônicos acoplados ao `ContainmentGate` (`kernel/arkhe-kernel/src/lib.rs::ContainmentGate`, `kernel/arkhe-kernel/src/photonic_policy.rs::PhotonicPolicyBundleView`), matriz de domínios Guardian L7 (`ContainmentDomain`, `onlyDomainGuardianOrWarden`, `canPerformContainment`), quórum 2-de-3 do `Warden Triumvirate` pós-bootstrap (`configureWardenTriumvirate`, `approveRecoveryAction`) com `EnvelopeRecoveryProof` assinado (`verifyRecoveryProof`, `SafetyPlaneClient`, `arkhe-safety-gateway/src/relayer.rs`) e recuperação restrita a `Sudo(unjail)` pré-verificado | `governance/arkhe-governance/tests/camada0.rs::the_committed_constitution_verifies_under_the_production_posture`, `governance/arkhe-governance/tests/camada0.rs::the_committed_mandates_verify_and_stay_inside_the_constitution`, `kernel/arkhe-chain/tests/validity_bridge.rs`, `kernel/arkhe-kernel/tests/constitutional_enforcement.rs::inv_arkhe_17_enforces_phi_c_gap1_band_and_camada0_non_predatory_fail_closed`, `kernel/arkhe-kernel/tests/constitutional_enforcement.rs::test_m0_authority_snapshot_rejects_mandate_widening_and_binds_workload_identity`, `kernel/arkhe-kernel/tests/photonic_finality.rs::photonic_gate_rejects_revoked_device_and_disallowed_tenant_or_data_class`, `kernel/arkhe-kernel/tests/photonic_finality.rs::rejects_fail_closed_when_photonic_capacity_limits_are_saturated`, `contracts/agievm/test/ActionGate.t.sol`, `contracts/agievm/test/AegisSafetyPlane.t.sol` (`test_guardian_domain_matrix_rejects_cross_domain_containment`, `test_admin_mutations_require_triumvirate_quorum_after_bootstrap`, `testDeescalationRevertsWithoutSignedEnvelopeRecoveryProof`), `contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs` | Segurança de Smart Contracts / Governança |
| `P2P-E-02` | `Elevation of Privilege` | Admissão de workloads Kubernetes privilegiados (root, filesystem gravável, capabilities ou imagens mutáveis), provisionamento Terraform multicloud sem WORM/criptografia ou com ingress `0.0.0.0/0` (`ops/multicloud/policies/*.rego`), bypass de merge/autorização humana (`ops/merge_gate/readonly_actiongate.py::evaluate_merge_gate`) e carregamento de raiz de confiança adulterada ou com campos desconhecidos no kernel Jules (`quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/trust_root.rs::TrustRootManifest`) | Políticas declarativas OPA/Rego Conftest em modo fail-closed exigindo `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation=false`, `capabilities.drop=[ALL]`, drenagem graciosa (`pod_has_valid_termination_grace_period`), digest `@sha256:`, Object Lock WORM `COMPLIANCE` e bloqueio de `0.0.0.0/0`/`::/0` (`kubernetes.rego`, `terraform.rego`), portão determinístico de merge somente-leitura exigindo separação tripartite de atores e invariantes verificados (`ops/merge_gate/readonly_actiongate.py::evaluate_merge_gate`) e manifesto assinado de raiz de confiança Ring 0 rejeitando chaves duplicadas/campos desconhecidos e pinando `model_weights_hash`/`workload_id` (`TrustRootManifest`) | `ops/multicloud/tests/test_infra_manifests.py::test_policy_as_code_rego_rules_and_ci_wiring`, `ops/multicloud/tests/test_infra_manifests.py::test_arkhe_service_and_cloud_deployment_graceful_shutdown_contract`, `scripts/tests/test_merge_protocol_f1_f5.py::test_single_canonical_merge_gate_and_no_root_schema_duplicates`, `scripts/tests/test_merge_protocol_f1_f5.py::test_positive_unambiguous_output_and_declaration_only_mode`, `quadratic-agi/.../trust_root.rs::trust_root_manifest_rejects_unknown_fields_and_duplicate_keys`, `quadratic-agi/.../containment_tests.rs::trust_root_manifest_requires_safety_plane_key_and_nonzero_pinned_weights_hash` | Plataforma / SRE / SecOps |

## 3. Contrato Estruturado (Auditado em CI)

```json stride-threat-model
{
  "schema_version": "1.0",
  "surface": "P2P (L1-L4), Consenso On-Chain, Bridges EVM/CosmWasm e Signatários/Relayers",
  "assets": [
    "Chaves Ed25519 de validador/remetente, chaves ML-DSA-65 (arkhe-afir) e endereço governance imutável da bridge EVM",
    "Estado canônico da cadeia, snapshots persistidos e trilhas de replay/auditoria (kernel/arkhe-chain)",
    "Chunks de tensores/artefatos endereçados por conteúdo BLAKE3/CIDv1 (arkhe-omninode-client)",
    "Recibos de inferência e entrega AFIR (arkhe-afir) e quórum BFT de governança (arkhe-openclaw)",
    "Integridade de liquidação, hierarquia L7 Guardian com quórum 2-de-3 pós-bootstrap (SafetyPlane/Warden Triumvirate) e resiliência RPC fail-closed (ArkheValidityBridge.sol, contracts/agievm, xclock-heartbeat-supervisor, arkhe-safety-gateway, agievm-client e arkhe-juno-relayer)",
    "Monotonicidade de checkpoints e testemunha anti-rollback fail-closed do CRM Bridge (integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness)"
  ],
  "trust_boundaries": [
    "Peers P2P não confiáveis -> p2p/crates/l1-distribution/arkhe-omninode-client (fetch e verificação CIDv1/BLAKE3)",
    "Provedores de inferência -> p2p/crates/l2-provenance/arkhe-afir (recibos ML-DSA-65 e blindagem de salt)",
    "Validadores potencialmente bizantinos -> p2p/crates/l4-governance/arkhe-openclaw e kernel/arkhe-chain (quórum BFT > 2/3)",
    "Relayers e clientes off-chain (orchestration/arkhe-safety-gateway, quadratic-agi/packages/arkhe-juno-relayer e quadratic-agi/packages/agievm-client) -> contratos EVM/CosmWasm (ArkheValidityBridge, ActionGate, SafetyPlane L7 Guardian 2-de-3, xclock-heartbeat-supervisor)",
    "Operador / ambiente de execução / SQLite local -> material de assinatura em memória vs requisito de custódia KMS/HSM e testemunha anti-rollback fail-closed (FileCheckpointWitness)"
  ],
  "external_refs": [
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/relayer.py",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/crypto.py",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/transport.py::_validate_rpc_url",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/transport.py::validate_rpc_url",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_mcp.py::HttpMcpTransport",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/juno_skill_codec.py::strict_json_loads",
    "quadratic-agi/packages/arkhe-juno-relayer/src/arkhe_juno_relayer/uni7_client.py::UrllibUni7HttpTransport",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_contract_alignment.py::test_f01_strict_json_rejects_duplicate_keys_and_non_finite_across_relayer_boundaries",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_relayer_crash_reconciliation.py",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_crypto_and_mmr.py",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_relayer_transports.py::test_juno_relayer_failover_rotates_fallback_nodes_and_enforces_10s_default_timeout",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_relayer_transports.py::test_validate_rpc_url_public_contract_fail_closed",
    "quadratic-agi/packages/arkhe-juno-relayer/tests/test_cli.py::test_httpx_transports_enforce_ssrf_no_redirect_and_response_size_limits",
    "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::_validate_rpc_url",
    "quadratic-agi/tools/agievm_verifier/src/agievm_verifier/rpc.py::JsonRpcClient",
    "quadratic-agi/tools/agievm_verifier/tests/test_independent_replay_replication.py::test_json_rpc_client_rejects_ssrf_redirects_and_oversized_payloads_without_runtime",
    "quadratic-agi/tools/agievm_verifier/tests/test_independent_replay_replication.py::test_json_rpc_client_enforces_f01_strict_json_and_envelope_correlation",
    "quadratic-agi/scripts/check_agievm_abi_drift.py::check_parity",
    "quadratic-agi/tools/agievm_verifier/tests/test_independent_replay_replication.py::test_check_agievm_abi_drift_detects_seams_sha256_and_reason_codes_mismatch",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/trust_root.rs::TrustRootManifest",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/trust_root.rs::trust_root_manifest_rejects_unknown_fields_and_duplicate_keys",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs::trust_root_manifest_requires_safety_plane_key_and_nonzero_pinned_weights_hash",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_audit_store.rs::PersistedWorkloadIdentityBinding",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_quarantine.rs::persisted_attestation_preserves_and_enforces_workload_identity_binding",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs::validate_kms_endpoint_url",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs::rejects_plaintext_http_endpoint",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/kms.rs::rejects_http_302_redirect_without_forwarding_authorization",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-client/src/lib.rs::validate_jules_base_url",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-client/src/lib.rs::rejects_http_302_redirect_without_forwarding_api_key",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::RpcResiliencePolicy",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::_is_transient_rpc_error",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::SafetyPlaneClient",
    "quadratic-agi/packages/agievm-client/src/agievm_client/client.py::EnvelopeRecoveryProof",
    "quadratic-agi/packages/agievm-client/tests/test_rpc_resilience.py::test_failover_recovers_on_transient_503_and_does_not_retry_rejected_reason",
    "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::WorkloadAttestedReceipt",
    "quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py::verify_workload_receipt",
    "quadratic-agi/packages/agi-core/src/agi_core/release_manifest.py::verify_local_release_manifest",
    "quadratic-agi/packages/agi-core/tests/test_receipt_kernel_workload_id.py::test_rejects_receipt_without_workload_id_and_enforces_tcb_isolation",
    "quadratic-agi/packages/agi-core/tests/test_receipt_kernel_workload_id.py::test_workload_id_pin_and_cryptographic_edge_cases",
    "quadratic-agi/tests/test_artifact_guard_consumer.py::test_local_release_manifest_sha256_and_sdk_cli_mcp_smoke_checks",
    "quadratic-agi/arkhe-linux/verify/arkhe-verify-host/src/lib.rs::OfflineTrustRoot",
    "quadratic-agi/arkhe-linux/verify/arkhe-verify-host/tests/negative_tests.rs::trust_root_rejects_unknown_fields_and_oversized_inputs",
    "quadratic-agi/arkhe/crates/arkhe-crypto/src/nonce_store.rs::FileNonceStore",
    "quadratic-agi/arkhe/crates/arkhe-crypto/src/nonce_store.rs::file_nonce_store_persists_nonce_across_reopen_for_key_release_gate",
    "quadratic-agi/arkhe/crates/arkhe-crypto/src/challenge.rs::ChallengeIssuer",
    "quadratic-agi/arkhe/crates/arkhe-crypto/src/challenge.rs::challenge_valid_within_ttl",
    "quadratic-agi/scripts/verify_agi_n1_receipts.py::assert_tcb_isolated",
    "quadratic-agi/tests/test_agi_n1_governance_compliance.py::test_external_verifier_detects_tampering_and_enforces_isolation"
  ],
  "threats": [
    {
      "id": "P2P-S-01",
      "stride_category": "Spoofing",
      "entry_point": "Submissão de assinaturas forjadas/maleáveis em contracts/agievm, canais de pagamento L1 pós-quânticos (arkhe-hyperspace-sdk::PaymentChannel pós-remoção de k256), replay de handshake binário P2P v2 ou divergência de comitê Mysticeti em hyperspace-node, signatário não autorizado em contingência SLH-DSA L4, recibos AFIR (arkhe-afir) e votos/transações em kernel/arkhe-chain",
      "mitigation_ref": [
        "contracts/agievm/src/ECDSAVerifier.sol",
        "p2p/crates/l2-provenance/arkhe-afir/src/verifier.rs",
        "p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::PaymentChannel",
        "p2p/services/hyperspace-node/src/handshake.rs::HandshakeNonceCache",
        "p2p/services/hyperspace-node/src/bootstrap.rs::CommitteeManifest",
        "p2p/services/hyperspace-node/src/consensus.rs::open_with_key_providers_and_validators",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::SlhDsaContingencyTrustPolicy",
        "kernel/arkhe-consensus-core/src/quorum_cert.rs::ValidatorSet",
        "kernel/arkhe-chain/src/tx.rs"
      ],
      "verification_test": [
        "contracts/agievm/test/EIP1271Verifier.t.sol",
        "p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs",
        "p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::test_streaming_payment_signed_and_verified_offline",
        "p2p/crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs::test_channel_id_matches_payment_channel_sol_and_rejects_unknown_fields",
        "kernel/arkhe-consensus-core/src/quorum_cert.rs::bft_quorum_threshold_enforces_strict_byzantine_intersection",
        "p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_rejects_replay_and_prunes_after_expiry",
        "p2p/services/hyperspace-node/src/handshake.rs::test_handshake_nonce_cache_fails_closed_at_capacity_until_expiry",
        "p2p/services/hyperspace-node/src/consensus.rs::test_open_with_key_providers_and_validators_loads_committee_and_enforces_match",
        "p2p/services/hyperspace-node/tests/consensus_wal_recovery.rs::hyperspace_binary_accepts_multinode_dag_block_broadcast_from_committee_env",
        "p2p/services/hyperspace-node/tests/consensus_wal_recovery.rs::hyperspace_binary_accepts_multinode_dag_block_broadcast_from_bootstrapped_committee",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "kernel/arkhe-consensus-core/src/quorum_cert.rs::quorum_certificate_seals_verifies_and_rejects_tampering",
        "kernel/arkhe-consensus-core/src/quorum_cert.rs::validator_set_next_epoch_excludes_jailed_validators_atomically",
        "kernel/arkhe-chain/tests/c2_canonical_vote.rs"
      ],
      "residual_risk": "PaymentChannel opera exclusivamente com ML-DSA-65 e vinculação SNARK em PaymentChannel.sol (k256 removido); o nó kernel/arkhe-chain ainda mantém a chave Ed25519 do proponente em memória de processo e o manifesto de comitê Mysticeti depende da distribuição íntegra fora de banda de HYPERSPACE_COMMITTEE_PATH; custódia não exportável em HSM/KMS FIPS 140-3 permanece requisito operacional de produção.",
      "owner_role": "Engenharia de Protocolo"
    },
    {
      "id": "P2P-S-02",
      "stride_category": "Spoofing",
      "entry_point": "Forjamento de atestação externa de nível 4 (ExternalLevel4Attestation em cognition/arkhe-runtime), admissão de peers Sybil/snapshot adulterado e roteamento AFiR sem chaves confiáveis ou replay em p2p/services/omninode",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/patchwork_audit.py::ExternalLevel4Attestation",
        "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/crypto_and_locks_v0616.py::AuthorityTrustStore",
        "evidence/arkhe-wormgraph/src/roster.rs::GovernanceRoster",
        "p2p/services/omninode/src/admission.rs::ReputationStakeAdmissionPolicy",
        "p2p/services/omninode/src/admission.rs::AdmissionSnapshotFile",
        "p2p/services/omninode/src/main.rs::OMNINODE_TRUSTED_AFIR_KEYS_HEX",
        "p2p/services/omninode/src/server.rs::parse_trusted_afir_keys_hex",
        "p2p/services/omninode/src/router_config.rs::OmniNodeRouterConfig"
      ],
      "verification_test": [
        "cognition/arkhe-runtime/tests/test_agi_eval_protocol.py::test_patchwork_scorecard_rejects_forged_hex_level4_attestation_and_tracks_all_36_items",
        "cognition/arkhe-runtime/tests/test_ledger_v0617_adversarial.py::test_h174_trust_store_digest_drift_and_post_revocation_audit_fail_closed",
        "evidence/arkhe-wormgraph/src/roster.rs::node_signed_outside_roster_is_rejected",
        "p2p/services/omninode/tests/lifecycle_guard.rs::omninode_admission_prevalidates_snapshot_and_rejects_future_timestamp",
        "p2p/services/omninode/tests/wal_recovery.rs::omninode_binary_admits_snapshot_peer_and_rejects_untrusted_peer",
        "p2p/services/omninode/src/server.rs::parse_trusted_afir_keys_hex_rejects_malformed_entries_fail_closed",
        "p2p/services/omninode/tests/wal_recovery.rs::omninode_binary_routes_trusted_afir_from_env_and_rejects_replay",
        "p2p/services/omninode/tests/wal_recovery.rs::omninode_binary_routes_trusted_afir_and_rejects_replay_over_libp2p",
        "p2p/services/omninode/tests/wal_recovery.rs::omninode_persists_inference_chain_and_blocks_afir_replay_across_restart"
      ],
      "residual_risk": "A integridade do registro de chaves externas do avaliador (EvaluatorKeyRegistry), das chaves AFiR confiáveis (OMNINODE_TRUSTED_AFIR_KEYS_HEX / OMNINODE_ROUTER_CONFIG_PATH) e da publicação periódica do snapshot CBOR anti-Sybil depende da governança de distribuição fora de banda em produção.",
      "owner_role": "Engenharia P2P / Governança"
    },
    {
      "id": "P2P-S-03",
      "stride_category": "Spoofing",
      "entry_point": "Fan-out federado gRPC/mTLS entre hubs (integration/arkhe-federation-proto) durante rotação de certificados, inicialização produtiva Zero-Trust de identidade de workload federada (orchestration/arkhe-runtime/src/federation.rs) e configuração maliciosa de URLs RPC/LCD/KMS/Jules (SSRF para metadata/link-local 169.254.169.254, HTTP em texto claro não-loopback, credenciais embutidas ou redirecionamentos HTTP 3xx) em arkhe-juno-relayer, agievm_verifier, arkhe-jules-daemon e arkhe-jules-client (quadratic-agi)",
      "mitigation_ref": [
        "integration/arkhe-federation-proto/src/lib.rs::PersistentHubClientRegistry",
        "kernel/arkhe-core/src/workload_identity.rs::SessionIdentityBinding",
        "kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint",
        "orchestration/arkhe-lease-distributor/src/lib.rs::MAX_LEASE_HTTP_RESPONSE_BYTES",
        "orchestration/arkhe-runtime/src/federation.rs::try_new_production",
        "orchestration/arkhe-runtime/src/federation.rs::with_local_workload_identity"
      ],
      "verification_test": [
        "integration/arkhe-federation-proto/src/lib.rs::hub_client_registry_contract_validates_defaults_and_generation",
        "integration/arkhe-federation-proto/src/lib.rs::mtls_channel_pool_enforces_fail_closed_validation_and_reuses_keys",
        "integration/arkhe-federation-proto/src/lib.rs::mtls_server_resilience_config_and_apply_enforce_canonical_defaults_and_fail_closed",
        "kernel/arkhe-core/src/workload_identity.rs::validate_rejects_empty_malformed_or_zero_fields_fail_closed",
        "kernel/arkhe-core/src/egress.rs::validate_rpc_or_http_endpoint_enforces_scheme_userinfo_ssrf_and_loopback",
        "kernel/arkhe-core/src/egress.rs::validate_outbound_ip_blocks_private_metadata_and_loopback",
        "orchestration/arkhe-lease-distributor/src/lib.rs::http_clients_reject_oversized_json_responses_above_2mib",
        "orchestration/arkhe-lease-distributor/src/lib.rs::http_clients_reject_ssrf_and_insecure_urls",
        "kernel/arkhe-kernel/tests/constitutional_enforcement.rs::test_m0_authority_snapshot_rejects_mandate_widening_and_binds_workload_identity",
        "orchestration/arkhe-runtime/tests/federation_e2e.rs::test_production_coordinator_wires_attested_workload_identity_and_trusted_workloads_fail_closed"
      ],
      "residual_risk": "PersistentHubClientRegistry mantém pool HTTP/2 mTLS persistente com rotação atômica de MtlsMaterials e drenagem limpa, try_new_production/with_local_workload_identity exigem identidade de workload atestada e trusted_workloads não vazio em produção, enquanto _validate_rpc_url, validate_kms_endpoint_url e validate_jules_base_url bloqueiam SSRF/metadata, HTTP inseguro e redirects 3xx nos relayers, verificadores, KMS e cliente Jules; proteção contra DNS rebinding dinâmico em tempo de conexão ainda depende de política de egress do cluster e resolução DNS confiável.",
      "owner_role": "Engenharia de Federação / Relayers"
    },
    {
      "id": "P2P-T-01",
      "stride_category": "Tampering",
      "entry_point": "Entrega de chunks adulterados via rede P2P (arkhe-omninode-client), equivocação BFT (arkhe-openclaw / kernel/arkhe-chain), JSON key smuggling / chaves duplicadas ou escapes Unicode em l4-governance-gateway, arkhe-p2p-core e arkhe-juno-relayer (quadratic-agi), adulteração de payload em contingência SLH-DSA L4, prova inválida em ArkheValidityBridge.sol e rollback ou fork de checkpoints SQLite no CRM Bridge (integration/arkhe-crm-bridge)",
      "mitigation_ref": [
        "p2p/crates/l1-distribution/arkhe-omninode-client/src/cid.rs",
        "p2p/crates/l4-governance/arkhe-openclaw/src/bft.rs",
        "p2p/crates/common/arkhe-p2p-core/src/canonical/mod.rs::from_strict_json_slice",
        "p2p/crates/common/arkhe-tee/src/collateral_cache.rs::validate_cache_key",
        "p2p/services/l4-governance-gateway/src/http.rs::StrictJson",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::SlhDsaContingencyCanonicalPayload",
        "contracts/ArkheValidityBridge.sol",
        "integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness"
      ],
      "verification_test": [
        "p2p/crates/l1-distribution/arkhe-omninode-client/tests/libp2p_fetch.rs",
        "p2p/crates/l4-governance/arkhe-openclaw/tests/golden_vectors.rs",
        "p2p/crates/common/arkhe-p2p-core/src/canonical/mod.rs::strict_json_rejects_duplicate_keys_recursively_and_unicode_escapes",
        "p2p/crates/common/arkhe-tee/tests/integration.rs::a_corrupt_cache_is_reported_rather_than_ignored",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs::test_authenticated_duplicate_json_keys_rejected_fail_closed",
        "kernel/arkhe-chain/tests/c1_reorg.rs",
        "kernel/arkhe-chain/tests/validity_bridge.rs",
        "integration/arkhe-crm-bridge/tests/protocol_v2.rs"
      ],
      "residual_risk": "StrictJson, from_strict_json_slice e strict_json_loads rejeitam chaves duplicadas, colisões NFC e constantes não-finitas em modo fail-closed, e a verificação de integridade rejeita bytes corrompidos, mas não prova disponibilidade futura nem resistência a ataques Sybil/eclipse sem diversidade real de operadores e peers.",
      "owner_role": "Engenharia P2P / Smart Contracts"
    },
    {
      "id": "P2P-R-01",
      "stride_category": "Repudiation",
      "entry_point": "Contestação de recibos AFIR emitidos (arkhe-afir), atestação de computação Ring 0 M-TACE / COMP-G4 (p2p/crates/common/arkhe-tee/src/compute_attestation.rs) e vinculação model_digest/compute_receipt_digest no daemon isolado fora do processo (orchestration/arkhe-attestation-daemon/src/verifier.rs::IsolatedAttestationService), envelopes de contingência SLH-DSA L4 (arkhe-governance-journal / l4-governance-gateway), recibos atestados com workload_id (quadratic-agi/packages/agi-core/src/agi_core/receipt_kernel.py), histórico de blocos (kernel/arkhe-chain) e envios cross-chain do relayer (quadratic-agi/packages/arkhe-juno-relayer)",
      "mitigation_ref": [
        "p2p/crates/l2-provenance/arkhe-afir/src/signer.rs",
        "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::WindowClosingAlert",
        "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::evaluate_window_closing_alert",
        "orchestration/arkhe-attestation-daemon/src/verifier.rs::IsolatedAttestationService",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::verify_and_record_slh_dsa_contingency_atomic",
        "p2p/services/l4-governance-gateway/src/service.rs::with_slh_dsa_trust_policy",
        "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/homologation.py::verify_g12_approval",
        "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/ledger_v0616.py::validate_anchor_entry_v0616",
        "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/nca001_adapter.py::verify_v0617_sha256_manifest",
        "kernel/arkhe-chain/src/audit_bundle.rs",
        "kernel/arkhe-chain/src/replay_log.rs"
      ],
      "verification_test": [
        "p2p/crates/l2-provenance/arkhe-afir/tests/invariant_receipt_proofs.rs",
        "p2p/crates/common/arkhe-tee/src/compute_attestation.rs::rejects_duplicate_mechanism_trl_below_minimum_and_invalid_bps",
        "p2p/crates/common/arkhe-tee/tests/integration.rs::test_mtace_rejects_missing_flops_and_proof_of_training",
        "orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs::attest_rejects_invalid_model_attestation_fail_closed_without_consuming_replay_and_accepts_valid",
        "orchestration/arkhe-attestation-daemon/tests/model_attestation_fail_closed.rs::ipc_attest_rejects_compute_receipt_model_digest_mismatch_with_model_attestation_fail_closed",
        "orchestration/arkhe-attestation-daemon/tests/ipc_strict_schema.rs::rejects_unknown_fields_in_attestation_ipc_command",
        "p2p/crates/l4-governance/arkhe-governance-journal/src/lib.rs::test_slh_dsa_contingency_journal_blocks_replay_across_restarts",
        "p2p/services/l4-governance-gateway/tests/gateway_integration.rs",
        "cognition/arkhe-runtime/tests/test_ledger_v0616.py::test_verify_chain_rejects_missing_or_forged_approval_and_sidecar_drift",
        "cognition/arkhe-runtime/tests/test_ledger_v0617_homologation_matrix.py::test_g12_rejects_unsigned_or_forged_approval_for_frozen",
        "cognition/arkhe-runtime/tests/test_ledger_v0617_adversarial_and_nca001_gates.py::test_verify_v0617_manifest_rejects_parent_traversal_and_symlinks",
        "kernel/arkhe-chain/tests/audit_bundle.rs",
        "kernel/arkhe-chain/tests/replay_log.rs"
      ],
      "residual_risk": "IsolatedAttestationService isola a chave Ed25519, o razão CommittedFormalState, o diário anti-replay INV-ARKHE-07 e a validação M-TACE/ModelAttestation/OCSP fora do processo com vinculação de compute_receipt_digest; reconciliação após falha do relayer depende da persistência íntegra do ledger local e da ancoragem verificada em cadeia externa; a emissão fail-closed de WindowClosingAlert em M-TACE depende de snapshots atualizados de concentração de fabricação, maturidade TRL e custódia segura da chave de atestação.",
      "owner_role": "Engenharia de Protocolo"
    },
    {
      "id": "P2P-R-02",
      "stride_category": "Repudiation",
      "entry_point": "Reinício/crash ou estouro do orçamento de SLA 500ms na revogação em cascata de autoridades Seam S7 em orchestration/arkhe-runtime e reidratação em disco de atestações de quarentena L10 sem vinculação íntegra de identidade de workload (PersistedWorkloadIdentityBinding em quadratic-agi/arkhe-jules-daemon)",
      "mitigation_ref": [
        "orchestration/arkhe-runtime/src/federation.rs::cascade_revoke_seam_s7_authorities",
        "orchestration/arkhe-runtime/src/federation.rs::SeamS7RevocationSlaExceeded",
        "orchestration/arkhe-runtime/src/federation_wal.rs::WalSeamS7AuthorityStore",
        "orchestration/arkhe-runtime/src/emergent_aggregator.rs::resume_chain_state",
        "orchestration/arkhe-runtime/src/fleet_quarantine.rs::QuarantineController",
        "orchestration/arkhe-runtime/src/exec_dispatch.rs::load_outbox_file"
      ],
      "verification_test": [
        "orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_persists_publish_and_revoke_across_reopen",
        "orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_fails_closed_on_corrupted_line",
        "orchestration/arkhe-runtime/src/federation_wal.rs::wal_seam_s7_authority_store_prune_expired_preserves_unexpired_tokens",
        "orchestration/arkhe-runtime/src/emergent_aggregator.rs::federation_coordinator_resume_chain_state_rejects_forged_audit_record_and_unknown_fields_fail_closed",
        "orchestration/arkhe-runtime/tests/federation_e2e.rs::cascade_revoke_seam_s7_enforces_parallel_sla_budget_and_fails_closed_on_timeout",
        "orchestration/arkhe-runtime/tests/l10_fleet_quarantine.rs::l10_quarantine_controller_consumes_seam_s7_and_blocks_shadow_regressions",
        "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs::test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges"
      ],
      "residual_risk": "WalSeamS7AuthorityStore (WAL NDJSON com flush + sync_data), cascade_revoke_seam_s7_authorities (SLA paralelo 500ms fail-closed com SeamS7RevocationSlaExceeded) e PersistedWorkloadIdentityBinding (serialização estrita deny_unknown_fields) garantem reidratação e revogação fail-closed contra corrupção parcial, timeout ou perda após reinício local, mas exigem volume persistente íntegro e replicação fora do nó contra perda total de disco.",
      "owner_role": "Engenharia de Runtime / Federação"
    },
    {
      "id": "P2P-I-01",
      "stride_category": "Information Disclosure",
      "entry_point": "Vazamento de credenciais em URLs/query strings nos recibos AFIR (arkhe-afir::afir_retrieval) e exposição em disco/SQLite de chaves Ed25519/ML-DSA-65 em p2p/services/hyperspace-node",
      "mitigation_ref": [
        "p2p/crates/l2-provenance/arkhe-afir/src/afir_retrieval.rs",
        "p2p/crates/common/arkhe-crypto/src/key_custody.rs::load_mldsa65_keypair_file",
        "p2p/services/hyperspace-node/src/keystore.rs::FileTransportKeyProvider",
        "p2p/services/hyperspace-node/src/keystore.rs::FileValidatorKeyProvider",
        "kernel/arkhe-chain/src/anchor.rs::PsbtSigner"
      ],
      "verification_test": [
        "p2p/crates/l2-provenance/arkhe-afir/tests/afir_retrieval.rs",
        "p2p/crates/common/arkhe-crypto/src/key_custody.rs::mldsa65_keypair_file_roundtrip_and_permission_enforcement",
        "p2p/crates/common/arkhe-crypto/src/key_custody.rs::key_custody_rejects_symlink_exec_bits_and_oversized_file",
        "p2p/services/hyperspace-node/src/keystore.rs::test_file_transport_key_provider_creates_0600_and_reloads_identical_identity",
        "p2p/services/hyperspace-node/src/keystore.rs::test_file_validator_key_provider_creates_0600_and_reloads_identical_identity",
        "kernel/arkhe-chain/src/anchor.rs::psbt_hsm_policy_enforces_fee_caps_utxo_locking_and_rbf_bump"
      ],
      "residual_risk": "Blindagem por salt protege os hashes do recibo contra correlação trivial e a permissão estrita 0600 isola as chaves do hyperspace-node do SQLite, mas custódia não exportável em HSM/KMS e higiene de cliente permanecem requisitos de produção.",
      "owner_role": "Segurança de Criptografia"
    },
    {
      "id": "P2P-D-01",
      "stride_category": "Denial of Service",
      "entry_point": "Inundação do mempool (kernel/arkhe-chain), indisponibilidade ou lentidão de endpoints RPC/verificador ZK (agievm-client / arkhe-juno-relayer) e ausência de heartbeat ou estouro de gás em xclock-heartbeat-supervisor",
      "mitigation_ref": [
        "kernel/arkhe-chain/src/halt.rs",
        "kernel/arkhe-chain/src/contingency.rs",
        "p2p/services/hyperspace-node/src/handshake.rs::IpConnectionLimiter",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/src/contract.rs"
      ],
      "verification_test": [
        "kernel/arkhe-chain/tests/limits.rs",
        "kernel/arkhe-chain/tests/halt.rs",
        "kernel/arkhe-chain/tests/contingency.rs",
        "p2p/services/hyperspace-node/src/handshake.rs::test_ip_connection_limiter_enforces_per_ip_and_releases_on_drop",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/ttl_jail_envelope.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs"
      ],
      "residual_risk": "Parada fail-closed, failover multi-endpoint com SLA de timeout (5s AGIEVM / 10s Juno, zero retries em REJECTED_*/SAFETY_VETO/WARDEN_HOLD/G_FAIL) e jail por TTL preservam segurança em detrimento de vivacidade; recuperação operacional exige intervenção coordenada e redundância de validadores/relayers.",
      "owner_role": "Engenharia de Protocolo / SRE"
    },
    {
      "id": "P2P-E-01",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Tentativa de troca não autorizada de verificador em ArkheValidityBridge.sol, bypass de ActionGate.sol / AegisPolicyRegistry.sol, violação da fronteira constitucional Phi_C (Gap-1) ou Camada 0 não-predatória em kernel/arkhe-kernel, contenção cross-domain ou mutação administrativa/desescalada sem quórum 2-de-3 pós-bootstrap e EnvelopeRecoveryProof em SafetyPlane.sol / arkhe-safety-gateway, ou unjail não autorizado em xclock-heartbeat-supervisor",
      "mitigation_ref": [
        "contracts/ArkheValidityBridge.sol",
        "contracts/agievm/src/ActionGate.sol",
        "contracts/agievm/src/AegisPolicyRegistry.sol",
        "contracts/agievm/src/IGuardianHierarchy.sol::ContainmentDomain",
        "contracts/agievm/src/SafetyPlane.sol::onlyDomainGuardianOrWarden",
        "contracts/agievm/src/SafetyPlane.sol::canPerformContainment",
        "contracts/agievm/src/SafetyPlane.sol::configureWardenTriumvirate",
        "contracts/agievm/src/SafetyPlane.sol::approveRecoveryAction",
        "contracts/agievm/src/SafetyPlane.sol::verifyRecoveryProof",
        "governance/arkhe-governance/src/authority_snapshot.rs::GovernanceAuthoritySnapshot",
        "governance/arkhe-governance/src/policy_bundle.rs::GovernanceTrustRegistry",
        "governance/arkhe-governance/src/mandate.rs::mandate_within_constitution",
        "kernel/arkhe-kernel/src/constitutional.rs::GovernanceGateVerifier",
        "kernel/arkhe-kernel/src/lib.rs::ContainmentGate",
        "kernel/arkhe-kernel/src/photonic_policy.rs::PhotonicPolicyBundleView",
        "p2p/services/governance-sidecar/src/quorum.rs::GovernanceEngine",
        "orchestration/arkhe-safety-gateway/src/relayer.rs",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/src/contract.rs"
      ],
      "verification_test": [
        "governance/arkhe-governance/tests/camada0.rs::the_committed_constitution_verifies_under_the_production_posture",
        "governance/arkhe-governance/tests/camada0.rs::the_committed_mandates_verify_and_stay_inside_the_constitution",
        "p2p/services/governance-sidecar/tests/sidecar_integration.rs::test_governance_engine_rejects_duplicate_human_verifying_key",
        "kernel/arkhe-chain/tests/validity_bridge.rs",
        "kernel/arkhe-kernel/tests/constitutional_enforcement.rs::inv_arkhe_17_enforces_phi_c_gap1_band_and_camada0_non_predatory_fail_closed",
        "kernel/arkhe-kernel/tests/constitutional_enforcement.rs::test_m0_authority_snapshot_rejects_mandate_widening_and_binds_workload_identity",
        "kernel/arkhe-kernel/tests/photonic_finality.rs::photonic_gate_rejects_revoked_device_and_disallowed_tenant_or_data_class",
        "kernel/arkhe-kernel/tests/photonic_finality.rs::rejects_fail_closed_when_photonic_capacity_limits_are_saturated",
        "contracts/agievm/test/ActionGate.t.sol",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::test_guardian_domain_matrix_rejects_cross_domain_containment",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::test_admin_mutations_require_triumvirate_quorum_after_bootstrap",
        "contracts/agievm/test/AegisSafetyPlane.t.sol::testDeescalationRevertsWithoutSignedEnvelopeRecoveryProof",
        "contracts/cosmwasm/xclock-heartbeat-supervisor/tests/vm_gas_and_unjail.rs"
      ],
      "residual_risk": "O endereço imutável governance da bridge deve ser um multisig com timelock em produção e o Warden Triumvirate 2-de-3 deve ser configurado imediatamente no bootstrap do SafetyPlane; GovernanceGateVerifier impõe invariantes constitucionais INV-ARKHE-14/15/17 no kernel, mas chaves únicas sem custódia HSM comprometeriam atualizações críticas.",
      "owner_role": "Segurança de Smart Contracts"
    },
    {
      "id": "P2P-E-02",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Admissão de manifestos Kubernetes privilegiados ou sem digest imutável @sha256: e infraestrutura Terraform multicloud sem WORM/criptografia ou com ingress 0.0.0.0/0 (ops/multicloud/policies/*.rego)",
      "mitigation_ref": [
        "ops/merge_gate/readonly_actiongate.py::evaluate_merge_gate",
        "ops/multicloud/policies/kubernetes.rego::container_runs_as_non_root",
        "ops/multicloud/policies/kubernetes.rego::container_drops_all_capabilities",
        "ops/multicloud/policies/kubernetes.rego::pod_has_valid_termination_grace_period",
        "ops/multicloud/policies/terraform.rego::has_forbidden_cidr"
      ],
      "verification_test": [
        "ops/multicloud/tests/test_infra_manifests.py::test_policy_as_code_rego_rules_and_ci_wiring",
        "ops/multicloud/tests/test_infra_manifests.py::test_arkhe_service_and_cloud_deployment_graceful_shutdown_contract",
        "scripts/tests/test_merge_protocol_f1_f5.py::test_single_canonical_merge_gate_and_no_root_schema_duplicates",
        "scripts/tests/test_merge_protocol_f1_f5.py::test_positive_unambiguous_output_and_declaration_only_mode"
      ],
      "residual_risk": "As políticas OPA/Rego Conftest bloqueiam configurações inseguras em CI e no plano declarativo, mas exigem enforcement equivalente no admission controller (Gatekeeper/Kyverno) em runtime no cluster.",
      "owner_role": "Plataforma / SRE / SecOps"
    }
  ]
}
```
