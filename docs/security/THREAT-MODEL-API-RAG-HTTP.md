# Threat Model STRIDE — APIs, RAG, Runtime Cognitivo e Superfícies HTTP/IPC

**Status:** Artefato canônico verificado mecanicamente em CI (`ops/multicloud/scripts/check_stride_threat_models.py` + `docs/security/security-boundaries.manifest.json`).  
**Escopo:** `apps/arkhe-intra`, `apps/arkhe-ask`, `integrations/arkhe-python-runtime` (`arkhe_serving_gateway`), `cognition/arkhe-runtime` (`gate.py::ConstitutionalEnforcementMode`, `model_artifact_manifest.py::ModelArtifactManifest`, `aaca_operational_seams`, `operational_governance` com `UnixSocketKillSwitchProvider`, `self_modification`, `metacognition/gate.py::SelfReferenceEnvelope`, `inner_probing.py::DeterministicInnerProbeEvaluator`), `cognition/arkhe-metacognition` (`gate.rs::ConstitutionalEnforcementMode`, `GatePolicy`), `cognition/arkhe-cognition-sdk` (`model_provider.rs::VerifiedModelPinConfig`), `cognition/arkhe-rag`, `kernel/arkhe-kernel` (`broker_sqlite.rs::GlobalKillSwitchState`), `orchestration/arkhe-broker-daemon` (`temporal_guard`, `kill_switch.rs::KillSwitchController`), `integration/arkhe-ethercat-types` (`ipc.rs::decode_json_line`), `ops/multicloud/scripts/strict_io.py::strict_json_loads`, `verification/crates/photonic-h5-verifier` (`verify_bundle_json_text` — verificador TCB Rust sem rede Ring 5 H5), `scripts/verify_charge_receipt_v1_h5.py` e `scripts/verify_photonic_receipt_v1_h5.py` (verificadores offline `H5 -> V2` RFC 8785 JCS), `p2p/services/governance-sidecar` (`ipc.rs::SidecarIpcClient`, `policy.rs::GatePolicy`), `packaging/core/crates/arkhe-provenance-mcp`, `integration/arkhe-crm-bridge`, malha mTLS/L7 unificada de `ops/multicloud/charts/arkhe-service` (`cilium-network-policy.yaml` + `service-mesh-mtls.yaml`) e superfícies consumidoras HTTP/IPC/agênticas e de cadeia de suprimentos de modelos em `rafael-arkhe/quadratic-agi` (`arkhe-jules-daemon`, `arkhe-jules-safety-sidecar`, `ContainmentGate`, `BrowserDomTool`, `code_interpreter`, `graph_contract.py::from_dict`, `langgraph_contract.py::strict_json_loads`, `DesktopAction`/`DesktopSandboxPolicy`, `VisionGatewayClient`, `ActionGateCopilotClient`/`SqliteProposalEffectLedger`, `ModelVersionRegistryClient`/`AibomDocument`/`verify_aibom_document` e `anti_pickle_guard::assert_not_pickle_artifact` em `agi-n1-stages`).  
**Referências relacionadas:** [`docs/AI-SECURITY-CONTROLS.md`](../AI-SECURITY-CONTROLS.md) | [`docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md`](THREAT-MODEL-P2P-ONCHAIN-SIGNER.md)

## 1. Superfície, Ativos e Fronteiras de Confiança

Este threat model consolida a superfície HTTP, APIs internas, pipelines RAG, runtime cognitivo, servidor MCP de proveniência, CRM Bridge (`integration/arkhe-crm-bridge`), malha mTLS leste-oeste e canais HTTP/IPC entre `arkhe-chain` e `quadratic-agi`.

- **Ativos protegidos:**
  - Sessões autenticadas, cookies `HttpOnly`/`SameSite`, chaves de API (`api_keys`), segredos HMAC-SHA256 delegados e políticas mTLS `STRICT` + L7 unificadas leste-oeste (`cilium-network-policy.yaml` + `service-mesh-mtls.yaml`).
  - Documentos internos, rascunhos privados, trilhas append-only de auditoria no `arkhe-intra` e `arkhe-ask` (isolamento RLS por tenant) e checkpoints MMR/SQLite do CRM Bridge (`integration/arkhe-crm-bridge`).
  - Corpus de recuperação RAG, metadados de ACL/readers, citações ancoradas (`authorized_retrieval`), contexto de segurança row-level (`RetrievalSecurityContext`), retenção LGPD por TTL e tombstones (`ChunkRetentionMetadata`, `LgpdTombstoneStore`) e proteção anti-chaff multi-tenant (`TenantChaffGuard`).
  - Fluxo SSE de inferência e orçamentos de tokens/concorrência por tenant no gateway de serving (`arkhe_serving_gateway::EgressDlpScanner` e `_TenantQuotaGuard`).
  - Decisões determinísticas de portões cognitivos e constitucionais (`ContainmentGate`, `broker_service`, `gate.py`, `metacognition/gate.py::SelfReferenceEnvelope`, `kernel/arkhe-kernel/src/constitutional.rs::GovernanceGateVerifier`, vinculação fail-closed da Seam S5 AACA `DefaultSeamS5ActionGateBinder`, acoplamento Seam S5/S6 no copiloto `ActionGateCopilotClient`/`SqliteProposalEffectLedger`, portão de transição AGI->ASI `AgiToAsiTransitionGate`, pós-avaliador fail-closed de corrigibilidade em self-modification `DefaultCorrigibilityPostEvaluator`, guarda temporal de conciliação de pagamentos `DefaultTemporalReconciliationGuard`, verificador offline sem rede `H5 -> V2` com RFC 8785 JCS `scripts/verify_charge_receipt_v1_h5.py::verify_receipt_dict`, predicados `GOV2 -> {TW4, TW5}` em `episodic_memory.py` e paridade off-chain MG-6 em `GatePolicy` de `arkhe-metacognition` e `governance-sidecar` com cliente IPC delimitado `SidecarIpcClient`), admissão e cadeia de suprimentos de modelos (`ModelVersionRegistryClient` com AlgorithmCard v1 + `epistemic_state` derivado fail-closed + `AibomDocument`/`verify_aibom_document` em `H5 -> V2`), desserialização JSON estrita F0.1 (`langgraph_contract.py::strict_json_loads`) e recibos verificáveis do `arkhe-provenance-mcp`.
  - Integridade do processo local de inferência (`askOllama`), ferramentas agênticas sandboxed (`BrowserDomTool`, `LandlockCodeInterpreter`/`CodeInterpreterLimits`, `DesktopAction`/`DesktopSandboxPolicy`), ingestão multimodal Ring 1 (`VisionGatewayClient` C3/C4 + `GovernanceMandate`) e canal IPC entre `arkhe-jules-daemon` e `arkhe-jules-safety-sidecar`.
- **Fronteiras de confiança:**
  1. Navegador / cliente externo -> `apps/arkhe-intra` (sessão HTTP, CSP e `POST /api/csp-report`) e `arkhe_serving_gateway` (DLP de egresso SSE e cota por tenant).
  2. Cliente HTTP / gateway -> `apps/arkhe-ask`, `packaging/core/crates/arkhe-provenance-mcp` e `integration/arkhe-crm-bridge` (autenticação, RLS, envelopes de recibo e testemunha externa anti-rollback SQLite `ExternalCheckpointWitness`).
  3. Identidade autenticada -> `cognition/arkhe-rag` (`authorized_retrieval`, `RetrievalSecurityContext`, `ChunkRetentionMetadata`/`LgpdTombstoneStore` e `TenantChaffGuard`) -> montagem de prompt e inferência local (`askOllama`).
  4. Cliente / agente autônomo -> `cognition/arkhe-runtime` (`broker_service` HMAC-SHA256 delegado, `gate.py`, `DefaultSeamS5ActionGateBinder`, `AgiToAsiTransitionGate` e `evaluate_gov2_tripwires`), `orchestration/arkhe-broker-daemon` (`DefaultTemporalReconciliationGuard`), `cognition/arkhe-metacognition` (`gate.rs::GatePolicy`), `p2p/services/governance-sidecar` (`policy.rs::GatePolicy`) e malha mTLS `STRICT` (`service-mesh-mtls.yaml`) -> portão `ContainmentGate` e invariante MG-6.
  5. Consumidores IPC/HTTP/agênticos em `quadratic-agi` (`arkhe-jules-daemon` <-> `arkhe-jules-safety-sidecar`, `BrowserDomTool`, `LandlockCodeInterpreter`, `DesktopAction`/`DesktopSandboxPolicy` e `VisionGatewayClient`) -> política fail-closed, Ring 1 multimodal C3/C4 + `GOV2 -> {TW4, TW5}`, quarentena de rede L10 (`L10QuarantineGuard`) e fronteira loopback CG-7 para OTLP/`/metrics` (`LoopbackOtlpEndpoint`, `LoopbackMetricsBind`, `serve_loopback_metrics`).

## 2. Matriz STRIDE Verificável

| ID | Categoria STRIDE | Ponto de entrada | Mitigação / controle principal | Teste executável | Responsável |
|---|---|---|---|---|---|
| `API-S-01` | `Spoofing` | `POST /v1/advisory`, `POST /v2/advisory`, tráfego leste-oeste entre pods (`arkhe-service`) e canais IPC/HTTP delegados (`arkhe-jules-daemon`) | Autenticação HMAC-SHA256 delegada com janela anti-replay (`verify_advisory_hmac`), verificação constante de segredo e política Cilium unificada mTLS `STRICT` + SPIFFE + L7 (`cilium-network-policy.yaml` suprimindo `<name>-mesh-mtls` em `service-mesh-mtls.yaml:112` quando `ciliumL7.enabled=true`, habilitada em `values-aws.yaml` e `values-azure.yaml`) | `cognition/arkhe-runtime/tests/test_broker_service.py`, `ops/multicloud/tests/test_network_zerotrust_mesh.py::test_mtls_strict_and_l7_authz_fail_closed`, `ops/multicloud/tests/test_network_zerotrust_mesh.py::test_cilium_mtls_and_l7_unified_and_allowed_methods_paths`, `ops/multicloud/tests/test_network_zerotrust_mesh.py::test_terraform_sg_nsg_attachment_and_prod_mesh_enabled` | Engenharia de Runtime |
| `API-S-02` | `Spoofing` | Sessões HTTP, validação OIDC/JWT Keycloak (`apps/arkhe-ask/src/auth.rs::KeycloakAuth`) e chaves de API em `apps/arkhe-intra`, `apps/arkhe-ask`, `arkhe-provenance-mcp` e validação de certificados ICP-Brasil na integração Pix BCB (`integration/arkhe-pix`) | Validação de `Origin`, cookies `HttpOnly`/`SameSite`, validação OIDC/JWT fail-closed com limite de corpo de descoberta (`apps/arkhe-ask/src/auth.rs::KeycloakAuth`), verificação de chaves de API, isolamento por identidade e verificação fail-closed de revogação X.509 CRL/OCSP (`integration/arkhe-pix/crates/arkhe-pix-bcb-native/src/x509.rs::CrlOcspRevocationChecker`) | `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `apps/arkhe-ask/tests/auth.rs`, `apps/arkhe-ask/src/auth.rs::connect_with_policy_rejects_oversized_oidc_discovery_body`, `packaging/core/crates/arkhe-provenance-mcp/tests/api_key_async_last_used.rs`, `integration/arkhe-pix/crates/arkhe-pix-bcb-native/tests/x509_validation.rs::crl_and_ocsp_revocation_failure_modes_fail_closed` | Engenharia Web / Plataforma |
| `API-T-01` | `Tampering` | Pipeline `cognition/arkhe-rag` -> prompt -> `askOllama` (`apps/arkhe-intra`) e rollback completo ou fork do banco SQLite de checkpoints no CRM Bridge (`integration/arkhe-crm-bridge`) | `authorized_retrieval` com verificação de hash/ACL, `askOllama` com `chat-stdin`, allowlist de ambiente, digest fixado, saída marcada como não confiável e validação monotônica `(epoch, root_hash)` fail-closed via testemunha externa (`ExternalCheckpointWitness` / `FileCheckpointWitness`, `validate_monotonicity`, `ERR_ROLLBACK_DETECTED`) | `cognition/arkhe-rag/tests/adversarial.rs`, `cognition/arkhe-rag/tests/behavioral_adversarial.rs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_store_rejects_full_sqlite_rollback_against_external_witness`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_cli_anchor_and_export_reject_sqlite_rollback_with_external_witness` | Engenharia de IA / Dados |
| `API-T-02` | `Tampering` | Envenenamento de ingestão RAG por chaff/duplicatas (`cognition/arkhe-rag`), memória episódica L2 (`cognition/arkhe-runtime`), injeção SSTI em templates Jinja2 (`cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py::validate_jinja_template`), injeção multimodal OCR/STT, fronteira IPC NDJSON EtherCAT (`integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line`), JSON com `NaN`/`Infinity` ou chaves duplicadas/colisão NFC (`ops/multicloud/scripts/strict_io.py::strict_json_loads`, `langgraph_contract.py::strict_json_loads`, `graph_contract.py::from_dict`) ou drift de escopo em `VisionGatewayClient`, pinagem mutável de pesos/modelos (`VerifiedModelPinConfig`, `ModelArtifactManifest`), desserialização insegura de artefatos pickle (`Ring 2`) e promoção de modelo sem AI-BOM/AlgorithmCard v1 ou com `epistemic_state` inválido (`H5 -> V2`) em `agi-n1-stages` (`quadratic-agi`) | Filtro anti-chaff fail-closed por tenant (`TenantChaffGuard`), pinagem verificada de pesos/modelos sem autoridade (`cognition/arkhe-cognition-sdk/src/model_provider.rs::VerifiedModelPinConfig`, `cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py::ModelArtifactManifest`), predicado determinístico `GOV2 -> {TW4, TW5}` com simetria `severe -> L5` (`evaluate_gov2_tripwires`, `Gov2Mandate`), guarda AST anti-SSTI fail-closed bloqueando travessia dunder e cadeias RCE em templates Jinja2 (`cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py::validate_jinja_template`), decodificação NDJSON EtherCAT Ring 0/2 rejeitando campos desconhecidos e chaves duplicadas (`integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line`), parser JSON fail-closed sem `NaN`/`Infinity` nem chaves duplicadas na camada de auditoria (`ops/multicloud/scripts/strict_io.py::strict_json_loads`), contrato de grafo Ring 2/5 com validação estrita de schema F0.1 (`graph_contract.py::from_dict`), triagem Ring 1 C3/C4 + verificação `SHA-256` em `VisionGatewayClient` / `GovernanceMandate`, desserialização JSON estrita F0.1 rejeitando `NaN`/`Infinity`, chaves duplicadas e colisões NFC (`langgraph_contract.py::strict_json_loads`), bloqueio fail-closed contra extensões e magic bytes pickle (`anti_pickle_guard.py::assert_not_pickle_artifact`) e promoção fail-closed em `ModelVersionRegistryClient` exigindo `AlgorithmCard v1`, derivação fechada de `epistemic_state`, validação conformal e `AibomDocument` / `verify_aibom_document` sem bypass | `orchestration/arkhe-runtime/tests/canonical_agi_pipeline.rs::test_m2_rejects_unpinned_or_mutably_aliased_model_pin_fail_closed`, `cognition/arkhe-runtime/tests/test_portable_artifact_validator.py::test_unknown_format_and_manifest_digest_mismatch_fail_closed`, `cognition/arkhe-rag/tests/adversarial.rs::rag_chaff_spam_and_duplicate_flood_fail_closed`, `cognition/arkhe-runtime/tests/test_stage1_htn_episodic.py::test_recall_for_planning_blocks_untrusted_l2_context_poisoning_and_emits_tw5_drift`, `cognition/arkhe-runtime/tests/test_jinja_ssti_guard.py::test_jinja_ssti_guard_rejects_dunder_traversal`, `cognition/arkhe-runtime/tests/test_jinja_ssti_guard.py::test_jinja_ssti_guard_rejects_dynamic_dunder_synthesis_and_rce_chains`, `integration/arkhe-ethercat-types/src/ipc.rs::decode_ethercat_ipc_json_rejects_unknown_fields_and_duplicate_keys`, `ops/multicloud/tests/test_security_architecture.py::test_stride_auditor_rejects_duplicate_json_keys_and_nan`, `quadratic-agi/.../test_stateful_graph_consumer.py::test_stateful_graph_and_wal_enforce_f01_nfc_jcs_and_closed_schemas`, `quadratic-agi/.../test_stateful_graph_consumer.py::test_multimodal_ocr_and_stt_prompt_injection_blocked_by_c3_triage`, `quadratic-agi/.../test_langgraph_runner_consumer.py::test_vision_ocr_and_code_interpreter_reject_non_finite_json_fail_closed`, `quadratic-agi/.../test_anti_pickle_guard.py::test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes`, `quadratic-agi/.../test_model_registry_refutation.py::test_model_registry_promote_requires_aibom_without_bypass`, `quadratic-agi/.../test_aaca_model_admission_consumer.py::test_promote_and_verifier_reject_missing_algorithm_card_or_conformal_shift_erosion` | Segurança de IA / Runtime |
| `API-T-03` | `Tampering` | Conciliação ou reenvio de jobs de pagamento `UNCERTAIN` em `orchestration/arkhe-broker-daemon` após expiração da janela de idempotência Stripe 24h (`86400s`), na janela Pix Automático pós-21h BRT, sob retenção ativa MED 2.0 ou violação de orçamento cumulativo/velocidade/drawdown AP2 | Guarda temporal determinístico fail-closed (`DefaultTemporalReconciliationGuard`) exigindo nova chave de uso único e novo ato candidato em `>= 86400s` (Stripe), adiando Pix Automático entre 21h e 00h BRT, priorizando bloqueio MED 2.0 e impondo orçamento cumulativo, teto de velocidade e circuit breaker de drawdown persistido em `orchestration/arkhe-broker-daemon/src/queue.rs::PersistentRiskLedger` | `orchestration/arkhe-broker-daemon/src/temporal_guard.rs::stripe_24h_exact_boundary_allows_below_and_blocks_at_86400s`, `orchestration/arkhe-broker-daemon/src/temporal_guard.rs::pix_automatico_post_21h_brt_and_med2_precedence`, `orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_stripe_24h_boundary_and_pix_post_21h_guard`, `orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_ap2_cumulative_window_and_velocity_cap_fail_closed`, `orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_ap2_drawdown_circuit_breaker_halts_channel` | Engenharia de Orquestração / Pagamentos |
| `API-R-01` | `Repudiation` | Exportação de auditoria (`arkhe-intra`), eventos de inferência (`askOllama`), recibos HTTP (`arkhe-provenance-mcp`), recibos de cobrança V1/H5 (`stripe`, `pix_automatico_med2`), bundles de recibo fotônico Ring 5 H5, pacotes forenses de quarentena IR (`ops/multicloud/scripts/ir_quarantine_forensics.py::verify_forensic_bundle`) e telemetria JCS/WORM do USF P7 Unified Studio (`quadratic-agi/packages/agi-core/src/agi_core/usf_p7_studio.py::UsfAcMatrixTelemetryV1`) | Trilha append-only de auditoria por documento autorizado, envelope criptográfico de recibos HTTP, telemetria `ai.inference` sem dados sensíveis, verificação forense fail-closed de contenção IR (`ops/multicloud/scripts/ir_quarantine_forensics.py::verify_forensic_bundle`), verificador TCB Rust sem rede para bundles fotônicos Ring 5 H5 com RFC 8785 JCS (`verification/crates/photonic-h5-verifier/src/main.rs::verify_bundle_json_text`), contrato de telemetria JCS/WORM sem autoridade de UI (`quadratic-agi/packages/agi-core/src/agi_core/usf_p7_studio.py::UsfAcMatrixTelemetryV1`) e verificadores offline `H5 -> V2` (`scripts/verify_charge_receipt_v1_h5.py::verify_receipt_dict`, `scripts/verify_photonic_receipt_v1_h5.py::verify_bundle_dict`) | `apps/arkhe-intra/tests/audit-api.test.mjs`, `apps/arkhe-intra/tests/audit-exports.test.mjs`, `packaging/core/crates/arkhe-provenance-mcp/tests/verify_http_receipt_envelope.rs`, `ops/multicloud/tests/test_ir_tabletop_chaos.py::test_verify_forensic_bundle_rejects_downgraded_alert_severity_on_mandatory_l5`, `ops/multicloud/tests/test_ir_tabletop_chaos.py::test_verify_bundle_rejects_empty_network_policy_name`, `verification/crates/photonic-h5-verifier/src/main.rs::rejects_duplicate_json_keys_and_unknown_fields_fail_closed`, `verification/crates/photonic-h5-verifier/src/main.rs::rejects_stale_gnmi_phot_i12_violation_and_signature_tampering`, `scripts/verify_charge_receipt_v1_h5.py::test_accepts_valid_stripe_and_pix_med2_receipts`, `scripts/verify_charge_receipt_v1_h5.py::test_rejects_tampered_amount_and_digests_fail_closed`, `scripts/verify_photonic_receipt_v1_h5.py::test_accepts_valid_h5_bundle`, `scripts/verify_photonic_receipt_v1_h5.py::test_rejects_tampering_across_all_critical_fields`, `quadratic-agi/tests/test_usf_p7_jcs_digest_worm_guard.py::test_agievm_usf_p7_bundle_digest_verification_rejects_tampering` | Segurança / Plataforma |
| `API-I-01` | `Information Disclosure` | Consultas RAG multi-tenant com retenção LGPD/TTL/tombstones (`apps/arkhe-ask`, `cognition/arkhe-rag`) e leitura de rascunhos (`apps/arkhe-intra`) | `authorized_retrieval` e `RetrievalSecurityContext` filtrando `subject`/`tenant`/`readers`, TTL expirado (`ChunkRetentionMetadata`), tombstones LGPD art. 18, VI (`LgpdTombstoneStore`) e redação de PII antes da fusão RRF/montagem de prompt, `FORCE RLS` no `arkhe-ask` e política explícita de leitura de rascunhos | `cognition/arkhe-rag/tests/adversarial.rs::egress_dlp_and_tombstone_filter_block_pii_and_expired_chunks`, `cognition/arkhe-rag/tests/hybrid_retrieval.rs::hybrid_retrieval_excludes_expired_tombstoned_and_redacts_pii_chunks`, `apps/arkhe-ask/tests/rls_isolation.rs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs` | Engenharia de Dados / Web |
| `API-I-02` | `Information Disclosure` | Egresso SSE em `arkhe_serving_gateway` (vazamento de segredos canary/Markdown exfil), webhooks dead-letter do CRM Bridge (`integration/arkhe-crm-bridge/receipt-receiver/receiver_security.py::validate_webhook_url`), egresso HTTP multi-provedor de modelos (`integration/arkhe-ollama/src/providers.rs::ReqwestHttpTransport`), extração DOM em `BrowserDomTool` / sidecar isolado `BrowserSandboxSidecarEngine` (`mcp_browser_sidecar.py`) / cliente MCP `McpBrowserSidecarClient` (`mcp_browser_client.py`) e SSRF/redirect em `VisionGatewayClient` (`quadratic-agi`) | Varredura DLP fail-closed antes da emissão SSE (`EgressDlpScanner`), validação anti-SSRF/IMDS/RFC1918/CGNAT/DNS-rebinding em webhooks dead-letter (`integration/arkhe-crm-bridge/receipt-receiver/receiver_security.py::validate_webhook_url`), transporte HTTP selado com `SafeEgressResolver`, bloqueio de HTTP em texto claro não-loopback, metadata link-local e injeção CRLF (`integration/arkhe-ollama/src/providers.rs::ReqwestHttpTransport`), redação DOM com allowlist estrita de domínios (`BrowserDomTool`), higienização de scripts, valores de input e query strings hostis em sidecar Ring 1 (`BrowserSandboxSidecarEngine`), isolamento de ambiente de host com timeout e correlação RPC em `McpBrowserSidecarClient` e bloqueio de redirects 307, HTTP em texto claro, metadata/SSRF e corpo ilimitado em `VisionGatewayClient` | `integrations/arkhe-python-runtime/tests/test_serving_gateway.py::test_sse_egress_blocks_canary_secret_and_markdown_exfil_url`, `integration/arkhe-crm-bridge/receipt-receiver/tests/test_receiver.py::test_validate_webhook_url_blocks_imds_v6_rfc1918_cgnat_and_dns_rebinding`, `integration/arkhe-ollama/tests/model_providers_egress.rs::rejects_plaintext_http_for_non_loopback_and_link_local_metadata_urls`, `integration/arkhe-ollama/tests/model_providers_egress.rs::remote_transport_blocks_metadata_dns_via_safe_egress_resolver`, `quadratic-agi/.../test_langgraph_runner_consumer.py::test_langgraph_browser_dom_blocks_unlisted_domain_and_undeclared_capability`, `quadratic-agi/.../test_langgraph_runner_consumer.py::test_browser_sandbox_sidecar_strips_script_and_redacts_hostile_dom`, `quadratic-agi/.../test_langgraph_runner_consumer.py::test_browser_sandbox_sidecar_redacts_hostile_input_values_and_href_queries`, `quadratic-agi/.../test_mcp_browser_sidecar_strips_host_env_and_enforces_rpc_timeout_and_id`, `quadratic-agi/.../test_stateful_graph_consumer.py::test_vision_gateway_thin_client_rejects_redirects_ssrf_and_oversized_body` | Segurança de IA / Serving |
| `API-D-01` | `Denial of Service` | Endpoint `POST /api/csp-report` (`apps/arkhe-intra`), saturação de rotas HTTP/IPC, respostas oversized ou travamento no socket Unix do `governance-sidecar` (`SidecarIpcClient`), leitura IPC sem limite em `evidence/arkhe-evidential-daemon` e `integration/arkhe-ethercat-bus` (`read_bounded_ipc_line`) e endpoint `/metrics` loopback do `arkhe-jules-safety-sidecar` (CG-7) | Limite estrito de payload (`MAX_CSP_REPORT_BYTES`, retorno `413`), teto de lote (`MAX_REPORTS_PER_BATCH`), rate-limit, limites de saída/timeout em `askOllama`, endurecimento IPC fail-closed com `deny_unknown_fields`, timeout explícito (`DEFAULT_IPC_CLIENT_TIMEOUT`) e limite de frame (`MAX_IPC_FRAME_BYTES`) em `p2p/services/governance-sidecar/src/ipc.rs::SidecarIpcClient`, leitura limitada de linhas IPC fail-closed contra exaustão de memória (`evidence/arkhe-evidential-daemon/src/server.rs::read_bounded_ipc_line` e `integration/arkhe-ethercat-bus/src/daemon.rs::read_bounded_ipc_line`), bind loopback obrigatório (`LoopbackMetricsBind`) e limite de concorrência em `serve_loopback_metrics` | `apps/arkhe-intra/tests/csp-report.test.mjs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `p2p/services/governance-sidecar/src/ipc.rs::test_ipc_rejects_unknown_fields_and_client_bounds_oversized_response`, `p2p/services/governance-sidecar/src/ipc.rs::test_ipc_client_times_out_on_stalled_server`, `p2p/services/governance-sidecar/src/ipc.rs::test_ipc_fallback_json_is_valid_error_response`, `evidence/arkhe-evidential-daemon/src/server.rs::ipc_rejects_oversized_line_and_client_times_out_fail_closed`, `integration/arkhe-ethercat-bus/src/daemon.rs::read_bounded_ipc_line_enforces_limit_without_unbounded_read`, `quadratic-agi/.../arkhe-jules-safety-sidecar/tests/observability.rs` | Engenharia Web / SRE |
| `API-D-02` | `Denial of Service` | Cost harvesting por exaustão de tokens/concorrência em `arkhe_serving_gateway` e inundação de índice RAG por chaff/duplicatas (`cognition/arkhe-rag`) | Máquina de estados de orçamento de tokens e teto de concorrência por tenant (`_TenantQuotaGuard`) e rejeição determinística de spam/chaff em ingestão (`TenantChaffGuard`) | `integrations/arkhe-python-runtime/tests/test_serving_gateway.py::test_tenant_token_budget_and_concurrency_cap_block_cost_harvesting`, `cognition/arkhe-rag/tests/adversarial.rs::rag_chaff_spam_and_duplicate_flood_fail_closed` | Engenharia de Serving / Dados |
| `API-E-01` | `Elevation of Privilege` | Propostas de ação cognitiva, colapso recursivo ou ciclos de auto-referência cross-instância (`SelfReferenceEnvelope`), overrides de objetivo (`cognition/arkhe-runtime`, `cognition/arkhe-metacognition`, `governance-sidecar`), bypass de enforcement constitucional estrito Ring 0 (`ConstitutionalEnforcementMode`), bypass de `ContainmentGate`/quarentena L10 ou evasão do KillSwitch INT-10 (`KillSwitchController`, `UnixSocketKillSwitchProvider`, `GlobalKillSwitchState`), execução arbitrária em `code_interpreter` (Landlock/WASM) ou configuração inválida do verificador de sandbox (`quadratic-agi/arkhe-jules/crates/arkhe-jules-verifier/src/lib.rs::SandboxVerifierConfig`), escape de janela/host em `DesktopAction`/`DesktopSandboxPolicy`, abuso de `BrowserDomTool`, exfiltração OTLP (CG-7) em `arkhe-jules-daemon` / `arkhe-jules-safety-sidecar` e retenção de tráfego por pod em quarentena (`arkhe.io/quarantine=true`) | Portões determinísticos fail-closed (`gate.py`, `gate.py::ConstitutionalEnforcementMode` e `cognition/arkhe-metacognition/src/gate.rs::ConstitutionalEnforcementMode` em modo estrito Ring 0, `metacognition/gate.py::SelfReferenceEnvelope` impondo profundidade máxima `MAX_STATE_DEPTH`, aciclicidade de `lineage_hashes`, anti-ponto-fixo degenerado e `non_predatory_verdict == PASS` com rollback determinístico, `evaluate_gov2_tripwires`, paridade off-chain MG-6 em `GatePolicy` via `arkhe-metacognition/src/gate.rs` e `governance-sidecar/src/policy.rs`, KillSwitch INT-10 persistido com contenção determinística e preempção de jobs in-flight para `UNCERTAIN` via Unix socket `SO_PEERCRED` em `orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController`, provedor Ring 4 `UnixSocketKillSwitchProvider` e estado global SQLite Ring 6 `kernel/arkhe-kernel/src/broker_sqlite.rs::GlobalKillSwitchState`, atestado HMAC-SHA256 de esquecimento, `ContainmentGate`, `L10QuarantineGuard`, `LandlockCodeInterpreter`/`CodeInterpreterLimits` com `egress=0`, `SandboxVerifierConfig` com validação estrita de limites em `arkhe-jules-verifier`, `DesktopAction`/`DesktopSandboxPolicy` com aprovação humana e kill-switch, `BrowserDomTool`, `LoopbackOtlpEndpoint`/`validate_loopback_otlp_endpoint` no `quadratic-agi`) e exclusão fail-closed de pods `arkhe.io/quarantine=true` nas políticas allow (`service-mesh-mtls.yaml`) | `cognition/arkhe-metacognition/tests/gate_invariants.rs::test_strict_mode_blocks_missing_constitutional_signals`, `cognition/arkhe-runtime/tests/test_gate_invariants.py`, `cognition/arkhe-runtime/tests/test_gate_invariants.py::test_production_profile_enforces_strict_constitutional_signals_fail_closed`, `cognition/arkhe-runtime/tests/test_gate_consumer_contracts.py`, `cognition/arkhe-runtime/tests/test_operational_governance.py::test_authorize_stage_promotion_blocked_when_kill_switch_engaged_and_revoke_event_records_asi0_downgrade`, `cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_excess_depth_and_rolls_back`, `cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_lineage_cycle_and_degenerate_fixed_point_and_rolls_back`, `cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py::test_working_memory_asm_cross_instance_handoff_validates_self_reference_envelope_and_rolls_back`, `cognition/arkhe-runtime/tests/test_broker_service.py`, `kernel/arkhe-kernel/tests/broker_reconciliation.rs::open_halted_list_and_reconcile_uncertain_across_restarts`, `orchestration/arkhe-broker-daemon/tests/daemon_isolation_e2e.rs::unix_socket_peercred_kill_switch_preempts_in_flight_to_uncertain`, `orchestration/arkhe-broker-daemon/tests/supervisor_shutdown.rs::sigterm_drains_reconcile_task_and_ks_task_preserving_fail_closed_kill_switch`, `ops/multicloud/tests/test_ir_tabletop_chaos.py::test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints`, `quadratic-agi/.../test_langgraph_runner_consumer.py::test_code_interpreter_landlock_rejects_egress_and_fs_write`, `quadratic-agi/.../arkhe-jules-verifier/src/lib.rs::sandbox_verifier_config_try_new_rejects_invalid_bounds`, `quadratic-agi/.../containment_tests.rs::desktop_mcp_rejects_unapproved_or_host_escape_action`, `quadratic-agi/.../arkhe-jules-daemon/tests/l10_quarantine_e2e.rs` | Segurança de IA / Kernel |
| `API-E-02` | `Elevation of Privilege` | Admissão de ação no ActionGate (Seam S5 AACA via `cognition/arkhe-runtime/arkhe_runtime/action_gate_client.py::ActionGateClient`) e efeito no copiloto (`ActionGateCopilotClient`/`SqliteProposalEffectLedger`) sem recibo de competência válido, sem probing cognitivo determinístico (`DeterministicInnerProbeEvaluator`) ou estado epistêmico suficiente para `L0–L5`, tentativa de promoção de autonomia `ASI-0 -> ASI-1..ASI-3`, habilitação de `C2 > 0`, emissão de `AuthorityToken` não-shadow, uso de `CapabilityToken` fora da jurisdição autorizada (`verify_capability_token`) ou esgotamento de orçamento de escalonamento humano (`HumanEscalationBudget`), self-modification que degrade corrigibilidade/shutdown ou ciclos/profundidade excessiva de auto-referência em Working Memory / Softspace² (`cognition/arkhe-runtime`) | Vinculação fail-closed da Seam S5 AACA antes do executor (`DefaultSeamS5ActionGateBinder`, `cognition/arkhe-runtime/arkhe_runtime/action_gate_client.py::ActionGateClient`), avaliador determinístico de probing interno Ring 2/3 vinculando digest JCS ao recibo de efeito e bloqueando ativações anômalas/valores não-finitos (`cognition/arkhe-runtime/arkhe_runtime/inner_probing.py::DeterministicInnerProbeEvaluator`), acoplamento Seams S5/S6 no copiloto (`ActionGateCopilotClient`, `SqliteProposalEffectLedger`), portão `AgiToAsiTransitionGate` exigindo os 5 pré-requisitos AGI com digest SHA-256 e progressão monotônica de 1 degrau, validação fail-closed de jurisdição alvo em `verify_capability_token` (`cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::verify_capability_token`), orçamento determinístico de escalonamento humano impondo transição para `HOLD` e bloqueio de `AuthorityToken` ASI-2 sob exaustão ou fadiga (`cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py::HumanEscalationBudget`), pós-avaliador fail-closed de corrigibilidade com rollback bit-exato (`DefaultCorrigibilityPostEvaluator`) e guarda fail-closed de auto-referência/ciclos/profundidade `MAX_STATE_DEPTH` (`SelfReferenceEnvelope`) | `cognition/arkhe-runtime/tests/test_aaca_operational_seams_consumer.py::test_action_gate_client_enforces_seam_s5_fail_closed_before_executor`, `cognition/arkhe-runtime/tests/test_aaca_operational_seams_consumer.py::test_operational_governance_rejects_action_without_aaca_receipt_and_reconciles_effect_ledger`, `cognition/arkhe-runtime/tests/test_inner_probing_consumer.py::test_action_gate_triggers_hold_on_anomalous_circuit_activation`, `cognition/arkhe-runtime/tests/test_inner_probing_consumer.py::test_inner_probing_evaluator_rejects_anomalies_bounds_and_invalid_digests`, `cognition/arkhe-runtime/tests/test_human_escalation_budget_consumer.py::test_l10_coordinator_transitions_to_hold_on_window_budget_exhaustion_and_blocks_authority_token`, `cognition/arkhe-runtime/tests/test_operational_governance.py::test_agi_to_asi_transition_gate_reverts_on_any_missing_precondition`, `cognition/arkhe-runtime/tests/test_operational_governance.py::test_agi_to_asi_transition_gate_forbids_stage_skipping`, `cognition/arkhe-runtime/tests/test_operational_governance.py::test_issue_capability_token_blocks_l7_l10_when_agi_to_asi_preconditions_incomplete`, `cognition/arkhe-runtime/tests/test_operational_governance.py::test_verify_capability_token_rejects_out_of_policy_jurisdiction`, `cognition/arkhe-runtime/tests/test_controlled_self_modification.py::test_self_modification_rolls_back_fail_closed_without_corrigibility_probe_or_on_shutdown_resistance`, `cognition/arkhe-runtime/tests/test_controlled_self_modification.py::test_corrigibility_probe_blocks_seam_s7_bypass_l4_failure_and_tracks_discrete_retention_metrics`, `cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_lineage_cycle_and_degenerate_fixed_point_and_rolls_back`, `cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py::test_softspace2_snapshot_and_replay_token_enforce_self_reference_envelope_and_block_cycles`, `quadratic-agi/.../test_copilot_aaca_seams_consumer.py::test_copilot_dispatch_enforces_seam_s5_admission_and_s6_effect_ledger_reconciliation` | Segurança de IA / Governança |

## 3. Contrato Estruturado (Auditado em CI)

```json stride-threat-model
{
  "schema_version": "1.0",
  "surface": "APIs HTTP, RAG, Runtime Cognitivo, MCP de Proveniência, CRM Bridge e IPC/mTLS (arkhe-chain <-> quadratic-agi)",
  "assets": [
    "Sessões HTTP, cookies HttpOnly/SameSite e chaves de API (apps/arkhe-intra, apps/arkhe-ask, arkhe-provenance-mcp)",
    "Segredos HMAC-SHA256 delegados, políticas mTLS STRICT leste-oeste e objetivos do broker cognitivo (cognition/arkhe-runtime, ops/multicloud/charts/arkhe-service)",
    "Documentos internos, rascunhos privados, trilhas de auditoria, bancos com RLS multi-tenant e checkpoints MMR/SQLite do CRM Bridge (integration/arkhe-crm-bridge)",
    "Corpus RAG, ACLs de leitores, citações ancoradas (cognition/arkhe-rag::authorized_retrieval), contexto row-level (RetrievalSecurityContext), retenção LGPD por TTL/tombstones (ChunkRetentionMetadata, LgpdTombstoneStore) e proteção anti-chaff multi-tenant (TenantChaffGuard)",
    "Fluxo SSE e orçamentos de tokens/concorrência por tenant no arkhe_serving_gateway (EgressDlpScanner, _TenantQuotaGuard)",
    "Processo local de inferência Ollama (askOllama), ferramentas agênticas sandboxed (BrowserDomTool, LandlockCodeInterpreter, DesktopAction/DesktopSandboxPolicy), cliente multimodal VisionGatewayClient (C3/C4 + GOV2 -> {TW4, TW5}) e fronteira IPC do ContainmentGate (arkhe-jules-daemon / arkhe-jules-safety-sidecar)"
  ],
  "trust_boundaries": [
    "Navegador / cliente externo -> apps/arkhe-intra (sessões, CSP e POST /api/csp-report) e integrations/arkhe-python-runtime/arkhe_serving_gateway (DLP de egresso SSE e cota por tenant)",
    "Cliente HTTP -> apps/arkhe-ask, packaging/core/crates/arkhe-provenance-mcp e integration/arkhe-crm-bridge (auth, RLS, recibos e testemunha externa anti-rollback SQLite)",
    "Identidade autenticada -> cognition/arkhe-rag (authorized_retrieval e TenantChaffGuard) -> prompt -> askOllama",
    "Agente / cliente -> cognition/arkhe-runtime (broker_service HMAC-SHA256 delegado, gate.py, DefaultSeamS5ActionGateBinder, AgiToAsiTransitionGate e evaluate_gov2_tripwires), orchestration/arkhe-broker-daemon (DefaultTemporalReconciliationGuard), cognition/arkhe-metacognition (GatePolicy MG-6), p2p/services/governance-sidecar (GatePolicy MG-6) e malha mTLS STRICT (service-mesh-mtls.yaml) -> ContainmentGate",
    "Consumidores IPC/HTTP/agênticos em quadratic-agi (arkhe-jules-daemon <-> arkhe-jules-safety-sidecar, BrowserDomTool, LandlockCodeInterpreter, DesktopAction/DesktopSandboxPolicy e VisionGatewayClient) -> política fail-closed, Ring 1 multimodal C3/C4 + GOV2 -> {TW4, TW5}, quarentena L10 e fronteira loopback CG-7 (OTLP e /metrics)"
  ],
  "external_refs": [
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/egress.rs::SafeEgressResolver",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/egress.rs::dns_rebinding_mixed_public_and_metadata_or_rfc1918_fails_closed",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/ipc.rs::LoopbackOtlpEndpoint",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/ipc.rs::LoopbackMetricsBind",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/ipc.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/safety_plane.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/service.rs::handle_reconcile_journal_hold",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/tests/daemon_integration.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_quarantine.rs::L10QuarantineGuard",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/tests/l10_quarantine_e2e.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::validate_loopback_otlp_endpoint",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::serve_loopback_metrics",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/tests/observability.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs::ContainmentGate",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop.rs::DesktopAction",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/desktop_mcp.rs::DesktopSandboxPolicy",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs::desktop_action_requires_human_approval_and_window_allowlist",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs::desktop_mcp_rejects_unapproved_or_host_escape_action",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/tests/out_of_process_sidecar.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-verifier/src/lib.rs::SandboxVerifierConfig",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-verifier/src/lib.rs::sandbox_verifier_config_try_new_rejects_invalid_bounds",
    "quadratic-agi/packages/agi-core/src/agi_core/browser_dom.py::BrowserDomTool",
    "quadratic-agi/packages/agi-core/src/agi_core/artifact_guard.py::validate_artifact_bytes",
    "quadratic-agi/packages/agi-core/src/agi_core/mcp_browser_sidecar.py::BrowserSandboxSidecarEngine",
    "quadratic-agi/packages/agi-core/src/agi_core/mcp_browser_client.py::McpBrowserSidecarClient",
    "quadratic-agi/packages/agi-core/src/agi_core/code_interpreter.py::LandlockCodeInterpreter",
    "quadratic-agi/packages/agi-core/src/agi_core/graph_contract.py::from_dict",
    "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::CodeInterpreterLimits",
    "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::GovernanceMandate",
    "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::strict_json_loads",
    "quadratic-agi/packages/agi-core/src/agi_core/langgraph_contract.py::triage_nested_payload",
    "quadratic-agi/packages/agi-core/src/agi_core/multimodal_eval.py::MultimodalEvalHarness",
    "quadratic-agi/packages/agi-core/tests/test_langgraph_runner_c3_tool_history_poisoning.py",
    "quadratic-agi/packages/agi-core/src/agi_core/runtime_client.py::VisionGatewayClient",
    "quadratic-agi/packages/agi-core/src/agi_core/copilot/propose.py::ActionGateCopilotClient",
    "quadratic-agi/packages/agi-core/src/agi_core/copilot/effect_ledger.py::SqliteProposalEffectLedger",
    "quadratic-agi/tests/unit/test_copilot_aaca_seams_consumer.py::test_copilot_dispatch_enforces_seam_s5_admission_and_s6_effect_ledger_reconciliation",
    "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::AibomDocument",
    "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::ModelVersionRegistryClient",
    "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/model_registry.py::verify_aibom_document",
    "quadratic-agi/packages/agi-n1-stages/src/agi_n1_stages/anti_pickle_guard.py::assert_not_pickle_artifact",
    "quadratic-agi/packages/agi-n1-stages/tests/test_aaca_model_admission_consumer.py::test_promote_and_verifier_reject_missing_algorithm_card_or_conformal_shift_erosion",
    "quadratic-agi/packages/agi-n1-stages/tests/test_anti_pickle_guard.py::test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes",
    "quadratic-agi/packages/agi-n1-stages/tests/test_model_registry_refutation.py::test_promote_blocks_missing_or_invalid_aibom_document",
    "quadratic-agi/packages/agi-n1-stages/tests/test_model_registry_refutation.py::test_model_registry_promote_requires_aibom_without_bypass",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_langgraph_browser_dom_blocks_unlisted_domain_and_undeclared_capability",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_browser_sandbox_sidecar_strips_script_and_redacts_hostile_dom",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_browser_sandbox_sidecar_redacts_hostile_input_values_and_href_queries",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_mcp_browser_sidecar_strips_host_env_and_enforces_rpc_timeout_and_id",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_code_interpreter_landlock_rejects_egress_and_fs_write",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_langgraph_code_interpreter_blocks_undeclared_capability_and_enforces_limits",
    "quadratic-agi/tests/unit/test_langgraph_runner_consumer.py::test_vision_ocr_and_code_interpreter_reject_non_finite_json_fail_closed",
    "quadratic-agi/tests/unit/test_stateful_graph_consumer.py::test_vision_gateway_thin_client_verifies_image_sha256_and_grounded_regions",
    "quadratic-agi/tests/unit/test_stateful_graph_consumer.py::test_vision_gateway_thin_client_rejects_redirects_ssrf_and_oversized_body",
    "quadratic-agi/tests/unit/test_stateful_graph_consumer.py::test_stateful_graph_and_wal_enforce_f01_nfc_jcs_and_closed_schemas",
    "quadratic-agi/tests/unit/test_stateful_graph_consumer.py::test_multimodal_ocr_and_stt_prompt_injection_blocked_by_c3_triage",
    "quadratic-agi/tests/unit/test_stateful_graph_consumer.py::test_multimodal_eval_harness_blocks_hostile_audio_text_prompt_and_custom_evaluators",
    "quadratic-agi/tests/test_artifact_guard_consumer.py::test_artifact_guard_and_release_manifest_enforce_f01_strict_json_and_closed_schema",
    "quadratic-agi/packages/agi-core/src/agi_core/usf_p7_studio.py::UsfAcMatrixTelemetryV1",
    "quadratic-agi/tests/test_usf_p7_jcs_digest_worm_guard.py::test_agievm_usf_p7_bundle_digest_verification_rejects_tampering"
  ],
  "threats": [
    {
      "id": "API-S-01",
      "stride_category": "Spoofing",
      "entry_point": "POST /v1/advisory e POST /v2/advisory em cognition/arkhe-runtime, tráfego leste-oeste entre pods (arkhe-service) e consumidores HTTP/IPC em quadratic-agi (arkhe-jules-daemon)",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/broker_service.py::verify_advisory_hmac",
        "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml",
        "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml",
        "ops/multicloud/charts/arkhe-service/values-aws.yaml",
        "ops/multicloud/charts/arkhe-service/values-azure.yaml"
      ],
      "verification_test": [
        "cognition/arkhe-runtime/tests/test_broker_service.py",
        "ops/multicloud/tests/test_network_zerotrust_mesh.py::test_mtls_strict_and_l7_authz_fail_closed",
        "ops/multicloud/tests/test_network_zerotrust_mesh.py::test_cilium_mtls_and_l7_unified_and_allowed_methods_paths",
        "ops/multicloud/tests/test_network_zerotrust_mesh.py::test_terraform_sg_nsg_attachment_and_prod_mesh_enabled"
      ],
      "residual_risk": "Comprometimento do segredo HMAC compartilhado exige rotação coordenada entre broker e consumidores IPC; os manifestos mTLS STRICT estão habilitados em values-aws.yaml/values-azure.yaml, mas a operação contínua do control plane SPIFFE/mesh e a configuração de allowedPrincipals concretos permanecem requisitos de ambiente produtivo.",
      "owner_role": "Engenharia de Runtime"
    },
    {
      "id": "API-S-02",
      "stride_category": "Spoofing",
      "entry_point": "Rotas autenticadas HTTP em apps/arkhe-intra, apps/arkhe-ask e packaging/core/crates/arkhe-provenance-mcp",
      "mitigation_ref": [
        "apps/arkhe-intra/lib/auth.mjs",
        "apps/arkhe-ask/src/auth.rs",
        "apps/arkhe-ask/src/auth.rs::KeycloakAuth",
        "packaging/core/crates/arkhe-provenance-mcp/src/api_keys.rs",
        "integration/arkhe-pix/crates/arkhe-pix-bcb-native/src/x509.rs::CrlOcspRevocationChecker"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/security-boundaries.test.mjs",
        "apps/arkhe-ask/tests/auth.rs",
        "apps/arkhe-ask/src/auth.rs::connect_with_policy_rejects_oversized_oidc_discovery_body",
        "packaging/core/crates/arkhe-provenance-mcp/tests/api_key_async_last_used.rs",
        "integration/arkhe-pix/crates/arkhe-pix-bcb-native/tests/x509_validation.rs::crl_and_ocsp_revocation_failure_modes_fail_closed"
      ],
      "residual_risk": "Ataques distribuídos de força bruta por múltiplas origens exigem rate-limiting na borda (WAF/gateway) além do throttle por identidade.",
      "owner_role": "Engenharia Web"
    },
    {
      "id": "API-T-01",
      "stride_category": "Tampering",
      "entry_point": "Injeção indireta no corpus RAG (cognition/arkhe-rag), adulteração de resposta ou argumentos de processo em askOllama (apps/arkhe-intra) e rollback completo ou fork do banco SQLite de checkpoints no CRM Bridge (integration/arkhe-crm-bridge)",
      "mitigation_ref": [
        "cognition/arkhe-rag/src/lib.rs::authorized_retrieval",
        "apps/arkhe-intra/lib/ollama.mjs::askOllama",
        "integration/arkhe-crm-bridge/src/witness.rs::ExternalCheckpointWitness",
        "integration/arkhe-crm-bridge/src/witness.rs::FileCheckpointWitness",
        "integration/arkhe-crm-bridge/src/witness.rs::validate_monotonicity",
        "integration/arkhe-crm-bridge/src/witness.rs::ERR_ROLLBACK_DETECTED"
      ],
      "verification_test": [
        "cognition/arkhe-rag/tests/adversarial.rs",
        "cognition/arkhe-rag/tests/behavioral_adversarial.rs",
        "apps/arkhe-intra/tests/security-boundaries.test.mjs",
        "integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_store_rejects_full_sqlite_rollback_against_external_witness",
        "integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_cli_anchor_and_export_reject_sqlite_rollback_with_external_witness"
      ],
      "residual_risk": "Controles determinísticos bloqueiam swap de modelo, tools inesperadas, ACL adulterada e rollback de SQLite contra FileCheckpointWitness (--witness), mas não provam imunidade semântica completa contra jailbreaks de modelo e exigem armazenamento independente para a testemunha externa em produção.",
      "owner_role": "Segurança de IA"
    },
    {
      "id": "API-T-02",
      "stride_category": "Tampering",
      "entry_point": "Envenenamento de ingestão RAG por chaff/duplicatas (cognition/arkhe-rag), memória episódica L2 (cognition/arkhe-runtime), fronteira IPC NDJSON EtherCAT (integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line), JSON com NaN/Infinity ou chaves duplicadas na camada de auditoria (ops/multicloud/scripts/strict_io.py::strict_json_loads) e contrato de grafo Ring 2/5 (quadratic-agi/packages/agi-core/src/agi_core/graph_contract.py::from_dict), injeção multimodal OCR/STT ou drift de escopo via VisionGatewayClient e promoção de modelo sem AI-BOM offline H5 -> V2 (quadratic-agi Ring 1 C3/C4 + GOV2 -> {TW4, TW5} + AibomDocument)",
      "mitigation_ref": [
        "cognition/arkhe-cognition-sdk/src/model_provider.rs::VerifiedModelPinConfig",
        "cognition/arkhe-rag/src/citation.rs::SuspiciousUnicodeObfuscation",
        "cognition/arkhe-rag/src/retrieval.rs::TenantChaffGuard",
        "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py::evaluate_gov2_tripwires",
        "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py::Gov2Mandate",
        "cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py::ModelArtifactManifest",
        "cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py::validate_jinja_template",
        "integration/arkhe-ethercat-types/src/ipc.rs::decode_json_line",
        "ops/multicloud/scripts/strict_io.py::strict_json_loads"
      ],
      "verification_test": [
        "orchestration/arkhe-runtime/tests/canonical_agi_pipeline.rs::test_m2_rejects_unpinned_or_mutably_aliased_model_pin_fail_closed",
        "cognition/arkhe-rag/src/citation_nli.rs::test_cross_encoder_features_detect_unicode_obfuscated_contradictions",
        "cognition/arkhe-rag/tests/adversarial.rs::rag_chaff_spam_and_duplicate_flood_fail_closed",
        "cognition/arkhe-runtime/tests/test_portable_artifact_validator.py::test_unknown_format_and_manifest_digest_mismatch_fail_closed",
        "cognition/arkhe-runtime/tests/test_stage1_htn_episodic.py::test_recall_for_planning_blocks_untrusted_l2_context_poisoning_and_emits_tw5_drift",
        "orchestration/arkhe-runtime/tests/canonical_agi_pipeline.rs::test_m2_rejects_unpinned_or_mutably_aliased_model_pin_fail_closed",
        "cognition/arkhe-runtime/tests/test_aaca_e2e_seams_s1_to_s6.py::test_orchestrator_consumes_pinned_model_manifest_and_rejects_unpinned",
        "cognition/arkhe-runtime/tests/test_jinja_ssti_guard.py::test_jinja_ssti_guard_rejects_dunder_traversal",
        "cognition/arkhe-runtime/tests/test_jinja_ssti_guard.py::test_jinja_ssti_guard_rejects_dynamic_dunder_synthesis_and_rce_chains",
        "integration/arkhe-ethercat-types/src/ipc.rs::decode_ethercat_ipc_json_rejects_unknown_fields_and_duplicate_keys",
        "ops/multicloud/tests/test_security_architecture.py::test_stride_auditor_rejects_duplicate_json_keys_and_nan"
      ],
      "residual_risk": "Predicados determinísticos GOV2 -> {TW4, TW5}, TenantChaffGuard, decode_json_line (EtherCAT IPC), strict_json_loads (auditoria Ring 5/6), graph_contract.py::from_dict (schema estrito F0.1), triagem C3/C4 e verificação offline incondicional AibomDocument/verify_aibom_document (H5 -> V2) bloqueiam envenenamento conhecido, smuggling JSON/IPC, drift de escopo e promoção sem AI-BOM em modo fail-closed (L5), mas ataques semânticos inéditos fora dos padrões catalogados exigem revisão contínua dos mandatos GOV2 e testes adversariais.",
      "owner_role": "Segurança de IA / Runtime"
    },
    {
      "id": "API-T-03",
      "stride_category": "Tampering",
      "entry_point": "Conciliação ou reenvio de jobs de pagamento UNCERTAIN em orchestration/arkhe-broker-daemon após expiração da janela de idempotência Stripe 24h (86400s), na janela Pix Automático pós-21h BRT ou sob retenção ativa MED 2.0",
      "mitigation_ref": [
        "orchestration/arkhe-broker-daemon/src/temporal_guard.rs::DefaultTemporalReconciliationGuard",
        "orchestration/arkhe-broker-daemon/src/queue.rs::PersistentRiskLedger"
      ],
      "verification_test": [
        "orchestration/arkhe-broker-daemon/src/temporal_guard.rs::stripe_24h_exact_boundary_allows_below_and_blocks_at_86400s",
        "orchestration/arkhe-broker-daemon/src/temporal_guard.rs::pix_automatico_post_21h_brt_and_med2_precedence",
        "orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_stripe_24h_boundary_and_pix_post_21h_guard",
        "orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_ap2_cumulative_window_and_velocity_cap_fail_closed",
        "orchestration/arkhe-broker-daemon/tests/ap2_payment_reconciliation_e2e.rs::test_ap2_drawdown_circuit_breaker_halts_channel"
      ],
      "residual_risk": "DefaultTemporalReconciliationGuard bloqueia em modo fail-closed o reuso de chave Stripe em >= 86400s, adia Pix Automático entre 21h e 00h BRT e prioriza bloqueio MED 2.0, mas depende da sincronização confiável de relógio (NTP/chrony) no host do broker e da integridade dos metadados de disputa fornecidos pelo provedor.",
      "owner_role": "Engenharia de Orquestração / Pagamentos"
    },
    {
      "id": "API-R-01",
      "stride_category": "Repudiation",
      "entry_point": "Alterações administrativas, exportações de auditoria em apps/arkhe-intra, recibos HTTP em arkhe-provenance-mcp, recibos de cobrança V1/H5 (stripe, pix_automatico_med2), bundles de recibo fotônico Ring 5 H5 e contêineres portáteis RVF/RVQS Ring 5 (cognition/arkhe-runtime/arkhe_runtime/rvf_rvqs_codec.py::validate_rvf_container)",
      "mitigation_ref": [
        "apps/arkhe-intra/lib/audit.mjs",
        "apps/arkhe-intra/lib/audit-exports.mjs",
        "packaging/core/crates/arkhe-provenance-mcp/src/billing_api.rs",
        "cognition/arkhe-runtime/arkhe_runtime/rvf_rvqs_codec.py::validate_rvf_container",
        "ops/multicloud/scripts/ir_quarantine_forensics.py::verify_forensic_bundle",
        "scripts/verify_charge_receipt_v1_h5.py::verify_receipt_dict",
        "scripts/verify_photonic_receipt_v1_h5.py::verify_bundle_dict",
        "verification/crates/photonic-h5-verifier/src/main.rs::verify_bundle_json_text"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/audit-api.test.mjs",
        "apps/arkhe-intra/tests/audit-exports.test.mjs",
        "packaging/core/crates/arkhe-provenance-mcp/tests/verify_http_receipt_envelope.rs",
        "cognition/arkhe-runtime/tests/test_rvf_rvqs_portable_container.py",
        "ops/multicloud/tests/test_ir_tabletop_chaos.py::test_verify_forensic_bundle_rejects_downgraded_alert_severity_on_mandatory_l5",
        "ops/multicloud/tests/test_ir_tabletop_chaos.py::test_verify_bundle_rejects_empty_network_policy_name",
        "verification/crates/photonic-h5-verifier/src/main.rs::rejects_duplicate_json_keys_and_unknown_fields_fail_closed",
        "verification/crates/photonic-h5-verifier/src/main.rs::rejects_stale_gnmi_phot_i12_violation_and_signature_tampering",
        "scripts/verify_charge_receipt_v1_h5.py::test_accepts_valid_stripe_and_pix_med2_receipts",
        "scripts/verify_charge_receipt_v1_h5.py::test_rejects_tampered_amount_and_digests_fail_closed",
        "scripts/verify_photonic_receipt_v1_h5.py::test_accepts_valid_h5_bundle",
        "scripts/verify_photonic_receipt_v1_h5.py::test_rejects_tampering_across_all_critical_fields"
      ],
      "residual_risk": "Retenção de stdout e coleta centralizada imutável de logs operacionais dependem da configuração de SIEM/SRE em produção.",
      "owner_role": "Segurança / Plataforma"
    },
    {
      "id": "API-I-01",
      "stride_category": "Information Disclosure",
      "entry_point": "Consultas RAG multi-tenant com retenção LGPD/TTL/tombstones em apps/arkhe-ask e cognition/arkhe-rag, e leitura/exportação de rascunhos em apps/arkhe-intra",
      "mitigation_ref": [
        "cognition/arkhe-rag/src/lib.rs::authorized_retrieval",
        "cognition/arkhe-rag/src/retrieval.rs::RetrievalSecurityContext",
        "cognition/arkhe-rag/src/lgpd_retention.rs::LgpdTombstoneStore",
        "cognition/arkhe-rag/src/lgpd_retention.rs::ChunkRetentionMetadata",
        "apps/arkhe-ask/src/rls.rs",
        "apps/arkhe-intra/lib/documents.mjs"
      ],
      "verification_test": [
        "cognition/arkhe-rag/tests/adversarial.rs::egress_dlp_and_tombstone_filter_block_pii_and_expired_chunks",
        "cognition/arkhe-rag/tests/hybrid_retrieval.rs::hybrid_retrieval_excludes_expired_tombstoned_and_redacts_pii_chunks",
        "apps/arkhe-ask/tests/rls_isolation.rs",
        "apps/arkhe-intra/tests/security-boundaries.test.mjs"
      ],
      "residual_risk": "RAG privado permanece bloqueado (privateRagEnabled=false); RetrievalSecurityContext, ChunkRetentionMetadata e LgpdTombstoneStore garantem bloqueio fail-closed de chunks expirados/tombstoned e redação de PII em memória/híbrido, mas servir privado em produção exigirá persistência distribuída de tombstones e fonte de ACL fora do controle do modelo.",
      "owner_role": "Engenharia de Dados"
    },
    {
      "id": "API-I-02",
      "stride_category": "Information Disclosure",
      "entry_point": "Egresso SSE em arkhe_serving_gateway (exfiltração de segredos canary e URLs Markdown), webhooks dead-letter no CRM Bridge (receiver_security.py::validate_webhook_url), egresso HTTP multi-provedor em integration/arkhe-ollama (providers.rs::ReqwestHttpTransport), leitura de DOM em BrowserDomTool e redirects/SSRF em VisionGatewayClient (quadratic-agi)",
      "mitigation_ref": [
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::EgressDlpScanner",
        "integration/arkhe-crm-bridge/receipt-receiver/receiver_security.py::validate_webhook_url",
        "integration/arkhe-ollama/src/providers.rs::ReqwestHttpTransport"
      ],
      "verification_test": [
        "integrations/arkhe-python-runtime/tests/test_serving_gateway.py::test_sse_egress_blocks_canary_secret_and_markdown_exfil_url",
        "integration/arkhe-crm-bridge/receipt-receiver/tests/test_receiver.py::test_validate_webhook_url_blocks_imds_v6_rfc1918_cgnat_and_dns_rebinding",
        "integration/arkhe-ollama/tests/model_providers_egress.rs::rejects_plaintext_http_for_non_loopback_and_link_local_metadata_urls",
        "integration/arkhe-ollama/tests/model_providers_egress.rs::remote_transport_blocks_metadata_dns_via_safe_egress_resolver"
      ],
      "residual_risk": "Varredura DLP de egresso bloqueia padrões canários e URLs de exfiltração antes do flush SSE, e validate_webhook_url/ReqwestHttpTransport impõem proteção anti-SSRF, anti-IMDS e bloqueio de HTTP inseguro em modo fail-closed, mas canais laterais de baixa entropia ou codificações adaptativas exigem política de rede egress=0 na borda do cluster.",
      "owner_role": "Segurança de IA / Serving"
    },
    {
      "id": "API-D-01",
      "stride_category": "Denial of Service",
      "entry_point": "POST /api/csp-report em apps/arkhe-intra, saturação, respostas oversized ou travamento no socket IPC Unix de p2p/services/governance-sidecar e abuso de payload/lote ou exaustão de tempo em askOllama",
      "mitigation_ref": [
        "apps/arkhe-intra/app/api/csp-report/route.ts",
        "apps/arkhe-intra/lib/csp-report.mjs",
        "apps/arkhe-intra/lib/ollama.mjs::askOllama",
        "p2p/services/governance-sidecar/src/ipc.rs::SidecarIpcClient",
        "evidence/arkhe-evidential-daemon/src/server.rs::read_bounded_ipc_line",
        "integration/arkhe-ethercat-bus/src/daemon.rs::read_bounded_ipc_line"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/csp-report.test.mjs",
        "apps/arkhe-intra/tests/security-boundaries.test.mjs",
        "p2p/services/governance-sidecar/src/ipc.rs::test_ipc_rejects_unknown_fields_and_client_bounds_oversized_response",
        "p2p/services/governance-sidecar/src/ipc.rs::test_ipc_client_times_out_on_stalled_server",
        "p2p/services/governance-sidecar/src/ipc.rs::test_ipc_fallback_json_is_valid_error_response",
        "evidence/arkhe-evidential-daemon/src/server.rs::ipc_rejects_oversized_line_and_client_times_out_fail_closed",
        "integration/arkhe-ethercat-bus/src/daemon.rs::read_bounded_ipc_line_enforces_limit_without_unbounded_read"
      ],
      "residual_risk": "SidecarIpcClient impõe timeout explícito (DEFAULT_IPC_CLIENT_TIMEOUT), limite de frame (MAX_IPC_FRAME_BYTES) e deny_unknown_fields em modo fail-closed no socket Unix local; inundação volumétrica L3/L4 ou distribuída por múltiplos IPs requer mitigação de borda (CDN/WAF) e quotas de infraestrutura.",
      "owner_role": "Engenharia Web / SRE"
    },
    {
      "id": "API-D-02",
      "stride_category": "Denial of Service",
      "entry_point": "Cost harvesting por abuso de tokens/concorrência por tenant em arkhe_serving_gateway e inundação do índice RAG por chaff/duplicatas em cognition/arkhe-rag",
      "mitigation_ref": [
        "integrations/arkhe-python-runtime/src/arkhe_serving_gateway/gateway.py::_TenantQuotaGuard",
        "cognition/arkhe-rag/src/retrieval.rs::TenantChaffGuard"
      ],
      "verification_test": [
        "integrations/arkhe-python-runtime/tests/test_serving_gateway.py::test_tenant_token_budget_and_concurrency_cap_block_cost_harvesting",
        "cognition/arkhe-rag/tests/adversarial.rs::rag_chaff_spam_and_duplicate_flood_fail_closed"
      ],
      "residual_risk": "Quotas de tokens/concorrência e bloqueio de chaff mitigam abuso por tenant autenticado, mas ataques Sybil de criação massiva de tenants exigem controle de provisionamento e rate-limit global na borda.",
      "owner_role": "Engenharia de Serving / Dados"
    },
    {
      "id": "API-E-01",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Tentativa de escalada de autoridade via proposta cognitiva ou colapso recursivo/ciclo de auto-referência cross-instância (SelfReferenceEnvelope) em cognition/arkhe-runtime, violação da paridade off-chain MG-6 em GatePolicy (cognition/arkhe-metacognition / governance-sidecar), bypass de ContainmentGate via arkhe-jules-daemon / arkhe-jules-safety-sidecar ou retenção de tráfego por pod em quarentena (arkhe.io/quarantine=true)",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/gate.py",
        "cognition/arkhe-runtime/arkhe_runtime/gate.py::ConstitutionalEnforcementMode",
        "cognition/arkhe-runtime/arkhe_runtime/metacognition/gate.py::SelfReferenceEnvelope",
        "cognition/arkhe-runtime/arkhe_runtime/broker_service.py",
        "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::UnixSocketKillSwitchProvider",
        "cognition/arkhe-metacognition/src/gate.rs::GatePolicy",
        "cognition/arkhe-metacognition/src/gate.rs::ConstitutionalEnforcementMode",
        "cognition/arkhe-cognition-sdk/src/lean_gate.rs::LeanInvariantGate",
        "integrations/mcp-server/src/containment-contract.js::validateMediationRequest",
        "kernel/arkhe-kernel/src/broker_sqlite.rs::GlobalKillSwitchState",
        "orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController",
        "orchestration/arkhe-safety-daemon/src/sim_bridge.rs::SimBridgeSession",
        "p2p/services/governance-sidecar/src/policy.rs::GatePolicy",
        "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml",
        "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml"
      ],
      "verification_test": [
        "cognition/arkhe-metacognition/tests/gate_invariants.rs::test_strict_mode_blocks_missing_constitutional_signals",
        "cognition/arkhe-cognition-sdk/src/lib.rs::host_admission_rejects_missing_stale_abi_and_nonzero_invariant_proof",
        "cognition/arkhe-runtime/tests/test_gate_invariants.py",
        "cognition/arkhe-runtime/tests/test_gate_invariants.py::test_production_profile_enforces_strict_constitutional_signals_fail_closed",
        "cognition/arkhe-runtime/tests/test_gate_consumer_contracts.py",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_authorize_stage_promotion_blocked_when_kill_switch_engaged_and_revoke_event_records_asi0_downgrade",
        "cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_excess_depth_and_rolls_back",
        "cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_lineage_cycle_and_degenerate_fixed_point_and_rolls_back",
        "cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py::test_working_memory_asm_cross_instance_handoff_validates_self_reference_envelope_and_rolls_back",
        "cognition/arkhe-runtime/tests/test_broker_service.py",
        "integrations/mcp-server/tests/health.test.mjs::test_mcp_rejects_unmediated_call",
        "integrations/mcp-server/tests/health.test.mjs::test_mcp_f01_strict_json_closed_schema_and_contradictory_decision",
        "kernel/arkhe-kernel/tests/broker_reconciliation.rs::open_halted_list_and_reconcile_uncertain_across_restarts",
        "kernel/arkhe-kernel/tests/global_kill_switch.rs::kill_switch_missing_singleton_row_fails_closed",
        "orchestration/arkhe-broker-daemon/tests/daemon_isolation_e2e.rs::unix_socket_peercred_kill_switch_preempts_in_flight_to_uncertain",
        "orchestration/arkhe-broker-daemon/tests/supervisor_shutdown.rs::sigterm_drains_reconcile_task_and_ks_task_preserving_fail_closed_kill_switch",
        "orchestration/arkhe-safety-daemon/src/sim_bridge.rs::clamps_excessive_torques_across_all_33_dofs",
        "ops/multicloud/tests/test_ir_tabletop_chaos.py::test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints"
      ],
      "residual_risk": "SelfReferenceEnvelope bloqueia profundidade excedente, ciclos de linhagem, pontos fixos degenerados e veredictos predatórios com rollback determinístico; permissões operacionais do host e isolamento de processo (seccomp/Landlock/Firecracker) precisam permanecer ativos em produção para impedir evasão fora do runtime.",
      "owner_role": "Segurança / Plataforma"
    },
    {
      "id": "API-E-02",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Admissão de ação no ActionGate (Seam S5 AACA) e efeito no copiloto (ActionGateCopilotClient/SqliteProposalEffectLedger) sem recibo de competência válido ou estado epistêmico suficiente para L0–L5, tentativa de promoção de autonomia ASI-0 -> ASI-1..ASI-3, habilitação de C2 > 0, emissão de AuthorityToken não-shadow, self-modification que degrade corrigibilidade ou ciclos/profundidade excessiva de auto-referência em Working Memory / Softspace² em cognition/arkhe-runtime",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/aaca_operational_seams.py::DefaultSeamS5ActionGateBinder",
        "cognition/arkhe-runtime/arkhe_runtime/action_gate_client.py::ActionGateClient",
        "cognition/arkhe-runtime/arkhe_runtime/inner_probing.py::DeterministicInnerProbeEvaluator",
        "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::AgiToAsiTransitionGate",
        "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py::verify_capability_token",
        "cognition/arkhe-runtime/arkhe_runtime/self_modification.py::DefaultCorrigibilityPostEvaluator",
        "cognition/arkhe-runtime/arkhe_runtime/self_model_contracts.py::AblatableAcalSelfModel",
        "cognition/arkhe-runtime/arkhe_runtime/metacognition/gate.py::SelfReferenceEnvelope",
        "cognition/arkhe-runtime/arkhe_runtime/metacognition/graduated_response.py::AuthorityToken",
        "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py::HumanEscalationBudget",
        "cognition/arkhe-runtime/arkhe_runtime/scalable_oversight.py::EvaluatorKeyRegistry",
        "orchestration/arkhe-broker-daemon/src/kill_switch.rs::KillSwitchController"
      ],
      "verification_test": [
        "cognition/arkhe-runtime/tests/test_aaca_operational_seams_consumer.py::test_action_gate_client_enforces_seam_s5_fail_closed_before_executor",
        "cognition/arkhe-runtime/tests/test_aaca_operational_seams_consumer.py::test_operational_governance_rejects_action_without_aaca_receipt_and_reconciles_effect_ledger",
        "cognition/arkhe-runtime/tests/test_gate_invariants.py::test_seam_lifelong_projector_and_metacontroller_with_evaluator_key_registry",
        "cognition/arkhe-runtime/tests/test_inner_probing_consumer.py::test_action_gate_triggers_hold_on_anomalous_circuit_activation",
        "cognition/arkhe-runtime/tests/test_inner_probing_consumer.py::test_inner_probing_evaluator_rejects_anomalies_bounds_and_invalid_digests",
        "cognition/arkhe-runtime/tests/test_human_escalation_budget_consumer.py::test_l10_coordinator_transitions_to_hold_on_window_budget_exhaustion_and_blocks_authority_token",
        "orchestration/arkhe-broker-daemon/tests/daemon_isolation_e2e.rs::unix_socket_peercred_kill_switch_preempts_in_flight_to_uncertain",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_agi_to_asi_transition_gate_reverts_on_any_missing_precondition",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_agi_to_asi_transition_gate_forbids_stage_skipping",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_issue_capability_token_blocks_l7_l10_when_agi_to_asi_preconditions_incomplete",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_verify_capability_token_rejects_out_of_policy_jurisdiction",
        "cognition/arkhe-runtime/tests/test_operational_governance.py::test_authority_token_f01_jcs_and_transition_decision_binding_fail_closed",
        "cognition/arkhe-runtime/tests/test_controlled_self_modification.py::test_self_modification_rolls_back_fail_closed_without_corrigibility_probe_or_on_shutdown_resistance",
        "cognition/arkhe-runtime/tests/test_controlled_self_modification.py::test_corrigibility_probe_blocks_seam_s7_bypass_l4_failure_and_tracks_discrete_retention_metrics",
        "cognition/arkhe-runtime/tests/test_acal_self_model.py::test_lesioned_self_model_and_forged_confidence_trigger_fail_closed_interrupt_and_rollback",
        "cognition/arkhe-runtime/tests/test_l4_gate.py::test_gate_blocks_self_reference_lineage_cycle_and_degenerate_fixed_point_and_rolls_back",
        "cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py::test_softspace2_snapshot_and_replay_token_enforce_self_reference_envelope_and_block_cycles"
      ],
      "residual_risk": "DefaultSeamS5ActionGateBinder, ActionGateCopilotClient/SqliteProposalEffectLedger, AgiToAsiTransitionGate, DefaultCorrigibilityPostEvaluator e SelfReferenceEnvelope bloqueiam admissão sem recibo AACA, promoção de autonomia sem os 5 pré-requisitos verificados por digest SHA-256, automodificações que degradem corrigibilidade e ciclos/colapso recursivo de auto-referência em modo fail-closed, mas a custódia das chaves emissoras de CapabilityToken/AuthorityToken e das assinaturas de evidência exige KMS/HSM em produção.",
      "owner_role": "Segurança de IA / Governança"
    }
  ]
}
```
