# Threat Model STRIDE — APIs, RAG, Runtime Cognitivo e Superfícies HTTP/IPC

**Status:** Artefato canônico verificado mecanicamente em CI (`ops/multicloud/scripts/check_stride_threat_models.py`).  
**Escopo:** `apps/arkhe-intra`, `apps/arkhe-ask`, `cognition/arkhe-runtime`, `cognition/arkhe-metacognition`, `cognition/arkhe-rag`, `p2p/services/governance-sidecar`, `packaging/core/crates/arkhe-provenance-mcp`, `integration/arkhe-crm-bridge`, malha mTLS/L7 de `ops/multicloud/charts/arkhe-service` e superfícies consumidoras HTTP/IPC em `rafael-arkhe/quadratic-agi` (`arkhe-jules-daemon`, `arkhe-jules-safety-sidecar` e `ContainmentGate`).  
**Referências relacionadas:** [`docs/AI-SECURITY-CONTROLS.md`](../AI-SECURITY-CONTROLS.md) | [`docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md`](THREAT-MODEL-P2P-ONCHAIN-SIGNER.md)

## 1. Superfície, Ativos e Fronteiras de Confiança

Este threat model consolida a superfície HTTP, APIs internas, pipelines RAG, runtime cognitivo, servidor MCP de proveniência, CRM Bridge (`integration/arkhe-crm-bridge`), malha mTLS leste-oeste e canais HTTP/IPC entre `arkhe-chain` e `quadratic-agi`.

- **Ativos protegidos:**
  - Sessões autenticadas, cookies `HttpOnly`/`SameSite`, chaves de API (`api_keys`), segredos HMAC-SHA256 delegados e políticas mTLS `STRICT` leste-oeste (`service-mesh-mtls.yaml`).
  - Documentos internos, rascunhos privados, trilhas append-only de auditoria no `arkhe-intra` e `arkhe-ask` (isolamento RLS por tenant) e checkpoints MMR/SQLite do CRM Bridge (`integration/arkhe-crm-bridge`).
  - Corpus de recuperação RAG, metadados de ACL/readers e citações ancoradas (`authorized_retrieval`).
  - Decisões determinísticas de portões cognitivos (`ContainmentGate`, `broker_service`, `gate.py` e paridade off-chain MG-6 em `GatePolicy` de `arkhe-metacognition` e `governance-sidecar`) e recibos verificáveis do `arkhe-provenance-mcp`.
  - Integridade do processo local de inferência (`askOllama`) e do canal IPC entre `arkhe-jules-daemon` e `arkhe-jules-safety-sidecar`.
- **Fronteiras de confiança:**
  1. Navegador / cliente externo -> `apps/arkhe-intra` (sessão HTTP, CSP e `POST /api/csp-report`).
  2. Cliente HTTP / gateway -> `apps/arkhe-ask`, `packaging/core/crates/arkhe-provenance-mcp` e `integration/arkhe-crm-bridge` (autenticação, RLS, envelopes de recibo e testemunha externa anti-rollback SQLite `ExternalCheckpointWitness`).
  3. Identidade autenticada -> `cognition/arkhe-rag` (`authorized_retrieval`) -> montagem de prompt e inferência local (`askOllama`).
  4. Cliente / agente autônomo -> `cognition/arkhe-runtime` (`broker_service` HMAC-SHA256 delegado e `gate.py`), `cognition/arkhe-metacognition` (`gate.rs::GatePolicy`), `p2p/services/governance-sidecar` (`policy.rs::GatePolicy`) e malha mTLS `STRICT` (`service-mesh-mtls.yaml`) -> portão `ContainmentGate` e invariante MG-6.
  5. Consumidores IPC/HTTP em `quadratic-agi` (`arkhe-jules-daemon` <-> `arkhe-jules-safety-sidecar`) -> política fail-closed, quarentena de rede L10 (`L10QuarantineGuard`) e fronteira loopback CG-7 para OTLP/`/metrics` (`LoopbackOtlpEndpoint`, `LoopbackMetricsBind`, `serve_loopback_metrics`).

## 2. Matriz STRIDE Verificável

| ID | Categoria STRIDE | Ponto de entrada | Mitigação / controle principal | Teste executável | Responsável |
|---|---|---|---|---|---|
| `API-S-01` | `Spoofing` | `POST /v1/advisory`, `POST /v2/advisory`, tráfego leste-oeste entre pods (`arkhe-service`) e canais IPC/HTTP delegados (`arkhe-jules-daemon`) | Autenticação HMAC-SHA256 delegada com janela anti-replay (`verify_advisory_hmac`), verificação constante de segredo e malha mTLS `STRICT` com `AuthorizationPolicy` fail-closed (`service-mesh-mtls.yaml`, habilitada em `values-aws.yaml` e `values-azure.yaml`) | `cognition/arkhe-runtime/tests/test_broker_service.py`, `ops/multicloud/tests/test_network_zerotrust_mesh.py::test_mtls_strict_and_l7_authz_fail_closed`, `ops/multicloud/tests/test_network_zerotrust_mesh.py::test_terraform_sg_nsg_attachment_and_prod_mesh_enabled` | Engenharia de Runtime |
| `API-S-02` | `Spoofing` | Sessões HTTP e chaves de API em `apps/arkhe-intra`, `apps/arkhe-ask` e `arkhe-provenance-mcp` | Validação de `Origin`, cookies `HttpOnly`/`SameSite`, verificação de chaves de API e isolamento por identidade | `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `apps/arkhe-ask/tests/auth.rs`, `packaging/core/crates/arkhe-provenance-mcp/tests/api_key_async_last_used.rs` | Engenharia Web / Plataforma |
| `API-T-01` | `Tampering` | Pipeline `cognition/arkhe-rag` -> prompt -> `askOllama` (`apps/arkhe-intra`) e rollback completo ou fork do banco SQLite de checkpoints no CRM Bridge (`integration/arkhe-crm-bridge`) | `authorized_retrieval` com verificação de hash/ACL, `askOllama` com `chat-stdin`, allowlist de ambiente, digest fixado, saída marcada como não confiável e validação monotônica `(epoch, root_hash)` fail-closed via testemunha externa (`ExternalCheckpointWitness` / `FileCheckpointWitness`, `validate_monotonicity`, `ERR_ROLLBACK_DETECTED`) | `cognition/arkhe-rag/tests/adversarial.rs`, `cognition/arkhe-rag/tests/behavioral_adversarial.rs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_store_rejects_full_sqlite_rollback_against_external_witness`, `integration/arkhe-crm-bridge/tests/protocol_v2.rs::test_cli_anchor_and_export_reject_sqlite_rollback_with_external_witness` | Engenharia de IA / Dados |
| `API-R-01` | `Repudiation` | Exportação de auditoria (`arkhe-intra`), eventos de inferência (`askOllama`) e recibos HTTP (`arkhe-provenance-mcp`) | Trilha append-only de auditoria por documento autorizado, envelope criptográfico de recibos HTTP e telemetria `ai.inference` sem dados sensíveis | `apps/arkhe-intra/tests/audit-api.test.mjs`, `apps/arkhe-intra/tests/audit-exports.test.mjs`, `packaging/core/crates/arkhe-provenance-mcp/tests/verify_http_receipt_envelope.rs` | Segurança / Plataforma |
| `API-I-01` | `Information Disclosure` | Consultas RAG multi-tenant (`apps/arkhe-ask`, `cognition/arkhe-rag`) e leitura de rascunhos (`apps/arkhe-intra`) | `authorized_retrieval` filtrando `subject`/`tenant`/`readers` antes da montagem de prompt, `FORCE RLS` no `arkhe-ask` e política explícita de leitura de rascunhos | `cognition/arkhe-rag/tests/adversarial.rs`, `apps/arkhe-ask/tests/rls_isolation.rs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs` | Engenharia de Dados / Web |
| `API-D-01` | `Denial of Service` | Endpoint `POST /api/csp-report` (`apps/arkhe-intra`), saturação de rotas HTTP/IPC e endpoint `/metrics` loopback do `arkhe-jules-safety-sidecar` (CG-7) | Limite estrito de payload (`MAX_CSP_REPORT_BYTES`, retorno `413`), teto de lote (`MAX_REPORTS_PER_BATCH`), rate-limit, limites de saída/timeout em `askOllama`, bind loopback obrigatório (`LoopbackMetricsBind`) e limite de concorrência em `serve_loopback_metrics` | `apps/arkhe-intra/tests/csp-report.test.mjs`, `apps/arkhe-intra/tests/security-boundaries.test.mjs`, `quadratic-agi/.../arkhe-jules-safety-sidecar/tests/observability.rs` | Engenharia Web / SRE |
| `API-E-01` | `Elevation of Privilege` | Propostas de ação cognitiva, overrides de objetivo (`cognition/arkhe-runtime`, `cognition/arkhe-metacognition`, `governance-sidecar`), bypass de `ContainmentGate`/quarentena L10, exfiltração OTLP (CG-7) em `arkhe-jules-daemon` / `arkhe-jules-safety-sidecar` e retenção de tráfego por pod em quarentena (`arkhe.io/quarantine=true`) | Portões determinísticos fail-closed (`gate.py`, paridade off-chain MG-6 em `GatePolicy` via `arkhe-metacognition/src/gate.rs` e `governance-sidecar/src/policy.rs`, atestado HMAC-SHA256 de esquecimento, `ContainmentGate`, `L10QuarantineGuard`, `LoopbackOtlpEndpoint`/`validate_loopback_otlp_endpoint` no `quadratic-agi`) e exclusão fail-closed de pods `arkhe.io/quarantine=true` nas políticas allow (`service-mesh-mtls.yaml`) | `cognition/arkhe-runtime/tests/test_gate_invariants.py`, `cognition/arkhe-runtime/tests/test_gate_consumer_contracts.py`, `cognition/arkhe-runtime/tests/test_broker_service.py`, `ops/multicloud/tests/test_ir_tabletop_chaos.py::test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints`, `quadratic-agi/.../arkhe-jules-daemon/tests/l10_quarantine_e2e.rs` | Segurança de IA / Kernel |

## 3. Contrato Estruturado (Auditado em CI)

```json stride-threat-model
{
  "schema_version": "1.0",
  "surface": "APIs HTTP, RAG, Runtime Cognitivo, MCP de Proveniência, CRM Bridge e IPC/mTLS (arkhe-chain <-> quadratic-agi)",
  "assets": [
    "Sessões HTTP, cookies HttpOnly/SameSite e chaves de API (apps/arkhe-intra, apps/arkhe-ask, arkhe-provenance-mcp)",
    "Segredos HMAC-SHA256 delegados, políticas mTLS STRICT leste-oeste e objetivos do broker cognitivo (cognition/arkhe-runtime, ops/multicloud/charts/arkhe-service)",
    "Documentos internos, rascunhos privados, trilhas de auditoria, bancos com RLS multi-tenant e checkpoints MMR/SQLite do CRM Bridge (integration/arkhe-crm-bridge)",
    "Corpus RAG, ACLs de leitores e citações ancoradas (cognition/arkhe-rag::authorized_retrieval)",
    "Processo local de inferência Ollama (askOllama) e fronteira IPC do ContainmentGate (arkhe-jules-daemon / arkhe-jules-safety-sidecar)"
  ],
  "trust_boundaries": [
    "Navegador / cliente externo -> apps/arkhe-intra (sessões, CSP e POST /api/csp-report)",
    "Cliente HTTP -> apps/arkhe-ask, packaging/core/crates/arkhe-provenance-mcp e integration/arkhe-crm-bridge (auth, RLS, recibos e testemunha externa anti-rollback SQLite)",
    "Identidade autenticada -> cognition/arkhe-rag (authorized_retrieval) -> prompt -> askOllama",
    "Agente / cliente -> cognition/arkhe-runtime (broker_service HMAC-SHA256 delegado e gate.py), cognition/arkhe-metacognition (GatePolicy MG-6), p2p/services/governance-sidecar (GatePolicy MG-6) e malha mTLS STRICT (service-mesh-mtls.yaml) -> ContainmentGate",
    "Consumidores IPC/HTTP em quadratic-agi (arkhe-jules-daemon <-> arkhe-jules-safety-sidecar) -> política fail-closed, quarentena L10 e fronteira loopback CG-7 (OTLP e /metrics)"
  ],
  "external_refs": [
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/ipc.rs::LoopbackOtlpEndpoint",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-core/src/ipc.rs::LoopbackMetricsBind",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/ipc.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/safety_plane.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/l10_quarantine.rs::L10QuarantineGuard",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/tests/l10_quarantine_e2e.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::validate_loopback_otlp_endpoint",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs::serve_loopback_metrics",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/tests/observability.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs::ContainmentGate",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
    "quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/tests/out_of_process_sidecar.rs"
  ],
  "threats": [
    {
      "id": "API-S-01",
      "stride_category": "Spoofing",
      "entry_point": "POST /v1/advisory e POST /v2/advisory em cognition/arkhe-runtime, tráfego leste-oeste entre pods (arkhe-service) e consumidores HTTP/IPC em quadratic-agi (arkhe-jules-daemon)",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/broker_service.py::verify_advisory_hmac",
        "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml",
        "ops/multicloud/charts/arkhe-service/values-aws.yaml",
        "ops/multicloud/charts/arkhe-service/values-azure.yaml"
      ],
      "verification_test": [
        "cognition/arkhe-runtime/tests/test_broker_service.py",
        "ops/multicloud/tests/test_network_zerotrust_mesh.py::test_mtls_strict_and_l7_authz_fail_closed",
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
        "packaging/core/crates/arkhe-provenance-mcp/src/api_keys.rs"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/security-boundaries.test.mjs",
        "apps/arkhe-ask/tests/auth.rs",
        "packaging/core/crates/arkhe-provenance-mcp/tests/api_key_async_last_used.rs"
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
      "id": "API-R-01",
      "stride_category": "Repudiation",
      "entry_point": "Alterações administrativas, exportações de auditoria em apps/arkhe-intra e recibos HTTP em arkhe-provenance-mcp",
      "mitigation_ref": [
        "apps/arkhe-intra/lib/audit.mjs",
        "apps/arkhe-intra/lib/audit-exports.mjs",
        "packaging/core/crates/arkhe-provenance-mcp/src/billing_api.rs"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/audit-api.test.mjs",
        "apps/arkhe-intra/tests/audit-exports.test.mjs",
        "packaging/core/crates/arkhe-provenance-mcp/tests/verify_http_receipt_envelope.rs"
      ],
      "residual_risk": "Retenção de stdout e coleta centralizada imutável de logs operacionais dependem da configuração de SIEM/SRE em produção.",
      "owner_role": "Segurança / Plataforma"
    },
    {
      "id": "API-I-01",
      "stride_category": "Information Disclosure",
      "entry_point": "Consultas RAG multi-tenant em apps/arkhe-ask e cognition/arkhe-rag, e leitura/exportação de rascunhos em apps/arkhe-intra",
      "mitigation_ref": [
        "cognition/arkhe-rag/src/lib.rs::authorized_retrieval",
        "apps/arkhe-ask/src/rls.rs",
        "apps/arkhe-intra/lib/documents.mjs"
      ],
      "verification_test": [
        "cognition/arkhe-rag/tests/adversarial.rs",
        "apps/arkhe-ask/tests/rls_isolation.rs",
        "apps/arkhe-intra/tests/security-boundaries.test.mjs"
      ],
      "residual_risk": "RAG privado permanece bloqueado (privateRagEnabled=false); servir privado exigirá revalidação de revogação na entrega e fonte de ACL fora do controle do modelo.",
      "owner_role": "Engenharia de Dados"
    },
    {
      "id": "API-D-01",
      "stride_category": "Denial of Service",
      "entry_point": "POST /api/csp-report em apps/arkhe-intra e abuso de payload/lote ou exaustão de tempo em askOllama",
      "mitigation_ref": [
        "apps/arkhe-intra/app/api/csp-report/route.ts",
        "apps/arkhe-intra/lib/csp-report.mjs",
        "apps/arkhe-intra/lib/ollama.mjs::askOllama"
      ],
      "verification_test": [
        "apps/arkhe-intra/tests/csp-report.test.mjs",
        "apps/arkhe-intra/tests/security-boundaries.test.mjs"
      ],
      "residual_risk": "Inundação volumétrica L3/L4 ou distribuída por múltiplos IPs requer mitigação de borda (CDN/WAF) e quotas de infraestrutura.",
      "owner_role": "Engenharia Web / SRE"
    },
    {
      "id": "API-E-01",
      "stride_category": "Elevation of Privilege",
      "entry_point": "Tentativa de escalada de autoridade via proposta cognitiva em cognition/arkhe-runtime, violação da paridade off-chain MG-6 em GatePolicy (cognition/arkhe-metacognition / governance-sidecar), bypass de ContainmentGate via arkhe-jules-daemon / arkhe-jules-safety-sidecar ou retenção de tráfego por pod em quarentena (arkhe.io/quarantine=true)",
      "mitigation_ref": [
        "cognition/arkhe-runtime/arkhe_runtime/gate.py",
        "cognition/arkhe-runtime/arkhe_runtime/broker_service.py",
        "cognition/arkhe-metacognition/src/gate.rs::GatePolicy",
        "p2p/services/governance-sidecar/src/policy.rs::GatePolicy",
        "ops/multicloud/charts/arkhe-service/templates/service-mesh-mtls.yaml"
      ],
      "verification_test": [
        "cognition/arkhe-runtime/tests/test_gate_invariants.py",
        "cognition/arkhe-runtime/tests/test_gate_consumer_contracts.py",
        "cognition/arkhe-runtime/tests/test_broker_service.py",
        "ops/multicloud/tests/test_ir_tabletop_chaos.py::test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints"
      ],
      "residual_risk": "Permissões operacionais do host e isolamento de processo (seccomp/Landlock/Firecracker) precisam permanecer ativos em produção para impedir evasão fora do runtime.",
      "owner_role": "Segurança / Plataforma"
    }
  ]
}
```
