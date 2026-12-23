# SOFTSPACE2-CORE-CONTRACT — Contrato Normativo da Phase 0 (`OD-01`–`OD-25`)

- **contract_id:** `SOFTSPACE2-CORE-CONTRACT`
- **contract_version:** `v2.2.0-draft`
- **Idioma:** `pt-BR`
- **ADR:** `ADR-021` (`docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md`)
- **Avaliador executável:** `cognition/arkhe-runtime/arkhe_runtime/softspace2_phase0.py` (`Phase0FreezeEvaluator`, `load_phase0_contract_decisions`)
- **Selagem criptográfica:** `MANIFEST.sha256` (`scripts/source_manifest.py`)
- **Status:** `FROZEN` (25/25 decisões `OD-01`–`OD-25` fechadas com `evidence_sha256` verificável)

---

## 1. Escopo Normativo e Fronteiras de Não-Duplicação

Este documento materializa a especificação normativa central da **Phase 0** do **Softspace²** em português do Brasil (`pt-BR`), em conformidade com o **ADR-021**, antes de sua selagem em `MANIFEST.sha256`. Todas as 25 decisões abertas (`OD-01`–`OD-25`) estão formalmente fechadas e vinculadas mecanicamente ao avaliador fail-closed `Phase0FreezeEvaluator` e ao portão `Phase0ClosureGate` (`cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py`).

Fronteiras canônicas preservadas sem duplicação de código ou módulos paralelos:

1. **Capacidade e Quantização (`OD-02`, `OD-03`):** exige declaração explícita de unidade (`GB_DECIMAL` = `1_000_000_000` bytes versus `GIB_BINARY` = `1_073_741_824` bytes) com piso verificável de **13,5 GB decimais (`13_500_000_000` bytes)** para pesos 4-bit de modelos `27b-4bit`. Entradas sem unidade ou abaixo do piso falham fechado.
2. **Separação Criptográfica Clássica vs Pós-Quântica (`OD-04`, `OD-05`, `OD-18`):**
   - `CLASSICAL_ED25519`: assinatura clássica `Ed25519` (`cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py:51`), explicitamente **não PQC**. Qualquer tentativa de rotular `Ed25519` como pós-quântico falha fechado.
   - `PQC_FIPS_204_ML_DSA`: assinatura pós-quântica **NIST FIPS 204** (`ML-DSA-65`, `ML-DSA-87`) provida por `arkhe/safe-core-monorepo/crates/arkhe-pqc-core` sob `ContextPolicy::Strict` conforme `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`.
   - `PQC_FIPS_205_SLH_DSA`: assinatura pós-quântica stateless **NIST FIPS 205** (`SLH-DSA-SHA2-128s`) provida por `arkhe/safe-core-monorepo/crates/arkhe-pqc-core`.
3. **LGPD e Retratação Imutável (`OD-23`):** reutiliza integralmente a trilha canônica `6YhdAFMPkzo` (`PiiMaskVault`, **crypto-shredding** de chaves de mascaramento de PII e emissão de `RetractionEvent` append-only em `arkhe-wormgraph`), preservando a integridade da cadeia WORM sem sobrescrita destrutiva.
4. **Isolamento Multi-Tenant e RAG (`OD-08`, `OD-09`):** acopla-se diretamente ao contrato canônico `gJds5lxZPoI` (`arkhe-chain#1664`, `RetrievalSecurityContext` em `cognition/arkhe-rag/src/retrieval.rs`) sem reimplementar filtros de recuperação.

---

## 2. Catálogo Normativo das 25 Decisões da Phase 0 (`OD-01`–`OD-25`)

### OD-01 — Fronteira de escopo e congelamento formal do SOFTSPACE2-CORE-CONTRACT v2.2.0-draft
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `SOFTSPACE2-CORE-CONTRACT`, `v2.2.0-draft`, `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`
- **Evidência:** Escopo normativo da Phase 0 delimitado no documento canônico em pt-BR, com transição de DRAFT / NOT FROZEN para FROZEN condicionada à validação fail-closed das 25 decisões por Phase0FreezeEvaluator.
- **Evidência SHA-256:** `cfbaff89496356f108831de552b0f6c79c15853f8b1e57911d0204584bea9064`

### OD-02 — Unidades explícitas de capacidade (GB_DECIMAL vs GIB_BINARY) e piso 13,5 GB decimais para 27B 4-bit
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `GB_DECIMAL`, `GIB_BINARY`, `13_500_000_000 bytes`
- **Capacidade:** model_profile=27b-4bit; value=13.5; unit=GB_DECIMAL
- **Evidência:** Todas as métricas de capacidade declaram unidade explícita (GB_DECIMAL = 1_000_000_000 bytes ou GIB_BINARY = 1_073_741_824 bytes), impondo piso verificável de 13,5 GB decimais (13_500_000_000 bytes) para 27B 4-bit com rejeição fail-closed de entradas sem unidade ou abaixo do piso.
- **Evidência SHA-256:** `fd2d6468f6b2462f25b41cc6d1cf0406d7ce1377cb5a2111ee938dd623c60b4f`

### OD-03 — Perfil de quantização 4-bit e orçamento de memória dos pesos 27B sem truncamento implícito
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `27b-4bit`, `MIN_27B_4BIT_BYTES=13_500_000_000`
- **Capacidade:** model_profile=27b-4bit; value=13.5; unit=GB_DECIMAL
- **Evidência:** Orçamento decimal exato (Decimal, sem float binário) para pesos 27B 4-bit acima do piso de 13,5 GB decimais (13_500_000_000 bytes), proibindo truncamento silencioso de pesos ou contexto em softspace2_kv_lifecycle.py.
- **Evidência SHA-256:** `c048a864723b7c43208d337525cd5a5c7c3330886f1dece896f1db73f8dfeebf`

### OD-04 — Separação criptográfica estrita entre Ed25519 clássico e PQC NIST FIPS 204/205
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `arkhe/safe-core-monorepo/crates/arkhe-pqc-core`, `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`, `cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py:51`
- **Vínculo criptográfico:** suite_class=CLASSICAL_ED25519; algorithm=Ed25519; claimed_pqc=false; source_reference=cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py:51; notes=Assinatura clássica Ed25519 explicitamente não PQC versus NIST FIPS 204/205
- **Evidência:** Ed25519 em model_artifact_manifest.py:51 é rotulado estritamente como CLASSICAL_ED25519 (não PQC); qualquer rotulagem de Ed25519 como pós-quântico falha fechado na avaliação de Phase0FreezeEvaluator e softspace2_governance.py.
- **Evidência SHA-256:** `73c6a794a6f95b9f457c8d68e19aed4267704260390d7058115d050ecd0b615f`

### OD-05 — Política de contextos estritos FIPS 204 (ML-DSA-65/87) e FIPS 205 (SLH-DSA-SHA2-128s)
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `arkhe/safe-core-monorepo/crates/arkhe-pqc-core`, `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`
- **Vínculo criptográfico:** suite_class=PQC_FIPS_204_ML_DSA; algorithm=ML-DSA-65; claimed_pqc=true; source_reference=arkhe/safe-core-monorepo/crates/arkhe-pqc-core; notes=Assinatura pós-quântica NIST FIPS 204 ML-DSA-65/87 sob ContextPolicy::Strict
- **Evidência:** Assinaturas pós-quânticas utilizam exclusivamente primitivas NIST FIPS 204 (ML-DSA-65/87) e NIST FIPS 205 (SLH-DSA-SHA2-128s) de arkhe-pqc-core sob ContextPolicy::Strict e domínios documentados em ZERO-TRUST-PKI-PQC-MATRIX.md.
- **Evidência SHA-256:** `36c4f7786e5c5b8ca5599be64fc8de492e93e1cfc6e0e404d2ae3c4850949396`

### OD-06 — Ciclo de vida determinístico de blocos KV (HOT, WARM_PAGED, EVICTED, ZEROIZED)
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py`
- **Evidência:** Transições de estado HOT, WARM_PAGED, EVICTED e ZEROIZED formalizadas e verificadas pelos invariantes SS-I1..SS-I8 em softspace2_kv_lifecycle.py com detecção fail-closed de adulteração de buffer.
- **Evidência SHA-256:** `56c56ed9925355101f7c4c1aa2b8302b985f7b8b9846ff34f0083ec693d7b7e8`

### OD-07 — Política de paginação e despejo determinístico sob seed fixa
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py`
- **Evidência:** Paginação HOT para WARM_PAGED e despejo de blocos sob pressão de memória seguem ordem determinística bit a bit sob seed fixa (SS-I4 / TM-04), com falha fechada quando todos os blocos HOT estão fixados (pinned).
- **Evidência SHA-256:** `d43874b4671031caf1b5aac85d1b741d8fa209bda034f630c3bc189e5e27fc21`

### OD-08 — Zeragem de buffers KV na troca de tenant e prevenção de vazamento residual
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `gJds5lxZPoI`, `arkhe-chain#1664`, `RetrievalSecurityContext`
- **Evidência:** Toda troca de tenant executa sobrescrita in-place com 0x00 dos buffers KV ativos e incrementa monotonicamente a época (SS-I5 / SS-I6 / TM-01 / TM-02 / TM-05), bloqueando reuso cross-tenant ou replay de época obsoleta.
- **Evidência SHA-256:** `f374985ad83a2440d72a7c7b0764ab8ea673fa0bf5582e5597cfd707cd82440b`

### OD-09 — Isolamento multi-tenant acoplado a RetrievalSecurityContext
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `gJds5lxZPoI`, `arkhe-chain#1664`, `cognition/arkhe-rag/src/retrieval.rs`, `RetrievalSecurityContext`
- **Evidência:** Hidratação de memória recuperada para KV cache reutiliza exclusivamente o contrato RetrievalSecurityContext (tenant_id, principal_roles e clearance_level) de cognition/arkhe-rag/src/retrieval.rs, rejeitando fail-closed chunks sem metadados ou de outro tenant.
- **Evidência SHA-256:** `d47cb87717005f70a98d793bb5580aeb15b7c96500533629ff1fe4aad4ccdf55`

### OD-10 — Contrato de serving local com digest de modelo pinado (ollama, vllm, azure)
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `apps/arkhe-ask/src/providers/local_serving.rs`
- **Evidência:** Serving local exige backend suportado (ollama, vllm ou azure) e model_digest SHA-256 fixado em LocalServingContractBinding (SS-I8 / TM-07), rejeitando fail-closed aliases mutáveis ou digests ausentes.
- **Evidência SHA-256:** `70f1f4f3ef994a7b6f8f4aab39f1213286eac4121036640196cd1d1fc80af2df`

### OD-11 — Contrato de telemetria e orçamentos de latência sem bypass de segurança
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `ops/prometheus/slo-rules.yml`
- **Evidência:** Orçamentos de latência e alertas de observabilidade referenciam ops/prometheus/slo-rules.yml sem permitir desativação ou bypass dos portões fail-closed de segurança, contenção ou verificação de integridade.
- **Evidência SHA-256:** `f4b26885cfefb8e29337a9e21a4a2dd02952112e7020ec262c68ba16c06fba60`

### OD-12 — Controle de admissão fail-closed e precedência de vetos de segurança
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `docs/SECURITY-MODEL.md`
- **Evidência:** Todo portão de admissão do plano cognitivo aplica precedência absoluta aos vetos de segurança e invariantes fail-closed definidos em docs/SECURITY-MODEL.md, sem caminho de degradação permissiva.
- **Evidência SHA-256:** `d4a87165005f70443df805957b8b967289b0cc488a9995c48b09dd6bb456fb4d`

### OD-13 — Fronteira de não-custódia de chaves privadas no plano de cognição
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`, `docs/SECURITY-MODEL.md`
- **Evidência:** O plano de cognição (cognition/arkhe-runtime e cognition/arkhe-rag) mantém zero custódia de chaves privadas de assinatura e zero escrita direta no ledger ou WormGraph, conforme ADR-001, ADR-002 e ZERO-TRUST-PKI-PQC-MATRIX.md.
- **Evidência SHA-256:** `4e671279c26ef807531fb10ac24892d7fbf8d9beae4071f4dcb7eec8e7a2ffe3`

### OD-14 — Autenticação delegada IPC/MCP com janela temporal e modo não custodial
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`
- **Evidência:** Fronteira IPC/Unix socket e servidores MCP operam em modo não custodial com autenticação delegada HMAC-SHA256 sob janela temporal estrita (skew máximo de 60s) e verificação FIPS 204 sob ContextPolicy::Strict.
- **Evidência SHA-256:** `23cde7e7962337babc7d0cde83fad60a3aa00c4ff4069c3958014e9a674cf9b2`

### OD-15 — Propagação de taint em memória recuperada e barreira anti-injeção de prompt
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py`
- **Evidência:** Memória recuperada propaga obrigatoriamente TaintLevel e passa pelo contrato OutputPolicyProxy via softspace2_governance.py (SS-I17 / TM-16..TM-17) sem duplicar classificadores heurísticos locais.
- **Evidência SHA-256:** `9dd98395a1c53d8114f238d983edfb14c809f2d2d4fc8e897755f9f77320352c`

### OD-16 — Escada de evidência verificável (SPECIFIED até INDEPENDENTLY_REPRODUCED)
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py`
- **Evidência:** Promoção de alegações obedece à máquina de estados ordenada SPECIFIED -> SOURCE_CHECKED -> IMPLEMENTED -> TESTED -> VERIFIED -> INDEPENDENTLY_REPRODUCED (SS-I19 / SS-I20), rebaixando automaticamente qualquer salto de estágio.
- **Evidência SHA-256:** `68ab550b78e74cbedb3aa1c119b17376197b63ef13304ed6a1158038be30cf55`

### OD-17 — Verificação independente de recibos e trilha de auditoria reproduzível
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/eval_receipt.py`
- **Evidência:** Recibos de avaliação e congelamento utilizam serialização JSON canônica determinística e verificação exata de digest SHA-256 conforme eval_receipt.py, permitindo reprodução independente sem estado oculto.
- **Evidência SHA-256:** `1a9700379677a8bd14f5a2241b4fc0717839fa25d0c19ab51c0474035b1b03c7`

### OD-18 — Integridade de manifestos anti-adulteração e cadeia SHA-256
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `scripts/source_manifest.py`, `MANIFEST.sha256`, `arkhe/safe-core-monorepo/crates/arkhe-pqc-core`
- **Vínculo criptográfico:** suite_class=PQC_FIPS_205_SLH_DSA; algorithm=SLH-DSA-SHA2-128s; claimed_pqc=true; source_reference=arkhe/safe-core-monorepo/crates/arkhe-pqc-core; notes=Assinatura pós-quântica stateless NIST FIPS 205 SLH-DSA-SHA2-128s para integridade de manifestos
- **Evidência:** Integridade de artefatos fonte e do contrato normativo garantida pela cadeia SHA-256 de MANIFEST.sha256 (scripts/source_manifest.py), com vínculo pós-quântico stateless NIST FIPS 205 (SLH-DSA-SHA2-128s) para preservação de longo prazo.
- **Evidência SHA-256:** `b2056c2bfb125bbdbee0ee09f19b1aafdb65a0e861d30e79db44734607a84731`

### OD-19 — Pinagem de versões de modelo e proibição de aliases mutáveis no ModelRegistry
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/model_artifact_manifest.py:51`
- **Evidência:** Artefatos de modelo exigem digest imutável pinado e proibição de aliases mutáveis no ModelRegistry e em model_artifact_manifest.py, falhando fechado em qualquer referência não pinada.
- **Evidência SHA-256:** `15c65fefc7ce4252f9e9b1669ea25fafe7780ead5c25d95b2d16d7d6b0f38f50`

### OD-20 — Política de rotação e revogação de chaves sem ruptura de verificação histórica
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`
- **Evidência:** Rotação e revogação de chaves bloqueiam novas emissões de imediato preservando o registro histórico imutável de chaves públicas vinculadas a altura/época para verificação contínua de recibos e árvores MMR.
- **Evidência SHA-256:** `3ebcefa502a6ebeb31f3165e4d451195306602a151073ed4328122925229e6ec`

### OD-21 — Critérios de replay determinístico e verificação cruzada de invariantes
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py`
- **Evidência:** Replay determinístico sob seed fixa e contrato de experimento em experiment_contract.py validam reprodutibilidade exata de digests de estado e vereditos entre execuções independentes.
- **Evidência SHA-256:** `1ebd5548750017a7b70fd919a84aefa5b7d4da76bc1c9926ff714c7ef1bc0923`

### OD-22 — Limites de quarentena, contenção e recuperação auditável
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`
- **Evidência:** Limites de quarentena e contenção da frota em fleet_quarantine.py operam em modo fail-closed com trilha auditável de transição e recuperação controlada, sem desescalada automática sem prova.
- **Evidência SHA-256:** `8fd68172f4b749a184e79020eabd1c09a4b37e2a690be6772532215d37b6b794`

### OD-23 — Conformidade LGPD com PiiMaskVault, crypto-shredding e RetractionEvent append-only em arkhe-wormgraph
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `6YhdAFMPkzo`, `PiiMaskVault`, `crypto-shredding`, `RetractionEvent`, `arkhe-wormgraph`
- **Evidência:** Conformidade LGPD ancorada exclusivamente na arquitetura canônica 6YhdAFMPkzo: proteção de PII via PiiMaskVault, atendimento ao direito de eliminação por crypto-shredding das chaves de mascaramento e registro imutável de RetractionEvent append-only em arkhe-wormgraph sem mutação do log WORM.
- **Evidência SHA-256:** `737530251c3549e3d79bc5acfbc74529e2bb9d0e6958a8ea2793ee20ac2f57e4`

### OD-24 — Política documental pt-BR obrigatória antes de qualquer selagem em MANIFEST.sha256
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `ADR-021`, `scripts/source_manifest.py`
- **Evidência:** Este contrato normativo foi redigido nativamente em pt-BR canônico sem termos pt-PT proibidos (ADR-021) antes de sua selagem em MANIFEST.sha256 via scripts/source_manifest.py.
- **Evidência SHA-256:** `b91d13383e1cea6594e7d1c66c0c110bbad026368c9c17ce30566d66c44e8c99`

### OD-25 — Critério final de promoção de DRAFT / NOT FROZEN para FROZEN após 25/25 ODs fechadas
- **Estado:** CLOSED
- **Idioma:** pt-BR
- **Referências canônicas:** `SOFTSPACE2-CORE-CONTRACT`, `ADR-021`, `architecture-registry.toml`
- **Evidência:** Promoção para ContractFreezeStatus.FROZEN habilitada somente após fechamento verificável das 25/25 decisões OD-01..OD-25 com evidence_sha256 íntegro, registro em architecture-registry.toml e selagem em MANIFEST.sha256.
- **Evidência SHA-256:** `79aaef8154e5292b81230f02a28d7879d86e9dfebe00ade770aed2e93f097573`
