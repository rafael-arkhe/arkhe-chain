# Guia Normativo Consolidado (`pt-BR`) — Documentos Selados por `MANIFEST.sha256`

Este guia consolida a referência normativa em português do Brasil (`pt-BR`) para os **25 documentos em inglês selados por `MANIFEST.sha256`** em `rafael-arkhe/arkhe-chain`. Consulte o índice mestre e o contrato de imutabilidade em [`docs/pt-br-selados/INDEX.md`](./INDEX.md).

> **Regra de precedência:** Os 25 arquivos originais selados permanecem imutáveis. Cada seção abaixo vincula explicitamente o caminho original, o(s) manifesto(s) `MANIFEST.sha256` e o digest `SHA-256` intacto do artefato normativo correspondente.

---

## 1. Especificações AKG (9 documentos) {#1-especificacoes-akg-9-documentos}

### 1.1. Pacote Pré-Congelamento `AKG-RFC-0002` — `specs/akg/README.md`
- **Caminho original:** [`specs/akg/README.md`](../../specs/akg/README.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `a02ffa0953a3d23ecf86fc044db21be7c7a9fda8fb8e3825c7ef5c214bb29202`
- **Resumo normativo:** Materializa o estado candidato pré-congelamento de `AKG-RFC-0002 v0.1.3` e do Apêndice `B.0.2`. Separa explicitamente fechamento semântico, fechamento de formato de fio (*wire closure*), auditorias executadas de propagação e estado de congelamento. Nenhum artefato do pacote implica que `B.0.2` já esteja congelado. O portão de congelamento exige a conjunção: `VerificationMethodSubtypesClosed ∧ ResultDigestPreimageDefined ∧ PolicyDigestComputationDefined ∧ NormativeSnapshotMaterialized ∧ FindingPropagationAudit = PASS ∧ PolicyDigestPropagationAudit = PASS ∧ AllAKGDomainsByteExact ∧ AllFieldMatrixRowsComplete`. Define ainda o vocabulário de estados (`CLOSED`, `WIRE CLOSED`, `PASS CANDIDATE`, `BLOCKED`, `FROZEN`).

### 1.2. Snapshot Normativo Consolidado — `specs/akg/docs/01-Consolidated-Normative-Snapshot.md`
- **Caminho original:** [`specs/akg/docs/01-Consolidated-Normative-Snapshot.md`](../../specs/akg/docs/01-Consolidated-Normative-Snapshot.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `4f5bb2fc5619b3b43c31876fab3fe7afd2f3f93e51eae775a7c409e63391416e`
- **Resumo normativo:** Define o snapshot `AKG-RFC-0002-v0.1.3-PoC-NORM-1` (`PRE-FREEZE NORMATIVE SNAPSHOT`) incorporando a linha de base congelada `RFC-0001`, `RFC-0002 v0.1.3`, esclarecimentos de pré-requisitos de fio e patches de fechamento v1–v3, excluindo textos históricos, substituídos ou rascunhos (`Snapshot > Clarifications > CurrentRFCText > HistoricalText`). Estabelece o modelo de autoridade (*Autor declara. Verificador atesta. Integrador decide. Política executa.*), os objetos persistentes (`VerificationRecord`, `IntegrationAssessment`, `BranchIntegrationState`), as separações normativas (`Evidence != Authority`, `ExplicitOrdering != Evidence`), identidade canônica, vinculação de política, `IdentityRef`, `PropertyRef`, `ScopeExpr`, `SubjectRef`, `ClaimRef`, `Finding`, `FindingDisposition`, elegibilidade, `EnvironmentDescriptor`, `VerificationMethod` (`ExecutableVerifier`, `FormalVerifier`, `ContractualVerifier`), `VerificationRequest`, `DependencyEdge`, `StrongStateCommutationEvidence`, ordenação, fechamento de composição, `BranchAttestation`, perfil de assinatura, construtos substituídos, bloqueadores atuais e o portão de congelamento.

### 1.3. Patch de Fechamento de Fio v3 — `specs/akg/docs/02-Wire-Closure-Patch-v3.md`
- **Caminho original:** [`specs/akg/docs/02-Wire-Closure-Patch-v3.md`](../../specs/akg/docs/02-Wire-Closure-Patch-v3.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `4eac4005fc3a2fa5c6f1b170429f1590b5d2314fb6e617478b179f437a596bd2`
- **Resumo normativo:** Define quatro pré-condições finais pré-congelamento:
  - **WC3-1 (`VerificationMethod`):** `profile_ref`, `obligation_ref`, `projection_ref`, `ruleset_ref`, `expected_result` e `actual_result` são tipos semânticos distintos (nunca aliases intercambiáveis nem colapsados em uma união `result_value`); `result_digest` exige definição da pré-imagem exata (`ExactResultDigestPreimage`).
  - **WC3-2 (`PolicyDigest`):** Deve vincular o artefato de política resolvido exato segundo um `PolicyResolutionProfile`, sem presumir um `PolicyCore` no `B.0.2`. Divergência impõe rejeição fail-closed: `ResolvedPolicyDigest != BoundPolicyDigest => REJECT`.
  - **WC3-3 (`ClaimRef`):** No PoC, `ClaimRef = text_id`, sem criar nova regra de namespace.
  - **WC3-4 (Snapshot normativo):** Auditorias de propagação executam exclusivamente sobre o snapshot normativo consolidado (`WireClosurePatchV3 -> NormativeSnapshot -> PropagationAudits -> B.0.2Freeze`).

### 1.4. Esclarecimento de Subtipos de `VerificationMethod` — `specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md`
- **Caminho original:** [`specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md`](../../specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `72f6f952677d078725792c9d3ff6751af4436254a790b3afe269adfe646c2759`
- **Resumo normativo:** Registra explicitamente a lacuna aberta `W02-04 = OPEN` sem inventar domínios semânticos ausentes. Determina que `profile_ref`, `projection_ref` e `ruleset_ref` permanecem nominalmente distintos; `obligation_ref` referencia obrigações já definidas pela semântica de `IntentCore`; `expected_result` e `actual_result` permanecem bloqueados até definição normativa explícita na RFC principal; e `result_digest` em `ContractualVerifier` exige pré-imagem exata antes do congelamento.

### 1.5. Perfil de Resolução de Política — `specs/akg/docs/04-PolicyResolutionProfile.md`
- **Caminho original:** [`specs/akg/docs/04-PolicyResolutionProfile.md`](../../specs/akg/docs/04-PolicyResolutionProfile.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `b5bc7dc892f5885408f380d0144fd4c64d9750026137bfd0f728d7f417d46d9e`
- **Resumo normativo:** Preserva `PolicyRef = {policy_id, version}` vinculado a `PolicyDigest` por `PolicyBinding = (PolicyRef, PolicyDigest)`. Todo `PolicyResolutionProfile` aceito deve definir resolução unívoca de `PolicyRef`, representação canônica em bytes, algoritmo de hash e codificação, eventuais campos excluídos da pré-imagem e tratamento de entradas malformadas ou divergentes (`ResolvedPolicyDigest != BoundPolicyDigest => REJECT`). Proíbe computar `BLAKE3(DomainPolicy || CanonicalBytes(PolicyCore))` enquanto `PolicyCore` não for normativo (`DomainPolicy` adiado; `W02-09 = BLOCKED`).

### 1.6. Registro de Domínios `AKG-CBOR-v1` — `specs/akg/docs/06-Domain-Registry-v1.md`
- **Caminho original:** [`specs/akg/docs/06-Domain-Registry-v1.md`](../../specs/akg/docs/06-Domain-Registry-v1.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `db5ce50ef9e12bae577e10b099695cbf58c641d7d07ff0e49840abd1fc530650`
- **Resumo normativo:** Fixa os domínios de separação em bytes hexadecimais exatos (com terminador nulo `\0`) e construção `BLAKE3-256(Domain || CanonicalBytes(Object))` para os seis objetos de protocolo (`AKG:VERIFY:v1\0`, `AKG:ASSESS:v1\0`, `AKG:BRANCH:v1\0`, `AKG:FINDING:v1\0`, `AKG:ENV:v1\0`, `AKG:ENVCOMP:v1\0`) e os três domínios de assinatura (`AKG:VERIFY-SIG:v1\0`, `AKG:ASSESS-SIG:v1\0`, `AKG:BRANCH-SIG:v1\0`). Mantém `DomainPolicy` adiado no PoC.

### 1.7. Auditoria de Propagação de `Finding` — `specs/akg/docs/07-FindingPropagationAudit.md`
- **Caminho original:** [`specs/akg/docs/07-FindingPropagationAudit.md`](../../specs/akg/docs/07-FindingPropagationAudit.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `675deed2525cef73d3d69712c6860577dd1ee8d20146505a505a802d669fd4c8`
- **Resumo normativo:** Especifica os cinco predicados de aprovação (`A1`–`A5`) sobre o snapshot normativo consolidado: ausência de `severity` em esquemas de `Finding`; `VerificationResult.findings` restrito a fatos; `AssessmentDimension` não injeta disposição de política em `Finding`; classificações de política expressas exclusivamente em `FindingDisposition`; e regras de elegibilidade reescritas para `FindingDisposition.disposition == BLOCKING`. Estado do pacote: `PASS CANDIDATE` (auditoria executável via `audits/audit_snapshot.py`).

### 1.8. Auditoria de Propagação de `PolicyDigest` — `specs/akg/docs/08-PolicyDigestPropagationAudit.md`
- **Caminho original:** [`specs/akg/docs/08-PolicyDigestPropagationAudit.md`](../../specs/akg/docs/08-PolicyDigestPropagationAudit.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `91446c93c418fb4167f09cb8074206274f68e06f6ae2f5009bab153c025f9a89`
- **Resumo normativo:** Define o predicado `SecurityRelevantPolicyUse => ExactPolicyBindingAvailable`. Um `PolicyBinding` só é aceito se for inequívoco, coberto criptograficamente pelo objeto assinado/resumido que o contém e resolvível sem interpretação externa mutável, sem exigir duplicação física de `policy_digest` quando herdado de contexto envolvente criptograficamente vinculado. Classifica sete contextos de uso e permanece bloqueado por `PolicyDigestComputationDefined = false`.

### 1.9. Rascunho de Esquema de Vetores de Conformidade `B.1` — `specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md`
- **Caminho original:** [`specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md`](../../specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/akg/MANIFEST.sha256`
- **SHA-256:** `12fb6695d0a830bd3f04612370c57c972137356cf0bd70b3167e627c553cafb8`
- **Resumo normativo:** Modelo estrutural (`BLOCKED ON B.0.2 FREEZE`) para os futuros vetores de conformidade `B.1`. Lista os 12 campos obrigatórios de cada vetor (incluindo `vector_id`, `expected_canonical_cbor_hex`, `expected_object_digest_hex`, `policy binding` e proveniência independente) e 17 famílias obrigatórias de vetores negativos (chaves duplicadas em mapa, inteiros não canônicos, CBOR de comprimento indefinido, enum desconhecido, `null` em campo opcional omitido, conjunto semântico não ordenado ou duplicado, digest ou chave/assinatura Ed25519 malformados, domínio incorreto, recursão de auto-digest, ciclo explícito de ordenação e divergência de política). Exige que saídas esperadas não sejam geradas apenas pela própria implementação sob teste.

---

## 2. Especificações MMR (3 documentos) {#2-especificacoes-mmr-3-documentos}

### 2.1. Visão Geral do Pacote MMR Fase 1 — `specs/mmr/README.md`
- **Caminho original:** [`specs/mmr/README.md`](../../specs/mmr/README.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256`
- **SHA-256:** `3d48bb9064f7c8be8de4d8cdcdb1bc2e11de4c34b83a241db43185f22e7a2a1d`
- **Resumo normativo:** Fecha o perfil congelado `arkhe-mmr@1` (`BLAKE3-256:bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450`) e publica as cinco raízes MMR de referência para `n ∈ {1, 3, 4, 5, 7}` folhas (`mmr_size ∈ {1, 4, 7, 8, 11}`). Determina que o gerador de vetores (`scripts/generate_vectors.py`) fica intencionalmente fora do portão de conformidade de CI, que deve consumir o arquivo versionado `tests/golden_vectors.json`.

### 2.2. Registro de Execução dos Vetores MMR — `specs/mmr/docs/EXECUTION.md`
- **Caminho original:** [`specs/mmr/docs/EXECUTION.md`](../../specs/mmr/docs/EXECUTION.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256`
- **SHA-256:** `be6368ee04961c2f1a53c773710f320c6136a29a14b3ff96f10eaa24d6ebd04a`
- **Resumo normativo:** Registra a execução com código de saída `0` de `python tests/verify_mmr_vectors.py`, validando a completude estrutural das provas de inclusão para tamanhos `[4, 1, 3, 5, 7]`. Destaca que o gerador Python independente realiza autoverificação BLAKE3 (entrada vazia e `abc`) sem importar código Rust/WASM do Arkhe, estabelecendo `ReferenceVectorGeneration = EXECUTED/PASSED`, mas deixando a paridade Nativo/WASM como portão empírico separado.

### 2.3. Perfil Congelado `Arkhe MMR Profile v1` — `specs/mmr/spec/mmr-profile-v1.md`
- **Caminho original:** [`specs/mmr/spec/mmr-profile-v1.md`](../../specs/mmr/spec/mmr-profile-v1.md)
- **Cópias seladas idênticas (mesmo digest):** [`storage/sql/schema/mmr-profile-v1.md`](../../storage/sql/schema/mmr-profile-v1.md) e [`verification/docs/MMR-PROFILE.md`](../../verification/docs/MMR-PROFILE.md)
- **Manifestos:** `MANIFEST.sha256`, `specs/mmr/MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`, `verification/MANIFEST.sha256`
- **SHA-256:** `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1`
- **Resumo normativo (`FROZEN FOR PHASE-1 GOLDEN VECTORS`):**
  - **Identidade do perfil:** `ProfileDigest = BLAKE3-256(ASCII("AKG:MMRPROFILE:v1\0") || AKG-CBOR-v1(MMRProfileCore))` = `bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450`.
  - **Hashing de folhas e nós:** Todas as saídas têm 32 bytes em BLAKE3; `LeafHash(leaf_bytes) = BLAKE3(0x00 || leaf_bytes)` (bytes opacos, sem prefixo implícito); `NodeHash(left, right) = BLAKE3(0x01 || left || right)`.
  - **Picos e tamanho:** Decomposição de `n > 0` folhas em potências decrescentes de 2 (esquerda para direita em altura decrescente); MMR vazia é inválida. `mmr_size(n) = 2*n - popcount(n)`, codificado em `u64be` (64 bits sem sinal big-endian).
  - **Empacotamento de picos (*bagging*):** Com 1 pico, `Root = peak_hash` (sem hash adicional). Com 2 ou mais picos, dobra-se da direita para a esquerda inicializando `acc = rightmost_peak` e iterando `acc = BLAKE3(0x02 || u64be(mmr_size) || p || acc)`.
  - **Indexação e provas de inclusão:** Folhas indexadas a partir de zero (esquerda para direita, acréscimo à direita). Cada passo da prova especifica `hash` (32 bytes), `kind` (`node` ou `bag`) e `direction` (`left` ou `right`), avaliado da folha alvo até a raiz esperada.
  - **Condições de rejeição fail-closed:** Rejeitar `n = 0`, índice fora de `[0, n)`, hash diferente de 32 bytes, `kind`/`direction` desconhecidos, raiz final divergente ou `ProfileRef` com digest distinto. Qualquer mudança exige nova versão de perfil e novo `ProfileRef`.

---

## 3. Storage SQL e ADRs (8 documentos) {#3-storage-sql-e-adrs-8-documentos}

### 3.1. Registro de Execução Estática SQL — `storage/sql/docs/EXECUTION.md`
- **Caminho original:** [`storage/sql/docs/EXECUTION.md`](../../storage/sql/docs/EXECUTION.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `30d8e8213c1d67be937c669cf8d0248c78d4a8d6dcf2dd475173ba7351527a21`
- **Resumo normativo:** Registra a auditoria estática aprovada (`exit code 0`) sobre o SQL gerado (`runtime/read NOSUPERUSER`, `FORCE RLS`, gatilho append-only, revogação explícita, asserção de locatário, idempotência por operação e digest do perfil MMR). Separa explicitamente `StaticAudit = EXECUTED/PASSED` dos portões de banco ativo ainda não executados naquela construção (`DatabaseIntegration`, `RLSIsolation`, `AppendOnlyPrivilegeEnforcement`, `MigrationChecksumLiveVerification`).

### 3.2. Status de Execução ao Vivo — `storage/sql/docs/LIVE-EXECUTION-STATUS.md`
- **Caminho original:** [`storage/sql/docs/LIVE-EXECUTION-STATUS.md`](../../storage/sql/docs/LIVE-EXECUTION-STATUS.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `3ff7c99ee6dc7dee2508c92e76ea0bd0b2cd4771568cf03fc16987d86f60e37a`
- **Resumo normativo:** Documenta o bloqueio de ambiente de 2026-10-17 (ausência de `docker`, `psql`, `postgres`, `initdb`, `cargo`, `rustc` e DNS externo no contêiner original), registrando honestamente `PostgreSQL16ServerStarted = BLOCKED_BY_ENVIRONMENT` sem reivindicar `PASS` indevido e materializando o ponto de entrada executável `DATABASE_URL=... scripts/run_postgres16_gates.sh`.

### 3.3. Plano do Portão Executável PostgreSQL 16 — `storage/sql/docs/POSTGRES16-GATE-PLAN.md`
- **Caminho original:** [`storage/sql/docs/POSTGRES16-GATE-PLAN.md`](../../storage/sql/docs/POSTGRES16-GATE-PLAN.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `8472c4df7c6d18d481736e59fa746ab487947af016068d67f637502fb44c574e`
- **Resumo normativo:** Define os portões de segurança ao vivo em `tests/postgres16/phase1_security_gates.sql`: PostgreSQL versão principal 16; papéis de runtime/leitura sem `SUPERUSER` e sem `BYPASSRLS`; `ENABLE` + `FORCE RLS` em todas as tabelas de evidência por locatário; isolamento bidirecional entre locatários A e B; erro explícito na ausência de contexto de locatário; rejeição de `INSERT` entre locatários via `WITH CHECK`; rejeição de `UPDATE`, `DELETE` e `TRUNCATE` para `arkhe_append`; e gatilho append-only como retaguarda para superusuário. Esclarece que gatilhos por linha não bloqueiam `TRUNCATE`, motivo pelo qual o invariante depende da revogação de privilégios para papéis de runtime e de ancoragem externa contra comprometimento em nível de DBA.

### 3.4. Reconciliação com a Fonte Arquitetural — `storage/sql/docs/SOURCE-RECONCILIATION.md`
- **Caminho original:** [`storage/sql/docs/SOURCE-RECONCILIATION.md`](../../storage/sql/docs/SOURCE-RECONCILIATION.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `26fc64f77629f66f7b3a6484782b4cdd3ef935750cabea739e3f1601987ea9f3`
- **Resumo normativo:** Registra duas correções deliberadas aplicadas ao pacote Fase 1: (1) adiamento do particionamento temporal na P0 para preservar a unicidade global `UNIQUE(tenant_id, idempotency_key)` sem enfraquecê-la pela exigência do PostgreSQL de incluir a chave de partição; e (2) não superestimar resistência à adulteração por DBA, mantendo a ancoragem externa em MMR/transparência como requisito fora da fronteira de confiança do banco.

### 3.5. `ADR-0001` — Append-Only via Revogação de Privilégios e Gatilho — `storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md`
- **Caminho original:** [`storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md`](../../storage/sql/docs/adr/ADR-0001-append-only-via-revoke-and-trigger.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `de6e3b89d222d156046bd1a38595a796709215e093744566b4cc01063622bd52`
- **Resumo normativo (Aceito):** Papéis de runtime não recebem privilégios de `UPDATE`, `DELETE` nem `TRUNCATE`. Um gatilho `BEFORE UPDATE OR DELETE` atua como camada de defesa em profundidade, sem reivindicar imutabilidade contra superusuário malicioso (que exige ancoragem externa).

### 3.6. `ADR-0003` — Particionamento Temporal Adiado da P0 — `storage/sql/docs/adr/ADR-0003-partitioning-deferred.md`
- **Caminho original:** [`storage/sql/docs/adr/ADR-0003-partitioning-deferred.md`](../../storage/sql/docs/adr/ADR-0003-partitioning-deferred.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `28310bf766722bc79b4ecabe6356326444ca950677f531b34e849625f4104ef9`
- **Resumo normativo (Aceito):** Como restrições `UNIQUE` em tabelas particionadas no PostgreSQL exigem a chave de partição, a P0 mantém tabelas de evidência não particionadas para preservar a unicidade global de idempotência por operação, adiando o particionamento até benchmarks e estratégia imutável congelada.

### 3.7. `ADR-0005` — Visões Materializadas CQRS como Estado Derivado — `storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md`
- **Caminho original:** [`storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md`](../../storage/sql/docs/adr/ADR-0005-cqrs-materialized-views.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `e051a55eee4930662b101faa3295794ad2b0bc55a4e819b90794ec5687248103`
- **Resumo normativo (Aceito):** Visões materializadas são modelos de leitura reconstruíveis e não constituem autoridade de protocolo; as tabelas somente-acréscimo de eventos e evidências permanecem a fonte de verdade persistida.

### 3.8. Cópia Selada do Perfil MMR em `storage/sql/schema/` — `storage/sql/schema/mmr-profile-v1.md`
- **Caminho original:** [`storage/sql/schema/mmr-profile-v1.md`](../../storage/sql/schema/mmr-profile-v1.md)
- **Manifestos:** `MANIFEST.sha256`, `storage/sql/MANIFEST.sha256`
- **SHA-256:** `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1`
- **Resumo normativo:** Byte a byte idêntico ao perfil congelado `Arkhe MMR Profile v1` documentado na [Seção 2.3](#23-perfil-congelado-arkhe-mmr-profile-v1--specsmmrspecmmr-profile-v1md), fixando o contrato de checkpoint MMR consumido por `arkhe-sql`.

---

## 4. Verification (4 documentos) {#4-verification-4-documentos}

### 4.1. Arquitetura de Verificação — `verification/docs/ARCHITECTURE.md`
- **Caminho original:** [`verification/docs/ARCHITECTURE.md`](../../verification/docs/ARCHITECTURE.md)
- **Manifestos:** `MANIFEST.sha256`, `verification/MANIFEST.sha256`
- **SHA-256:** `3591e99adac1b19c59222448421967d5abda74dd3c02abe197abc7fe3f71a8d2`
- **Resumo normativo:** `arkhe-verify-core` detém com exclusividade a semântica de verificação. Todas as demais superfícies (`CLI | WASM | MCP | GitHub Action | ponte Cosign`) são adaptadores finos que delegam ao núcleo. O servidor MCP não deve reinterpretar resultados; evidência Cosign/Sigstore não se converte em autorização de transição protegida por mera presença; e o WormGraph atua como substrato causal de evidências, não como verificador voltado ao usuário final.

### 4.2. Registro de Execução Estática da Verificação — `verification/docs/EXECUTION.md`
- **Caminho original:** [`verification/docs/EXECUTION.md`](../../verification/docs/EXECUTION.md)
- **Manifestos:** `MANIFEST.sha256`, `verification/MANIFEST.sha256`
- **SHA-256:** `42e12ea5c364a9b1e21b46b2c9916bd25b1f8330fe4d3a3f468b961ae93bd7b4`
- **Resumo normativo:** Registro histórico da construção original do artefato (validação atual do monorepo em `docs/STATUS.md`). Registra `GoldenVectorStaticContract = EXECUTED/PASSED` (10 vetores, perfil MMR `bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450`) e `ArchitectureStaticAudit = EXECUTED/PASSED` (núcleo sem `reqwest`, MCP carregando adaptador WASM, workflow de vetores sem rodar gerador, digest MMR congelado presente e campos obrigatórios C2PA fail-closed). Lista expressamente os portões empíricos não executados naquele ambiente (`cargo test`, `cargo clippy`, build WASM, paridade nativo/WASM, testes MCP TypeScript, verificação Cosign e admissão do Kubernetes Policy Controller), proibindo promovê-los a `PASS` apenas com base em auditoria estática.

### 4.3. Prioridade de Integrações — `verification/docs/INTEGRATIONS.md`
- **Caminho original:** [`verification/docs/INTEGRATIONS.md`](../../verification/docs/INTEGRATIONS.md)
- **Manifestos:** `MANIFEST.sha256`, `verification/MANIFEST.sha256`
- **SHA-256:** `32029a582a631cbe4997afc5a4028e434624e46b0b6ae5f9a4ea49ff5d557e6f`
- **Resumo normativo:** Define a ordem de prioridade das integrações: **F1:** servidor MCP + GitHub Action; **F2:** Cosign + Sigstore Policy Controller; **F3+:** adaptadores específicos de IDE e ecossistema. Esclarece que o repositório congela interfaces e vínculos de evidência, não o comportamento de produtos externos.

### 4.4. Cópia Selada do Perfil MMR em `verification/docs/` — `verification/docs/MMR-PROFILE.md`
- **Caminho original:** [`verification/docs/MMR-PROFILE.md`](../../verification/docs/MMR-PROFILE.md)
- **Manifestos:** `MANIFEST.sha256`, `verification/MANIFEST.sha256`
- **SHA-256:** `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1`
- **Resumo normativo:** Byte a byte idêntico ao perfil congelado `Arkhe MMR Profile v1` documentado na [Seção 2.3](#23-perfil-congelado-arkhe-mmr-profile-v1--specsmmrspecmmr-profile-v1md), fixando o contrato MMR validado por `arkhe-verify-core`.

---

## 5. Stitch Intranet — `Fiduciary Verifiable Intranet` (1 documento) {#5-stitch-intranet-fiduciary-verifiable-intranet-1-documento}

### 5.1. Design System Selado da Intranet Fiduciária — `design/stitch/fiduciary_verifiable_intranet/DESIGN.md`
- **Caminho original:** [`design/stitch/fiduciary_verifiable_intranet/DESIGN.md`](../../design/stitch/fiduciary_verifiable_intranet/DESIGN.md)
- **Manifesto:** `MANIFEST.sha256`
- **SHA-256:** `560c0aa339b2ce17930d1386e359429cff27c3149ad9525a83ef9682d05591a8`
- **Resumo normativo em `pt-BR`:**
  - **Marca e estilo:** Ambiente visual institucional, autoritativo e fiduciário em modo claro voltado a governança corporativa, inteligência verificável e comunicações internas. Combina **Modernismo Corporativo** e **Arquitetura de Dados de Alta Precisão** sobre superfícies amplas (`#F8FAFC`, `#FFFFFF`), priorizando legibilidade rápida em vez de densidade bruta e adotando paradigma **Fail-Closed**: sistemas, documentos e fluxos comunicam explicitamente estados de verificação criptográfica.
  - **Cores e semântica de verificação:** Azul corporativo primário (`#1E40AF`, hover `#1E3A8A`, seleção `#DBEAFE`), violeta secundário (`#7C3AED`) para inteligência e destaques estratégicos, índigo técnico terciário (`#6366F1`) exclusivo para provas, hashes e digests, e neutros ardósia (`#0F172A`, `#475569`, `#94A3B8`). Veredictos mapeados 1:1: `PASS` / sucesso (`#059669`, fundo `#ECFDF5`, borda `#A7F3D0`), `INCONCLUSIVE` / alerta (`#D97706`, fundo `#FFFBEB`, borda `#FDE68A`) e `FAIL` / erro (`#DC2626`, fundo `#FEF2F2`, borda `#FECACA`).
  - **Tipografia:** `Poppins` para títulos de destaque e cabeçalhos de hub, `Inter` para corpo e tabelas de governança e `JetBrains Mono` para hashes, assinaturas de política, logs de auditoria e digests (truncados a 8 caracteres com reticências em cartões/tabelas, ex.: `a1b2c3d4…`, expandindo integralmente na inspeção detalhada).
  - **Layout e grade:** Grade estrutural de 8pt (microincrementos de 4pt) em contêineres de largura máxima (`container-narrow`: 720px, `container-default`: 1200px, `container-wide`: 1440px), com breakpoints Mobile (`<768px`, 4 colunas), Tablet (`768px–1023px`, 8 colunas), Desktop (`1024px–1439px`, 12 colunas) e Wide (`1440px+`, 12 colunas). Limite máximo de 5–7 widgets principais por painel e descoberta de informação em até 2 cliques.
  - **Elevação e formas:** Níveis 0 a 5 combinando bordas estruturais nítidas e sombras suaves sem sobrepor borda proeminente e sombra de elevação para o mesmo nível. Arredondamento base de 8px (`0px` para blocos de código/tabelas brutas, `4px` controles compactos e chips de hash, `8px` botões/entradas, `12px` cartões/modais, `16px` cartões hero, `9999px` exclusivo para emblemas de veredicto, avatares e filtros).
  - **Componentes-chave:** Botões (`Primary`, `Secondary`, `Ghost`, `Danger`), cartões padrão e `Arkhe-Verified Card` (borda esquerda sólida de `3px solid #059669` com metadados de verificação e carimbo de tempo no rodapé), emblemas de veredicto em cápsula (`PASS`, `INCONCLUSIVE`, `FAIL`), exibidor de digest criptográfico (`arkhe-digest`), campos de entrada/busca e faixas persistentes de estado (`arkhe-status-banner`) no topo de documentos críticos de política.
