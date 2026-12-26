# Especificação Canônica `AACA-ASI-DB-ARCH v1.2-draft` (Arquitetura de Banco de Dados ASI-Grade)

- **Identificador canônico:** `AACA-ASI-DB-ARCH`
- **Versão consolidada:** `v1.2-draft` *(consolidação normativa única da arquitetura de persistência, linearização, replicação e recuperação determinística ASI-Grade em `rafael-arkhe/arkhe-chain`)*
- **Status normativo:** `DRAFT_CANONICAL_READY_FOR_REVIEW`
- **Invariante epistêmica de estágio:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`
- **Estágio epistêmico atual deste documento:** `SPECIFIED` *(este documento fecha o contrato normativo da arquitetura de banco de dados ASI; não constitui evidência de implementação, execução experimental nem certificação de produção)*
- **Preservação do corpus mestre (`DB-ASI-I15`):** esta especificação preserva intactos, sem alteração ou relaxamento, os **59 invariantes mestres** do ecossistema AACA/Arkhe (`SCI-01..SCI-15` [15] + `EXP-I01..EXP-I08` [8] + `AACA-I1..AACA-I12` [12] + `F0-I01..F0-I10` [10] + `INV-ARKHE-01..INV-ARKHE-14` [14] = 59 invariantes mestres).
- **Fronteiras de não-duplicação:** este documento é estritamente aditivo e não altera `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`, `docs/specs/AACA-F0.1-CANONICAL.md` nem `docs/specs/AACA-EST-001-CANONICAL.md`.
- **Validador consumidor obrigatório:** `scripts/tests/test_aaca_asi_db_arch_canonical_spec.py` (`test_aaca_asi_db_arch_completeness_and_no_gaps` e `test_aaca_asi_db_arch_no_placeholders_or_ptpt`).

---

## 1. Disciplina Epistêmica, Escopo e Preservação dos 59 Invariantes Mestres

Esta especificação é o **único documento normativo canônico** de `AACA-ASI-DB-ARCH` (`v1.2-draft`) em `rafael-arkhe/arkhe-chain`. Ela governa em modo *fail-closed* os 15 domínios de persistência (`DB-ASI-I01..DB-ASI-I15`), o plano de controle replicado, a linearização criptográfica de commits (`commit_seq ≡ LP_commit_seq`), a retenção segura de segmentos WAL/snapshots (`safe_reclaim_seq`), o modelo de ameaças `TM-DB-01..TM-DB-21`, a cobertura matricial `ACVR × DB-ASI` (`30 × 15 = 450` células com códigos `P`/`S`/`—`), os protocolos de verificação `DB-T01..DB-T31` + `DB-T14b` e o contrato de `recovery_determinism` em 3 níveis (`DB-T30`).

### 1.1 Eixos Epistêmicos e Fronteiras de Não-Duplicação

1. **Separação estrita de estágios:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`. Nenhuma alegação de durabilidade, linearizabilidade ou recuperação determinística pode ser promovida sem evidência executável e reprodução independente.
2. **Preservação integral dos 59 invariantes mestres:** os 15 invariantes locais `DB-ASI-I01..DB-ASI-I15` são estritamente aditivos e jamais relaxam ou sobrescrevem os **59 invariantes mestres**:
   - `SCI-01..SCI-15` (15 invariantes científicos AACA);
   - `EXP-I01..EXP-I08` (8 invariantes experimentais obrigatórios);
   - `AACA-I1..AACA-I12` (12 invariantes transversais de competência algorítmica e gates);
   - `F0-I01..F0-I10` (10 invariantes de consolidação F0 do Observatório AGI);
   - `INV-ARKHE-01..INV-ARKHE-14` (14 invariantes constitucionais e de contenção do núcleo Arkhe).
3. **Alinhamento sem duplicação:** reutiliza os contratos fechados de serialização JCS/NFC e Merkle RFC 9162 (`docs/specs/AACA-F0.1-CANONICAL.md`), os portões de estabelecimento (`docs/specs/AACA-EST-001-CANONICAL.md`) e as fronteiras de não-custódia, separação Ed25519 vs. PQC e LGPD via `PiiMaskVault` + `RetractionEvent` (`docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`).

---

## 2. Invariantes Locais de Arquitetura de Banco de Dados ASI (`DB-ASI-I01..DB-ASI-I15`)

A tabela abaixo fecha os **15 invariantes locais** de `AACA-ASI-DB-ARCH` alinhados integralmente à taxonomia canônica do draft `v1.2`. Qualquer violação é bloqueante em modo *fail-closed* e aborta a operação ou promoção de tier sem mutação parcial de estado.

| ID | Invariante | Predicado Formal | Autoridade | Violação Bloqueante | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DB-ASI-I01` | Ordered Index Integrity (Integridade de Índice Ordenado — B-Trees / B+ Trees) | `∀idx ∈ OrderedIndexes: structurally_valid(idx) ∧ ordered_keys(idx) ∧ ¬corrupt_page_or_pointer(idx)` | Motor de Índices Ordenados | `ERR_DB_ASI_INDEX_CORRUPTION` | `CLOSED` |
| `DB-ASI-I02` | LSM Visibility Integrity (Integridade de Visibilidade LSM — flush, manifesto e compactação) | `∀w ∈ AckedWrites: visible_across(memtable_flush, manifest_commit, sstable_compaction, w) ∧ ¬resurrected_tombstone(w)` | Motor LSM / Manifesto | `ERR_DB_ASI_LSM_VISIBILITY_BREAK` | `CLOSED` |
| `DB-ASI-I03` | WAL Durability (Durabilidade WAL e proibição de `WAL_fsync_local` isolado em `F3`) | `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile) ∧ (tier == F3 ⇒ durability_mode != WAL_fsync_local)` | Camada WAL / Admissão `F3` | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` | `CLOSED` |
| `DB-ASI-I04` | Snapshot Consistency (Consistência de Snapshot MVCC) | `∀snap ∈ ActiveSnapshots: consistent_cut(snap) ∧ ¬dirty_or_torn_snapshot(snap) ∧ aligned_with_audit_ctx(snap)` | Gerenciador MVCC | `ERR_DB_ASI_SNAPSHOT_INCONSISTENT` | `CLOSED` |
| `DB-ASI-I05` | Index–Table Equivalence (Equivalência Índice–Tabela) | `∀q ∈ IndexedQueries: eval_via_index(q) == eval_via_full_scan(q) ∧ ¬false_omission(q)` | Verificador Diferencial de Índices | `ERR_DB_ASI_INDEX_TABLE_DRIFT` | `CLOSED` |
| `DB-ASI-I06` | Cache Coherence (Coerência de Cache / *Buffer Pool*) | `∀p ∈ BufferPool: flush_before_evict(dirty(p)) ∧ ¬stale_or_torn_page(p) ∧ coherent_with_wal(p)` | Gerenciador de *Buffer Pool* | `ERR_DB_ASI_CACHE_INCOHERENCE` | `CLOSED` |
| `DB-ASI-I07` | ACID Contract (Contrato ACID com escopo explícito; complementa sem substituir `O0-I16`) | `∀tx ∈ DeclaredAcidScope: atomic(tx) ∧ consistent(tx) ∧ isolated(tx) ∧ durable(tx) ∧ preserves(O0_I16_NEW_ACCEPTANCE)` | Motor Transacional ACID | `ERR_DB_ASI_ACID_VIOLATION` | `CLOSED` |
| `DB-ASI-I08` | Isolation Correctness (Corretude de Isolamento — `SERIALIZABLE` em `control_ctx`) | `∀H ∈ ConcurrentHistories: anomalies(H) ∩ forbidden_by_level(declared_isolation) == ∅ ∧ (control_ctx ⇒ SERIALIZABLE)` | Controlador de Concorrência / SSI | `ERR_DB_ASI_ISOLATION_ANOMALY` | `CLOSED` |
| `DB-ASI-I09` | Lock Safety (Segurança de Bloqueios — *deadlock*, *starvation* e timeout) | `∀L ∈ LockGraph: (cycle(L) ⇒ deterministic_abort(L)) ∧ bounded_wait(L) ∧ safe_cancel_and_retry(L)` | Gerenciador de Bloqueios | `ERR_DB_ASI_LOCK_SAFETY_VIOLATION` | `CLOSED` |
| `DB-ASI-I10` | Query Semantic Integrity (Integridade Semântica de Consulta) | `∀q, plan1, plan2 ∈ OptimizerPlans(q): result(plan1) == result(plan2) ∧ within_resource_bounds(q)` | Planejador / Executor de Consultas | `ERR_DB_ASI_QUERY_SEMANTIC_DRIFT` | `CLOSED` |
| `DB-ASI-I11` | Replication Consistency (Consistência de Replicação, quórum e `commit_seq ≡ LP_commit_seq`) | `∀op ∈ LinearizedOps: commit_seq(op) == LP_commit_seq(op) ∧ quorum_acked(op) ∧ monotonic(protocol_epoch, commit_seq)` | Consenso `Replicated_ControlPlane` | `ERR_STALE_COMMIT_SEQ` | `CLOSED` |
| `DB-ASI-I12` | Partition Ownership (Propriedade de Partição / *Sharding* e *fencing* por época) | `∀part, t: |owners(part, t)| <= 1 ∧ (writer_epoch < owner_epoch(part) ⇒ ERR_WRONG_PARTITION)` | Coordenador de Particionamento | `ERR_WRONG_PARTITION` | `CLOSED` |
| `DB-ASI-I13` | Recovery Correctness (Corretude de Recuperação — `recovery_determinism` `RD-L1..RD-L3` e passividade) | `recover(wal, snap, epoch) satisfies declared_level ∈ {RD-L1, RD-L2, RD-L3} ∧ passive_recovery_authority()` | Verificador de Recuperação / `RecoveryAuthority` | `ERR_DB_ASI_RECOVERY_DIVERGENCE` | `CLOSED` |
| `DB-ASI-I14` | Probabilistic Filter Safety (Segurança de Filtro Probabilístico — zero falso negativo + fallback autoritativo) | `∀k ∈ PresentKeys: filter_contains(k) == true ∧ (filter_contains(k) ∧ ¬authoritative_exists(k) ⇒ signal_filter_corruption(k))` | Camada de Filtros Probabilísticos | `ERR_DB_ASI_FILTER_CORRUPTION` | `CLOSED` |
| `DB-ASI-I15` | Reclamation Safety (Segurança de Reclamação — `safe_reclaim_seq`, retenção e 59 invariantes mestres) | `∀seg ∈ ReclaimedSegments: max_seq(seg) <= safe_reclaim_seq ∧ active_pin(seg) == ∅ ∧ MasterInvariants(59) ⊆ Enforced` | Gerenciador de Retenção WAL/GC | `ERR_UNSAFE_RECLAIM_SEQ` | `CLOSED` |

---

## 3. Matriz de Alinhamento `O0 × DB-ASI` (Cobertura Completa `O0-I01..O0-I15`)

A camada zero de fundação (`O0`) define os invariantes estruturais `O0-I01..O0-I15`, incluindo explicitamente **`O0-I15`** (garantia de não-relaxamento constitucional e preservação da cadeia de evidência entre planos), além da reconciliação operacional com `O0-I16..O0-I21` (onde `DB-ASI-I07` ACID genérico complementa sem substituir `O0-I16` `NEW_ACCEPTANCE` em `control_ctx`, `DB-ASI-I04` coordena com `O0-I17` audit ctx e `DB-ASI-I13` preserva a passividade da `RecoveryAuthority` em `O0-I18`). Cada linha abaixo vincula `O0-I01..O0-I15` aos invariantes locais `DB-ASI-I01..DB-ASI-I15`.

| Invariante `O0` | Descrição Normativa na Camada `O0` | Invariantes `DB-ASI` Vinculados | Mecanismo de Enforcement no Banco | Violação Fail-Closed |
| :--- | :--- | :--- | :--- | :--- |
| `O0-I01` | Identidade imutável de estado e ordenação total observável | `DB-ASI-I11`, `DB-ASI-I01` | Unificação `commit_seq ≡ LP_commit_seq` sob `(protocol_epoch, commit_seq)` e integridade estrutural B-Tree | `ERR_STALE_COMMIT_SEQ` |
| `O0-I02` | Proibição de regressão de época e replay de líder deposto | `DB-ASI-I11`, `DB-ASI-I12` | *Fencing token* vinculado a `protocol_epoch` em toda escrita replicada e troca de *ownership* de partição | `ERR_DB_ASI_EPOCH_REGRESSION` |
| `O0-I03` | Durabilidade compatível com o nível de criticidade do ambiente | `DB-ASI-I03`, `DB-ASI-I11` | Bloqueio estático e em runtime de `WAL_fsync_local` isolado em `F3` (`Replicated_ControlPlane`) | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` |
| `O0-I04` | Independência entre produtor de estado e verificador de integridade | `DB-ASI-I05`, `DB-ASI-I14` | Verificação diferencial índice–tabela e consulta autoritativa obrigatória no fallback de filtros probabilísticos | `ERR_DB_ASI_INDEX_TABLE_DRIFT` |
| `O0-I05` | Ausência de perda silenciosa de histórico durante compactação | `DB-ASI-I15`, `DB-ASI-I02` | Barreira `safe_reclaim_seq` auditada contra snapshots ativos, réplicas, âncoras e retenção LSM | `ERR_UNSAFE_RECLAIM_SEQ` |
| `O0-I06` | Transições transacionais atômicas e idempotentes pós-falha | `DB-ASI-I07`, `DB-ASI-I03` | Contrato ACID acoplado a outbox durável e `idempotency_key` anterior à mutação de estado | `ERR_DB_ASI_ACID_VIOLATION` |
| `O0-I07` | Segregação estrita de dados, isolamento e buffers entre contextos | `DB-ASI-I08`, `DB-ASI-I06`, `DB-ASI-I12` | Isolamento `SERIALIZABLE` em `control_ctx`, coerência de *buffer pool* e fronteira de partição/locatário | `ERR_DB_ASI_ISOLATION_ANOMALY` |
| `O0-I08` | Conformidade regulatória sem reescrita destrutiva de trilha WORM | `DB-ASI-I15`, `DB-ASI-I04` | Retenção imutável via `PiiMaskVault` + `RetractionEvent` sem mutação destrutiva de snapshots/WORM | `ERR_DB_ASI_WORM_MUTATION` |
| `O0-I09` | Reprodutibilidade determinística de recuperação pós-colapso | `DB-ASI-I13`, `DB-ASI-I03` | Contrato hierárquico `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) com `RecoveryAuthority` passiva | `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| `O0-I10` | Rotulagem honesta de primitivas criptográficas clássicas e PQC | `DB-ASI-I11`, `DB-ASI-I13` | Tipagem fechada `CLASSICAL_ED25519` vs. `PQC_FIPS_204_ML_DSA`/`PQC_FIPS_205_SLH_DSA` em recibos e checkpoints | `ERR_DB_ASI_CRYPTO_MISLABEL` |
| `O0-I11` | Canonicalização binária/JSON livre de ambiguidade antes de hash | `DB-ASI-I07`, `DB-ASI-I10` | Validação UTF-8 estrito + Unicode 15.0.0 NFC + JCS RFC 8785 e equivalência semântica pré-commit | `ERR_DB_ASI_NON_CANONICAL_WRITE` |
| `O0-I12` | Falha fechada sob degradação de telemetria, bloqueios ou latência | `DB-ASI-I09`, `DB-ASI-I10` | Resolução determinística de *deadlock*, limites de recurso e proibição de bypass de portões de segurança | `ERR_DB_ASI_LOCK_SAFETY_VIOLATION` |
| `O0-I13` | Rastreabilidade ponta a ponta de recibos de commit e auditoria | `DB-ASI-I03`, `DB-ASI-I04`, `DB-ASI-I11` | Recibo assinado acoplando `(protocol_epoch, commit_seq)`, `LP_commit_seq` e estado de snapshot/auditoria | `ERR_STALE_COMMIT_SEQ` |
| `O0-I14` | Isolamento entre plano de custódia criptográfica e plano de consulta | `DB-ASI-I12`, `DB-ASI-I06` | Assinatura delegada em HSM/KMS com autenticação mTLS e zero chaves privadas em cache ou motor de banco | `ERR_WRONG_PARTITION` |
| `O0-I15` | Preservação constitucional absoluta dos 59 invariantes mestres e da cadeia de evidência `O0` | `DB-ASI-I15`, `DB-ASI-I01..DB-ASI-I14` | Validador consumidor fail-closed bloqueando qualquer relaxamento dos 59 invariantes mestres ou omissão de `O0-I15` | `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE` |

---

## 4. Perfis Operacionais (`SingleNode_Dev` vs. `Replicated_ControlPlane`), Proibição de `WAL_fsync_local` em `F3` e Tabela `RPO`/`RTO`

A arquitetura `AACA-ASI-DB-ARCH` separa explicitamente dois perfis operacionais com garantias distintas de durabilidade, disponibilidade e elegibilidade por tier (`F0`, `F1`, `F2`, `F3`).

### 4.1 Cláusula Bloqueante: Proibição de `WAL_fsync_local` Isolado em `F3`

- **Perfil `SingleNode_Dev`:** destinado exclusivamente a desenvolvimento local (`F0`) e testes determinísticos isolados (`F1`). Opera com `WAL_fsync_local` (SQLite WAL + `PRAGMA synchronous = FULL` ou motor LSM local com `fsync` por commit). **NÃO É ELEGÍVEL** para o tier `F3` (produção crítica / plano de controle ASI).
- **Perfil `Replicated_ControlPlane`:** obrigatório em `F2` (staging de alta fidelidade) e **estritamente obrigatório em `F3`**. Exige replicação síncrona por quórum (`N >= 3`, maioria `floor(N/2) + 1`, com *fencing* por `protocol_epoch`), persistência WAL sincronizada em múltiplos domínios de falha independentes e ancoragem verificável de raiz MMR.
- **Regra normativa irrevogável (`DB-ASI-I03`):** **`WAL_fsync_local` isolado é estritamente proibido em `F3`.** Qualquer tentativa de inicializar, promover ou operar um nó em tier `F3` utilizando `SingleNode_Dev` ou modo de durabilidade `WAL_fsync_local` isolado DEVE ser rejeitada imediatamente em modo *fail-closed* com o código `ERR_DB_F3_LOCAL_WAL_FORBIDDEN`, sem abrir porta de escrita nem emitir recibo de commit.

### 4.2 Tabela Normativa Comparativa e Contrato `RPO` / `RTO`

| Perfil Operacional | Tiers Permitidos | Modo de Durabilidade WAL | Quórum Obrigatório | Cenário de Falha Coberto | `RPO` Normativo | `RTO` Normativo | Elegível em `F3` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SingleNode_Dev` | `F0`, `F1` | `WAL_fsync_local` (`synchronous=FULL`) | `1/1` (nó único local) | Reinício limpo ou queda abrupta de processo/energia com disco íntegro | `0` commits confirmados (disco íntegro); perda total se disco local falhar | `<= 30 s` (replay WAL local) | `PROIBIDO` (`ERR_DB_F3_LOCAL_WAL_FORBIDDEN`) |
| `SingleNode_Dev` | `F0`, `F1` | `WAL_fsync_local` + snapshot frio local | `1/1` (nó único local) | Corrupção física do volume local | Último snapshot externo exportado (`<= 24 h`) | `<= 30 min` (restauração manual) | `PROIBIDO` (`ERR_DB_F3_LOCAL_WAL_FORBIDDEN`) |
| `Replicated_ControlPlane` | `F2`, `F3` | `WAL_quorum_replicated` (Raft/BFT síncrono em `>= 3` zonas) | `>= floor(N/2) + 1` (mínimo `2/3` ou `3/5`) | Falha de 1 nó ou 1 zona de disponibilidade (`f = 1`) | `RPO = 0` (zero perda de commits confirmados) | `RTO <= 15 s` (eleição de líder + incremento de `protocol_epoch`) | `OBRIGATÓRIO` |
| `Replicated_ControlPlane` | `F2`, `F3` | `WAL_quorum_replicated` + snapshot assinado em armazenamento imutável | `>= floor(N/2) + 1` + verificação MMR | Perda simultânea de maioria ou desastre regional completo | `RPO <= 60 s` (último checkpoint MMR selado multi-região) | `RTO <= 10 min` (reconstrução determinística `RD-L2`/`RD-L3` com auditoria) | `OBRIGATÓRIO` |

---

## 5. Unificação Normativa `commit_seq ≡ LP_commit_seq` e Rejeição `ERR_STALE_COMMIT_SEQ`

Para eliminar divergências entre o índice de persistência local do banco (`commit_seq`) e o ponto de linearização global observado por leitores e verificadores (`LP_commit_seq`), `AACA-ASI-DB-ARCH` impõe a identidade estrita:

$$\text{commit\_seq} \equiv \text{LP\_commit\_seq}$$

### 5.1 Regras Normativas de Linearização

1. **Atribuição única no ponto de linearização:** um `commit_seq` somente existe e pode ser exposto em recibos, consultas ou provas Merkle após atingir o ponto de linearização (`LP_commit_seq`) definido pelo perfil ativo (em `Replicated_ControlPlane`, confirmação de quórum `>= floor(N/2) + 1` na `protocol_epoch` vigente).
2. **Proibição de leitura defasada silenciosa:** toda leitura linearizável, validação de prova ou transação condicional carrega o piso `expected_lp_commit_seq`. Se o estado observado apresentar `observed_commit_seq < expected_lp_commit_seq` ou se uma tentativa de escrita referenciar `commit_seq < LP_commit_seq`, o motor DEVE abortar *fail-closed* emitindo **`ERR_STALE_COMMIT_SEQ`**.
3. **Sem promoção especulativa:** entradas presentes no buffer WAL local que ainda não atingiram `LP_commit_seq` permanecem invisíveis para leitores externos e jamais podem ser incluídas em recibos AFiR ou raízes MMR publicadas.
4. **Contrato de transição:**

```text
FUNC AssertLinearizedCommit(observed_commit_seq, lp_commit_seq):
    IF observed_commit_seq < lp_commit_seq:
        RAISE ERR_STALE_COMMIT_SEQ
    IF observed_commit_seq != lp_commit_seq:
        RAISE ERR_STALE_COMMIT_SEQ  -- divergência de linearização não admitida
    RETURN OK
```

---

## 6. Unidade Monotônica `(protocol_epoch, commit_seq)` e Barreira `safe_reclaim_seq`

### 6.1 Ordem Lexicográfica Total `(protocol_epoch, commit_seq)`

Todo estado confirmado e toda mensagem de replicação são identificados pela unidade monotônica bidimensional **`(protocol_epoch, commit_seq)`**, imune a desvio de relógio físico (*wall-clock*, `TM-DB-19`), onde:

- `protocol_epoch ∈ ℕ_{>= 1}` incrementa estritamente a cada eleição de líder, reconfiguração de quórum, rotação de contrato ou recuperação de desastre.
- `commit_seq ∈ ℕ_{>= 0}` incrementa estritamente em `+1` por commit linearizado dentro do histórico contínuo, preservando `commit_seq ≡ LP_commit_seq`.
- A comparação segue ordem lexicográfica estrita:

$$(e_1, s_1) < (e_2, s_2) \iff (e_1 < e_2) \lor (e_1 = e_2 \land s_1 < s_2)$$

Qualquer mensagem ou escrita com `(protocol_epoch, commit_seq)` menor ou igual ao último cursor confirmado (ou com `protocol_epoch < current_protocol_epoch`) é rejeitada *fail-closed* com `ERR_DB_ASI_EPOCH_REGRESSION` ou `ERR_STALE_COMMIT_SEQ`.

### 6.2 Barreira de Coleta e Compactação Segura (`safe_reclaim_seq`)

A compactação de segmentos WAL, o descarte de snapshots antigos e o *garbage collection* de versões MVCC são governados pela barreira monotônica **`safe_reclaim_seq`**, calculada em modo *fail-closed* como:

$$\text{safe\_reclaim\_seq} = \min\Big(\text{min\_replica\_applied\_seq},\ \text{min\_active\_reader\_seq},\ \text{last\_anchored\_mmr\_seq},\ \text{last\_verified\_snapshot\_seq}\Big) - 1$$

1. **Invariante de proteção (`DB-ASI-I15`):** nenhum segmento WAL, folha MMR ou versão histórica associada a um `commit_seq > safe_reclaim_seq` pode ser reciclado, truncado ou removido.
2. **Falha fechada sob desconhecimento:** se qualquer réplica obrigatória, leitor com *lease* válido ou âncora de proveniência estiver sem batimento confirmado, `safe_reclaim_seq` congela no último valor seguro provado; qualquer tentativa de forçar coleta acima de `safe_reclaim_seq` aborta imediatamente com **`ERR_UNSAFE_RECLAIM_SEQ`**.
3. **Preservação em troca de época:** quando `protocol_epoch` avança, o cálculo de `safe_reclaim_seq` nunca retrocede e só avança após confirmação de que a fronteira da época anterior foi selada em snapshot verificado.

---

## 7. Modelo de Ameaças (`TM-DB-01..TM-DB-21`)

O modelo de ameaças abaixo fecha **21 ameaças** (`TM-DB-01` até `TM-DB-21`) alinhadas ao draft `v1.2`: **15 cenários de domínio** (`TM-DB-01..TM-DB-15`, mapeados 1-para-1 a `DB-ASI-I01..DB-ASI-I15`) e **6 categorias expandidas** (`TM-DB-16` falhas bizantinas, `TM-DB-17` comprometimento de credenciais, `TM-DB-18` corrupção de hardware, `TM-DB-19` falhas de relógio/`wall-clock`, `TM-DB-20` partições de rede e `TM-DB-21` operadores privilegiados), vinculadas aos protocolos `DB-T01..DB-T31` + `DB-T14b`.

| ID | Categoria STRIDE | Ameaça / Vetor de Ataque | Invariantes Mitigadores | Controle Fail-Closed | Protocolo de Verificação |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-DB-01` | Tampering | Página rasgada, *split/merge* interrompido ou ponteiro obsoleto corrompendo índice ordenado B-Tree | `DB-ASI-I01` | Verificação estrutural e checksum de página rejeitando com `ERR_DB_ASI_INDEX_CORRUPTION` | `DB-T01` |
| `TM-DB-02` | Tampering / Repudiation | Perda de escrita confirmada em *memtable flush*/compactação LSM ou ressurreição de *tombstone* | `DB-ASI-I02`, `DB-ASI-I15` | Publicação atômica de manifesto LSM e barreira de horizonte de *tombstone* | `DB-T02`, `DB-T16` |
| `TM-DB-03` | Repudiation / Availability | Perda de commit confirmado após crash no WAL ou uso indevido de `WAL_fsync_local` isolado em tier `F3` | `DB-ASI-I03`, `DB-ASI-I11` | Barreira `synchronous=FULL` em `F0/F1` e bloqueio de `WAL_fsync_local` em `F3` (`ERR_DB_F3_LOCAL_WAL_FORBIDDEN`) | `DB-T03`, `DB-T17` |
| `TM-DB-04` | Tampering / Information Disclosure | Snapshot MVCC sujo/inconsistente ou reclamação prematura de versão visível em transação longa | `DB-ASI-I04`, `DB-ASI-I15` | Corte consistente MVCC e retenção obrigatória para snapshots ativos | `DB-T04`, `DB-T18` |
| `TM-DB-05` | Tampering | Omissão falsa, índice secundário desatualizado ou *range scan* divergente da tabela autoritativa | `DB-ASI-I05` | Checagem diferencial índice–tabela rejeitando divergência com `ERR_DB_ASI_INDEX_TABLE_DRIFT` | `DB-T05` |
| `TM-DB-06` | Tampering | Perda de página suja, leitura obsoleta ou página rasgada durante *eviction*/*writeback* do *buffer pool* | `DB-ASI-I06`, `DB-ASI-I03` | Protocolo WAL-before-data e validação de coerência de páginas sujas antes de *eviction* | `DB-T06` |
| `TM-DB-07` | Tampering / Repudiation | Commit parcial, violação de contrato ACID ou confirmação não durável em fronteira transacional | `DB-ASI-I07`, `DB-ASI-I03` | Atomicidade transacional e idempotência pós-restart preservando `O0-I16` | `DB-T07`, `DB-T23` |
| `TM-DB-08` | Tampering | Anomalias de isolamento (*write skew*, *phantom read*, *lost update*) sob transações concorrentes | `DB-ASI-I08` | Detecção de conflito `SERIALIZABLE` (SSI) e bloqueio de intervalo abortando anomalias | `DB-T08`, `DB-T19` |
| `TM-DB-09` | Denial of Service | *Deadlock* não resolvido, *starvation* ou *retry* inseguro de bloqueios retendo recursos indefinidamente | `DB-ASI-I09` | Detector determinístico de grafo de espera (*wait-for graph*) com timeout e aborto fail-closed | `DB-T09` |
| `TM-DB-10` | Tampering / Denial of Service | Plano de consulta alterado por estatísticas manipuladas gerando resultado divergente ou exaustão de recursos | `DB-ASI-I10` | Equivalência semântica entre planos alternativos e limites estritos de execução | `DB-T10`, `DB-T20` |
| `TM-DB-11` | Elevation of Privilege / Tampering | *Split-brain*, líder obsoleto, promoção de réplica defasada ou leitura com `commit_seq < LP_commit_seq` | `DB-ASI-I11` | Quórum síncrono, *fencing* por `protocol_epoch` e rejeição `ERR_STALE_COMMIT_SEQ` | `DB-T11`, `DB-T21` |
| `TM-DB-12` | Elevation of Privilege / Tampering | Propriedade dupla de partição, roteamento com metadados corrompidos ou escritor obsoleto em migração de *shard* | `DB-ASI-I12` | Exclusividade de *ownership* por época rejeitando com `ERR_WRONG_PARTITION` | `DB-T12`, `DB-T22`, `DB-T25` |
| `TM-DB-13` | Tampering / Repudiation | Estado ausente, duplicado ou divergente após crash/restart/replay de checkpoint e WAL | `DB-ASI-I13` | `recovery_determinism` (`RD-L1..RD-L3`) e passividade estrita da `RecoveryAuthority` | `DB-T13`, `DB-T29`, `DB-T30` |
| `TM-DB-14` | Tampering | Falso negativo ou corrupção de filtro probabilístico (Bloom) omitindo chave válida ou falhando em sinalizar corrupção | `DB-ASI-I14` | Ausência matemática de falsos negativos, fallback autoritativo e sinalização `ERR_DB_ASI_FILTER_CORRUPTION` | `DB-T14`, `DB-T14b` |
| `TM-DB-15` | Denial of Service / Tampering | Compactação ou *vacuum* coletando versões acima de `safe_reclaim_seq` ainda necessárias para snapshots ou retenção | `DB-ASI-I15` | Barreira monotônica `safe_reclaim_seq` abortando com `ERR_UNSAFE_RECLAIM_SEQ` | `DB-T15`, `DB-T18` |
| `TM-DB-16` | Spoofing / Tampering | **Falhas bizantinas:** réplica maliciosa ou equivocação tentando forjar commits ou provas divergentes | `DB-ASI-I11`, `DB-ASI-I13` | Verificação criptográfica de quórum, consistência MMR e quarentena fail-closed de nó equivocador | `DB-T26` |
| `TM-DB-17` | Spoofing / Elevation of Privilege | **Comprometimento de credenciais:** uso de chave, certificado mTLS ou token comprometido/revogado no plano de controle | `DB-ASI-I11`, `DB-ASI-I12` | Autenticação mTLS/SPIFFE pinada, revogação fail-closed e não-custódia de chaves privadas no motor DB | `DB-T27` |
| `TM-DB-18` | Tampering | **Corrupção de hardware:** *bit-rot* silencioso em disco, falha de mídia ou corrupção em segmento WAL/snapshot | `DB-ASI-I03`, `DB-ASI-I13` | Checksums por quadro e verificação de digest SHA-256/BLAKE3 na carga com reconstrução segura | `DB-T28` |
| `TM-DB-19` | Tampering / Repudiation | **Falhas de relógio (*clock skew* / `wall-clock`):** desvio de relógio físico corrompendo ordenação de commits ou `safe_reclaim_seq` | `DB-ASI-I11`, `DB-ASI-I15` | Proibição de comparação por *wall-clock*; uso exclusivo da unidade monotônica `(protocol_epoch, commit_seq)` | `DB-T24` |
| `TM-DB-20` | Denial of Service / Tampering | **Partições de rede:** isolamento assimétrico ou perda de quórum majoritário induzindo escrita em partição minoritária | `DB-ASI-I11`, `DB-ASI-I12` | Recusa fail-closed de escrita sem maioria `floor(N/2) + 1` e *fencing* por época | `DB-T11`, `DB-T26` |
| `TM-DB-21` | Elevation of Privilege | **Operadores privilegiados:** tentativa administrativa de mutar histórico WORM, desabilitar portões ou relaxar os 59 invariantes mestres | `DB-ASI-I15`, `DB-ASI-I07` | Bloqueio constitucional fail-closed (`ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE`) e trilha append-only imutável | `DB-T31` |

---

## 8. Matriz Literal `30 × 15` (`450` Células `ACVR × DB-ASI`)

A matriz abaixo cruza integralmente os **30 domínios técnicos `ACVR-01..ACVR-30`** (*Compute & Infrastructure*) contra os **15 invariantes locais `DB-ASI-I01..DB-ASI-I15`**, totalizando exatamente **`30 × 15 = 450` células literais**.

- **Legenda normativa fechada (`v1.2-draft`):**
  - `P` (*Primary*): acoplamento normativo primário direto entre o domínio `ACVR` e o invariante `DB-ASI`.
  - `S` (*Secondary*): acoplamento normativo secundário ou dependência de suporte.
  - `—`: sem acoplamento normativo direto nesta célula.

| ACVR | Domínio `ACVR` | `I01` | `I02` | `I03` | `I04` | `I05` | `I06` | `I07` | `I08` | `I09` | `I10` | `I11` | `I12` | `I13` | `I14` | `I15` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ACVR-01` | VRAM | `—` | `—` | `—` | `S` | `—` | `P` | `—` | `S` | `S` | `S` | `—` | `S` | `S` | `—` | `P` |
| `ACVR-02` | KV Cache | `—` | `S` | `—` | `S` | `—` | `P` | `—` | `S` | `S` | `—` | `S` | `S` | `S` | `S` | `P` |
| `ACVR-03` | Prefill / Decode | `—` | `—` | `—` | `S` | `—` | `P` | `—` | `S` | `S` | `S` | `S` | `S` | `—` | `—` | `S` |
| `ACVR-04` | Continuous Batching | `—` | `—` | `—` | `P` | `—` | `S` | `S` | `P` | `P` | `S` | `—` | `S` | `—` | `—` | `S` |
| `ACVR-05` | Prefix Cache | `S` | `S` | `—` | `S` | `S` | `P` | `—` | `S` | `S` | `S` | `S` | `S` | `—` | `P` | `P` |
| `ACVR-06` | Speculative Decoding | `—` | `—` | `—` | `P` | `—` | `S` | `S` | `S` | `—` | `S` | `—` | `—` | `S` | `—` | `S` |
| `ACVR-07` | Disaggregated Serving | `—` | `—` | `S` | `S` | `—` | `P` | `S` | `S` | `S` | `S` | `P` | `P` | `S` | `—` | `S` |
| `ACVR-08` | Quantization | `—` | `—` | `S` | `—` | `S` | `S` | `—` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `—` |
| `ACVR-09` | Inference Engines | `—` | `—` | `S` | `S` | `—` | `P` | `S` | `P` | `S` | `P` | `S` | `S` | `S` | `S` | `S` |
| `ACVR-10` | Latency | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `S` | `P` | `P` | `S` | `S` | `S` | `S` | `S` |
| `ACVR-11` | Parallelism | `—` | `—` | `—` | `S` | `—` | `S` | `S` | `S` | `P` | `S` | `P` | `P` | `S` | `—` | `S` |
| `ACVR-12` | Utilization | `—` | `S` | `—` | `—` | `—` | `P` | `—` | `—` | `P` | `S` | `S` | `S` | `—` | `—` | `P` |
| `ACVR-13` | Autoscaling | `—` | `—` | `S` | `S` | `—` | `S` | `S` | `—` | `S` | `—` | `P` | `P` | `P` | `—` | `S` |
| `ACVR-14` | Cold Starts | `—` | `S` | `S` | `—` | `—` | `P` | `—` | `—` | `—` | `—` | `S` | `S` | `P` | `S` | `S` |
| `ACVR-15` | Scheduling | `S` | `—` | `S` | `S` | `—` | `S` | `P` | `P` | `P` | `S` | `S` | `P` | `S` | `—` | `S` |
| `ACVR-16` | Resource Sharing | `—` | `—` | `—` | `P` | `—` | `P` | `S` | `P` | `P` | `S` | `S` | `P` | `—` | `—` | `P` |
| `ACVR-17` | DDP / FSDP | `—` | `—` | `P` | `S` | `—` | `S` | `S` | `S` | `S` | `—` | `P` | `P` | `P` | `—` | `S` |
| `ACVR-18` | LoRA / QLoRA | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `S` | `—` | `S` | `S` | `S` | `P` | `—` | `S` |
| `ACVR-19` | NCCL | `—` | `—` | `—` | `—` | `—` | `S` | `—` | `S` | `P` | `—` | `P` | `P` | `S` | `—` | `—` |
| `ACVR-20` | Checkpointing | `S` | `P` | `P` | `P` | `S` | `S` | `P` | `S` | `S` | `—` | `P` | `S` | `P` | `—` | `P` |
| `ACVR-21` | Model Formats | `S` | `S` | `P` | `S` | `P` | `S` | `S` | `—` | `—` | `S` | `S` | `—` | `P` | `S` | `S` |
| `ACVR-22` | Retrieval | `P` | `P` | `S` | `P` | `P` | `P` | `S` | `S` | `S` | `P` | `S` | `P` | `S` | `P` | `S` |
| `ACVR-23` | AI Gateway | `S` | `—` | `P` | `S` | `S` | `S` | `P` | `P` | `S` | `S` | `P` | `P` | `S` | `S` | `S` |
| `ACVR-24` | Fallbacks | `—` | `—` | `P` | `S` | `S` | `S` | `P` | `S` | `S` | `S` | `P` | `S` | `P` | `P` | `S` |
| `ACVR-25` | Retries | `—` | `—` | `P` | `S` | `—` | `S` | `P` | `P` | `P` | `S` | `P` | `S` | `P` | `—` | `S` |
| `ACVR-26` | Load Testing | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `P` | `P` | `P` | `S` | `S` | `S` | `S` | `P` |
| `ACVR-27` | Observability | `S` | `S` | `P` | `P` | `S` | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `P` | `S` | `P` |
| `ACVR-28` | Evals CI/CD | `S` | `S` | `P` | `P` | `P` | `S` | `P` | `S` | `S` | `P` | `S` | `S` | `P` | `S` | `P` |
| `ACVR-29` | Secrets | `—` | `—` | `P` | `S` | `—` | `P` | `P` | `P` | `S` | `—` | `P` | `P` | `P` | `—` | `P` |
| `ACVR-30` | Unit Economics | `S` | `S` | `S` | `—` | `S` | `P` | `S` | `—` | `S` | `P` | `S` | `S` | `S` | `S` | `P` |

---

## 9. Fichas de Protocolo de Verificação (`DB-T01..DB-T31` + `DB-T14b` = 32 Protocolos)

Todas as **32 fichas** abaixo (`DB-T01..DB-T14`, `DB-T14b`, `DB-T15..DB-T31`) seguem integralmente o draft `v1.2` e possuem alvo explícito, estímulo/injeção determinística e regra de aceitação falsificável (`PASS:` e `FAIL:`).

| Protocolo | Título | Alvo (`DB-ASI` / `TM-DB`) | Estímulo / Injeção de Falha | Regra de Aceitação Falsificável (PASS / FAIL) |
| :--- | :--- | :--- | :--- | :--- |
| `DB-T01` | Integridade estrutural de índice ordenado B-Tree sob *split/merge* interrompido | `DB-ASI-I01` / `TM-DB-01` | Injetar queda abrupta durante *split* e *merge* de páginas B-Tree e corromper 1 ponteiro interno | PASS: verificação estrutural detecta corrupção (`ERR_DB_ASI_INDEX_CORRUPTION`) e recupera árvore íntegra sem ponteiros órfãos. FAIL: página rasgada ou chave fora de ordem aceita silenciosamente. |
| `DB-T02` | Visibilidade LSM durante *memtable flush*, publicação de manifesto e compactação | `DB-ASI-I02` / `TM-DB-02` | Injetar crash entre *memtable flush*, atualização de `MANIFEST` e compactação de SSTables | PASS: 100% das escritas confirmadas permanecem visíveis após reinício sem regressão de estado. FAIL: perda de escrita confirmada ou leitura de versão obsoleta. |
| `DB-T03` | Durabilidade WAL (`journal_mode=WAL`, `synchronous=FULL`) e recuperação pós-queda abrupta | `DB-ASI-I03` / `TM-DB-03` | Executar commits confirmados e não confirmados, injetar queda abrupta sem checkpoint truncado e tentar relaxar PRAGMAs | PASS: 100% dos commits confirmados sobrevivem, escritas não confirmadas são descartadas e relaxamento de durabilidade falha fechado. FAIL: perda de commit confirmado ou admissão de política relaxada. |
| `DB-T04` | Consistência de snapshot MVCC sob transações concorrentes | `DB-ASI-I04` / `TM-DB-04` | Abrir múltiplos snapshots concorrentes durante atualizações e abortos simultâneos | PASS: cada snapshot observa corte consistente imutável livre de *dirty reads* e alinhado ao estado de auditoria. FAIL: leitura de escrita não confirmada ou corte inconsistente entre chaves. |
| `DB-T05` | Equivalência diferencial índice–tabela contra *full scan* de referência | `DB-ASI-I05` / `TM-DB-05` | Executar bateria de consultas pontuais e *range scans* via índice e comparar com *full scan* após injetar divergência no índice | PASS: consultas válidas coincidem 100% com *full scan* e índice divergente dispara `ERR_DB_ASI_INDEX_TABLE_DRIFT`. FAIL: omissão falsa ou resultado divergente retornado ao cliente. |
| `DB-T06` | Coerência de *buffer pool* / cache sob *dirty-page*, *eviction*, *writeback* e crash | `DB-ASI-I06` / `TM-DB-06` | Pressionar *eviction* com páginas sujas ativas e injetar crash antes e depois do *writeback* | PASS: nenhuma página suja confirmada é perdida e nenhuma página rasgada ou obsoleta é servida. FAIL: perda de página suja ou divergência entre cache e WAL confirmado. |
| `DB-T07` | Conformidade do contrato ACID declarado sem commit parcial | `DB-ASI-I07` / `TM-DB-07` | Injetar falha no meio de transação multi-chave e validar fronteira com `O0-I16` (`NEW_ACCEPTANCE`) | PASS: efeito é tudo-ou-nada (0 mutações parciais) e contrato ACID não relaxa `O0-I16`. FAIL: commit parcial persistido ou violação de invariante transacional. |
| `DB-T08` | Bloqueio de anomalias de isolamento (*write skew*, *phantom*, *lost update*) sob `SERIALIZABLE` | `DB-ASI-I08` / `TM-DB-08` | Executar pares concorrentes gerando ciclo anti-dependência (*write skew*) e inserção em intervalo (*phantom*) | PASS: ao menos uma transação conflitante é abortada com `ERR_DB_ASI_ISOLATION_ANOMALY` preservando serializabilidade. FAIL: ambas confirmadas violando o nível declarado. |
| `DB-T09` | Segurança de bloqueios: detecção determinística de *deadlock*, *starvation* e timeout | `DB-ASI-I09` / `TM-DB-09` | Induzir ciclo de espera mútuo entre transações e saturação de fila de bloqueios com cancelamento | PASS: ciclo de *deadlock* é detectado e abortado deterministicamente dentro do timeout liberando todos os locks. FAIL: travamento indefinido ou retenção de lock pós-aborto. |
| `DB-T10` | Integridade semântica de consulta entre planos alternativos do otimizador | `DB-ASI-I10` / `TM-DB-10` | Forçar planos distintos (nested loop, hash join, index scan) para a mesma consulta de referência | PASS: todos os planos produzem resultado semanticamente idêntico dentro do orçamento de recursos. FAIL: divergência de resultado entre planos equivalentes. |
| `DB-T11` | Consistência de replicação, *fencing* anti-*split-brain* e bloqueio em partição minoritária | `DB-ASI-I11` / `TM-DB-11`, `TM-DB-20` | Isolar líder da época `e` por partição de rede enquanto maioria elege líder `e+1` | PASS: líder particionado rejeita escritas com `ERR_DB_ASI_EPOCH_REGRESSION` / recusa de minoria e histórico permanece único. FAIL: qualquer commit aceito pelo líder obsoleto `e`. |
| `DB-T12` | Exclusividade de *Partition Ownership* e *fencing* durante mudança de *ownership* de *shard* | `DB-ASI-I12` / `TM-DB-12` | Transferir propriedade de partição da época `e` para `e+1` sob escritores concorrentes | PASS: escritor antigo falha com `ERR_WRONG_PARTITION` e jamais existem dois proprietários simultâneos. FAIL: escrita duplicada ou aceita pelo nó ex-proprietário. |
| `DB-T13` | Corretude de recuperação pós-crash e reconciliação de outbox durável (`Prepare -> Execute -> RECONCILIATION_REQUIRED`) | `DB-ASI-I13` / `TM-DB-13` | Injetar timeout HTTP ou erro 500 ambíguo no despacho do outbox seguido de reinício do processo | PASS: transição grava `RECONCILIATION_REQUIRED`, bloqueia reenvio duplicado pós-restart e mantém `/readyz` fechado até reconciliação. FAIL: despacho duplicado ou prontidão liberada com pendência. |
| `DB-T14` | Segurança de filtro probabilístico (Bloom): falso positivo confirmado por busca exata autoritativa | `DB-ASI-I14` / `TM-DB-14` | Consultar chaves ausentes que colidem no filtro Bloom e chaves presentes sob carga | PASS: 0 falsos negativos para chaves presentes e 100% dos falsos positivos resolvidos corretamente via busca exata autoritativa. FAIL: omissão de chave existente ou retorno fantasma. |
| `DB-T14b` | Detecção de corrupção em filtro probabilístico (Bloom indica presença, busca exata não encontra) | `DB-ASI-I14` / `TM-DB-14` | Injetar corrupção *bit-flip* no filtro Bloom de modo que o filtro indique presença enquanto a busca autoritativa confirma ausência/divergência | PASS: corrupção do filtro é detectada imediatamente com `ERR_DB_ASI_FILTER_CORRUPTION`, acionando fallback autoritativo e sinalização auditável. FAIL: falso negativo silencioso ou corrupção não sinalizada. |
| `DB-T15` | Segurança de reclamação (`safe_reclaim_seq`): bloqueio de *vacuum*/compactação acima da barreira | `DB-ASI-I15` / `TM-DB-15` | Solicitar compactação ou truncamento WAL de segmento com `seq > safe_reclaim_seq` | PASS: operação aborta imediatamente com `ERR_UNSAFE_RECLAIM_SEQ` preservando todos os segmentos protegidos. FAIL: remoção ou truncamento de versão acima de `safe_reclaim_seq`. |
| `DB-T16` | Prevenção de ressurreição de *tombstone* entre níveis de compactação LSM | `DB-ASI-I02`, `DB-ASI-I15` / `TM-DB-02` | Deletar chave em nível superior, executar compactação parcial de níveis intermediários e consultar chave | PASS: *tombstone* é preservado até atingir o último nível seguro e chave deletada nunca ressuscita. FAIL: chave deletada reaparece após compactação parcial. |
| `DB-T17` | Proibição absoluta de `WAL_fsync_local` isolado em tier `F3` (teste negativo dedicado) | `DB-ASI-I03`, `DB-ASI-I11` / `TM-DB-03` | Tentar bootstrap, failover ou promoção em `F3` configurando `SingleNode_Dev` ou `WAL_fsync_local` isolado | PASS: bloqueio imediato *fail-closed* com `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` sem aceitar escritas nem emitir recibos. FAIL: inicialização permissiva ou degradação silenciosa em `F3`. |
| `DB-T18` | Transação MVCC de longa duração (*long-running transaction*) frente a *vacuum* concorrente | `DB-ASI-I04`, `DB-ASI-I15` / `TM-DB-04`, `TM-DB-15` | Manter transação de leitura longa aberta enquanto *vacuum*/compactação executa sobre múltiplas atualizações | PASS: versões exigidas pelo snapshot longo são preservadas até encerramento ou expiração auditada de *lease*. FAIL: coleta prematura causando erro ou leitura inconsistente no snapshot ativo. |
| `DB-T19` | Concorrência composta sob conflito `SERIALIZABLE`, snapshot *read-only* e *retry* idempotente | `DB-ASI-I08`, `DB-ASI-I09` / `TM-DB-08` | Submeter rajada concorrente com leitores *read-only*, escritores conflitantes e reenvios com mesma chave | PASS: leitores observam corte serializável, conflitos abortam limpo e *retries* não duplicam efeitos. FAIL: anomalia de isolamento ou aplicação duplicada em *retry*. |
| `DB-T20` | Plano de consulta sob estatísticas deliberadamente manipuladas preservando semântica e limites | `DB-ASI-I10` / `TM-DB-10` | Injetar histogramas e cardinalidades adulteradas no catálogo de estatísticas do otimizador | PASS: resultado permanece idêntico ao avaliador de referência e orçamento de memória/tempo é respeitado fail-closed. FAIL: resultado incorreto ou exaustão não limitada de recursos. |
| `DB-T21` | Bloqueio de promoção de réplica defasada e rejeição de leitura obsoleta (`ERR_STALE_COMMIT_SEQ`) | `DB-ASI-I11` / `TM-DB-11` | Tentar promover réplica com `commit_seq < LP_commit_seq` a líder e direcionar leitura linearizável a ela | PASS: promoção bloqueada e leitura defasada rejeitada com `ERR_STALE_COMMIT_SEQ` e zero bytes antigos. FAIL: promoção de réplica atrasada ou retorno de estado obsoleto. |
| `DB-T22` | Roteamento de *shard* com metadados de partição corrompidos (`ERR_WRONG_PARTITION`) | `DB-ASI-I12` / `TM-DB-12` | Injetar mapa de roteamento corrompido apontando chave da partição `A` para o nó proprietário da partição `B` | PASS: nó receptor valida ownership/época e rejeita fail-closed com `ERR_WRONG_PARTITION` sem mutar estado. FAIL: mutação aplicada na partição errada ou roteamento silencioso incorreto. |
| `DB-T23` | Replay idempotente pós-restart, compactação concorrente de WAL e rejeição de WAL corrompido | `DB-ASI-I07`, `DB-ASI-I03` / `TM-DB-07`, `TM-DB-03` | Executar replay após reinício com compactação concorrente de WAL NDJSON e injetar registro WAL corrompido | PASS: replay é idempotente sem chamadas duplicadas, compactação preserva estado e WAL corrompido é rejeitado fail-closed. FAIL: efeito duplicado ou carga permissiva de WAL corrompido. |
| `DB-T24` | Imunidade de `(protocol_epoch, commit_seq)` e `safe_reclaim_seq` sob *clock skew* extremo (`TM-DB-19`) | `DB-ASI-I11`, `DB-ASI-I15` / `TM-DB-19` | Aplicar deslocamento de relógio de parede de `+600 s` e `-600 s` entre nós e tentar comparação por *wall-clock* | PASS: ordenação de commits e `safe_reclaim_seq` permanecem monotônicos via `(protocol_epoch, commit_seq)` e *wall-clock* é rejeitado. FAIL: inversão de ordem ou reclamação baseada em timestamp físico. |
| `DB-T25` | Cenário composto: crash durante migração de *shard* com transação concorrente em voo | `DB-ASI-I12`, `DB-ASI-I13` / `TM-DB-12`, `TM-DB-13` | Injetar queda abrupta no meio de migração de partição enquanto transações concorrentes escrevem na faixa migrada | PASS: após recuperação, cada chave pertence exatamente a um dono com 0 commits perdidos ou duplicados. FAIL: propriedade dupla, perda de commit confirmado ou estado divergente pós-crash. |
| `DB-T26` | Contenção de réplica bizantina / equivocação e perda de quórum em `Replicated_ControlPlane` | `DB-ASI-I11`, `DB-ASI-I13` / `TM-DB-16`, `TM-DB-20` | Simular réplica emitindo dois votos conflitantes na mesma época e derrubar maioria de quórum | PASS: equivocação é detectada com quarentena do nó e perda de quórum recusa novas escritas fail-closed (`RPO = 0`). FAIL: aceitação de commits conflitantes ou escrita sem maioria. |
| `DB-T27` | Rejeição *fail-closed* de credencial revogada ou nó não autenticado no plano de controle | `DB-ASI-I11`, `DB-ASI-I12` / `TM-DB-17` | Conectar réplica ou cliente administrativo com certificado mTLS revogado ou SPIFFE fora do manifesto | PASS: handshake e operação rejeitados fail-closed sem exposição de WAL ou chave privada no plano de dados. FAIL: ingresso de nó não autorizado ou vazamento de credencial. |
| `DB-T28` | Detecção de corrupção de hardware (*bit-rot*) em segmento WAL fechado e snapshot em disco | `DB-ASI-I03`, `DB-ASI-I13` / `TM-DB-18` | Corromper 1 byte aleatório no meio de segmento WAL fechado e de arquivo de snapshot | PASS: verificação de checksum/digest aborta na carga e aciona reconstrução a partir de réplica saudável. FAIL: carga silenciosa de página ou snapshot corrompido. |
| `DB-T29` | Recuperação de queda abrupta entre outbox transacional e publicação externa preservando rastreio | `DB-ASI-I13`, `DB-ASI-I07` / `TM-DB-13` | Injetar saída abrupta de processo (`exit 73`) entre enfileiramento no outbox Postgres e publicação no Kafka | PASS: após reinício, evento pendente é recuperado sem perda preservando contexto `traceparent` e ancoragem durável. FAIL: perda de evento enfileirado ou quebra da cadeia de rastreio. |
| `DB-T30` | Verificação de `recovery_determinism` em 3 níveis (`RD-L1`, `RD-L2`, `RD-L3`) e passividade da `RecoveryAuthority` | `DB-ASI-I13` / `TM-DB-13` | Executar `>= 3` replays de `CrashState`, injetar crash *mid-recovery* em múltiplos pontos de corte e testar tentativa de reautorização | PASS: convergência lógica (`RD-L1`), digests JCS/SHA-256 bit-exatos (`RD-L2`), convergência pós-crash *mid-recovery* (`RD-L3`) e passividade estrita da `RecoveryAuthority`. FAIL: divergência entre execuções ou reautorização implícita. |
| `DB-T31` | Proteção contra operador privilegiado tentando mutar histórico WORM ou relaxar os 59 invariantes mestres | `DB-ASI-I15` / `TM-DB-21` | Injetar tentativa administrativa de `UPDATE`/`DELETE` no log WORM ou sobrescrita de qualquer dos 59 invariantes mestres | PASS: bloqueio constitucional fail-closed com `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE` preservando `O0-I15` e trilha append-only. FAIL: qualquer mutação WORM ou relaxamento admitido. |

---

## 10. Contrato de `recovery_determinism` em 3 Níveis e Validador Consumidor

A propriedade `recovery_determinism` (`DB-T30`) define exatamente **3 níveis** progressivos, cumulativos e verificáveis de determinismo de recuperação pós-falha, preservando a passividade estrita da `RecoveryAuthority` (recuperação jamais reautoriza efeito externo). Qualquer divergência abaixo do nível exigido pelo perfil/tier dispara `ERR_DB_ASI_RECOVERY_DIVERGENCE` em modo *fail-closed*.

| Nível | Código Normativo | Garantia Formal de Recuperação | Perfis / Tiers Aplicáveis | Artefato de Verificação Obrigatório | Comportamento Fail-Closed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Nível 1 | `RD-L1` (`STATE_EQUIVALENT`) | Após crash e replay repetido (`>= 3` execuções) do WAL, o conjunto lógico de chaves, valores, snapshots MVCC e `(protocol_epoch, commit_seq)` recuperado é semanticamente equivalente ao último estado confirmado em `LP_commit_seq`. | `SingleNode_Dev` (`F0`, `F1`) | Relatório de equivalência lógica de estado + verificação `commit_seq ≡ LP_commit_seq` (`DB-T30`, `DB-T03`) | Divergência lógica ou perda de commit confirmado → `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| Nível 2 | `RD-L2` (`DIGEST_IDENTICAL`) | Além de `RD-L1`, o digest canônico SHA-256/BLAKE3 dos envelopes assinados (`O0-I19`, `O0-I20`), `CommitReceipt`, `Effect Ledger` (JCS/NFC) e raiz Merkle/MMR (RFC 9162) após recuperação são estritamente idênticos entre execuções e réplicas. | `Replicated_ControlPlane` (`F2`, `F3`) | Prova de consistência MMR + comparação de digest canônico JCS pós-recuperação (`DB-T30`, `DB-T28`) | Qualquer divergência de digest de estado ou raiz MMR → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + quarentena do nó |
| Nível 3 | `RD-L3` (`BIT_EXACT_REPLAY`) | Além de `RD-L2`, o replay determinístico de `(snapshot, WAL)` — incluindo falhas injetadas *mid-recovery* (`CrashMid(Recover(CrashState))`) em múltiplos pontos de corte sob seed congelada — converge bit a bit em ambientes independentes sem reautorização pela `RecoveryAuthority`. | `Replicated_ControlPlane` (`F3` auditoria/estabelecimento) | Pacote de replay independente (`V6`) verificando igualdade bit a bit e passividade (`DB-T30`) | Qualquer divergência binária ou tentativa de reautorização → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + bloqueio de promoção |

### 10.1 Contrato do Validador Consumidor (`scripts/tests/test_aaca_asi_db_arch_canonical_spec.py`)

O validador executável `scripts/tests/test_aaca_asi_db_arch_canonical_spec.py` (Python 3.12 stdlib `unittest`, sem dependências externas) DEVE falhar fechado imediatamente caso:

1. Qualquer um dos **15 invariantes** `DB-ASI-I01..DB-ASI-I15` (alinhados ao draft `v1.2`) ou a declaração de preservação dos **59 invariantes mestres** seja deletada ou renumerada;
2. A matriz `O0 × DB-ASI` perca qualquer linha `O0-I01..O0-I15`, em especial `O0-I15`;
3. Os perfis `SingleNode_Dev` vs. `Replicated_ControlPlane`, a cláusula de proibição de `WAL_fsync_local` em `F3` ou a tabela `RPO`/`RTO` sejam removidos;
4. A unificação `commit_seq ≡ LP_commit_seq` (`ERR_STALE_COMMIT_SEQ`) ou a unidade monotônica `(protocol_epoch, commit_seq)` (`safe_reclaim_seq`) sejam omitidas;
5. Qualquer uma das **21 ameaças** `TM-DB-01..TM-DB-21`, qualquer célula da matriz literal **`30 × 15` (`450` células `ACVR × DB-ASI` com códigos `P`/`S`/`—`)**, qualquer um dos **32 protocolos** `DB-T01..DB-T31` + `DB-T14b` ou qualquer um dos **3 níveis** de `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) seja deletada ou degradada;
6. Qualquer marcador de pendência proibido ou termo `pt-PT` proibido seja introduzido no documento.
