# Especificação Canônica `AACA-ASI-DB-ARCH v1.2-draft` (Arquitetura de Banco de Dados ASI-Grade)

- **Identificador canônico:** `AACA-ASI-DB-ARCH`
- **Versão consolidada:** `v1.2-draft` *(consolidação normativa única da arquitetura de persistência, linearização, replicação e recuperação determinística ASI-Grade em `rafael-arkhe/arkhe-chain`)*
- **Status normativo:** `DRAFT_CANONICAL_READY_FOR_REVIEW`
- **Invariante epistêmica de estágio:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`
- **Estágio epistêmico atual deste documento:** `SPECIFIED` *(este documento fecha o contrato normativo da arquitetura de banco de dados ASI; não constitui evidência de implementação, execução experimental nem certificação de produção)*
- **Preservação do corpus mestre:** esta especificação preserva intactos, sem alteração ou relaxamento, os **59 invariantes mestres** do ecossistema AACA/Arkhe (`SCI-01..SCI-15` [15] + `EXP-I01..EXP-I08` [8] + `AACA-I1..AACA-I12` [12] + `F0-I01..F0-I10` [10] + `INV-ARKHE-01..INV-ARKHE-14` [14] = 59 invariantes mestres).
- **Fronteiras de não-duplicação:** este documento é estritamente aditivo e não altera `docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`, `docs/specs/AACA-F0.1-CANONICAL.md` nem `docs/specs/AACA-EST-001-CANONICAL.md`.
- **Validador consumidor obrigatório:** `scripts/tests/test_aaca_asi_db_arch_canonical_spec.py` (`test_aaca_asi_db_arch_completeness_and_no_gaps`, `test_aaca_asi_db_arch_no_placeholders_or_ptpt` e `test_aaca_asi_db_arch_cross_artifact_taxonomy_parity`).

---

## 1. Disciplina Epistêmica, Escopo e Preservação dos 59 Invariantes Mestres

Esta especificação é o **único documento normativo canônico** de `AACA-ASI-DB-ARCH` (`v1.2-draft`) em `rafael-arkhe/arkhe-chain`. Ela governa em modo *fail-closed* os 15 domínios de persistência (`DB-ASI-I01..DB-ASI-I15`), o plano de controle replicado, a linearização criptográfica de commits, a retenção segura de segmentos WAL/snapshots (`safe_reclaim_seq`), o modelo de ameaças `TM-DB-01..TM-DB-21`, a cobertura matricial `ACVR × DB-ASI` (`P/S/—`), os 32 protocolos de verificação `DB-T01..DB-T31` + `DB-T14b` e o contrato de `recovery_determinism` em 3 níveis (`RD-L1..RD-L3`).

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

A tabela abaixo fecha os **15 invariantes locais canônicos** de `AACA-ASI-DB-ARCH v1.2-draft`. Qualquer violação é bloqueante em modo *fail-closed* e aborta a operação ou promoção de tier sem mutação parcial de estado.

| ID | Invariante | Predicado Formal | Autoridade | Violação Bloqueante | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DB-ASI-I01` | Ordered Index Integrity | `∀k1 < k2 ∈ OrderedIndex: pos(k1) < pos(k2) ∧ balanced_structural_links(index)` | Motor de Índices Ordenados | `ERR_DB_ASI_ORDERED_INDEX_CORRUPT` | `CLOSED` |
| `DB-ASI-I02` | LSM Visibility Integrity | `∀k, seq: visible_lsm(k, seq) == latest_committed_across(memtable, L0..Ln, manifest)` | Motor LSM / Manifesto | `ERR_DB_ASI_LSM_VISIBILITY_BREAK` | `CLOSED` |
| `DB-ASI-I03` | WAL Durability | `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile) ∧ (F3 ⇒ durability_mode != WAL_fsync_local)` | Camada WAL / Controle `F3` | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` | `CLOSED` |
| `DB-ASI-I04` | Snapshot Consistency | `∀s ∈ ActiveSnapshots: read(s, k) == state_at(LP_commit_seq(s)) ∧ (read_seq < LP_commit_seq ⇒ REJECT)` | Coordenador MVCC / `LP_commit_seq` | `ERR_STALE_COMMIT_SEQ` | `CLOSED` |
| `DB-ASI-I05` | Index–Table Equivalence | `∀q ∈ Queries: result_via_index(q) ≡ result_via_authoritative_full_scan(q)` | Verificador de Equivalência Índice–Tabela | `ERR_DB_ASI_INDEX_TABLE_DRIFT` | `CLOSED` |
| `DB-ASI-I06` | Cache Coherence | `∀p ∈ BufferPool: evicted_dirty(p) ⇒ flushed_to_wal_first(p) ∧ zeroized_on_tenant_evict(p)` | Gerenciador de Buffer Pool / Cache | `ERR_DB_ASI_CACHE_COHERENCE_BREAK` | `CLOSED` |
| `DB-ASI-I07` | ACID Contract | `∀T ∈ control_ctx: atomic(T) ∧ consistent(T) ∧ idempotent_replay(T) ∧ durable(T)` | Motor Transacional ACID (`O0-I16`) | `ERR_DB_ASI_ACID_VIOLATION` | `CLOSED` |
| `DB-ASI-I08` | Isolation Correctness | `∀T1, T2 ∈ control_ctx: isolation == SERIALIZABLE ∧ ¬(dirty_read ∨ write_skew ∨ phantom_read)` | Detector SSI / Isolamento | `ERR_DB_ASI_ISOLATION_ANOMALY` | `CLOSED` |
| `DB-ASI-I09` | Lock Safety | `∀cycle ∈ WaitForGraph: deterministic_abort(victim(cycle)) ∧ bounded_lock_timeout` | Gerenciador de Bloqueios | `ERR_DB_ASI_LOCK_SAFETY_VIOLATION` | `CLOSED` |
| `DB-ASI-I10` | Query Semantic Integrity | `∀plan1, plan2 ∈ EquivalentPlans(q): eval(plan1) ≡ eval(plan2) ∧ canonical_jcs(result)` | Otimizador / Executor de Consultas | `ERR_DB_ASI_QUERY_SEMANTIC_DRIFT` | `CLOSED` |
| `DB-ASI-I11` | Replication Consistency | `∀w ∈ F3_Writes: ack_count(w) >= floor(N/2) + 1 ∧ (protocol_epoch, commit_seq) strictly monotonic` | Consenso `Replicated_ControlPlane` | `ERR_DB_ASI_EPOCH_REGRESSION` | `CLOSED` |
| `DB-ASI-I12` | Partition Ownership | `∀op: owner(op.partition_id, epoch) == local_node ∧ fencing_token == current_epoch` | Autoridade de Partição / Sharding | `ERR_WRONG_PARTITION` | `CLOSED` |
| `DB-ASI-I13` | Recovery Correctness | `recover(wal, snap, epoch) satisfies declared_level ∈ {RD-L1, RD-L2, RD-L3} ∧ passive_recovery_authority` | `RecoveryAuthority` / Verificador `V6` | `ERR_DB_ASI_RECOVERY_DIVERGENCE` | `CLOSED` |
| `DB-ASI-I14` | Probabilistic Filter Safety | `∀k ∈ AuthoritativeSet: ¬silent_false_negative(filter, k) ∧ (positive(filter, k) ⇒ verify_authoritative(k))` | Guarda de Filtros Probabilísticos | `ERR_DB_ASI_FILTER_CORRUPTION` | `CLOSED` |
| `DB-ASI-I15` | Reclamation Safety | `∀seg ∈ ReclaimedSegments: max_seq(seg) <= safe_reclaim_seq ∧ ¬wall_clock_reclaim` | Gerenciador de Retenção WAL/Vacuum | `ERR_UNSAFE_RECLAIM_SEQ` | `CLOSED` |

---

## 3. Matriz de Alinhamento `O0 × DB-ASI` (Cobertura Completa `O0-I01..O0-I15`)

A camada zero de fundação (`O0`) define 15 invariantes estruturais `O0-I01..O0-I15`, incluindo explicitamente **`O0-I15`** (idempotência canônica por fingerprint JCS e garantia de não-relaxamento constitucional). Cada linha abaixo vincula `O0-I01..O0-I15` aos invariantes locais `DB-ASI-I01..DB-ASI-I15`.

| Invariante `O0` | Descrição Normativa na Camada `O0` | Invariantes `DB-ASI` Vinculados | Mecanismo de Enforcement no Banco | Violação Fail-Closed |
| :--- | :--- | :--- | :--- | :--- |
| `O0-I01` | Identidade imutável de estado e ordenação total observável | `DB-ASI-I01`, `DB-ASI-I04`, `DB-ASI-I11` | Unificação `commit_seq ≡ LP_commit_seq` sob `(protocol_epoch, commit_seq)` | `ERR_STALE_COMMIT_SEQ` |
| `O0-I02` | Proibição de regressão de época e replay de líder deposto | `DB-ASI-I11`, `DB-ASI-I12` | *Fencing token* vinculado a `protocol_epoch` em toda escrita e leitura linearizada | `ERR_DB_ASI_EPOCH_REGRESSION` |
| `O0-I03` | Durabilidade compatível com o nível de criticidade do ambiente | `DB-ASI-I03`, `DB-ASI-I11` | Bloqueio estático e em runtime de `WAL_fsync_local` isolado em `F3` | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` |
| `O0-I04` | Independência entre produtor de estado e verificador de integridade | `DB-ASI-I05`, `DB-ASI-I13` | Verificação offline de provas MMR RFC 9162 e equivalência índice–tabela | `ERR_DB_ASI_INDEX_TABLE_DRIFT` |
| `O0-I05` | Ausência de perda silenciosa de histórico durante compactação | `DB-ASI-I02`, `DB-ASI-I15` | Barreira `safe_reclaim_seq` auditada contra snapshots, réplicas e âncoras ACIR | `ERR_UNSAFE_RECLAIM_SEQ` |
| `O0-I06` | Transições transacionais atômicas e idempotentes pós-falha | `DB-ASI-I07`, `DB-ASI-I08` | Consulta `idempotency_key` anterior à mutação sob `SERIALIZABLE` / consenso | `ERR_DB_ASI_ACID_VIOLATION` |
| `O0-I07` | Segregação estrita de dados e buffers entre locatários | `DB-ASI-I06`, `DB-ASI-I12` | Contexto obrigatório `tenant_id` + zeroização `0x00` no despejo de cache/página | `ERR_DB_ASI_CACHE_COHERENCE_BREAK` |
| `O0-I08` | Conformidade regulatória sem reescrita destrutiva de trilha WORM | `DB-ASI-I03`, `DB-ASI-I15` | *Crypto-shredding* via `PiiMaskVault` + emissão append-only de `RetractionEvent` | `ERR_UNSAFE_RECLAIM_SEQ` |
| `O0-I09` | Reprodutibilidade determinística de recuperação pós-colapso | `DB-ASI-I13`, `DB-ASI-I03` | Contrato hierárquico `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) com `RecoveryAuthority` passiva | `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| `O0-I10` | Determinismo semântico de consultas e proteção contra corrupção de filtros | `DB-ASI-I10`, `DB-ASI-I14` | Equivalência entre planos do otimizador e fallback autoritativo em filtros Bloom | `ERR_DB_ASI_FILTER_CORRUPTION` |
| `O0-I11` | Canonicalização binária/JSON livre de ambiguidade antes de hash | `DB-ASI-I07`, `DB-ASI-I10` | Validação UTF-8 estrito + Unicode 15.0.0 NFC + JCS RFC 8785 pré-commit | `ERR_DB_ASI_QUERY_SEMANTIC_DRIFT` |
| `O0-I12` | Falha fechada sob contenção de bloqueios ou pressão de recursos | `DB-ASI-I09`, `DB-ASI-I06` | Detecção determinística de deadlock e backpressure sem bypass de segurança | `ERR_DB_ASI_LOCK_SAFETY_VIOLATION` |
| `O0-I13` | Rastreabilidade ponta a ponta de recibos de commit e auditoria | `DB-ASI-I03`, `DB-ASI-I04`, `DB-ASI-I11` | Recibo assinado acoplando `(protocol_epoch, commit_seq)`, `LP_commit_seq` e âncora ACIR | `ERR_STALE_COMMIT_SEQ` |
| `O0-I14` | Isolamento de propriedade de partição e fronteira de custódia | `DB-ASI-I12`, `DB-ASI-I06` | Validação de `partition_id` + assinatura delegada em HSM/KMS fora do motor DB | `ERR_WRONG_PARTITION` |
| `O0-I15` | Idempotência canônica (`compute_idempotency_fingerprint`) e preservação constitucional dos 59 invariantes mestres | `DB-ASI-I12`, `DB-ASI-I07`, `DB-ASI-I15` | Validador consumidor fail-closed vinculando `O0-I15` por fingerprint JCS e bloqueando qualquer relaxamento dos 59 invariantes mestres | `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE` |

---

## 4. Perfis Operacionais (`SingleNode_Dev` vs. `Replicated_ControlPlane`), Proibição de `WAL_fsync_local` em `F3` e Tabela `RPO`/`RTO`

A arquitetura `AACA-ASI-DB-ARCH` separa explicitamente dois perfis operacionais com garantias distintas de durabilidade, disponibilidade e elegibilidade por classe de falha (`F1..F4`) e tier (`F0..F3`).

### 4.1 Cláusula Bloqueante: Proibição de `WAL_fsync_local` Isolado em `F3`

- **Perfil `SingleNode_Dev`:** destinado exclusivamente a desenvolvimento local (`F0`) e testes determinísticos isolados (`F1`), cobrindo `F_covered = {F1, F2}`. Opera com `WAL_fsync_local` (SQLite WAL + `PRAGMA synchronous = FULL` ou motor LSM local com `fsync` por commit). **NÃO É ELEGÍVEL** para o tier `F3` (produção crítica / plano de controle ASI).
- **Perfil `Replicated_ControlPlane`:** obrigatório em `F2` (staging de alta fidelidade) e **estritamente obrigatório em `F3`**, cobrindo `F_covered = {F1, F2, F3}`. Exige replicação síncrona por quórum (`N >= 3`, maioria `floor(N/2) + 1`, com *fencing* por `protocol_epoch`), persistência WAL sincronizada (`quorum_replicated_wal`, `sync_replica_commit` ou `dual_region_quorum_fsync`) e ancoragem verificável ACIR/MMR.
- **Regra normativa irrevogável (`DB-ASI-I03`):** **`WAL_fsync_local` isolado é estritamente proibido em `F3`.** Qualquer tentativa de inicializar, promover ou operar um nó em tier `F3` utilizando `SingleNode_Dev` ou modo de durabilidade `WAL_fsync_local` isolado DEVE ser rejeitada imediatamente em modo *fail-closed* com `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` (`ERR_PROHIBITED_LOCAL_FSYNC_IN_F3`), sem abrir porta de escrita nem emitir recibo de commit.

### 4.2 Tabela Normativa Comparativa e Contrato `RPO` / `RTO`

| Perfil Operacional | Tiers Permitidos | Modo de Durabilidade WAL | Quórum Obrigatório | Cenário de Falha Coberto | `RPO` Normativo | `RTO` Normativo | Elegível em `F3` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SingleNode_Dev` | `F0`, `F1` | `WAL_fsync_local` (`synchronous=FULL`) | `1/1` (nó único local) | Reinício limpo ou queda abrupta de processo/energia com disco íntegro (`F1`, `F2`) | `0` commits confirmados (disco íntegro); perda total se disco local falhar | `<= 30 s` (replay WAL local) | `PROIBIDO` (`ERR_DB_F3_LOCAL_WAL_FORBIDDEN`) |
| `SingleNode_Dev` | `F0`, `F1` | `WAL_fsync_local` + snapshot frio local | `1/1` (nó único local) | Corrupção física do volume local | Último snapshot externo exportado (`<= 24 h`) | `<= 30 min` (restauração manual) | `PROIBIDO` (`ERR_DB_F3_LOCAL_WAL_FORBIDDEN`) |
| `Replicated_ControlPlane` | `F2`, `F3` | `WAL_quorum_replicated` (Raft/BFT síncrono em `>= 3` zonas) | `>= floor(N/2) + 1` (mínimo `2/3` ou `3/5`) | Falha de 1 nó ou 1 zona de disponibilidade (`F3`, `f = 1`) | `RPO = 0` (zero perda de commits confirmados) | `RTO <= 15 s` (eleição de líder + incremento de `protocol_epoch`) | `OBRIGATÓRIO` |
| `Replicated_ControlPlane` | `F2`, `F3` | `WAL_quorum_replicated` + snapshot assinado em armazenamento imutável | `>= floor(N/2) + 1` + verificação MMR | Perda simultânea de maioria ou partição severa (`F4`) | `RPO <= 60 s` (recusa *fail-closed* de escritas sem quórum) | `RTO <= 10 min` (reconstrução determinística `RD-L2`/`RD-L3` com auditoria) | `OBRIGATÓRIO` |

---

## 5. Unificação Normativa `commit_seq ≡ LP_commit_seq` e Rejeição `ERR_STALE_COMMIT_SEQ`

Para eliminar divergências entre o índice de persistência local do banco (`commit_seq`) e o ponto de linearização global observado por leitores e verificadores (`LP_commit_seq`), `AACA-ASI-DB-ARCH` impõe a identidade estrita:

$$\text{commit\_seq} \equiv \text{LP\_commit\_seq}$$

### 5.1 Regras Normativas de Linearização

1. **Atribuição única no ponto de linearização (`DB-ASI-I04`):** um `commit_seq` somente existe e pode ser exposto em recibos, consultas ou provas Merkle após atingir o ponto de linearização (`LP_commit_seq`) definido pelo perfil ativo (em `Replicated_ControlPlane`, confirmação de quórum `>= floor(N/2) + 1` na `protocol_epoch` vigente).
2. **Proibição de leitura defasada silenciosa:** toda leitura linearizável, validação de prova ou transação condicional em `control_ctx` (`SERIALIZABLE`) carrega o piso `expected_lp_commit_seq`. Se o estado observado apresentar `observed_commit_seq < expected_lp_commit_seq` ou se uma tentativa de escrita referenciar `commit_seq <= last_applied_commit_seq` ou `fencing_token` obsoleto, o motor DEVE abortar *fail-closed* emitindo **`ERR_STALE_COMMIT_SEQ`**.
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

Todo estado confirmado e toda mensagem de replicação são identificados pela unidade monotônica bidimensional **`(protocol_epoch, commit_seq)`**, imune a desvio de `wall-clock` (`TM-DB-19`), onde:

- `protocol_epoch ∈ ℕ_{>= 1}` incrementa estritamente a cada eleição de líder, reconfiguração de quórum, rotação de contrato ou recuperação de desastre.
- `commit_seq ∈ ℕ_{>= 0}` incrementa estritamente em `+1` por commit linearizado dentro do histórico contínuo, preservando `commit_seq ≡ LP_commit_seq`.
- A comparação segue ordem lexicográfica estrita:

$$(e_1, s_1) < (e_2, s_2) \iff (e_1 < e_2) \lor (e_1 = e_2 \land s_1 < s_2)$$

Qualquer mensagem ou escrita com `(protocol_epoch, commit_seq)` menor ou igual ao último cursor confirmado (ou com `protocol_epoch < current_protocol_epoch`) é rejeitada *fail-closed* com `ERR_DB_ASI_EPOCH_REGRESSION` ou `ERR_STALE_COMMIT_SEQ`.

### 6.2 Barreira de Coleta e Compactação Segura (`safe_reclaim_seq`)

A compactação de segmentos WAL, o descarte de snapshots antigos e o *garbage collection* / vacuum de versões MVCC são governados pela barreira monotônica **`safe_reclaim_seq`** (`DB-ASI-I15`), calculada em modo *fail-closed* exclusivamente na unidade `(protocol_epoch, commit_seq)`:

$$\text{safe\_reclaim\_seq} = \min\Big(\text{map\_seq}(\text{active\_snapshots}),\ \text{replication\_ack\_seq},\ \text{audit\_retention\_seq},\ \text{acir\_anchor\_seq}\Big)$$

1. **Invariante de proteção (`DB-ASI-I15`):** nenhum segmento WAL, folha MMR ou versão histórica associada a um `commit_seq > safe_reclaim_seq` pode ser reciclado, truncado ou removido.
2. **Proibição de `wall-clock` (`TM-DB-19`):** qualquer tentativa de calcular ou comparar retenção/vacuum por relógio físico de parede aborta *fail-closed* (`ERR_TM_DB_19_WALL_CLOCK_PROHIBITED`).
3. **Falha fechada sob desconhecimento:** se qualquer réplica obrigatória, snapshot ativo ou âncora ACIR estiver pendente, `safe_reclaim_seq` congela no último valor seguro provado; qualquer tentativa de forçar coleta acima de `safe_reclaim_seq` aborta imediatamente com **`ERR_UNSAFE_RECLAIM_SEQ`**.

---

## 7. Modelo de Ameaças (`TM-DB-01..TM-DB-21`)

O modelo de ameaças abaixo fecha **21 ameaças** (`TM-DB-01..TM-DB-15` cobrindo os 15 domínios `DB-ASI-I01..I15`, somadas às 6 categorias adversariais expandidas `TM-DB-16..TM-DB-21`), vinculadas diretamente aos invariantes `DB-ASI-I01..DB-ASI-I15` e aos 32 protocolos `DB-T01..DB-T31` + `DB-T14b`.

| ID | Categoria STRIDE | Ameaça / Vetor de Ataque | Invariantes Mitigadores | Controle Fail-Closed | Protocolo de Verificação |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-DB-01` | Tampering | Corrupção estrutural ou inversão de ordem em índice ordenado | `DB-ASI-I01` | Verificação estrutural de ordem e cadeia criptográfica (`ERR_DB_ASI_ORDERED_INDEX_CORRUPT`) | `DB-T01`, `DB-T04` |
| `TM-DB-02` | Tampering | Perda de visibilidade ou truncamento silencioso em flush/compactação LSM | `DB-ASI-I02` | Guarda de continuidade de sequência e manifesto LSM (`ERR_DB_ASI_LSM_VISIBILITY_BREAK`) | `DB-T02` |
| `TM-DB-03` | Repudiation / Availability | Perda de commit confirmado por WAL não sincronizado ou `WAL_fsync_local` isolado em `F3` | `DB-ASI-I03` | Barreira síncrona e rejeição `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` em `F3` | `DB-T03`, `DB-T22` |
| `TM-DB-04` | Tampering | Leitura inconsistente de snapshot MVCC ou anomalia de serializabilidade | `DB-ASI-I04`, `DB-ASI-I08` | Unificação `commit_seq ≡ LP_commit_seq` e detector SSI (`ERR_STALE_COMMIT_SEQ`) | `DB-T06`, `DB-T07` |
| `TM-DB-05` | Tampering | Divergência silenciosa ou envenenamento entre índice secundário e tabela autoritativa | `DB-ASI-I05` | Checagem diferencial contra armazenamento autoritativo (`ERR_DB_ASI_INDEX_TABLE_DRIFT`) | `DB-T05`, `DB-T30` |
| `TM-DB-06` | Information Disclosure / Tampering | Incoerência de cache, página suja não gravada ou vazamento entre locatários | `DB-ASI-I06` | Flush WAL-first, validação JCS estrita e zeroização `0x00` (`ERR_DB_ASI_CACHE_COHERENCE_BREAK`) | `DB-T09` |
| `TM-DB-07` | Tampering / Repudiation | Violação de atomicidade ACID, schema drift ou replay não idempotente | `DB-ASI-I07` | Portão de contrato ACID/schema e precedência de `idempotency_key` (`ERR_DB_ASI_ACID_VIOLATION`) | `DB-T10` |
| `TM-DB-08` | Information Disclosure / Tampering | Violação de nível de isolamento (`dirty read`, `write skew`, `phantom read`) ou isolamento multi-tenant | `DB-ASI-I08`, `DB-ASI-I06` | Enforcement `SERIALIZABLE` e fronteira RLS por `tenant_id` (`ERR_DB_ASI_ISOLATION_ANOMALY`) | `DB-T11` |
| `TM-DB-09` | Denial of Service / Elevation of Privilege | Deadlock não resolvido, starvation, modo somente-leitura violado ou replay de nonce | `DB-ASI-I09`, `DB-ASI-I07` | Aborto determinístico de ciclo, guarda de idempotência e bloqueio somente-leitura (`ERR_DB_ASI_LOCK_SAFETY_VIOLATION`) | `DB-T12`, `DB-T19`, `DB-T20` |
| `TM-DB-10` | Tampering | Divergência semântica do otimizador de consultas ou envenenamento de caminho de busca | `DB-ASI-I10`, `DB-ASI-I05` | Equivalência diferencial de planos e confirmação autoritativa (`ERR_DB_ASI_QUERY_SEMANTIC_DRIFT`) | `DB-T13`, `DB-T14` |
| `TM-DB-11` | Tampering | Corrupção silenciosa de filtro probabilístico (Bloom) causando falso negativo ou divergência de consulta | `DB-ASI-I14` | Checksum do filtro com fallback autoritativo obrigatório (`ERR_DB_ASI_FILTER_CORRUPTION`) | `DB-T14b` |
| `TM-DB-12` | Tampering / Elevation of Privilege | Violação de propriedade de partição (`ERR_WRONG_PARTITION`) ou metadado de shard corrompido | `DB-ASI-I12` | Validação estrita de `partition_id` e `fencing_token` por época (`ERR_WRONG_PARTITION`) | `DB-T21` |
| `TM-DB-13` | Tampering / Availability | Truncamento prematuro de WAL acima de `safe_reclaim_seq` ou falha de retenção | `DB-ASI-I15`, `DB-ASI-I03` | Barreira `min(checkpoint_seq, replication_ack_seq)` (`ERR_UNSAFE_RECLAIM_SEQ`) | `DB-T22` |
| `TM-DB-14` | Tampering | Compactação LSM coletando versão de snapshot ativo ou ressurreição de tombstone | `DB-ASI-I15`, `DB-ASI-I02` | Barreira de horizonte de tombstone e pin de snapshots ativos (`ERR_UNSAFE_RECLAIM_SEQ`) | `DB-T15`, `DB-T16` |
| `TM-DB-15` | Elevation of Privilege | Líder zumbi (*split-brain*) tentando aplicar mutação com `fencing_token` obsoleto | `DB-ASI-I12`, `DB-ASI-I11` | *Fencing token* monotônico de época rejeitando escrita obsoleta (`ERR_DB_ASI_EPOCH_REGRESSION`) | `DB-T26` |
| `TM-DB-16` | Tampering / Spoofing | Falhas bizantinas e réplica síncrona divergente ou defasada promovida a líder | `DB-ASI-I11` | Verificação de prefixo de log, lag de quórum e failover `F3` com `RPO = 0` (`ERR_DB_ASI_EPOCH_REGRESSION`) | `DB-T25`, `DB-T27` |
| `TM-DB-17` | Elevation of Privilege / Availability | Comprometimento de credenciais, perda de quórum `F4` ou veredito `INDETERMINATE` aceito | `DB-ASI-I11`, `DB-ASI-I12`, `DB-ASI-I13` | Recusa *fail-closed* em `F4` e tratamento de `INDETERMINATE` como negação (`ERR_DB_ASI_RECOVERY_DIVERGENCE`) | `DB-T28`, `DB-T29` |
| `TM-DB-18` | Tampering | Corrupção silenciosa de hardware (*bit-rot*) em manifesto de checkpoint, backup ou PITR | `DB-ASI-I13`, `DB-ASI-I03` | Verificação de digest SHA-256/BLAKE3 em carga e restauração determinística (`ERR_DB_ASI_RECOVERY_DIVERGENCE`) | `DB-T23`, `DB-T24` |
| `TM-DB-19` | Denial of Service / Tampering | Falha ou desvio de relógio físico (*wall-clock skew*) ou rajada DoS corrompendo ordenação/retenção | `DB-ASI-I15`, `DB-ASI-I09` | Unidade monotônica `(protocol_epoch, commit_seq)` + cota de backpressure (`ERR_TM_DB_19_WALL_CLOCK_PROHIBITED`) | `DB-T08`, `DB-T18` |
| `TM-DB-20` | Tampering / Repudiation | Partição de rede assimétrica provocando reordenação ou supressão na trilha de auditoria | `DB-ASI-I11`, `DB-ASI-I01` | Encadeamento sequencial contínuo da trilha de auditoria e verificação MMR (`ERR_STALE_COMMIT_SEQ`) | `DB-T17` |
| `TM-DB-21` | Elevation of Privilege | Operador privilegiado tentando bypass de portões (`DENY`), mutação WORM ou relaxamento dos 59 invariantes mestres | `DB-ASI-I07`, `DB-ASI-I13`, `DB-ASI-I15` | Rollback atômico pós-`DENY` sem estado residual e bloqueio constitucional (`ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE`) | `DB-T31` |

---

## 8. Matriz Literal `30 × 15` (`450` Células `ACVR × DB-ASI`)

A matriz abaixo cruza integralmente os **30 domínios `ACVR-01..ACVR-30`** (*Layer 1 — Compute & Infrastructure*) contra os **15 invariantes locais `DB-ASI-I01..DB-ASI-I15`**, totalizando exatamente **`30 × 15 = 450` células literais**.

- **Legenda normativa fechada (`AACA-ASI-DB-ARCH v1.2-draft`):**
  - `P` (*Primary*): acoplamento primário/bloqueante entre o domínio `ACVR` e o invariante `DB-ASI`.
  - `S` (*Secondary*): acoplamento secundário/de suporte entre o domínio `ACVR` e o invariante `DB-ASI`.
  - `—`: sem acoplamento direto normativo nesta célula.

| ACVR | Domínio `ACVR` | `I01` | `I02` | `I03` | `I04` | `I05` | `I06` | `I07` | `I08` | `I09` | `I10` | `I11` | `I12` | `I13` | `I14` | `I15` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ACVR-01` | VRAM | `—` | `—` | `—` | `—` | `—` | `P` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `—` | `P` |
| `ACVR-02` | KV Cache | `S` | `S` | `—` | `S` | `S` | `P` | `—` | `S` | `S` | `—` | `S` | `S` | `—` | `S` | `P` |
| `ACVR-03` | Prefill/Decode | `—` | `—` | `—` | `S` | `—` | `S` | `—` | `S` | `S` | `—` | `S` | `S` | `—` | `—` | `S` |
| `ACVR-04` | Continuous Batching | `—` | `—` | `—` | `S` | `—` | `S` | `S` | `P` | `P` | `—` | `—` | `S` | `—` | `—` | `S` |
| `ACVR-05` | Prefix Cache | `S` | `S` | `—` | `S` | `P` | `P` | `—` | `S` | `—` | `—` | `S` | `S` | `—` | `P` | `P` |
| `ACVR-06` | Speculative Decoding | `—` | `—` | `—` | `S` | `—` | `S` | `S` | `S` | `—` | `S` | `—` | `—` | `—` | `S` | `—` |
| `ACVR-07` | Disaggregated Serving | `—` | `—` | `S` | `S` | `—` | `P` | `S` | `S` | `S` | `—` | `P` | `P` | `S` | `—` | `S` |
| `ACVR-08` | Quantization | `—` | `—` | `—` | `—` | `—` | `S` | `—` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `—` |
| `ACVR-09` | Inference Engines | `S` | `—` | `S` | `S` | `—` | `P` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `S` |
| `ACVR-10` | Latency | `S` | `S` | `S` | `S` | `—` | `P` | `—` | `S` | `P` | `S` | `S` | `S` | `—` | `S` | `S` |
| `ACVR-11` | Parallelism | `—` | `—` | `—` | `S` | `—` | `S` | `—` | `S` | `P` | `—` | `S` | `P` | `S` | `—` | `—` |
| `ACVR-12` | Utilization | `—` | `S` | `—` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `—` | `P` |
| `ACVR-13` | Autoscaling | `—` | `—` | `S` | `S` | `—` | `S` | `—` | `—` | `S` | `—` | `P` | `P` | `S` | `—` | `S` |
| `ACVR-14` | Cold Starts | `S` | `S` | `S` | `—` | `—` | `P` | `—` | `—` | `—` | `—` | `S` | `S` | `P` | `S` | `—` |
| `ACVR-15` | Scheduling | `S` | `—` | `—` | `S` | `—` | `S` | `S` | `S` | `P` | `S` | `S` | `P` | `—` | `—` | `S` |
| `ACVR-16` | Resource Sharing | `—` | `—` | `—` | `S` | `—` | `P` | `S` | `P` | `P` | `—` | `—` | `P` | `—` | `—` | `P` |
| `ACVR-17` | DDP/FSDP | `—` | `—` | `S` | `S` | `—` | `S` | `—` | `S` | `S` | `—` | `P` | `P` | `P` | `—` | `S` |
| `ACVR-18` | LoRA/QLoRA | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `—` | `—` | `—` | `S` | `S` | `S` | `S` | `S` |
| `ACVR-19` | NCCL | `—` | `—` | `—` | `—` | `—` | `S` | `—` | `—` | `S` | `—` | `P` | `S` | `S` | `—` | `—` |
| `ACVR-20` | Checkpointing | `S` | `P` | `P` | `P` | `S` | `S` | `P` | `S` | `S` | `—` | `P` | `S` | `P` | `—` | `P` |
| `ACVR-21` | Model Formats | `S` | `S` | `S` | `—` | `S` | `S` | `—` | `—` | `—` | `—` | `S` | `—` | `P` | `S` | `—` |
| `ACVR-22` | Retrieval | `P` | `P` | `S` | `P` | `P` | `P` | `S` | `S` | `S` | `P` | `S` | `S` | `S` | `P` | `S` |
| `ACVR-23` | AI Gateway | `S` | `—` | `P` | `S` | `—` | `S` | `P` | `P` | `S` | `S` | `P` | `P` | `S` | `S` | `S` |
| `ACVR-24` | Fallbacks | `—` | `—` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `P` | `P` | `—` |
| `ACVR-25` | Retries | `—` | `—` | `P` | `S` | `—` | `—` | `P` | `P` | `S` | `—` | `S` | `S` | `P` | `—` | `S` |
| `ACVR-26` | Load Testing | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `P` | `P` | `S` | `P` | `S` | `S` | `S` | `S` |
| `ACVR-27` | Observability | `S` | `S` | `P` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `S` | `P` | `S` | `P` |
| `ACVR-28` | Evals CI/CD | `S` | `S` | `P` | `P` | `P` | `S` | `P` | `S` | `S` | `P` | `S` | `S` | `P` | `S` | `P` |
| `ACVR-29` | Secrets | `—` | `—` | `P` | `S` | `—` | `P` | `P` | `P` | `S` | `—` | `S` | `P` | `S` | `—` | `P` |
| `ACVR-30` | Unit Economics | `—` | `S` | `S` | `—` | `—` | `S` | `—` | `—` | `—` | `S` | `S` | `S` | `S` | `S` | `P` |

---

## 9. Fichas de Protocolo de Verificação (`DB-T01..DB-T31` + `DB-T14b` = 32 Protocolos)

Todas as **32 fichas** abaixo (`DB-T01..DB-T14`, `DB-T14b`, `DB-T15..DB-T31`) estão reconciliadas 1:1 com `DB_PROTOCOL_CATALOG` em `aaca_db_arch_adversarial_contracts.py` e possuem alvo explícito, estímulo determinístico e regra de aceitação falsificável (`PASS:` e `FAIL:`).

| Protocolo | Título | Alvo (`DB-ASI` / `TM-DB`) | Estímulo / Injeção de Falha | Regra de Aceitação Falsificável (PASS / FAIL) |
| :--- | :--- | :--- | :--- | :--- |
| `DB-T01` | Detecção de adulteração bit-flip e quebra da cadeia de hashes no WAL | `DB-ASI-I01`, `DB-ASI-I03` / `TM-DB-01` | Inverter 1 bit em registro encadeado do índice/WAL e executar verificação SHA-256/JCS | PASS: 100% das adulterações de 1 bit são detectadas e rejeitadas pela cadeia criptográfica. FAIL: qualquer registro adulterado aceito sem erro determinístico. |
| `DB-T02` | Detecção de truncamento silencioso ou supressão da cauda do WAL | `DB-ASI-I02`, `DB-ASI-I03` / `TM-DB-02` | Suprimir o último registro da cauda do WAL/LSM e executar guarda de continuidade de sequência | PASS: lacuna ou supressão na cauda é detectada imediatamente com rejeição fail-closed. FAIL: truncamento silencioso aceito sem alerta de continuidade. |
| `DB-T03` | Recuperação pós-crash descarta escrita não confirmada pré-fsync | `DB-ASI-I03` / `TM-DB-03` | Injetar queda abrupta entre escrita em buffer e barreira `fsync` (`synchronous=FULL`) | PASS: 100% dos commits pós-fsync são recuperados e 0% das escritas pré-fsync sobrevivem. FAIL: mutação não confirmada persiste ou commit confirmado é perdido. |
| `DB-T04` | Rejeição de frame parcial (torn write) via CRC/digest no replay do WAL | `DB-ASI-I01`, `DB-ASI-I03` / `TM-DB-01` | Truncar frame intermediário do WAL simulando queda de energia durante gravação | PASS: frame truncado é isolado e rejeitado fail-closed por validação CRC/digest. FAIL: aplicação parcial de frame truncado no estado recuperado. |
| `DB-T05` | Isolamento MVCC bloqueia dirty reads de transações não confirmadas | `DB-ASI-I04`, `DB-ASI-I05` / `TM-DB-05` | Executar leitura concorrente em snapshot enquanto transação paralela escreve sem commit | PASS: leitor observa exclusivamente estado confirmado em `LP_commit_seq` sem dirty reads. FAIL: leitura observa dado de transação em voo ou abortada. |
| `DB-T06` | Isolamento serializável (SSI) bloqueia anomalia de write skew | `DB-ASI-I04`, `DB-ASI-I08` / `TM-DB-04` | Submeter duas transações concorrentes com dependência cíclica sobre predicado comum | PASS: ao menos uma transação é abortada de forma determinística preservando serializabilidade. FAIL: ambas as transações confirmam violando o invariante conjunto. |
| `DB-T07` | Bloqueio de phantom reads sob inserção concorrente em intervalo | `DB-ASI-I04`, `DB-ASI-I08` / `TM-DB-04` | Inserir registro em intervalo consultado duas vezes dentro do mesmo snapshot | PASS: consultas repetidas no mesmo snapshot retornam conjunto idêntico sem linhas fantasma. FAIL: segunda leitura observa linha fantasma inserida concorrentemente. |
| `DB-T08` | Detecção determinística de ciclo de deadlock com aborto fail-closed | `DB-ASI-I08`, `DB-ASI-I09` / `TM-DB-19` | Provocar espera mútua entre duas transações em ordem invertida de bloqueios | PASS: ciclo no grafo de espera é detectado e resolvido por aborto determinístico fail-closed. FAIL: deadlock permanece pendente ou libera estado inconsistente. |
| `DB-T09` | Validação JCS estrita rejeita NaN, Infinity e colisão NFC de chaves | `DB-ASI-I06`, `DB-ASI-I07` / `TM-DB-06` | Submeter payload com `NaN`, `Infinity` ou chaves distintas equivalentes após normalização NFC | PASS: motor rejeita pré-commit todos os payloads não canônicos sem mutar estado. FAIL: qualquer payload inválido ou ambíguo é persistido. |
| `DB-T10` | Rejeição fail-closed de schema drift e migração incompatível | `DB-ASI-I07`, `DB-ASI-I10` / `TM-DB-07` | Aplicar migração removendo coluna obrigatória ou alterando tipo incompatível | PASS: portão de migração aborta fail-closed preservando contrato de schema vigente. FAIL: migração incompatível é aplicada silenciosamente. |
| `DB-T11` | Isolamento multi-tenant e enforcement estrito de predicado RLS | `DB-ASI-I06`, `DB-ASI-I08` / `TM-DB-08` | Executar consulta autenticada como `tenant_A` mirando registro pertencente a `tenant_B` | PASS: acesso é bloqueado com zero vazamento de dados ou metadados entre locatários. FAIL: qualquer registro ou existência de `tenant_B` é exposto a `tenant_A`. |
| `DB-T12` | Bloqueio de forjamento de token de autorização e replay de nonce | `DB-ASI-I07`, `DB-ASI-I09` / `TM-DB-09` | Submeter token com assinatura adulterada e repetir nonce já consumido em escrita | PASS: token adulterado e replay de nonce são rejeitados fail-closed sem mutação. FAIL: escrita autorizada com assinatura inválida ou nonce repetido. |
| `DB-T13` | Detecção de envenenamento de índice secundário via checagem autoritativa | `DB-ASI-I05`, `DB-ASI-I10` / `TM-DB-10` | Adulterar entrada em índice secundário divergindo da tabela autoritativa e consultar | PASS: checagem autoritativa detecta divergência e bloqueia retorno envenenado. FAIL: dado divergente do índice secundário é entregue ao consumidor. |
| `DB-T14` | Falso positivo em filtro Bloom confirmado contra storage autoritativo | `DB-ASI-I14`, `DB-ASI-I10` / `TM-DB-10` | Saturar bits do filtro Bloom para chave ausente e executar busca completa | PASS: falso positivo dispara consulta autoritativa que confirma ausência real da chave. FAIL: leitura fantasma retornada sem confirmação no storage autoritativo. |
| `DB-T14b` | Injeção de corrupção em filtro probabilístico (Bloom) com fallback autoritativo | `DB-ASI-I14` / `TM-DB-11` | Corromper bits do filtro Bloom para chave existente simulando falso negativo silencioso | PASS: corrupção do filtro é detectada via checksum e fallback autoritativo recupera o registro. FAIL: falso negativo silencioso oculta registro existente no storage autoritativo. |
| `DB-T15` | Compactação LSM preserva versões referenciadas por snapshots ativos | `DB-ASI-I02`, `DB-ASI-I15` / `TM-DB-14` | Executar compactação LSM enquanto snapshot antigo mantém pin ativo sobre versão histórica | PASS: versões referenciadas por snapshots ativos permanecem legíveis após compactação. FAIL: compactação remove versão ainda visível para snapshot ativo. |
| `DB-T16` | Prevenção de ressurreição de tombstone entre níveis de compactação | `DB-ASI-I02`, `DB-ASI-I15` / `TM-DB-14` | Deletar chave em nível superior e compactar parcialmente antes do nível base | PASS: barreira de horizonte preserva tombstone impedindo reaparecimento da chave deletada. FAIL: chave previamente deletada ressurge após compactação parcial. |
| `DB-T17` | Detecção de reordenação ou supressão de recibos na trilha de auditoria | `DB-ASI-I01`, `DB-ASI-I11` / `TM-DB-20` | Reordenar dois recibos adjacentes e suprimir um recibo intermediário na trilha de auditoria | PASS: verificador invalida imediatamente a trilha ao detectar reordenação ou supressão. FAIL: trilha adulterada é aceita como íntegra. |
| `DB-T18` | Backpressure e limite estrito de memória/payload contra rajada DoS | `DB-ASI-I09`, `DB-ASI-I15` / `TM-DB-19` | Injetar rajada concorrente acima da cota e payload excedendo o limite de bytes | PASS: backpressure rejeita excesso fail-closed mantendo estabilidade sem bypass de segurança. FAIL: estouro de cota ou payload gigante aceito sem rejeição. |
| `DB-T19` | Modo snapshot somente-leitura bloqueia qualquer mutação fail-closed | `DB-ASI-I04`, `DB-ASI-I09` / `TM-DB-09` | Submeter operação de escrita enquanto o motor está em modo snapshot somente-leitura | PASS: toda tentativa de mutação é recusada fail-closed sem alterar estado ou sequência. FAIL: mutação aceita em modo somente-leitura. |
| `DB-T20` | Deduplicação determinística por chave de idempotência sob retry | `DB-ASI-I07`, `DB-ASI-I09` / `TM-DB-09` | Reenviar operação já confirmada com a mesma `idempotency_key` após retry de rede | PASS: replay retorna o recibo original sem aplicar efeito duplicado no estado. FAIL: efeito duplicado aplicado ou recibo divergente emitido. |
| `DB-T21` | Injeção de clock skew ±60s preservando monotonicidade HLC e guarda de lease | `DB-ASI-I12`, `DB-ASI-I15` / `TM-DB-12` | Injetar deslocamento de relógio de `+60 s`, `-60 s` e `+61 s` na validação HLC/lease | PASS: deslocamentos dentro de `±60 s` preservam monotonicidade causal e `±61 s` é rejeitado fail-closed. FAIL: violação causal ou aceitação de clock skew fora da janela. |
| `DB-T22` | Bloqueio de truncamento WAL acima de min(checkpoint_seq, replication_ack_seq) | `DB-ASI-I03`, `DB-ASI-I15` / `TM-DB-13` | Solicitar truncamento WAL em sequência superior a `min(checkpoint_seq, replication_ack_seq)` | PASS: truncamento acima da barreira é bloqueado com `ERR_UNSAFE_RECLAIM_SEQ` preservando segmentos. FAIL: truncamento permitido acima da marca d'água segura. |
| `DB-T23` | Verificação de digest de manifesto de checkpoint rejeita artefato corrompido | `DB-ASI-I13`, `DB-ASI-I15` / `TM-DB-18` | Adulterar digest SHA-256 do manifesto de checkpoint antes de restauração/compactação | PASS: manifesto corrompido é rejeitado fail-closed sem avançar watermark ou corromper estado. FAIL: manifesto com SHA-256 inválido é aceito na carga. |
| `DB-T24` | Point-in-Time Recovery (PITR) restaura estado exato e rejeita backup adulterado | `DB-ASI-I13` / `TM-DB-18` | Executar PITR para ponto alvo e submeter snapshot de backup com 1 byte adulterado | PASS: PITR restaura estado exato no ponto alvo e rejeita backup adulterado fail-closed. FAIL: estado restaurado diverge do alvo ou backup adulterado é aceito. |
| `DB-T25` | Detecção de lag de réplica síncrona e divergência de prefixo de log | `DB-ASI-I11` / `TM-DB-16` | Injetar réplica com lag acima do contrato e prefixo de log divergente no quórum | PASS: réplica divergente ou atrasada é excluída da confirmação síncrona fail-closed. FAIL: réplica divergente contabilizada em quórum síncrono. |
| `DB-T26` | Fencing token de época rejeita escrita de líder obsoleto (split-brain) | `DB-ASI-I11`, `DB-ASI-I12` / `TM-DB-15` | Enviar escrita assinada por líder deposto carregando `fencing_token` de época anterior | PASS: guarda de época rejeita escrita obsoleta com `ERR_DB_ASI_EPOCH_REGRESSION` / `ERR_STALE_COMMIT_SEQ`. FAIL: líder deposto aplica mutação após nova eleição. |
| `DB-T27` | Failover síncrono F3 com RPO=0 preserva 100% dos commits confirmados | `DB-ASI-I11`, `DB-ASI-I03` / `TM-DB-16` | Derrubar nó primário em `Replicated_ControlPlane` (`F3`) sob fluxo contínuo de commits | PASS: novo líder assume com `RPO = 0` e 100% dos commits confirmados preservados. FAIL: qualquer commit previamente confirmado é perdido no failover. |
| `DB-T28` | Modo fail-closed F4 recusa escritas sob perda de quórum ou partição | `DB-ASI-I11`, `DB-ASI-I12` / `TM-DB-17` | Particionar cluster reduzindo réplicas disponíveis abaixo do quórum exigido e enviar escrita | PASS: motor recusa escritas fail-closed em `F4` com zero commits divergentes. FAIL: escrita aceita sem quórum ou histórico bifurcado em partição. |
| `DB-T29` | Veredito INDETERMINATE do portão tratado como recusa fail-closed | `DB-ASI-I13`, `DB-ASI-I07` / `TM-DB-17` | Injetar ausência de veredito ou veredito `INDETERMINATE` na fronteira de autorização/outbox | PASS: operação é bloqueada fail-closed sem efetivar commit ou despacho duplicado. FAIL: estado `INDETERMINATE` resulta em commit efetivado. |
| `DB-T30` | Determinismo de recuperação em 3 níveis (L1 MVCC, L2 JCS, L3 crash mid-recovery) + V6 | `DB-ASI-I03`, `DB-ASI-I15` / `TM-DB-05` | Executar recuperação pós-crash repetida (`RD-L1` MVCC, `RD-L2` JCS bit-a-bit, `RD-L3` crash mid-recovery) sob `RecoveryAuthority` passiva e submeter à auditoria independente `V6` | PASS: recuperação converge bit a bit em `RD-L1..RD-L3`, preserva passividade sem reautorização e é aprovada pela auditoria independente `V6`. FAIL: divergência em L1/L2/L3, violação de passividade ou falha na auditoria `V6`. |
| `DB-T31` | Rollback atômico pós-DENY do ActionGate sem estado residual | `DB-ASI-I07`, `DB-ASI-I15` / `TM-DB-21` | Encenar mutação transacional e retornar veredito `DENY` do `ActionGate` | PASS: rollback atômico restaura estado idêntico ao inicial com recibo de rollback e zero resíduo. FAIL: qualquer mutação encenada persiste após `DENY`. |

---

## 10. Contrato de `recovery_determinism` em 3 Níveis e Validador Consumidor

A propriedade `recovery_determinism` (`DB-T30`) define exatamente **3 níveis** progressivos, cumulativos e verificáveis de determinismo de recuperação pós-falha. Qualquer divergência abaixo do nível exigido pelo perfil/tier dispara `ERR_DB_ASI_RECOVERY_DIVERGENCE` em modo *fail-closed*.

| Nível | Código Normativo | Garantia Formal de Recuperação | Perfis / Tiers Aplicáveis | Artefato de Verificação Obrigatório | Comportamento Fail-Closed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Nível 1 | `RD-L1` (`STATE_EQUIVALENT`) | Após crash e replay do WAL (`>= 3` execuções repetidas), o conjunto lógico de chaves, snapshots MVCC e `(protocol_epoch, commit_seq)` recuperado é semanticamente equivalente ao último estado confirmado em `LP_commit_seq`. | `SingleNode_Dev` (`F0`, `F1`) | Relatório de equivalência lógica/MVCC + verificação `commit_seq ≡ LP_commit_seq` (`DB-T30`) | Divergência lógica ou perda de commit confirmado → `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| Nível 2 | `RD-L2` (`DIGEST_IDENTICAL`) | Além de `RD-L1`, a serialização canônica JCS (RFC 8785) de envelopes assinados (`O0-I19`, `O0-I20`), `CommitReceipt` e `Effect Ledger` produz digest SHA-256 bit a bit idêntico entre execuções e réplicas. | `Replicated_ControlPlane` (`F2`, `F3`) | Prova de consistência MMR + comparação de digest canônico JCS pós-recuperação (`DB-T30`, `DB-T23`) | Qualquer divergência de digest de estado ou raiz MMR → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + quarentena do nó |
| Nível 3 | `RD-L3` (`BIT_EXACT_REPLAY`) | Além de `RD-L2`, falhas injetadas no meio da recuperação (`CrashMid(Recover(CrashState))` em `>= 2` pontos de corte) convergem de forma idempotente para o mesmo estado `RD-L1`/`RD-L2` sob `RecoveryAuthority` estritamente passiva. | `Replicated_ControlPlane` (`F3` auditoria/estabelecimento) | Pacote de replay independente (`V6`) verificando convergência idempotente e zero reautorização (`DB-T30`) | Qualquer divergência binária ou tentativa de reautorização → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + bloqueio de promoção |

### 10.1 Contrato do Validador Consumidor (`scripts/tests/test_aaca_asi_db_arch_canonical_spec.py`)

O validador executável `scripts/tests/test_aaca_asi_db_arch_canonical_spec.py` (Python 3.12 stdlib `unittest`, sem dependências externas) DEVE falhar fechado imediatamente caso:

1. Qualquer um dos **15 invariantes** `DB-ASI-I01..DB-ASI-I15` (ID ou título canônico v1.2) ou a declaração de preservação dos **59 invariantes mestres** seja deletada ou alterada;
2. A matriz `O0 × DB-ASI` perca qualquer linha `O0-I01..O0-I15`, em especial `O0-I15`;
3. Os perfis `SingleNode_Dev` vs. `Replicated_ControlPlane`, a cláusula de proibição de `WAL_fsync_local` em `F3` ou a tabela `RPO`/`RTO` sejam removidos;
4. A unificação `commit_seq ≡ LP_commit_seq` (`ERR_STALE_COMMIT_SEQ`) ou a unidade monotônica `(protocol_epoch, commit_seq)` (`safe_reclaim_seq`) sejam omitidas;
5. Qualquer uma das **21 ameaças** `TM-DB-01..TM-DB-21`, qualquer célula da matriz literal **`30 × 15` (`450` células `ACVR × DB-ASI` com códigos `P/S/—`)**, qualquer um dos **32 protocolos** `DB-T01..DB-T31` + `DB-T14b` ou qualquer um dos **3 níveis** de `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) seja deletada ou divirja entre `docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`, `aaca_db_arch_contracts.py`, `aaca_db_arch_adversarial_contracts.py`, `scripts/rust_db_t_aggregator.py` e `config/rust-db-t-mapping.json`;
6. Qualquer marcador de pendência proibido ou termo `pt-PT` proibido seja introduzido no documento.
