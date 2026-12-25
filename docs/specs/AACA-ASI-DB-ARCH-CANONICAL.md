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

Esta especificação é o **único documento normativo canônico** de `AACA-ASI-DB-ARCH` (`v1.2-draft`) em `rafael-arkhe/arkhe-chain`. Ela governa em modo *fail-closed* a camada de persistência transacional, o plano de controle replicado, a linearização criptográfica de commits, a retenção segura de segmentos WAL/snapshots, o modelo de ameaças `TM-DB-01..TM-DB-21`, a cobertura matricial `ACVR × DB-ASI`, os protocolos de verificação `DB-T01..DB-T31` + `DB-T14b` e o contrato de `recovery_determinism` em 3 níveis.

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

A tabela abaixo fecha os **15 invariantes locais** de `AACA-ASI-DB-ARCH`. Qualquer violação é bloqueante em modo *fail-closed* e aborta a operação ou promoção de tier sem mutação parcial de estado.

| ID | Invariante | Predicado Formal | Autoridade | Violação Bloqueante | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DB-ASI-I01` | Unificação de ponto de linearização (`commit_seq ≡ LP_commit_seq`) | `∀op ∈ LinearizedOps: commit_seq(op) == LP_commit_seq(op) ∧ (read_seq < LP_commit_seq ⇒ REJECT)` | Coordenador de Linearização | `ERR_STALE_COMMIT_SEQ` | `CLOSED` |
| `DB-ASI-I02` | Monotonicidade lexicográfica de `(protocol_epoch, commit_seq)` | `∀t1 < t2: (protocol_epoch(t1), commit_seq(t1)) < (protocol_epoch(t2), commit_seq(t2))` | Máquina de Estado Replicada | `ERR_DB_ASI_EPOCH_REGRESSION` | `CLOSED` |
| `DB-ASI-I03` | Barreira de coleta segura `safe_reclaim_seq` | `∀seg ∈ ReclaimedSegments: max_cursor(seg) <= safe_reclaim_seq ∧ active_pin(seg) == ∅` | Gerenciador de Retenção WAL/GC | `ERR_UNSAFE_RECLAIM_SEQ` | `CLOSED` |
| `DB-ASI-I04` | Proibição absoluta de `WAL_fsync_local` isolado em `F3` | `tier == F3 ⇒ profile == Replicated_ControlPlane ∧ durability_mode != WAL_fsync_local` | Portão de Admissão de Tier `F3` | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` | `CLOSED` |
| `DB-ASI-I05` | Quórum síncrono e *fencing* anti-split-brain | `∀w ∈ F3_Writes: ack_count(w) >= floor(N/2) + 1 ∧ leader_epoch == current_protocol_epoch` | Consenso `Replicated_ControlPlane` | `ERR_DB_ASI_SPLIT_BRAIN_FENCE` | `CLOSED` |
| `DB-ASI-I06` | Encadeamento criptográfico append-only (MMR / RFC 9162) | `∀k >= 1: root(k) == MTH(leaves[0..k]) ∧ valid_consistency_proof(k-1, k)` | Camada de Proveniência WORM | `ERR_DB_ASI_MMR_CHAIN_BREAK` | `CLOSED` |
| `DB-ASI-I07` | Idempotência transacional *fail-closed* antes de mutação | `lookup(idempotency_key) precedes state_guard ∧ (digest_mismatch ⇒ ERR_IDEMPOTENCY_CONFLICT)` | Motor Transacional ACID | `ERR_DB_ASI_IDEMPOTENCY_VIOLATION` | `CLOSED` |
| `DB-ASI-I08` | Isolamento multi-tenant estrito e zeroização em troca de contexto | `∀q: tenant(q) == ctx.tenant_id ∧ zeroized_on_evict(buffers)` | Plano de Isolamento Multi-Tenant | `ERR_DB_ASI_TENANT_BREACH` | `CLOSED` |
| `DB-ASI-I09` | Conformidade LGPD não destrutiva (`PiiMaskVault` + `RetractionEvent`) | `erasure_req(u) ⇒ crypto_shred(key(u)) ∧ append(RetractionEvent(u)) ∧ ¬mutate_worm_log()` | Cofre LGPD / `arkhe-wormgraph` | `ERR_DB_ASI_WORM_MUTATION` | `CLOSED` |
| `DB-ASI-I10` | Determinismo de recuperação verificável em 3 níveis (`RD-L1..RD-L3`) | `recover(wal, snap, epoch) satisfies declared_level ∈ {RD-L1, RD-L2, RD-L3}` | Verificador de Recuperação | `ERR_DB_ASI_RECOVERY_DIVERGENCE` | `CLOSED` |
| `DB-ASI-I11` | Separação criptográfica Ed25519 clássico vs. PQC FIPS 204/205 | `suite_class(sig) ∈ {CLASSICAL_ED25519, PQC_FIPS_204_ML_DSA, PQC_FIPS_205_SLH_DSA} ∧ ¬mislabel_pqc` | Plano Criptográfico (`arkhe-pqc-core`) | `ERR_DB_ASI_CRYPTO_MISLABEL` | `CLOSED` |
| `DB-ASI-I12` | Não-custódia de chaves privadas no plano de dados/cognição | `private_signing_keys ∩ (data_plane_memory ∪ cognition_plane) == ∅` | Fronteira Zero-Trust / KMS-HSM | `ERR_DB_ASI_KEY_CUSTODY_LEAK` | `CLOSED` |
| `DB-ASI-I13` | Canonicalização determinística pré-persistência (UTF-8 / NFC / JCS) | `∀rec ∈ Committed: valid_utf8(rec) ∧ is_nfc(rec) ∧ rec_bytes == JCS(rec)` | Portão de Admissão de Schema | `ERR_DB_ASI_NON_CANONICAL_WRITE` | `CLOSED` |
| `DB-ASI-I14` | Telemetria e observabilidade sem bypass de portões de segurança | `metrics_emit_error ∨ latency_budget_exceeded ⇒ ¬bypass(safety_gates)` | Plano de Observabilidade Fail-Closed | `ERR_DB_ASI_TELEMETRY_BYPASS` | `CLOSED` |
| `DB-ASI-I15` | Preservação intacta dos 59 invariantes mestres do corpus | `MasterInvariants(59) ⊆ EnforcedInvariants ∧ ¬relaxed(MasterInvariants)` | Conselho Constitucional / Validador | `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE` | `CLOSED` |

---

## 3. Matriz de Alinhamento `O0 × DB-ASI` (Cobertura Completa `O0-I01..O0-I15`)

A camada zero de fundação (`O0`) define 15 invariantes estruturais `O0-I01..O0-I15`, incluindo explicitamente **`O0-I15`** (garantia de não-relaxamento constitucional e preservação da cadeia de evidência entre planos). Cada linha abaixo vincula `O0-I01..O0-I15` aos invariantes locais `DB-ASI-I01..DB-ASI-I15`.

| Invariante `O0` | Descrição Normativa na Camada `O0` | Invariantes `DB-ASI` Vinculados | Mecanismo de Enforcement no Banco | Violação Fail-Closed |
| :--- | :--- | :--- | :--- | :--- |
| `O0-I01` | Identidade imutável de estado e ordenação total observável | `DB-ASI-I01`, `DB-ASI-I02` | Unificação `commit_seq ≡ LP_commit_seq` sob `(protocol_epoch, commit_seq)` | `ERR_STALE_COMMIT_SEQ` |
| `O0-I02` | Proibição de regressão de época e replay de líder deposto | `DB-ASI-I02`, `DB-ASI-I05` | *Fencing token* vinculado a `protocol_epoch` em toda escrita e leitura linearizada | `ERR_DB_ASI_EPOCH_REGRESSION` |
| `O0-I03` | Durabilidade compatível com o nível de criticidade do ambiente | `DB-ASI-I04`, `DB-ASI-I05` | Bloqueio estático e em runtime de `WAL_fsync_local` isolado em `F3` | `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` |
| `O0-I04` | Independência entre produtor de estado e verificador de integridade | `DB-ASI-I06`, `DB-ASI-I12` | Verificação offline de provas MMR RFC 9162 com chaves fora do plano de dados | `ERR_DB_ASI_MMR_CHAIN_BREAK` |
| `O0-I05` | Ausência de perda silenciosa de histórico durante compactação | `DB-ASI-I03`, `DB-ASI-I06` | Barreira `safe_reclaim_seq` auditada contra leitores, réplicas e âncoras ativas | `ERR_UNSAFE_RECLAIM_SEQ` |
| `O0-I06` | Transições transacionais atômicas e idempotentes pós-falha | `DB-ASI-I07`, `DB-ASI-I01` | Consulta `idempotency_key` anterior à mutação sob `BEGIN IMMEDIATE` / consenso | `ERR_DB_ASI_IDEMPOTENCY_VIOLATION` |
| `O0-I07` | Segregação estrita de dados e buffers entre locatários | `DB-ASI-I08`, `DB-ASI-I12` | Contexto obrigatório `tenant_id` + zeroização `0x00` no despejo de cache/página | `ERR_DB_ASI_TENANT_BREACH` |
| `O0-I08` | Conformidade regulatória sem reescrita destrutiva de trilha WORM | `DB-ASI-I09`, `DB-ASI-I06` | *Crypto-shredding* via `PiiMaskVault` + emissão append-only de `RetractionEvent` | `ERR_DB_ASI_WORM_MUTATION` |
| `O0-I09` | Reprodutibilidade determinística de recuperação pós-colapso | `DB-ASI-I10`, `DB-ASI-I13` | Contrato hierárquico `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) | `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| `O0-I10` | Rotulagem honesta de primitivas criptográficas clássicas e PQC | `DB-ASI-I11`, `DB-ASI-I12` | Tipagem fechada `CLASSICAL_ED25519` vs. `PQC_FIPS_204_ML_DSA`/`PQC_FIPS_205_SLH_DSA` | `ERR_DB_ASI_CRYPTO_MISLABEL` |
| `O0-I11` | Canonicalização binária/JSON livre de ambiguidade antes de hash | `DB-ASI-I13`, `DB-ASI-I06` | Validação UTF-8 estrito + Unicode 15.0.0 NFC + JCS RFC 8785 pré-commit | `ERR_DB_ASI_NON_CANONICAL_WRITE` |
| `O0-I12` | Falha fechada sob degradação de telemetria ou pressão de latência | `DB-ASI-I14`, `DB-ASI-I04` | Orçamentos de latência jamais desabilitam quórum, *fencing* ou verificação MMR | `ERR_DB_ASI_TELEMETRY_BYPASS` |
| `O0-I13` | Rastreabilidade ponta a ponta de recibos de commit e auditoria | `DB-ASI-I01`, `DB-ASI-I06`, `DB-ASI-I11` | Recibo assinado acoplando `(protocol_epoch, commit_seq)`, `LP_commit_seq` e raiz MMR | `ERR_DB_ASI_MMR_CHAIN_BREAK` |
| `O0-I14` | Isolamento entre plano de custódia criptográfica e plano de consulta | `DB-ASI-I12`, `DB-ASI-I08` | Assinatura delegada em HSM/KMS com autenticação HMAC/mTLS e zero chaves no motor DB | `ERR_DB_ASI_KEY_CUSTODY_LEAK` |
| `O0-I15` | Preservação constitucional absoluta dos 59 invariantes mestres e da cadeia de evidência `O0` | `DB-ASI-I15`, `DB-ASI-I01..DB-ASI-I14` | Validador consumidor fail-closed bloqueando qualquer relaxamento dos 59 invariantes mestres ou omissão de `O0-I15` | `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE` |

---

## 4. Perfis Operacionais (`SingleNode_Dev` vs. `Replicated_ControlPlane`), Proibição de `WAL_fsync_local` em `F3` e Tabela `RPO`/`RTO`

A arquitetura `AACA-ASI-DB-ARCH` separa explicitamente dois perfis operacionais com garantias distintas de durabilidade, disponibilidade e elegibilidade por tier (`F0`, `F1`, `F2`, `F3`).

### 4.1 Cláusula Bloqueante: Proibição de `WAL_fsync_local` Isolado em `F3`

- **Perfil `SingleNode_Dev`:** destinado exclusivamente a desenvolvimento local (`F0`) e testes determinísticos isolados (`F1`). Opera com `WAL_fsync_local` (SQLite WAL + `PRAGMA synchronous = FULL` ou motor LSM local com `fsync` por commit). **NÃO É ELEGÍVEL** para o tier `F3` (produção crítica / plano de controle ASI).
- **Perfil `Replicated_ControlPlane`:** obrigatório em `F2` (staging de alta fidelidade) e **estritamente obrigatório em `F3`**. Exige replicação síncrona por quórum (`N >= 3`, maioria `floor(N/2) + 1`, com *fencing* por `protocol_epoch`), persistência WAL sincronizada em múltiplos domínios de falha independentes e ancoragem verificável de raiz MMR.
- **Regra normativa irrevogável (`DB-ASI-I04`):** **`WAL_fsync_local` isolado é estritamente proibido em `F3`.** Qualquer tentativa de inicializar, promover ou operar um nó em tier `F3` utilizando `SingleNode_Dev` ou modo de durabilidade `WAL_fsync_local` isolado DEVE ser rejeitada imediatamente em modo *fail-closed* com o código `ERR_DB_F3_LOCAL_WAL_FORBIDDEN`, sem abrir porta de escrita nem emitir recibo de commit.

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

Todo estado confirmado e toda mensagem de replicação são identificados pela unidade monotônica bidimensional **`(protocol_epoch, commit_seq)`**, onde:

- `protocol_epoch ∈ ℕ_{>= 1}` incrementa estritamente a cada eleição de líder, reconfiguração de quórum, rotação de contrato ou recuperação de desastre.
- `commit_seq ∈ ℕ_{>= 0}` incrementa estritamente em `+1` por commit linearizado dentro do histórico contínuo, preservando `commit_seq ≡ LP_commit_seq`.
- A comparação segue ordem lexicográfica estrita:

$$(e_1, s_1) < (e_2, s_2) \iff (e_1 < e_2) \lor (e_1 = e_2 \land s_1 < s_2)$$

Qualquer mensagem ou escrita com `(protocol_epoch, commit_seq)` menor ou igual ao último cursor confirmado (ou com `protocol_epoch < current_protocol_epoch`) é rejeitada *fail-closed* com `ERR_DB_ASI_EPOCH_REGRESSION` ou `ERR_STALE_COMMIT_SEQ`.

### 6.2 Barreira de Coleta e Compactação Segura (`safe_reclaim_seq`)

A compactação de segmentos WAL, o descarte de snapshots antigos e o *garbage collection* de versões MVCC são governados pela barreira monotônica **`safe_reclaim_seq`**, calculada em modo *fail-closed* como:

$$\text{safe\_reclaim\_seq} = \min\Big(\text{min\_replica\_applied\_seq},\ \text{min\_active\_reader\_seq},\ \text{last\_anchored\_mmr\_seq},\ \text{last\_verified\_snapshot\_seq}\Big) - 1$$

1. **Invariante de proteção (`DB-ASI-I03`):** nenhum segmento WAL, folha MMR ou versão histórica associada a um `commit_seq > safe_reclaim_seq` pode ser reciclado, truncado ou removido.
2. **Falha fechada sob desconhecimento:** se qualquer réplica obrigatória, leitor com *lease* válido ou âncora de proveniência estiver sem batimento confirmado, `safe_reclaim_seq` congela no último valor seguro provado; qualquer tentativa de forçar coleta acima de `safe_reclaim_seq` aborta imediatamente com **`ERR_UNSAFE_RECLAIM_SEQ`**.
3. **Preservação em troca de época:** quando `protocol_epoch` avança, o cálculo de `safe_reclaim_seq` nunca retrocede e só avança após confirmação de que a fronteira da época anterior foi selada em snapshot verificado.

---

## 7. Modelo de Ameaças (`TM-DB-01..TM-DB-21`)

O modelo de ameaças abaixo fecha **21 ameaças** (`TM-DB-01` até `TM-DB-21`) alinhadas a STRIDE e vinculadas diretamente aos invariantes `DB-ASI-I01..DB-ASI-I15` e aos protocolos de teste `DB-T01..DB-T31` + `DB-T14b`.

| ID | Categoria STRIDE | Ameaça / Vetor de Ataque | Invariantes Mitigadores | Controle Fail-Closed | Protocolo de Verificação |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-DB-01` | Tampering | Leitura defasada (*stale read*) servindo `commit_seq < LP_commit_seq` após failover | `DB-ASI-I01`, `DB-ASI-I05` | Rejeição imediata com `ERR_STALE_COMMIT_SEQ` | `DB-T01`, `DB-T02` |
| `TM-DB-02` | Elevation of Privilege | Líder zumbi (*split-brain*) tentando confirmar escritas com `protocol_epoch` obsoleta | `DB-ASI-I02`, `DB-ASI-I05` | *Fencing* por `protocol_epoch` rejeitando com `ERR_DB_ASI_EPOCH_REGRESSION` | `DB-T03`, `DB-T04` |
| `TM-DB-03` | Denial of Service / Tampering | Compactação prematura de WAL apagando segmentos necessários para réplica ou prova | `DB-ASI-I03`, `DB-ASI-I06` | Barreira `safe_reclaim_seq` rejeitando com `ERR_UNSAFE_RECLAIM_SEQ` | `DB-T05`, `DB-T06` |
| `TM-DB-04` | Repudiation / Availability | Implantação indevida de `WAL_fsync_local` isolado em tier `F3` causando perda silenciosa de commits | `DB-ASI-I04`, `DB-ASI-I05` | Bloqueio na inicialização e promoção com `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` | `DB-T14`, `DB-T14b` |
| `TM-DB-05` | Tampering | Adulteração de folhas ou nós internos do log append-only (MMR / RFC 9162) | `DB-ASI-I06`, `DB-ASI-I13` | Falha de verificação de prova de inclusão/consistência (`ERR_DB_ASI_MMR_CHAIN_BREAK`) | `DB-T07`, `DB-T08` |
| `TM-DB-06` | Tampering / Repudiation | Reenvio de operação com mesma `idempotency_key` e payload divergente (*replay poisoning*) | `DB-ASI-I07`, `DB-ASI-I13` | Comparação em tempo constante de `request_digest` antes da guarda de estado | `DB-T09`, `DB-T10` |
| `TM-DB-07` | Information Disclosure | Vazamento de dados entre locatários via cache de páginas ou consulta sem escopo | `DB-ASI-I08`, `DB-ASI-I12` | Filtro obrigatório `tenant_id` + zeroização `0x00` na troca de contexto | `DB-T11`, `DB-T12` |
| `TM-DB-08` | Tampering / Compliance | Tentativa de sobrescrita destrutiva do log WORM para atender exclusão LGPD | `DB-ASI-I09`, `DB-ASI-I06` | Proibição de mutação WORM; uso exclusivo de `PiiMaskVault` + `RetractionEvent` | `DB-T13` |
| `TM-DB-09` | Tampering | Divergência não determinística de estado após crash e replay do WAL | `DB-ASI-I10`, `DB-ASI-I13` | Validação obrigatória de `recovery_determinism` (`RD-L1..RD-L3`) | `DB-T15`, `DB-T16` |
| `TM-DB-10` | Spoofing | Rotulagem fraudulenta de assinatura clássica `Ed25519` como pós-quântica (PQC) | `DB-ASI-I11` | Tipagem fechada de suíte rejeitando com `ERR_DB_ASI_CRYPTO_MISLABEL` | `DB-T17` |
| `TM-DB-11` | Information Disclosure | Exposição de chave privada de assinatura em memória ou dump do plano de dados | `DB-ASI-I12` | Arquitetura não custodial com assinatura delegada em KMS/HSM | `DB-T18` |
| `TM-DB-12` | Tampering | Ambiguidade de serialização JSON/Unicode gerando digests divergentes para o mesmo registro | `DB-ASI-I13`, `DB-ASI-I06` | Validação UTF-8 + NFC + JCS RFC 8785 pré-commit (`ERR_DB_ASI_NON_CANONICAL_WRITE`) | `DB-T19` |
| `TM-DB-13` | Elevation of Privilege | Desativação silenciosa de portões de segurança sob sobrecarga de telemetria ou latência | `DB-ASI-I14`, `DB-ASI-I04` | Proibição de bypass fail-open (`ERR_DB_ASI_TELEMETRY_BYPASS`) | `DB-T20` |
| `TM-DB-14` | Tampering | Corrupção silenciosa (*bit-rot*) em segmento WAL ou arquivo de snapshot em disco | `DB-ASI-I06`, `DB-ASI-I10` | Checksums por quadro + verificação de digest SHA-256/BLAKE3 na carga | `DB-T21` |
| `TM-DB-15` | Repudiation | Emissão de recibo de commit antes de atingir `LP_commit_seq` (commit especulativo) | `DB-ASI-I01`, `DB-ASI-I05` | Emissão condicionada à confirmação de quórum e `commit_seq ≡ LP_commit_seq` | `DB-T22` |
| `TM-DB-16` | Denial of Service | Esgotamento de disco por leitor travado congelando `safe_reclaim_seq` indefinidamente | `DB-ASI-I03`, `DB-ASI-I14` | Expiração determinística de *lease* de leitor com alerta auditável sem coleta insegura | `DB-T23` |
| `TM-DB-17` | Spoofing / Tampering | Injeção de réplica não autenticada no grupo de consenso `Replicated_ControlPlane` | `DB-ASI-I05`, `DB-ASI-I11`, `DB-ASI-I12` | mTLS estrito + identidade SPIFFE/PeerId pinada no manifesto de quórum | `DB-T24` |
| `TM-DB-18` | Tampering | Reordenação ou omissão de transações durante failover entre épocas adjacentes | `DB-ASI-I02`, `DB-ASI-I06`, `DB-ASI-I10` | Prova de continuidade entre `(e, s_max)` e `(e+1, s_max+1)` + consistência MMR | `DB-T25` |
| `TM-DB-19` | Information Disclosure | Resíduo de PII ou segredos em buffers temporários de ordenação/compactação | `DB-ASI-I08`, `DB-ASI-I09` | Zeroização explícita pós-uso e criptografia por envelope fora do log claro | `DB-T26` |
| `TM-DB-20` | Tampering / Repudiation | Divergência de relógio de parede (*clock skew*) corrompendo ordenação de commits | `DB-ASI-I01`, `DB-ASI-I02` | Ordenação normativa independente de relógio físico, baseada apenas em `(protocol_epoch, commit_seq)` | `DB-T27` |
| `TM-DB-21` | Elevation of Privilege | Tentativa de relaxar qualquer dos 59 invariantes mestres via flag de configuração do banco | `DB-ASI-I15` | Bloqueio constitucional *fail-closed* (`ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE`) | `DB-T28`, `DB-T29`, `DB-T30`, `DB-T31` |

---

## 8. Matriz Literal `30 × 15` (`450` Células `ACVR × DB-ASI`)

A matriz abaixo cruza integralmente os **30 requisitos `ACVR-01..ACVR-30`** (*Architecture, Consistency, Verifiability & Resilience*) contra os **15 invariantes locais `DB-ASI-I01..DB-ASI-I15`**, totalizando exatamente **`30 × 15 = 450` células literais**.

- **Legenda normativa fechada:**
  - `E` (*Enforces*): o invariante impõe diretamente o requisito `ACVR` em modo *fail-closed*.
  - `C` (*Constrains*): o invariante restringe o espaço de estados ou operações permitidas do requisito.
  - `A` (*Audits*): o invariante fornece trilha de prova, digest ou verificação independente do requisito.
  - `S` (*Supports*): o invariante sustenta indiretamente a estabilidade ou composição do requisito.
  - `-`: sem acoplamento direto normativo nesta célula.

| ACVR | Requisito `ACVR` | `I01` | `I02` | `I03` | `I04` | `I05` | `I06` | `I07` | `I08` | `I09` | `I10` | `I11` | `I12` | `I13` | `I14` | `I15` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ACVR-01` | Linearizabilidade estrita de escritas e leituras (`commit_seq ≡ LP_commit_seq`) | `E` | `C` | `S` | `C` | `E` | `A` | `C` | `-` | `-` | `S` | `-` | `-` | `C` | `S` | `C` |
| `ACVR-02` | Rejeição imediata de leituras obsoletas (`ERR_STALE_COMMIT_SEQ`) | `E` | `E` | `S` | `S` | `C` | `A` | `S` | `-` | `-` | `S` | `-` | `-` | `-` | `A` | `C` |
| `ACVR-03` | Ordenação total monotônica por `(protocol_epoch, commit_seq)` | `C` | `E` | `C` | `S` | `E` | `A` | `S` | `-` | `-` | `C` | `-` | `-` | `S` | `-` | `C` |
| `ACVR-04` | *Fencing* criptográfico de líder deposto em troca de época | `C` | `E` | `S` | `C` | `E` | `A` | `S` | `-` | `-` | `S` | `C` | `C` | `-` | `A` | `C` |
| `ACVR-05` | Barreira segura de compactação WAL/MVCC (`safe_reclaim_seq`) | `C` | `C` | `E` | `S` | `C` | `A` | `S` | `-` | `S` | `C` | `-` | `-` | `-` | `A` | `C` |
| `ACVR-06` | Preservação de segmentos sob leitor ou prova MMR pendente | `S` | `C` | `E` | `S` | `S` | `E` | `-` | `S` | `-` | `C` | `-` | `-` | `-` | `A` | `C` |
| `ACVR-07` | Bloqueio de `WAL_fsync_local` isolado em tier `F3` | `S` | `S` | `S` | `E` | `E` | `A` | `-` | `-` | `-` | `C` | `-` | `-` | `-` | `C` | `C` |
| `ACVR-08` | Conformidade de `RPO = 0` e `RTO <= 15 s` em `Replicated_ControlPlane` (`f = 1`) | `C` | `C` | `C` | `E` | `E` | `S` | `S` | `-` | `-` | `E` | `-` | `-` | `-` | `A` | `C` |
| `ACVR-09` | Separação explícita de perfis `SingleNode_Dev` vs. `Replicated_ControlPlane` | `S` | `S` | `S` | `E` | `C` | `S` | `S` | `-` | `-` | `C` | `-` | `-` | `-` | `A` | `C` |
| `ACVR-10` | Quórum síncrono majoritário antes de confirmação externa | `E` | `C` | `S` | `E` | `E` | `A` | `C` | `-` | `-` | `S` | `S` | `S` | `S` | `S` | `C` |
| `ACVR-11` | Encadeamento Merkle/MMR append-only compatível com RFC 9162 | `C` | `C` | `C` | `S` | `S` | `E` | `S` | `-` | `C` | `A` | `A` | `S` | `E` | `S` | `C` |
| `ACVR-12` | Provas de inclusão e consistência verificáveis offline | `A` | `A` | `C` | `-` | `S` | `E` | `-` | `-` | `S` | `A` | `E` | `C` | `E` | `-` | `C` |
| `ACVR-13` | Precedência de `idempotency_key` antes de guardas de estado | `C` | `S` | `S` | `-` | `S` | `A` | `E` | `S` | `-` | `C` | `-` | `-` | `C` | `S` | `C` |
| `ACVR-14` | Rejeição *fail-closed* de conflito de `request_digest` sob mesma chave | `S` | `-` | `-` | `-` | `S` | `A` | `E` | `S` | `-` | `S` | `-` | `-` | `E` | `A` | `C` |
| `ACVR-15` | Isolamento lógico e de memória entre locatários (`tenant_id`) | `-` | `-` | `S` | `-` | `-` | `A` | `S` | `E` | `C` | `S` | `S` | `C` | `S` | `A` | `C` |
| `ACVR-16` | Zeroização `0x00` de buffers temporários e caches na troca de locatário | `-` | `-` | `S` | `-` | `-` | `-` | `-` | `E` | `E` | `S` | `-` | `C` | `-` | `A` | `C` |
| `ACVR-17` | Direito de eliminação LGPD sem mutação destrutiva da cadeia WORM | `-` | `-` | `C` | `-` | `-` | `E` | `S` | `C` | `E` | `S` | `S` | `C` | `C` | `A` | `C` |
| `ACVR-18` | Registro append-only de `RetractionEvent` correlacionado ao `PiiMaskVault` | `C` | `C` | `C` | `-` | `S` | `E` | `C` | `C` | `E` | `A` | `A` | `C` | `C` | `A` | `C` |
| `ACVR-19` | Recuperação nível `RD-L1` (equivalência lógica de estado pós-crash) | `C` | `C` | `C` | `S` | `C` | `A` | `C` | `S` | `S` | `E` | `-` | `-` | `C` | `S` | `C` |
| `ACVR-20` | Recuperação nível `RD-L2` (identidade exata de digest de estado e raiz MMR) | `C` | `C` | `C` | `C` | `C` | `E` | `C` | `S` | `S` | `E` | `S` | `-` | `E` | `S` | `C` |
| `ACVR-21` | Recuperação nível `RD-L3` (replay bit-exato de WAL/snapshot e provas) | `E` | `E` | `E` | `C` | `C` | `E` | `E` | `S` | `S` | `E` | `A` | `-` | `E` | `A` | `C` |
| `ACVR-22` | Separação explícita entre `CLASSICAL_ED25519` e PQC FIPS 204/205 | `-` | `-` | `-` | `-` | `S` | `A` | `-` | `-` | `-` | `-` | `E` | `C` | `C` | `A` | `C` |
| `ACVR-23` | Zero custódia de chaves privadas de assinatura no motor de banco | `-` | `-` | `-` | `-` | `S` | `S` | `-` | `C` | `C` | `-` | `C` | `E` | `-` | `A` | `C` |
| `ACVR-24` | Validação UTF-8 estrito, Unicode 15.0.0 NFC e JCS RFC 8785 pré-commit | `S` | `-` | `-` | `-` | `-` | `C` | `C` | `-` | `-` | `C` | `-` | `-` | `E` | `S` | `C` |
| `ACVR-25` | Independência de ordenação de commits frente a *clock skew* físico | `E` | `E` | `C` | `S` | `C` | `A` | `S` | `-` | `-` | `C` | `-` | `-` | `-` | `S` | `C` |
| `ACVR-26` | Autenticação mTLS/SPIFFE de membros do plano de controle replicado | `-` | `C` | `-` | `C` | `E` | `A` | `-` | `C` | `-` | `-` | `C` | `E` | `-` | `A` | `C` |
| `ACVR-27` | Detecção *fail-closed* de corrupção em disco (*bit-rot*) em WAL e snapshots | `S` | `S` | `C` | `C` | `C` | `E` | `-` | `-` | `-` | `E` | `S` | `-` | `C` | `A` | `C` |
| `ACVR-28` | Telemetria de lag, época e `safe_reclaim_seq` sem bypass de segurança | `A` | `A` | `A` | `A` | `A` | `A` | `S` | `S` | `S` | `A` | `S` | `S` | `S` | `E` | `C` |
| `ACVR-29` | Expiração segura de *lease* de leitor sem violar `safe_reclaim_seq` | `C` | `S` | `E` | `S` | `S` | `S` | `-` | `S` | `-` | `C` | `-` | `-` | `-` | `E` | `C` |
| `ACVR-30` | Preservação intacta dos 59 invariantes mestres e da matriz `O0-I01..O0-I15` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `C` | `E` |

---

## 9. Fichas de Protocolo de Verificação (`DB-T01..DB-T31` + `DB-T14b` = 32 Protocolos)

Todas as **32 fichas** abaixo (`DB-T01..DB-T14`, `DB-T14b`, `DB-T15..DB-T31`) possuem alvo explícito, estímulo/injeção determinística e regra de aceitação falsificável (`PASS:` e `FAIL:`).

| Protocolo | Título | Alvo (`DB-ASI` / `TM-DB`) | Estímulo / Injeção de Falha | Regra de Aceitação Falsificável (PASS / FAIL) |
| :--- | :--- | :--- | :--- | :--- |
| `DB-T01` | Identidade `commit_seq ≡ LP_commit_seq` sob carga concorrente | `DB-ASI-I01` / `TM-DB-01` | Executar 1.000 transações concorrentes e comparar recibos com `LP_commit_seq` | PASS: 100% dos recibos confirmados exibem `commit_seq == LP_commit_seq` sem lacunas. FAIL: qualquer recibo com `commit_seq != LP_commit_seq` ou lacuna de sequência. |
| `DB-T02` | Rejeição *fail-closed* de leitura defasada (`ERR_STALE_COMMIT_SEQ`) | `DB-ASI-I01` / `TM-DB-01` | Direcionar leitura linearizável a réplica atrasada com `commit_seq < LP_commit_seq` | PASS: consulta retorna `ERR_STALE_COMMIT_SEQ` e zero bytes de estado defasado. FAIL: retorno de estado antigo ou erro genérico não determinístico. |
| `DB-T03` | Monotonicidade estrita de `(protocol_epoch, commit_seq)` em failover | `DB-ASI-I02` / `TM-DB-02` | Forçar 5 trocas consecutivas de líder sob escrita contínua | PASS: toda sequência de commits obedece ordem lexicográfica estrita em `(protocol_epoch, commit_seq)`. FAIL: qualquer regressão ou repetição de tupla `(protocol_epoch, commit_seq)`. |
| `DB-T04` | *Fencing* de líder particionado (*split-brain*) | `DB-ASI-I02`, `DB-ASI-I05` / `TM-DB-02` | Isolar líder da época `e` por partição de rede enquanto maioria elege líder `e+1` | PASS: todas as escritas enviadas ao líder antigo `e` falham com `ERR_DB_ASI_EPOCH_REGRESSION` ou `ERR_DB_ASI_SPLIT_BRAIN_FENCE`. FAIL: qualquer commit aceito pelo líder antigo `e`. |
| `DB-T05` | Bloqueio de compactação WAL acima de `safe_reclaim_seq` | `DB-ASI-I03` / `TM-DB-03` | Solicitar truncamento manual de segmento WAL com `seq > safe_reclaim_seq` | PASS: operação aborta com `ERR_UNSAFE_RECLAIM_SEQ` e todos os segmentos protegidos permanecem íntegros. FAIL: qualquer segmento acima de `safe_reclaim_seq` removido ou truncado. |
| `DB-T06` | Avanço seguro de `safe_reclaim_seq` após confirmação de réplicas e âncora MMR | `DB-ASI-I03` / `TM-DB-03` | Avançar aplicação em todas as réplicas, selar snapshot e liberar *lease* de leitor | PASS: `safe_reclaim_seq` avança monotonicamente apenas após confirmação conjunta de réplicas, leitores e âncora MMR. FAIL: avanço prematuro ou regressão de `safe_reclaim_seq`. |
| `DB-T07` | Verificação de prova de inclusão MMR (RFC 9162) | `DB-ASI-I06` / `TM-DB-05` | Gerar e verificar provas de inclusão para 100 folhas e injetar 1 bit invertido | PASS: 100% das provas íntegras passam e 100% das provas adulteradas retornam `ERR_DB_ASI_MMR_CHAIN_BREAK`. FAIL: qualquer prova adulterada aceita. |
| `DB-T08` | Verificação de prova de consistência MMR entre épocas | `DB-ASI-I06` / `TM-DB-05` | Auditar continuidade entre raiz `tree_size = k` e `tree_size = k + m` após truncamento forjado | PASS: consistência válida aprovada e histórico reescrito rejeitado com `ERR_DB_ASI_MMR_CHAIN_BREAK`. FAIL: aceitação de árvore divergente. |
| `DB-T09` | Precedência de `idempotency_key` pós-crash antes da guarda de estado | `DB-ASI-I07` / `TM-DB-06` | Injetar crash imediatamente após commit e reenviar mesma `idempotency_key` + mesmo `request_digest` | PASS: replay retorna exatamente o recibo persistido sem duplicar efeito nem falhar transição. FAIL: erro espúrio de transição ou duplicação de efeito. |
| `DB-T10` | Rejeição de conflito de `request_digest` para mesma `idempotency_key` | `DB-ASI-I07` / `TM-DB-06` | Reenviar mesma `idempotency_key` alterando 1 byte do payload | PASS: motor aborta com `ERR_DB_ASI_IDEMPOTENCY_VIOLATION` / `ERR_IDEMPOTENCY_CONFLICT` sem mutar estado. FAIL: sobrescrita silenciosa ou retorno do recibo antigo. |
| `DB-T11` | Isolamento de consultas e índices entre `tenant_A` e `tenant_B` | `DB-ASI-I08` / `TM-DB-07` | Executar consulta com contexto `tenant_A` mirando chave pertencente a `tenant_B` | PASS: acesso negado com `ERR_DB_ASI_TENANT_BREACH` e zero vazamento de metadados. FAIL: retorno de registro ou existência de `tenant_B`. |
| `DB-T12` | Zeroização `0x00` de buffers de página na troca de locatário | `DB-ASI-I08` / `TM-DB-07` | Inspecionar região de memória do buffer pool após despejo de contexto `tenant_A` | PASS: 100% dos bytes do buffer liberado estão sobrescritos com `0x00` antes de alocação para `tenant_B`. FAIL: qualquer byte residual de `tenant_A` presente. |
| `DB-T13` | Eliminação LGPD por *crypto-shredding* + `RetractionEvent` sem mutação WORM | `DB-ASI-I09` / `TM-DB-08` | Processar solicitação de eliminação LGPD e tentar `UPDATE`/`DELETE` direto no log WORM | PASS: chave destruída no `PiiMaskVault`, `RetractionEvent` anexado, raiz MMR preservada e escrita destrutiva rejeitada com `ERR_DB_ASI_WORM_MUTATION`. FAIL: qualquer alteração de folha WORM histórica. |
| `DB-T14` | Admissão de perfil `SingleNode_Dev` restrita exclusivamente a `F0`/`F1` | `DB-ASI-I04` / `TM-DB-04` | Validar admissão de `SingleNode_Dev` com `WAL_fsync_local` em `F0`, `F1` e `F2` | PASS: `SingleNode_Dev` aceito em `F0`/`F1` com `synchronous=FULL` e rejeitado em `F2`/`F3`. FAIL: admissão de `SingleNode_Dev` em `F2` ou `F3`. |
| `DB-T14b` | Proibição absoluta de `WAL_fsync_local` isolado em tier `F3` (teste negativo dedicado) | `DB-ASI-I04`, `DB-ASI-I05` / `TM-DB-04` | Tentar bootstrap, failover ou promoção em `F3` configurando `WAL_fsync_local` isolado ou quórum `1/1` | PASS: bloqueio imediato *fail-closed* com `ERR_DB_F3_LOCAL_WAL_FORBIDDEN` sem aceitar escritas nem emitir recibos. FAIL: inicialização permissiva ou degradação silenciosa para WAL local em `F3`. |
| `DB-T15` | Recuperação determinística nível `RD-L1` e `RD-L2` após queda abrupta (`SIGKILL`) | `DB-ASI-I10` / `TM-DB-09` | Injetar `SIGKILL` em 20 pontos distintos de escrita e comparar estado/digest recuperado | PASS: 100% das recuperações produzem o mesmo estado lógico (`RD-L1`) e idêntico digest SHA-256 + raiz MMR (`RD-L2`). FAIL: qualquer divergência de estado ou digest. |
| `DB-T16` | Recuperação determinística nível `RD-L3` (replay bit-exato entre nós independentes) | `DB-ASI-I10` / `TM-DB-09` | Reproduzir o mesmo WAL + snapshot em dois nós disjuntos sob seed fixa | PASS: saída de estado, índices canônicos, recibos e raiz MMR idênticos bit a bit (`RD-L3`). FAIL: qualquer diferença binária ou falha de detecção com `ERR_DB_ASI_RECOVERY_DIVERGENCE`. |
| `DB-T17` | Separação criptográfica `CLASSICAL_ED25519` vs. PQC FIPS 204/205 | `DB-ASI-I11` / `TM-DB-10` | Submeter recibo assinado com `Ed25519` rotulado como `PQC_FIPS_204_ML_DSA` | PASS: validador rejeita *fail-closed* com `ERR_DB_ASI_CRYPTO_MISLABEL`. FAIL: aceitação de `Ed25519` como pós-quântico. |
| `DB-T18` | Auditoria de não-custódia de chaves privadas no processo do banco | `DB-ASI-I12` / `TM-DB-11` | Inspecionar variáveis de ambiente, arquivos abertos e memória do plano de dados | PASS: zero material de chave privada de assinatura presente no plano de dados; assinatura delegada via KMS/HSM. FAIL: qualquer chave privada acessível ao processo do banco. |
| `DB-T19` | Rejeição de entrada não normalizada (UTF-8 inválido, NFD ou JSON não-JCS) | `DB-ASI-I13` / `TM-DB-12` | Submeter payload com chave NFD duplicada pós-NFC, `-0.0` ou `NaN` | PASS: rejeição pré-commit com `ERR_DB_ASI_NON_CANONICAL_WRITE` sem avançar `commit_seq`. FAIL: persistência ou alteração de `commit_seq`. |
| `DB-T20` | Não-bypass de segurança sob falha do coletor de telemetria e pressão de latência | `DB-ASI-I14` / `TM-DB-13` | Indisponibilizar endpoint de métricas e saturar latência enquanto injeta escrita inválida | PASS: escrita inválida continua rejeitada *fail-closed* e erro de telemetria nunca desativa portões. FAIL: qualquer bypass de portão de segurança. |
| `DB-T21` | Detecção de corrupção em disco (*bit-rot*) em WAL e snapshot | `DB-ASI-I06`, `DB-ASI-I10` / `TM-DB-14` | Corromper 1 byte aleatório no meio de um segmento WAL fechado e de um snapshot | PASS: verificação na leitura/carga aborta com erro de integridade e aciona reconstrução a partir de réplica saudável. FAIL: carga silenciosa de dados corrompidos. |
| `DB-T22` | Bloqueio de recibo especulativo antes de `LP_commit_seq` | `DB-ASI-I01`, `DB-ASI-I05` / `TM-DB-15` | Pausar replicação antes do quórum majoritário e inspecionar saída de recibos | PASS: zero recibos emitidos antes da confirmação de quórum (`commit_seq ≡ LP_commit_seq`). FAIL: emissão antecipada de recibo não linearizado. |
| `DB-T23` | Expiração de *lease* de leitor travado protegendo `safe_reclaim_seq` | `DB-ASI-I03`, `DB-ASI-I14` / `TM-DB-16` | Manter leitor inativo além do TTL de *lease* enquanto compactação aguarda | PASS: durante *lease* válido, `safe_reclaim_seq` permanece congelado; após expiração auditada, *lease* é revogado e leitor obsoleto recebe `ERR_STALE_COMMIT_SEQ`. FAIL: compactação antes da expiração do *lease*. |
| `DB-T24` | Rejeição de nó não autenticado tentando ingressar no quórum `Replicated_ControlPlane` | `DB-ASI-I05`, `DB-ASI-I12` / `TM-DB-17` | Conectar réplica com certificado mTLS revogado ou SPIFFE fora do manifesto | PASS: handshake rejeitado *fail-closed* e quórum inalterado. FAIL: ingresso ou recebimento de WAL por nó não autorizado. |
| `DB-T25` | Continuidade sem lacunas na transição entre `protocol_epoch = e` e `e + 1` | `DB-ASI-I02`, `DB-ASI-I06` / `TM-DB-18` | Injetar troca de líder no instante exato do commit `s` e verificar histórico `[s-5 .. s+5]` | PASS: transição preserva `commit_seq` contíguo sem omissão nem duplicação e prova de consistência MMR válida. FAIL: lacuna ou divergência de commit na fronteira de época. |
| `DB-T26` | Ausência de PII em texto claro em arquivos temporários de compactação | `DB-ASI-I08`, `DB-ASI-I09` / `TM-DB-19` | Executar compactação com registros mascarados e varrer arquivos temporários e WAL | PASS: zero ocorrência de PII em texto claro fora do `PiiMaskVault`. FAIL: qualquer vazamento de PII em texto claro. |
| `DB-T27` | Imunidade da ordenação de commits sob *clock skew* extremo (`±10 min`) | `DB-ASI-I01`, `DB-ASI-I02` / `TM-DB-20` | Aplicar deslocamento de relógio de parede de `+600 s` em um nó e `-600 s` em outro | PASS: ordenação de commits e linearização permanecem idênticas via `(protocol_epoch, commit_seq)` sem erro de sequência. FAIL: inversão ou corrupção de ordem causada por timestamp físico. |
| `DB-T28` | Cumprimento de `RPO = 0` e `RTO <= 15 s` em falha de 1 nó de `Replicated_ControlPlane` | `DB-ASI-I04`, `DB-ASI-I05` / `TM-DB-04` | Derrubar líder de cluster 3 nós em `F3` sob fluxo contínuo de escrita | PASS: `0` commits confirmados perdidos (`RPO = 0`) e novo líder eleito com `protocol_epoch + 1` em `<= 15 s`. FAIL: perda de commit confirmado ou `RTO > 15 s`. |
| `DB-T29` | Cobertura estrutural completa da matriz `O0 × DB-ASI` (incluindo `O0-I15`) | `DB-ASI-I15` / `TM-DB-21` | Remover linha `O0-I15` em teste de mutação do validador consumidor | PASS: validador consumidor falha fechado imediatamente indicando ausência de `O0-I15`. FAIL: validação aprovada com `O0-I15` ausente. |
| `DB-T30` | Cobertura literal integral das `450` células da matriz `30 × 15` (`ACVR × DB-ASI`) | `DB-ASI-I15` / `TM-DB-21` | Remover 1 linha `ACVR` ou 1 célula em teste de mutação do validador consumidor | PASS: validador consumidor falha fechado exigindo exatamente `30 × 15 = 450` células válidas. FAIL: validação aprovada com matriz incompleta. |
| `DB-T31` | Proteção constitucional contra relaxamento dos 59 invariantes mestres | `DB-ASI-I15` / `TM-DB-21` | Injetar tentativa de sobrescrita de invariante mestre ou remoção de cláusula de preservação | PASS: rejeição imediata *fail-closed* com `ERR_DB_ASI_MASTER_INVARIANT_OVERRIDE`. FAIL: qualquer relaxamento admitido em runtime ou na especificação. |

---

## 10. Contrato de `recovery_determinism` em 3 Níveis e Validador Consumidor

A propriedade `recovery_determinism` define exatamente **3 níveis** progressivos, cumulativos e verificáveis de determinismo de recuperação pós-falha. Qualquer divergência abaixo do nível exigido pelo perfil/tier dispara `ERR_DB_ASI_RECOVERY_DIVERGENCE` em modo *fail-closed*.

| Nível | Código Normativo | Garantia Formal de Recuperação | Perfis / Tiers Aplicáveis | Artefato de Verificação Obrigatório | Comportamento Fail-Closed |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Nível 1 | `RD-L1` (`STATE_EQUIVALENT`) | Após crash e replay do WAL, o conjunto lógico de chaves, valores e `(protocol_epoch, commit_seq)` recuperado é semanticamente equivalente ao último estado confirmado em `LP_commit_seq`. | `SingleNode_Dev` (`F0`, `F1`) | Relatório de equivalência lógica de estado + verificação `commit_seq ≡ LP_commit_seq` (`DB-T15`) | Divergência lógica ou perda de commit confirmado → `ERR_DB_ASI_RECOVERY_DIVERGENCE` |
| Nível 2 | `RD-L2` (`DIGEST_IDENTICAL`) | Além de `RD-L1`, o digest canônico SHA-256/BLAKE3 do estado serializado (JCS/NFC) e a raiz Merkle/MMR (RFC 9162) após recuperação são estritamente idênticos entre execuções e réplicas. | `Replicated_ControlPlane` (`F2`, `F3`) | Prova de consistência MMR + comparação de digest canônico pós-recuperação (`DB-T15`, `DB-T21`) | Qualquer divergência de digest de estado ou raiz MMR → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + quarentena do nó |
| Nível 3 | `RD-L3` (`BIT_EXACT_REPLAY`) | Além de `RD-L2`, o replay determinístico de `(snapshot, WAL)` sob seed e manifesto congelados reproduz bit a bit a representação canônica do estado, recibos, índices determinísticos e sequência de transições em ambientes independentes. | `Replicated_ControlPlane` (`F3` auditoria/estabelecimento) | Pacote de replay independente verificando igualdade bit a bit em dois nós disjuntos (`DB-T16`) | Qualquer divergência binária em replay congelado → `ERR_DB_ASI_RECOVERY_DIVERGENCE` + bloqueio de promoção |

### 10.1 Contrato do Validador Consumidor (`scripts/tests/test_aaca_asi_db_arch_canonical_spec.py`)

O validador executável `scripts/tests/test_aaca_asi_db_arch_canonical_spec.py` (Python 3.12 stdlib `unittest`, sem dependências externas) DEVE falhar fechado imediatamente caso:

1. Qualquer um dos **15 invariantes** `DB-ASI-I01..DB-ASI-I15` ou a declaração de preservação dos **59 invariantes mestres** seja deletada;
2. A matriz `O0 × DB-ASI` perca qualquer linha `O0-I01..O0-I15`, em especial `O0-I15`;
3. Os perfis `SingleNode_Dev` vs. `Replicated_ControlPlane`, a cláusula de proibição de `WAL_fsync_local` em `F3` ou a tabela `RPO`/`RTO` sejam removidos;
4. A unificação `commit_seq ≡ LP_commit_seq` (`ERR_STALE_COMMIT_SEQ`) ou a unidade monotônica `(protocol_epoch, commit_seq)` (`safe_reclaim_seq`) sejam omitidas;
5. Qualquer uma das **21 ameaças** `TM-DB-01..TM-DB-21`, qualquer célula da matriz literal **`30 × 15` (`450` células `ACVR × DB-ASI`)**, qualquer um dos **32 protocolos** `DB-T01..DB-T31` + `DB-T14b` ou qualquer um dos **3 níveis** de `recovery_determinism` (`RD-L1`, `RD-L2`, `RD-L3`) seja deletada;
6. Qualquer marcador de pendência proibido ou termo `pt-PT` proibido seja introduzido no documento.
