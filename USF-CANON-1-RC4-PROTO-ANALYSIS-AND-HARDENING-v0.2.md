# `USF-CANON-1-RC4-PROTO-ANALYSIS-AND-HARDENING-v0.2`

**Estado:** `CANDIDATE_ENHANCED_DRAFT_VERIFIED` | `BASELINE_RECONSTRUCTED_PRESERVED` | `PROTOC_28_3_COMPILED` | `DUAL_ORACLE_WIRE_VERIFIED` | `NOT_SOURCE_IDENTICAL` | `FREEZE_NOT_AUTHORIZED`  
**Pacote Protobuf:** `usf.canon.v1` (`proto3`, `19` enums, `40` mensagens, `519` campos, `1` `oneof`)  
**Baseline reconstruído preservado (inalterado):** [usf_canon_v1_rc4_reconstructed.proto](./schemas/usf/canon_v1_rc4/usf_canon_v1_rc4_reconstructed.proto) (`SHA-256: 3e0464ea6d6d8a17735ebda9018a3e4447c0e8ce53b0cdc19a1252cba512efa4`, `70.755` bytes)  
**Candidato aprimorado (`v0.2`):** [usf_canon_v1_rc4_candidate_v02.proto](./schemas/usf/canon_v1_rc4/usf_canon_v1_rc4_candidate_v02.proto) (`SHA-256: 8786b1172c5071e7f4ead75b11db3f854e40ad6f06f28a064bfda3673130b526`)  
**Perfil normativo legível por máquina:** [usf_canon_v1_rc4_normative_profile.json](./schemas/usf/canon_v1_rc4/usf_canon_v1_rc4_normative_profile.json) (`SHA-256: e41aaccf65ae311dff61ac12b4bffb08aa2d0558abd01dcccfb8628ee4202d72`)  
**Validador raw-wire + JCS + autoridade:** [rc4_canon_validator.py](./python/usf_mvp/rc4_canon_validator.py)  
**Suíte adversarial à prova de `python -O` (`22/22`):** [test_usf_canon_v1_rc4.py](./python/usf_mvp/tests/test_usf_canon_v1_rc4.py)  
**Relatório de execução (`libprotoc 28.3` + `python -O`):** [protoc-and-adversarial-verification-report.json](./schemas/usf/canon_v1_rc4/evidence/protoc-and-adversarial-verification-report.json)

> [!IMPORTANT]
> **Disciplina epistemológica e preservação de fonte:** O arquivo original reportado no texto consolidado (`schemas/usf/v1/usf_canon_v1.proto`, `SHA-256: 127ed8484f938eacb08c7874e4d55b0e3f28217916f9e252ec62f043494a4b91`) permanece externo/não recuperado. O baseline reconstruído (`3e0464ea...`) foi preservado **sem alteração de um único byte**, e nenhum schema congelado da Fase 0 (`schemas/usf/registry.json` e `*.schema.json`) foi modificado.

---

## 1. Novos Achados Técnicos Identificados na Auditoria (`RC4-FIND-01` a `RC4-FIND-08`)

Além dos bloqueadores já declarados no relatório preliminar, a compilação via `libprotoc 28.3` e a inspeção exaustiva do `FileDescriptorSet` sobre os `519` campos revelaram **oito defeitos estruturais, de wire e de canonicalização**:

| ID | Severidade | Achado na reconstrução `3e0464ea...` | Correção / Mitigação implementada em `v0.2` |
| :--- | :---: | :--- | :--- |
| **`RC4-FIND-01`** | **P0** | **Assimetria de tipo em `runtime_image_digest`:** em `ExecutionManifest` (`tag 10`) o campo é `optional string`, enquanto em `ExecutionObservation` (`tag 21`) — e nos outros `30` campos `*_digest` do schema — o tipo é `optional bytes`. Comparação direta falha ou sofre confusão de codificação entre string OCI e `32` bytes crus. | Regra explícita no perfil normativo (`OCI_SHA256_PREFIXED_LOWER_HEX_STRING` vs `RAW_SHA256_32_BYTES_NONZERO`) e verificação cruzada `verify_execution_manifest_and_observation_binding()` (`test_13`). |
| **`RC4-FIND-02`** | **P0** | **Quebra de acrônimo em `TPMQuoteState`:** regex ingênua gerou `T_P_M_QUOTE_STATE_*` (`0..8`), divergindo de `LUKS_SUBCONTROL_STATE_*` no mesmo arquivo e alterando o hash SHA-256 do preimage JCS caso a fonte original use `TPM_QUOTE_STATE_*`. | Registrado em `acronym_prefix_audit_note`, preservando `0..8` para paridade com o baseline e verificando divergência automaticamente em `reconcile_against_authoritative_proto()` (`test_22`). |
| **`RC4-FIND-03`** | **P0** | **Deadlock de validação fail-closed + enums abertos `proto3`:** `6` enums tinham apenas `0` (`*_UNSPECIFIED`) e `PolicyVerdict` não possuía `ALLOW`, tornando impossível instanciar `8` mensagens críticas sob `*_UNSPECIFIED -> FAIL`; além disso, `proto3` aceita inteiros desconhecidos no wire. | Adição isolada de valores `[PROVISIONAL_CANDIDATE_ENUM]` sem deslocar nenhum número existente, tabela fechada de enums contra números desconhecidos (`test_09`) e trava estrita `allow_provisional_enums=False` (`test_22`). |
| **`RC4-FIND-04`** | **P0** | **Impossibilidade de presença no wire para `repeated` condicionais vazios:** `PolicyDecision.optional_control_ids` (`19`) e `not_applicable_control_ids` (`20`) declaram `WHEN_CONDITION_TRUE` com `"lista vazia autorizada"`, mas `proto3` serializa `repeated` vazio com `0` bytes no wire (indistinguível de ausente). | Formalização determinística dos `12` predicados `COND` a partir de campos irmãos explícitos e imposição de disjunção estrita $M \cap O = \emptyset$, $M \cap N = \emptyset$, $O \cap N = \emptyset$ (`test_10`, `test_18`). |
| **`RC4-FIND-05`** | **P0** | **Assinaturas fora da última tag, dupla projeção e mensagem sem envelope:** `signatures` aparece no meio da mensagem em `PolicyDecision` (`12/21`), `ExecutionObservation` (`16/21`), `GraphCompletenessProof` (`16/21`) e `SubcontrolResultVerifierAttestation` (`16`, antes de `luks_subcontrol_state = 17`); `KeyEpochCheckpoint` não tem `signatures`; `RevocationRecord.crl_der` é `REQ; NEVER`; `EvidenceEnvelope.evidence_id` exige dupla projeção. | Projeção dirigida por metadados por campo (`ALWAYS`, `WHEN_PRESENT`, `WHEN_CONDITION_TRUE`, `NEVER`, `DUAL_NEVER_ID_ALWAYS_SIG`), amarração `sha256(crl_der) == crl_der_sha256` (`test_12`), derivação `USF-CANON-1-EVIDENCE-V1` (`test_11`) e binding `KeyEpochCheckpoint -> EpochViewFreshnessReceipt` (`test_14`). |
| **`RC4-FIND-06`** | **P0** | **Ambiguidades raw-wire mascaradas por parsers Protobuf comuns:** `ParseFromString` colapsa silenciosamente tags singulares duplicadas (last-one-wins), múltiplos membros de `oneof domain_state` (`tags 5..11, 17`), tags desconhecidas e varints overlong (`0x81 0x00`). | Implementado `StrictProtoWireCodec` em Python puro com validação pré-mensagem de varint mínimo, rejeição de tags duplicadas, múltiplos membros de `oneof`, grupos `3/4` e tags desconhecidas, validado contra oráculo dinâmico `google.protobuf` (`test_04`, `test_05`, `test_06`). |
| **`RC4-FIND-07`** | **P1** | **Risco IEEE-754 em `uint64 > 2^53 - 1` e ordenação UTF-16 JCS:** campos como `open_file_inode`, `cgroup_inode` e limites `uint64` excedem `9007199254740991`, violando `usf-contracts::canon` se emitidos como número JSON; ordenação UTF-8 diverge de RFC 8785 acima do BMP (`U+E000` vs `U+10000`). | `uint64` projetado como string decimal ASCII canônica (`"0"`..`"18446744073709551615"`), rejeição de NFD e ordenação de chaves por code units UTF-16BE conforme RFC 8785 §3.2.3 (`test_07`, `test_08`). |
| **`RC4-FIND-08`** | **P1** | **Comentários `RevocationRecord` copiados em `29` mensagens e cardinalidade `repeated` subespecificada:** aplicar ingenuamente `min_items = 1` aos `60` campos `repeated REQ` quebraria CRLs RFC 5280 vazias (`revoked_key_ids = []`), volumes LUKS sem caminho alternativo (`alternative_unlock_paths = []`) e grafos de nó único (`edges = []`). | Comentários normativos corrigidos por campo no candidato `v0.2` e taxonomia exata em `4` classes para os `67` campos `repeated`: `REQ_NON_EMPTY`, `REQ_QUORUM_BOUND`, `REQ_EMPTY_ALLOWED_SET` (`7` conjuntos legitimamente vazios) e `COND_PREDICATE_BOUND` (`test_10`). |

---

## 2. Arquitetura do Pipeline Determinístico de Validação (`v0.2`)

```mermaid
flowchart LR
    W["Raw Wire Bytes (Protobuf)"] --> S["StrictProtoWireCodec: varint mínimo, sem tag desconhecida/duplicada, 1 membro oneof"]
    S --> V["UsfRc4SemanticGateVerifier: REQ/OPT/COND, 67 cardinalidades repeated, NFC, digests, DAG, Nonce, LUKS"]
    V --> P["UsfCanon1Rc4Projector: RFC 8785 JCS (UTF-16 sort, uint64 string decimal, dual EvidenceEnvelope)"]
    P --> C["Ed25519 + TrustStoreBundle: quórum BFT, CRL DER SHA-256, ignora declared_* (I-01/GAP-08)"]
    C --> G["Predicado Global Fail-Closed ALLOW (GateDecisionVerifierAttestation)"]
```

---

## 3. Matriz de Fechamento dos Bloqueadores e Verificação Executada

- **Compilação `protoc` e paridade de descritores:** executada com `libprotoc 28.3` sobre `usf_canon_v1_rc4_reconstructed.proto` e `usf_canon_v1_rc4_candidate_v02.proto`, confirmando `19` enums, `40` mensagens, `519` campos e **100% de paridade de wire tags, tipos, labels e `proto3_optional`**, além de round-trip contra classes dinâmicas `google.protobuf` (`test_02`, `test_04`).
- **Suíte adversarial à prova de `python -O`:** `0` nós `ast.Assert` verificados via `ast.walk` em runtime (`test_01`); `22/22 PASSED` sob `python -O` e `39/39 PASSED` via `pytest` (incluindo `17/17` testes de regressão dos schemas congelados da Fase 0).
- **Qualidade estática CI:** `ruff==0.17.6` (`ruff check` e `ruff format --check`) aprovado sem alertas.
- **Reconciliador pronto para a fonte `127ed848...`:** `reconcile_against_authoritative_proto(path)` automatiza a comparação de SHA-256 e o diff estrutural completo de `FileDescriptorProto` (`enums`, `messages`, `reserved_range`, `reserved_name`) assim que o arquivo original for fornecido (`test_22`).

| Fronteira de Governança | Estado |
| :--- | :--- |
| `usf_canon_v1_rc4_reconstructed.proto` (`3e0464ea...`) | `PRESERVED_BYTE_FOR_BYTE` |
| Schemas Fase 0 `schemas/usf/registry.json` (`v1.0-frozen`) | `UNTOUCHED_17_OF_17_PASS` |
| Reconciliação com fonte original (`127ed848...`) | `PENDING_ORIGINAL_SOURCE_BYTES` (`NOT_SOURCE_IDENTICAL`) |
| Promoção a `FREEZE_AUTHORIZED` | `NOT_AUTHORIZED` |
