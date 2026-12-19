# M1-A SHA-256 Domain Separation & Hash Preimages v2.4.0-draft

- **Documento:** `HASH_PREIMAGES.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status do Contrato:** `NOT_FROZEN` (`SPECIFICATION_REVIEWED`)
- **Status da Implementação:** `NOT_IMPLEMENTED`
- **Vetores de Teste Criptográficos (`P0-CRYPTO-01`):** `POST_FREEZE_VECTOR_PENDING` (`Execution Status = NOT_RUN`, nunca `VERIFIED`)

---

## 1. Regra Geral de Pré-Imagem e Separação de Domínio

Todos os digests em `rattle-agi-m1a/` utilizam **SHA-256** (FIPS 180-4) implementado/exposto exclusivamente em `m1a-crypto` (`ARC-04`). Para eliminar colisões entre domínios distintos e ambiguidades de concatenação, toda pré-imagem segue o formato canônico:

```text
Preimage(domain, f_1, f_2, ..., f_k) =
    UTF8("ARKHE-M1A-v2.4:") || UTF8(domain) || UTF8(":")
    || u64_be(len(f_1)) || f_1
    || u64_be(len(f_2)) || f_2
    || ...
    || u64_be(len(f_k)) || f_k
```

Onde `u64_be(n)` é a codificação inteira sem sinal de 64 bits em big-endian (8 bytes) e `len(f_i)` é o comprimento exato em bytes do campo `f_i`.

---

## 2. Tabela Exata de Domínios e Pré-Imagens

| Artefato | Domínio (`domain`) | Campos Prefixados por Comprimento (`f_1 .. f_k`) |
| --- | --- | --- |
| `GENESIS_WAL_TAG` | `wal_genesis` | `UTF8("m1a.v2.4")` |
| `GENESIS_LOG_DIGEST` | `log_genesis` | `UTF8("m1a.v2.4")` |
| `m0_policy_hash` | `m0_policy` | `acjp(PolicyRootBody)` |
| `belief_entry_hash` | `belief_entry` | `UTF8(belief_id)`, `u64_be(revision)`, `acjp(payload)` |
| `belief_state_root` | `belief_state_root` | `u64_be(last_log_seq)`, `u64_be(entry_count)`, sequência ordenada por `BeliefId` de `(belief_entry_hash_1, ..., belief_entry_hash_m)` |
| `log_entry_hash` | `log_entry` | `u64_be(log_seq)`, `prev_entry_digest (32B)`, `policy_root (32B)`, `acjp(operation)` |
| `wal_frame_tag` | `wal_frame` | `u16_be(schema_ver_code)`, `u64_be(wal_seq)`, `prev_frame_tag (32B)`, `acjp(frame_payload)` |
| `tx_commit_digest` | `tx_commit` | `u64_be(tx_id)`, `u64_be(log_seq)`, `log_entry_hash (32B)`, `belief_state_root (32B)` |
| `anchor_digest` | `anchor` | `UTF8(schema_version)`, `u64_be(anchor_seq)`, `u64_be(wal_seq)`, `u64_be(anchor_authority_epoch)`, `log_head_digest (32B)`, `state_root (32B)`, `policy_root (32B)` (**proibido** incluir `sig.timestamp`, `P0-12`) |
| `checkpoint_digest` | `checkpoint` | `UTF8(schema_version)`, `u64_be(anchor_seq)`, `log_head_digest (32B)`, `state_root (32B)`, `policy_root (32B)`, `acjp(canonical_state)` |

---

## 3. Política de Vetores Criptográficos (`POST_FREEZE_VECTOR_PENDING`)

- **Estado Atual:** `POST_FREEZE_VECTOR_PENDING`.
- **Regra Normativa:** Nenhum vetor hexadecimal fixo pode ser publicado como "congelado" enquanto a especificação estiver em `v2.4.0-draft` (`NOT_FROZEN`) e a implementação em `NOT_IMPLEMENTED`.
- Os vetores canônicos SHA-256 serão gerados e validados por cruzamento independente somente após o congelamento formal da especificação (Fase 2+ e Portão 8.3: `PENDING_INDEPENDENT_REPRODUCTION`).
