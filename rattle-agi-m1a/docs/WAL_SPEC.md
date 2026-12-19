# M1-A Write-Ahead Log (WAL) Specification v2.4.0-draft

- **Documento:** `WAL_SPEC.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `POST_FREEZE_VECTOR_PENDING`

---

## 1. Estrutura Canônica de Frame WAL

Cada frame gravado em `wal.log` por `m1a-tx` (através de `m1a-store`) é delimitado por comprimento explícito e protegido por encadeamento criptográfico SHA-256:

```text
+-------------------+-------------------+-------------------------------+-------------------+
| frame_len (u32BE) | schema_ver (u16BE)| payload_acjp (frame_len bytes)| frame_tag (32 B)  |
+-------------------+-------------------+-------------------------------+-------------------+
```

### Campos Obrigatórios em `payload_acjp`
- `schema_version`: `"m1a.v2.4"` (`WAL-I7`).
- `wal_seq`: inteiro `u64` estritamente monotônico iniciando em `1` (`WAL-I1`).
- `prev_frame_tag`: 64 caracteres hexadecimais minúsculos representando o `frame_tag` do frame `wal_seq - 1` (ou `GENESIS_WAL_TAG` para `wal_seq == 1`) (`WAL-I2`).
- `tx_id`: inteiro `u64` identificando a transação.
- `kind`: um de `"Prepare"`, `"Commit"`, `"Abort"`, `"Release"`, `"CheckpointMarker"`.
- `release_id`: obrigatório quando `kind == "Release"` (string ASCII imprimível, `1..=128` bytes).
- `payload_digest`: digest SHA-256 canônico da carga associada (entrada de log, âncora ou checkpoint).

---

## 2. Limites Normativos (`WAL-I6`)

- `MIN_FRAME_BYTES = 1` (frames de comprimento zero são rejeitados).
- `MAX_FRAME_BYTES = 1_048_576` (1 MiB por frame).
- `MAX_RELEASE_ID_BYTES = 128`.

---

## 3. Semântica de `used_release_ids` e `CannotReleaseCommittedTx`

1. **Prevenção de Replay (`WAL-I4`):**
   - `m1a-tx` mantém o conjunto ordenado `used_release_ids: BTreeSet<ReleaseId>`, reconstruído integralmente a partir do WAL durante a recuperação.
   - Todo frame `Release` exige um `ReleaseId` inédito. Qualquer tentativa de reutilizar um `ReleaseId` já presente em `used_release_ids` retorna `Err(M1aError::DuplicateReleaseId)` sem gravar no WAL.
2. **Proteção contra Liberação de Transação Confirmada (`WAL-I5`, `TX-I5`):**
   - Se `tx_id` já possui um frame `Commit` íntegro no WAL, qualquer tentativa de emitir `Release` ou `Abort` para esse `tx_id` **deve** ser rejeitada com `Err(M1aError::CannotReleaseCommittedTx)`.
   - Na recuperação, encontrar um frame `Release` ou `Abort` subsequente a um `Commit` para o mesmo `tx_id` indica adulteração do WAL e força `HaltedFailClosed`.

---

## 4. Encadeamento `frame_tag` e Barreiras `fsync`

- `frame_tag = SHA256("ARKHE-M1A-v2.4:wal_frame:" || len_be(schema_ver) || schema_ver || len_be(payload_acjp) || payload_acjp)` (conforme `HASH_PREIMAGES.md`).
- Todo frame `Prepare`, `Commit`, `Abort` ou `Release` exige `fsync` explícito antes de ser considerado durável (`WAL-I8`).
- Qualquer discrepância de `prev_frame_tag` ou `frame_tag` em frames já fechados encerra a leitura fail-closed (`WalCorruption`).
