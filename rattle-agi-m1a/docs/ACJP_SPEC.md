# Arkhe Canonical JSON Profile (ACJP) v2.4.0-draft

- **Documento:** `ACJP_SPEC.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `POST_FREEZE_VECTOR_PENDING`

---

## 1. Propósito

O perfil **ACJP (Arkhe Canonical JSON Profile)** define um subconjunto estrito e determinístico de JSON (RFC 8259) de modo que toda estrutura lógica válida tenha **exatamente uma** representação em bytes UTF-8. Toda serialização e verificação ACJP é centralizada em `m1a-crypto` (`ARC-04`).

---

## 2. Regras Obrigatórias de Serialização

| Regra | Especificação Normativa | Condição de Rejeição (Fail-Closed) |
| --- | --- | --- |
| **ACJP-01: UTF-8 sem BOM** | Codificação UTF-8 válida sem Byte Order Mark (`0xEF 0xBB 0xBF`). | Sequência UTF-8 inválida ou presença de BOM. |
| **ACJP-02: Normalização NFC** | Todas as strings e chaves devem estar em forma normalizada Unicode NFC. | Strings não normalizadas em NFC. |
| **ACJP-03: Ordenação de Chaves** | Chaves de objetos JSON devem aparecer em ordem lexicográfica estrita por bytes UTF-8 (ponto de código Unicode crescente). | Objeto com chaves fora de ordem na decodificação estrita. |
| **ACJP-04: Proibição de Chaves Duplicadas** | Cada chave em um objeto JSON deve ser única. | Qualquer chave repetida no mesmo objeto (`DuplicateKey`). |
| **ACJP-05: Proibição Total de Ponto Flutuante** | Apenas inteiros decimais exatos dentro de `i64`/`u64` são permitidos (sem `.`, `e`, `E`, `-0`, `NaN`, `Infinity`). | Qualquer literal de ponto flutuante, expoente ou `-0`. |
| **ACJP-06: Espaçamento Mínimo** | Nenhum espaço em branco insignificante fora de strings (separadores literais `:` e `,`, sem quebras de linha). | Presença de espaços/tabs/newlines fora de strings na validação canônica. |
| **ACJP-07: Escape Mínimo de Strings** | Apenas caracteres de controle (`0x00..=0x1F`), `"` e `\` são escapados; escapes `\uXXXX` usam hex minúsculo somente quando obrigatórios. | Escapes redundantes ou hex maiúsculo em `\uXXXX`. |
| **ACJP-08: Digests e Bytes Binários** | Digests SHA-256 de 32 bytes são representados como strings de 64 caracteres hexadecimais minúsculos (`[0-9a-f]{64}`). | Comprimento diferente de 64 ou caracteres maiúsculos/não-hex. |
| **ACJP-09: Profundidade e Tamanho Máximos** | Profundidade máxima de aninhamento `MAX_ACJP_DEPTH = 32` e tamanho máximo `MAX_ACJP_BYTES = 262_144` (256 KiB). | Profundidade > 32 ou payload > 256 KiB. |
| **ACJP-10: Sem Campos Desconhecidos** | Decodificação de registros normativos (`AnchorRecord`, `WalFrame`, `CheckpointRecord`, `PolicyRoot`) rejeita campos extras não especificados. | Campo desconhecido em estrutura normativa (`UnknownField`). |

---

## 3. Propriedade de Round-Trip Canônico

Para qualquer valor válido `v`:

```text
canonical_bytes = acjp_encode(v)
parsed = acjp_decode_strict(canonical_bytes)
acjp_encode(parsed) == canonical_bytes
```

Qualquer entrada que não satisfaça igualdade byte a byte no round-trip estrito é rejeitada fail-closed.
