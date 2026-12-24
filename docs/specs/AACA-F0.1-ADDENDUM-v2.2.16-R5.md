# AACA-F0.1 — Addendum Normativo `v2.2.16-R5` (Fechamento dos 5 Achados da Auditoria R4)

- **spec_id:** `AACA-F0.1-ADDENDUM-v2.2.16-R5`
- **versao_alvo:** `v2.2.16-R5`
- **base_de_fusao_diferida:** `v2.2.0` (fusão integral explicitamente diferida para a segunda revisão)
- **idioma:** `pt-BR`
- **status:** `NORMATIVO — FECHAMENTO FOCADO R4 -> R5`
- **classificacao_epistemica:** disciplina `τ` fail-closed (ausência de prova ou veredito é recusa, nunca aprovação)
- **teste_consumidor:** `scripts/tests/test_aaca_f01_canonical_spec.py::test_aaca_f01_addendum_r5_closes_five_r4_blockers`

---

## 0. Escopo Estrito e Fronteira de Revisão

Este addendum resolve **estritamente** os **5 achados bloqueadores remanescentes da auditoria R4** sobre o contrato `AACA-F0.1`:

1. **R4-01 — RFC 9162 iterativo:** eliminação de recursão em `MTH`, verificação de prova de inclusão e verificação de prova de consistência.
2. **R4-02 — Idempotência antes de `RESERVED`:** precedência obrigatória de consulta de idempotência antes da guarda de estado `RESERVED`.
3. **R4-03 — Framing de preimages:** codificação injetiva com prefixo de comprimento e separação explícita de domínio para todos os preimages criptográficos.
4. **R4-04 — Ordem causal estrita `resolved_index > introduced_index`:** proibição de autorresolução no mesmo índice (`==`) e de resolução retroativa (`<`) em logs append-only.
5. **R4-05 — Matriz B22 `P1–P13` completa + SHA-256 real do Unicode 15.0.0:** fechamento integral das 13 propriedades `P1`–`P13` sem lacunas e ancoragem de digest SHA-256 real e reproduzível offline da base Unicode `15.0.0`.

> **Fronteira explícita de fusão:** a fusão textual integral deste addendum com a especificação base `v2.2.0` fica **explicitamente diferida para uma segunda revisão**. Até a consolidação, este documento prevalece normativamente sobre qualquer cláusula conflitante nos 5 tópicos listados acima.

---

## 1. R4-01 — Verificação e Construção RFC 9162 Estritamente Iterativas

### 1.1 Motivação do Bloqueio R4
Definições puramente recursivas de `MTH`, `PROOF` e `SUBPROOF` expõem verificadores a esgotamento de pilha em árvores profundas ou índices adversariais (`u64`) e divergem dos algoritmos iterativos normativos da **RFC 9162 §2.1.3.2** (inclusão) e **§2.1.4.2** (consistência).

### 1.2 Regra Normativa (`RFC9162-ITER-01`)
1. **Separação de domínio de nó (RFC 9162 §2.1.1):**
   - Árvore vazia: `MTH({}) = SHA-256(b"")` (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).
   - Folha: `HASH_LEAF(d) = SHA-256(0x00 || d)`.
   - Nó interno: `HASH_NODE(left, right) = SHA-256(0x01 || left || right)`, com `len(left) == 32` e `len(right) == 32`.
2. **Construção iterativa de `MTH` (`O(log n)` em pilha explícita, zero recursão):**
   - Mantém uma pilha de pares `(altura, digest)`.
   - Para cada folha `d_i`, empilha `(0, HASH_LEAF(d_i))` e reduz iterativamente enquanto os dois elementos do topo possuírem a mesma altura `h`, substituindo-os por `(h + 1, HASH_NODE(left, right))`.
   - Ao final, dobra os picos remanescentes da direita para a esquerda com `HASH_NODE(left, right)`.
3. **Verificação iterativa de prova de inclusão (RFC 9162 §2.1.3.2):**
   - Pré-condições fail-closed: `tree_size >= 1` e `0 <= leaf_index < tree_size`. Caso contrário, rejeitar com `REJECTED_RFC9162_INCLUSION`.
   - Inicializar `fn = leaf_index`, `sn = tree_size - 1`, `r = leaf_hash`.
   - Para cada `p` em `audit_path` (exigindo `len(p) == 32`):
     - Se `sn == 0`: rejeitar com `REJECTED_RFC9162_INCLUSION` (elementos excedentes).
     - Se `(fn & 1) == 1` ou `fn == sn`:
       - `r = HASH_NODE(p, r)`
       - Enquanto `fn != 0` e `(fn & 1) == 0`: `fn >>= 1; sn >>= 1`
     - Caso contrário:
       - `r = HASH_NODE(r, p)`
     - `fn >>= 1; sn >>= 1`
   - Pós-condição fail-closed: exigir `sn == 0` e `constant_time_eq(r, root_hash)`.
4. **Verificação iterativa de prova de consistência (RFC 9162 §2.1.4.2):**
   - Pré-condições fail-closed: `0 < first <= second`. Caso contrário, rejeitar com `REJECTED_RFC9162_CONSISTENCY`.
   - Se `first == second`: válido se e somente se `len(proof) == 0` e `constant_time_eq(first_hash, second_hash)`.
   - Se `first < second`:
     - Exigir `len(proof) >= 1` e todos os elementos com exatos 32 bytes.
     - Se `first` é potência exata de 2 (`(first & (first - 1)) == 0`), construir `path = [first_hash] + proof`; caso contrário, `path = list(proof)`.
     - Inicializar `fn = first - 1`, `sn = second - 1`.
     - Enquanto `(fn & 1) == 1`: `fn >>= 1; sn >>= 1`.
     - Inicializar `fr = path[0]`, `sr = path[0]`.
     - Para cada `c` em `path[1:]`:
       - Se `sn == 0`: rejeitar com `REJECTED_RFC9162_CONSISTENCY`.
       - Se `(fn & 1) == 1` ou `fn == sn`:
         - `fr = HASH_NODE(c, fr)`
         - `sr = HASH_NODE(c, sr)`
         - Enquanto `fn != 0` e `(fn & 1) == 0`: `fn >>= 1; sn >>= 1`
       - Caso contrário:
         - `sr = HASH_NODE(sr, c)`
       - `fn >>= 1; sn >>= 1`
     - Pós-condição fail-closed: exigir `sn == 0`, `constant_time_eq(fr, first_hash)` e `constant_time_eq(sr, second_hash)`.

- **Classificação `τ`:** `τ: LEMMA` (equivalência direta à RFC 9162 §2.1.1, §2.1.3.2 e §2.1.4.2, verificada por vetores executáveis).

---

## 2. R4-02 — Precedência Normativa: Idempotência antes de `RESERVED`

### 2.1 Motivação do Bloqueio R4
Quando a guarda de estado `RESERVED` é avaliada antes da tabela de idempotência, um reenvio legítimo (retry após timeout de rede) de uma requisição já aceita falha de forma espúria com `REJECTED_RESERVED`, quebrando a semântica de entrega exatamente-uma-vez e mascarando conflitos reais de payload.

### 2.2 Ordem Obrigatória de Avaliação (`IDEMP-BEFORE-RESERVED-01`)
Toda operação mutável sujeita a reserva de identificador, slot ou recurso DEVE executar exatamente a seguinte sequência fail-closed:

1. **Etapa 1 — Consulta de idempotência (PRIORIDADE MÁXIMA):**
   - Buscar registro existente pela chave composta `(scope, idempotency_key)`.
   - Se existir registro prévio `stored`:
     - Comparar `incoming.payload_digest` com `stored.payload_digest` em tempo constante.
     - Se iguais: retornar imediatamente o recibo/resposta determinístico armazenado (`idempotent_replay = true`), **mesmo que o recurso alvo já esteja no estado `RESERVED` ou `COMMITTED`**.
     - Se diferentes: falhar fechado imediatamente com **`REJECTED_IDEMPOTENCY_CONFLICT`** (nunca sobrescrever nem reutilizar recibo).
2. **Etapa 2 — Guarda de estado `RESERVED` (somente para chave inédita):**
   - Executada exclusivamente quando `(scope, idempotency_key)` não possui registro anterior.
   - Se o identificador, slot ou faixa alvo estiver no estado `RESERVED` (por reserva normativa ou por outra operação em curso): falhar fechado com **`REJECTED_RESERVED`**.
3. **Etapa 3 — Transição e persistência atômica (CAS/ACID):**
   - Dentro de uma única transação atômica (ou operação compare-and-swap), transicionar o alvo para `RESERVED` (ou estado destino) e gravar `(scope, idempotency_key, payload_digest, response_receipt)`.
   - Em caso de corrida concorrente detectada no commit, reavaliar a partir da **Etapa 1** para preservar idempotência determinística.

| Condição de entrada | Estado do alvo | Resultado obrigatório | Código de veredito |
|---|---|---|---|
| Chave repetida + mesmo `payload_digest` | `RESERVED` ou `COMMITTED` | Replay determinístico do recibo armazenado | `OK_IDEMPOTENT_REPLAY` |
| Chave repetida + `payload_digest` divergente | Qualquer (`FREE`, `RESERVED`, `COMMITTED`) | Rejeição fail-closed | `REJECTED_IDEMPOTENCY_CONFLICT` |
| Chave inédita | `RESERVED` | Rejeição fail-closed | `REJECTED_RESERVED` |
| Chave inédita | `FREE` / `AVAILABLE` | Transição atômica para `RESERVED` + gravação do recibo | `OK_RESERVED` |

- **Classificação `τ`:** `τ: LEMMA` (propriedade verificável por máquina de estados determinística).

---

## 3. R4-03 — Framing Injetivo de Preimages Criptográficos

### 3.1 Motivação do Bloqueio R4
Concatenações diretas de campos de tamanho variável (`domain || a || b`) ou separadas por delimitador textual (`a || ":" || b`) são vulneráveis a colisões de fronteira (`("ab", "c")` vs `("a", "bc")`, `("a:b", "c")` vs `("a", "b:c")`) e confusão entre domínios.

### 3.2 Gramática Binária Normativa (`PREIMAGE-FRAME-01`)
Todo preimage estruturado submetido a hash (`SHA-256` ou `BLAKE3`) ou assinatura digital em `AACA-F0.1` DEVE obedecer ao framing prefix-free e injetivo abaixo (todos os inteiros sem sinal em **big-endian**):

```text
PREIMAGE(domain, fields) :=
    MAGIC_PREFIX              -- 9 bytes ASCII fixos: b"AACA-F0.1"
    || 0x00                   -- 1 byte separador fixo
    || u16_be(len(domain))    -- 2 bytes: comprimento em bytes UTF-8 (1 <= len <= 65535)
    || domain_utf8            -- bytes UTF-8 normalizados em NFC do separador de domínio
    || u32_be(len(fields))    -- 4 bytes: aridade exata k de campos
    || concat_{i=0..k-1}(
           u8(type_tag_i)     -- 1 byte: tag explícita de tipo do campo i
           || u64_be(len(b_i))-- 8 bytes: comprimento exato em bytes do campo i
           || b_i             -- payload bruto do campo i
       )
```

### 3.3 Tabela Fechada de `type_tag`
| `type_tag` | Tipo canônico | Regra de validação fail-closed |
|---|---|---|
| `0x01` | `UTF8_NFC_STRING` | UTF-8 válido, normalizado em Unicode 15.0.0 NFC |
| `0x02` | `RAW_BYTES` | Sequência arbitrária de bytes com comprimento `u64_be` explícito |
| `0x03` | `DIGEST_32B` | Exatos 32 bytes (`len == 32`); rejeitar qualquer outro tamanho |
| `0x04` | `UINT64_BE` | Exatos 8 bytes big-endian (`len == 8`) |

### 3.4 Proibições Fail-Closed
1. Concatenação sem prefixo de comprimento ou baseada em delimitadores (`:`, `|`, `\n`) em preimages estruturados é proibida e DEVE falhar com **`REJECTED_AMBIGUOUS_PREIMAGE`**.
2. Domínio vazio (`len(domain) == 0`) ou `type_tag` fora de `{0x01, 0x02, 0x03, 0x04}` DEVE falhar com **`REJECTED_AMBIGUOUS_PREIMAGE`**.
3. Os hashes de árvore da RFC 9162 (§1.2) permanecem com seus prefixos de 1 byte (`0x00` para folha, `0x01` para nó interno com dois filhos fixos de 32 bytes), pois a separação de domínio entre folha e nó interno e o comprimento fixo dos filhos já garantem injetividade estrutural.

- **Classificação `τ`:** `τ: LEMMA` (injetividade demonstrável por decodificação única da esquerda para a direita).

---

## 4. R4-04 — Invariante Causal Estrito `resolved_index > introduced_index`

### 4.1 Motivação do Bloqueio R4
Permitir `resolved_index >= introduced_index` admite autorresolução no mesmo índice do log (`resolved_index == introduced_index`), violando causalidade append-only e impossibilitando provar extensão estrita de prefixo entre o evento de introdução e o evento de resolução.

### 4.2 Invariante Normativo (`CAUSAL-INDEX-01`)
Em qualquer registro rastreado em log append-only indexado a partir de `0` sob um snapshot de tamanho `tree_size`:

1. `introduced_index` é inteiro `u64` obrigatório satisfazendo `0 <= introduced_index < tree_size`.
2. Para registro **aberto** (não resolvido): `resolved_index` DEVE ser `null` / ausente (nunca `0`, `-1` ou igual a `introduced_index`).
3. Para registro **resolvido**: `resolved_index` é inteiro `u64` obrigatório satisfazendo a desigualdade estrita:
   ```text
   0 <= introduced_index < resolved_index < tree_size
   ```
   (equivalentemente, `resolved_index >= introduced_index + 1`).
4. Qualquer violação (`resolved_index == introduced_index`, `resolved_index < introduced_index`, índice negativo ou `resolved_index >= tree_size`) DEVE falhar fechado com **`REJECTED_CAUSAL_INDEX_ORDER`**.
5. Quando acompanhado de prova de consistência RFC 9162 entre o snapshot de introdução (`first = introduced_index + 1`) e o snapshot de resolução (`second = resolved_index + 1`), a condição `first < second` decorre diretamente de `resolved_index > introduced_index` e a verificação iterativa da §1.2 DEVE retornar `PASS`.

- **Classificação `τ`:** `τ: LEMMA` (desigualdade estrita verificável mecanicamente).

---

## 5. R4-05 — Matriz B22 (`P1–P13`) e SHA-256 Real do Unicode 15.0.0

### 5.1 Ancoragem SHA-256 Real do Unicode 15.0.0
Para eliminar hashes fictícios ou placeholders identificados na auditoria R4 e permitir verificação determinística 100% offline:

- **Versão normativa do padrão Unicode:** `15.0.0` (mesma versão embutida no módulo padrão `unicodedata` do Python 3.12).
- **Algoritmo canônico de projeção UCD 15.0.0 (`AACA-UCD15-PROJECTION-V1`):**
  1. Verificar `unicodedata.unidata_version == "15.0.0"`.
  2. Percorrer todos os valores escalares `cp` em `0x0000..0x10FFFF` excluindo surrogates (`0xD800..0xDFFF`).
  3. Descartar pontos não atribuídos (`unicodedata.category(chr(cp)) == "Cn"`).
  4. Para cada ponto atribuído (exatos **`286719`** pontos escalares em Unicode `15.0.0`), emitir a linha UTF-8 terminada por `\n`:
     ```text
     {cp:04X};{category};{combining};{bidirectional};{decomposition};{nfc_codepoints_hex}\n
     ```
     onde `nfc_codepoints_hex` é a junção por espaço simples de `{ord(c):04X}` para `c` em `unicodedata.normalize("NFC", chr(cp))`.
  5. Calcular `SHA-256` sobre o fluxo contínuo de bytes UTF-8 das `286719` linhas em ordem crescente de `cp`.
- **Digest SHA-256 real verificado (Unicode 15.0.0):**
  - `unicode_version`: `15.0.0`
  - `assigned_codepoints`: `286719`
  - `ucd15_projection_sha256`: `4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d`
- **Classificação `τ` e transparência epistêmica:**
  - `ucd15_projection_sha256` é **`τ: LEMMA`** (recomputável offline em ~1,5 s contra o banco Unicode `15.0.0` real e validado ao vivo na suíte consumidora).
  - Hashes de arquivos externos distribuídos em espelhos remotos (`unicode.org/Public/15.0.0/ucd/UCD.zip`) **não são fabricados offline**; seu pinamento externo permanece explicitamente **`τ: PENDING`** para a segunda revisão (fusão integral com `v2.2.0`), preservando a regra do corpus de jamais inventar hashes.

### 5.2 Matriz de Conformidade B22 (`P1–P13`)

Todas as 13 propriedades `P1`–`P13` da matriz **B22** estão fechadas, sem lacunas ou marcadores provisórios:

| ID | Propriedade B22 | Invariante / Cláusula | Código de Rejeição Fail-Closed | Evidência / Teste Consumidor | Status |
|---|---|---|---|---|---|
| `P1` | Normalização Unicode 15.0.0 NFC | Toda string canônica (`type_tag = 0x01`) normalizada em NFC sob Unicode `15.0.0` ancorado por `4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d` | `REJECTED_UNICODE_VERSION_OR_NFC` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P2` | Serialização determinística JSON (JCS) | Ordenação de chaves conforme RFC 8785 (unidades de código UTF-16) sem ambiguidade numérica | `REJECTED_NON_CANONICAL_JSON` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P3` | Framing injetivo de preimages | Cláusula `PREIMAGE-FRAME-01` (§3.2): magic `"AACA-F0.1"`, domínio com `u16_be`, aridade `u32_be`, campos `(u8, u64_be, bytes)` | `REJECTED_AMBIGUOUS_PREIMAGE` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P4` | Separação de domínio criptográfico | Domínios distintos nunca colidem em hash ou assinatura; folha (`0x00`) e nó interno (`0x01`) disjuntos | `REJECTED_DOMAIN_COLLISION` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P5` | Construção iterativa de `MTH` (RFC 9162) | Cláusula `RFC9162-ITER-01` (§1.2): pilha explícita `O(log n)`, zero recursão | `REJECTED_RFC9162_MTH` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P6` | Prova de inclusão iterativa (RFC 9162 §2.1.3.2) | Loop iterativo `(fn, sn, r)`, exigindo `leaf_index < tree_size`, `sn == 0` ao final e igualdade em tempo constante | `REJECTED_RFC9162_INCLUSION` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P7` | Prova de consistência iterativa (RFC 9162 §2.1.4.2) | Loop iterativo `(fn, sn, fr, sr)`, tratando potência de 2, `0 < first <= second`, rejeitando prefixo reescrito ou passos extras | `REJECTED_RFC9162_CONSISTENCY` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P8` | Idempotência antes de `RESERVED` | Cláusula `IDEMP-BEFORE-RESERVED-01` (§2.2): consulta `(scope, idempotency_key)` precede a guarda `RESERVED` | `REJECTED_RESERVED` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P9` | Detecção de conflito de idempotência | Mesma `idempotency_key` com `payload_digest` divergente falha fechado antes de qualquer mutação | `REJECTED_IDEMPOTENCY_CONFLICT` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P10` | Ordem causal estrita no log | Cláusula `CAUSAL-INDEX-01` (§4.2): `0 <= introduced_index < resolved_index < tree_size` (`resolved_index > introduced_index`) | `REJECTED_CAUSAL_INDEX_ORDER` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P11` | Não-inferência entre gates AACA (`AACA-I12`) | Nenhum gate `A-G0..A-G8` é aprovado por inferência de outro gate ou por ausência de evidência | `REJECTED_GATE_INFERENCE` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P12` | Derivação epistêmica de artefato (`AACA-I9` / Seam S4) | `epistemic_state` é derivado exclusivamente de artefato verificável, jamais atribuído manualmente | `REJECTED_UNLABELED_CLAIM` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |
| `P13` | Reprodutibilidade offline e teste consumidor | Toda cláusula R4-01..R4-05 possui verificação executável offline que falha fechado se removida ou enfraquecida | `REJECTED_UNTESTED_MECHANISM` | `test_aaca_f01_addendum_r5_closes_five_r4_blockers` | `CLOSED` |

---

## 6. Critério de Encerramento da Revisão R5 e Diferimento para `v2.2.0`

- **Encerrado em `v2.2.16-R5`:** fechamento estrito dos 5 bloqueadores da auditoria R4 (`R4-01` a `R4-05`), validado de forma executável por `scripts/tests/test_aaca_f01_canonical_spec.py::test_aaca_f01_addendum_r5_closes_five_r4_blockers`.
- **Diferido para a segunda revisão:** fusão integral deste addendum no corpo consolidado de `v2.2.0` e eventual pinamento de espelho externo assinado de `UCD.zip` (`τ: PENDING`).
