# Especificação Canônica `AACA-F0.1 v2.2.16-R5` (Consolidada)

- **Identificador canônico:** `AACA-F0.1`
- **Versão consolidada:** `v2.2.16-R5` *(fusão integral e definitiva da base `v2.2.16-R4` e dos cinco fechamentos bloqueadores `R4-01..R4-05` em documento único, sem adendos paralelos)*
- **Status normativo:** `READY_FOR_IMPLEMENTATION` *(elevado a partir de `REVISION REQUIRED` após o fechamento integral e sem contradições internas dos blocos `B22–B28`)*
- **Fonte única de verdade de schemas:** `schemas/aaca/aaca-f0.v1.schema.json` (`$id: https://arkhe.dev/schemas/aaca/aaca-f0.v1.schema.json`, Draft 2020-12: `P_v1`, `exit_status`, `BootstrapManifest`, `CauseResolutionEvent`, `AlgorithmCardV1`)
- **Invariante epistêmica de estágio:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`
- **Estágio epistêmico atual deste documento:** `SPECIFIED` (este documento fecha a especificação normativa; não constitui evidência de implementação, verificação automatizada de runtime ou auditoria independente).
- **Escopo:** Contratos normativos determinísticos e *fail-closed* do núcleo de persistência, serialização canônica, bootstrap Ed25519, framing binário de preimages, causalidade de resolução, provas Merkle RFC 9162 iterativas e deduplicação em 5 fases sem perda de atestação da camada `AACA-F0.1` em `rafael-arkhe/arkhe-chain`.

---

## 1. Disciplina Epistêmica e Escopo Consolidado (`v2.2.16-R5`)

Esta especificação é o **único documento normativo canônico** de `AACA-F0.1` (`v2.2.16-R5`), estruturado em 9 seções com numeração única e não-sobreposta cobrindo integralmente os blocos `B22–B28` e alinhado 1-para-1 aos 5 contratos de `schemas/aaca/aaca-f0.v1.schema.json`:

1. **Seção 1 (Disciplina Epistêmica e Escopo):** governança de documento único, disciplina `τ` fail-closed e rastreabilidade direta para `schemas/aaca/aaca-f0.v1.schema.json`.
2. **Seção 2 (Tabelas Normativas de Estados `Q/R`):** máquinas de estados determinísticas para reserva/comprometimento (`Q`) e resultado/resolução causal (`R`).
3. **Seção 3 — Bloco B22 (`P1–P13` + Domínio Numérico + Limites Agregados):** matriz exaustiva unificada `P1–P13` em bijeção exata com `exit_status` (`ERR_B22_P01..P13`), fechamento numérico decimal→IEEE 754 `binary64` e tabela normativa de limites agregados.
4. **Seção 4 — Bloco B23 (SQLite WAL + `synchronous=FULL` + `IDEMP-BEFORE-RESERVED-01`):** persistência durável *crash-safe* e precedência obrigatória da consulta de `idempotency_key` **antes** da guarda de estado `RESERVED` em `Reserve()`, `Confirm()` e `Abandon()`.
5. **Seção 5 — Bloco B24 (`CauseResolutionEvent` Imutável / `TC-236`):** invariante causal estrito `0 <= introduced_index < resolved_index < tree_size` (`resolved_index > introduced_index`, `causal_delta == resolved_index - introduced_index >= 1`, `immutable: true`), alinhado a `CauseResolutionEvent` em `aaca-f0.v1.schema.json`.
6. **Seção 6 — Bloco B25 (Merkle RFC 9162 Iterativo — `RFC9162-ITER-01`):** construção iterativa de `MTH` (`O(log n)`, zero recursão), verificação iterativa de prova de inclusão (**RFC 9162 §2.1.3.2**), verificação iterativa de prova de consistência (**RFC 9162 §2.1.4.2**), separação de domínio `0x00`/`0x01` e vetores normativos completos `1..9`.
7. **Seção 7 — Bloco B26 (Bootstrap Ed25519 + Disponibilidade e Framing Binário `B26.2`):** restauração do contrato de bootstrap Ed25519 e estados de disponibilidade (`AVAILABLE`, `DEGRADED`, `UNAVAILABLE`) alinhado a `BootstrapManifest`, mais subseção explícita `B26.2` com gramática única prefix-free (`LP32_BE`) para `ResultDigestInput`, `TransitionDigestInput` e `BootstrapManifestInput`.
8. **Seção 8 — Bloco B27 (Unicode 15.0.0 NFC → JCS RFC 8785 e Âncoras Verificadas):** registro explícito e sem conflito das duas âncoras verificadas — projeção offline `ucd15_projection_sha256` sobre `286719` codepoints (`τ: LEMMA`) e referência `NormalizationTest.txt` Unicode 15.0.0.
9. **Seção 9 — Bloco B28 (Deduplicação em 5 Fases sem Perda de Atestação e Fronteira Epistêmica):** restauração do protocolo determinístico de deduplicação em 5 fases preservando integralmente a atestação, aliado à disciplina `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED` (`AACA-I9`, `AACA-I12`).

---

## 2. Tabelas Normativas de Estados (`Q/R`)

Todas as transições das máquinas de estados `Q` (Reserva/Comprometimento) e `R` (Resultado/Resolução Causal) são estritamente determinísticas e *fail-closed*. Qualquer transição ausente nas tabelas abaixo DEVE ser rejeitada com código determinístico, sem mutação parcial de estado.

### 2.1 Tabela de Estados `Q` — Ciclo de Reserva e Comprometimento

| Estado Origem (`Q`) | Operação | Pré-condição Normativa | Estado Destino (`Q'`) | Efeito / Código de Erro |
| :--- | :--- | :--- | :--- | :--- |
| `UNRESERVED` | `Reserve(idempotency_key, spec_digest)` | `idempotency_key` inédita (verificada **antes** de `RESERVED`); limites `B22` satisfeitos | `RESERVED` | Persiste reserva + `idempotency_key` atomicamente |
| `RESERVED` | `Reserve(idempotency_key, spec_digest)` | Mesma `idempotency_key` e mesmo `request_digest` | `RESERVED` | Replay idempotente: retorna recibo persistido (`B23`) |
| `RESERVED` | `Confirm(idempotency_key, result_digest)` | `idempotency_key` inédita (verificada **antes** do estado `RESERVED` em `B23`) | `CONFIRMED` | Persiste confirmação + `idempotency_key` atomicamente |
| `RESERVED` | `Abandon(idempotency_key, reason_code)` | `idempotency_key` inédita (verificada **antes** do estado `RESERVED` em `B23`) | `ABANDONED` | Persiste abandono + `idempotency_key` atomicamente |
| `CONFIRMED` | `Confirm(idempotency_key, result_digest)` | Mesma `idempotency_key` e mesmo `request_digest` | `CONFIRMED` | Replay idempotente: retorna recibo persistido (`B23`) |
| `ABANDONED` | `Abandon(idempotency_key, reason_code)` | Mesma `idempotency_key` e mesmo `request_digest` | `ABANDONED` | Replay idempotente: retorna recibo persistido (`B23`) |
| `RESERVED` / `CONFIRMED` / `ABANDONED` | `Reserve(...)` / `Confirm(...)` / `Abandon(...)` | Mesma `idempotency_key` com `request_digest` ou operação divergente | Inalterado | Rejeita *fail-closed* com `ERR_IDEMPOTENCY_CONFLICT` |
| `UNRESERVED` / `CONFIRMED` / `ABANDONED` | `Confirm(...)` / `Abandon(...)` | `idempotency_key` inédita e estado atual `!= RESERVED` | Inalterado | Rejeita *fail-closed* com `ERR_INVALID_STATE_TRANSITION` |
| `RESERVED` | `Reserve(...)` | `idempotency_key` inédita e recurso já em `RESERVED` | Inalterado | Rejeita *fail-closed* com `ERR_INVALID_STATE_TRANSITION` (`REJECTED_RESERVED`) |

### 2.2 Tabela de Estados `R` — Ciclo de Resultado e Resolução Causal

| Estado Origem (`R`) | Evento / Operação | Pré-condição Normativa | Estado Destino (`R'`) | Efeito / Código de Erro |
| :--- | :--- | :--- | :--- | :--- |
| `PENDING` | `CauseResolutionEvent(introduced_index, resolved_index)` | `0 <= introduced_index < resolved_index < tree_size` (`B24` / `TC-236`) e `Q == CONFIRMED` | `RESOLVED` | Emite recibo encadeado com `TransitionDigestInput` (`B26.2`) |
| `PENDING` | `CauseResolutionEvent(introduced_index, resolved_index)` | `resolved_index <= introduced_index` ou `resolved_index >= tree_size` | Inalterado | Rejeita *fail-closed* com `ERR_CAUSE_RESOLUTION_ORDER` |
| `PENDING` | `RejectResult(reason_code)` | Violação de `P1–P13` (`B22`) ou falha de prova `B25` | `REJECTED` | Persiste rejeição assinável com código determinístico |
| `RESOLVED` / `REJECTED` | `Reconcile(audit_receipt)` | Recibo verificado com inclusão/consistência Merkle `B25` | `RECONCILED` | Estado terminal auditável (`Seam S6`) |
| `RECONCILED` | Qualquer mutação | Estado terminal imutável | Inalterado | Rejeita *fail-closed* com `ERR_TERMINAL_STATE` |

---

## 3. Bloco B22 — Matriz Exaustiva Unificada `P1–P13`, Domínio Numérico Decimal→`binary64` e Limites Agregados

### 3.1 Matriz Exaustiva `P1–P13` (Bijeção 1-para-1 com `exit_status` em `aaca-f0.v1.schema.json`)

Todo artefato de entrada JSON submetido ao pipeline `AACA-F0.1` DEVE satisfazer integralmente os 13 predicados normativos `P1` a `P13`. A violação de qualquer predicado resulta em rejeição *fail-closed* antes de qualquer escrita em ledger ou cálculo de digest, emitindo o objeto `exit_status` (`schema_version = "arkhe.aaca.exit-status.v1"`) com mapeamento bijetivo entre `failed_predicate` e `rejection_code`:

| ID | Predicado Normativo | Regra de Validação | Código de Rejeição (`exit_status.rejection_code`) | Status |
| :--- | :--- | :--- | :--- | :--- |
| `P1` | Codificação UTF-8 estrita | Sequência de bytes DEVE ser UTF-8 válido (RFC 3629), sem *overlong encodings* nem *lone surrogates* (`U+D800..U+DFFF`). | `ERR_B22_P01_INVALID_UTF8` | `CLOSED` |
| `P2` | Normalização Unicode 15.0.0 NFC | Toda string JSON (chaves e valores) DEVE ser normalizada para NFC conforme Unicode 15.0.0 (`B27`, ancorado por `4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d`) antes da ordenação de chaves. | `ERR_B22_P02_NFC_REQUIRED` | `CLOSED` |
| `P3` | Ausência de chaves duplicadas pós-NFC | Após normalização NFC, um objeto JSON NÃO PODE conter duas chaves com a mesma sequência de unidades de código UTF-16. | `ERR_B22_P03_DUPLICATE_KEY` | `CLOSED` |
| `P4` | Gramática JSON estrita (RFC 8259) | Sem vírgulas finais, sem comentários, sem strings com aspas simples e sem bytes remanescentes após o valor raiz. | `ERR_B22_P04_INVALID_JSON` | `CLOSED` |
| `P5` | Fechamento numérico decimal→`binary64` | Todo literal numérico decimal DEVE mapear sem perda para um IEEE 754 `binary64` finito com *round-trip* exato conforme §3.2. | `ERR_B22_P05_NUMERIC_DOMAIN` | `CLOSED` |
| `P6` | Proibição de `NaN` e `±Infinity` | Valores não finitos (`NaN`, `+Infinity`, `-Infinity`) e literais que causem *overflow* para `±Infinity` são estritamente proibidos. | `ERR_B22_P06_NON_FINITE` | `CLOSED` |
| `P7` | Normalização canônica de `-0.0` | Qualquer representação numérica de zero negativo (`-0`, `-0.0`, `-0e0`) DEVE ser normalizada para `0` antes do cálculo de digest. | `ERR_B22_P07_NEGATIVE_ZERO` | `CLOSED` |
| `P8` | Faixa segura para inteiros normativos | Campos declarados `integer`/`SafeUInt53` no schema F0.0 (`leaf_index`, `tree_size`, `introduced_index`, `resolved_index`, contadores) DEVEM pertencer ao intervalo exato `[-9007199254740991, 9007199254740991]` (`±(2^53 - 1)`), ou `>= 0` quando não-assinados (`SafeUInt53`). Fora de campos `integer`/`SafeUInt53`, literais inteiros sem ponto/expoente que sejam representáveis **exatamente** em IEEE 754 `binary64` (ex.: `10000000000000000` = `1e16`, `100000000000000000000` = `1e20`, emitidos por RFC 8785 §3.2.2.3) são aceitos como `binary64` para preservar idempotência `P13`; inteiros sem representação exata em `binary64` (ex.: `9007199254740993`) DEVEM ser rejeitados. | `ERR_B22_P08_UNSAFE_INTEGER` | `CLOSED` |
| `P9` | Profundidade máxima de aninhamento | Profundidade estrutural de objetos/arrays aninhados DEVE ser `<= MAX_JSON_DEPTH`. | `ERR_B22_P09_MAX_DEPTH` | `CLOSED` |
| `P10` | Limite agregado de bytes do payload | Tamanho total do payload UTF-8 de entrada e da saída JCS DEVE ser `<= MAX_PAYLOAD_BYTES`. | `ERR_B22_P10_MAX_BYTES` | `CLOSED` |
| `P11` | Limites de cardinalidade e nós totais | Número de chaves por objeto, elementos por array, bytes por string e nós JSON totais DEVEM respeitar §3.3. | `ERR_B22_P11_AGGREGATE_LIMIT` | `CLOSED` |
| `P12` | Ordenação determinística JCS (RFC 8785) | Chaves de objeto DEVEM ser ordenadas lexicograficamente por unidades de código UTF-16 (RFC 8785 §3.2.3), sem espaços em branco insignificantes. | `ERR_B22_P12_JCS_ORDER` | `CLOSED` |
| `P13` | Idempotência de canonicalização | Para toda entrada válida `x`, `JCS(NFC(JCS(NFC(x)))) == JCS(NFC(x))` bit a bit. | `ERR_B22_P13_NON_IDEMPOTENT` | `CLOSED` |

### 3.2 Fechamento do Domínio Numérico Decimal→IEEE 754 `binary64`

1. **Conversão:** todo número JSON é interpretado como IEEE 754 `binary64` (precisão dupla, arredondamento *round-to-nearest-even*).
2. **Serialização canônica:** segue estritamente **ECMAScript `Number::toString` / RFC 8785 §3.2.2.3** (algoritmo Ryu / Grisu3 / Dragonbox com garantia de representação decimal mais curta que reconverte exatamente para o mesmo padrão de bits `binary64`).
3. **Rejeição de perda silenciosa:**
   - Literais decimais cujo valor absoluto exceda `1.7976931348623157e+308` (*overflow* para `±Infinity`) DEVEM ser rejeitados (`ERR_B22_P06_NON_FINITE`).
   - Literais decimais não nulos que sofram *underflow* para `0.0` (magnitude `< 2^-1075`, ou seja, `< 2.4703282292062327e-324`) DEVEM ser rejeitados (`ERR_B22_P05_NUMERIC_DOMAIN`), evitando colapso silencioso para zero.
   - Campos de domínio inteiro (`integer`/`SafeUInt53` no schema F0.0) NÃO PODEM conter parte fracionária não nula nem exceder `2^53 - 1` (`9007199254740991`); inteiros de 64 bits completos em preimages binários (`B26.2`) são codificados em `u64_be` fora da camada JSON ou como strings decimais ASCII exatas quando transportados em JSON. Fora de campos `integer`/`SafeUInt53`, literais inteiros sem ponto/expoente acima de `2^53 - 1` só são aceitos quando representáveis exatamente em `binary64` (garantindo re-parse idempotente `P13` para floats `1e16..1e20` serializados por RFC 8785 §3.2.2.3); qualquer inteiro não-exato em `binary64` (ex.: `9007199254740993`) falha fechado com `ERR_B22_P08_UNSAFE_INTEGER`.
   - Zero negativo (`-0.0`) é obrigatoriamente colapsado para `0` (sem sinal negativo).

### 3.3 Limites Agregados Normativos

| Parâmetro | Constante Normativa | Valor Máximo Permitido | Observação |
| :--- | :--- | ---: | :--- |
| Tamanho total do payload UTF-8 | `MAX_PAYLOAD_BYTES` | `1.048.576` bytes (1 MiB) | Verificado antes do parse completo e após serialização JCS |
| Profundidade de aninhamento | `MAX_JSON_DEPTH` | `32` níveis | Raiz = nível 1 |
| Chaves por objeto JSON | `MAX_OBJECT_KEYS` | `1.024` chaves | Contadas após normalização NFC |
| Elementos por array JSON | `MAX_ARRAY_ELEMENTS` | `4.096` elementos | Aplicado a cada array individualmente |
| Tamanho máximo por string UTF-8 | `MAX_STRING_BYTES` | `65.536` bytes (64 KiB) | Verificado antes e depois de NFC |
| Total agregado de nós JSON | `MAX_TOTAL_NODES` | `16.384` nós | Soma de todos os valores primitivos, objetos e arrays |

---

## 4. Bloco B23 — Persistência SQLite WAL + `synchronous=FULL` e Precedência de Idempotência antes de `RESERVED`

### 4.1 Configuração Obrigatória do Motor SQLite

Na abertura de qualquer conexão com o banco de estado `AACA-F0.1`, o runtime DEVE aplicar e verificar os seguintes `PRAGMA`s em modo *fail-closed* (abortando a inicialização se o retorno não coincidir):

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

- `journal_mode = WAL` com `synchronous = FULL` garante durabilidade contra queda de energia (*crash-safety*) e isolamento de leitores concorrentes sem corrupção de checkpoint.
- Toda escrita de estado (`Reserve`, `Confirm`, `Abandon`) DEVE executar dentro de uma transação explícita `BEGIN IMMEDIATE ... COMMIT` (nunca `BEGIN DEFERRED`), eliminando *deadlocks* de promoção de trava sob concorrência.

### 4.2 Ordem Obrigatória de Avaliação (`IDEMP-BEFORE-RESERVED-01`)

Quando a guarda de estado `RESERVED` precede a consulta à tabela de idempotência, reenvios legítimos (*retries* pós-crash ocorridos **depois** do `COMMIT` e **antes** da entrega da resposta) falham espuriamente com erro de transição de estado.

**Regra normativa (`IDEMP-BEFORE-RESERVED-01`):** `Reserve()`, `Confirm()` e `Abandon()` DEVEM consultar `idempotency_log` por `idempotency_key` (comparando `request_digest` em tempo constante) **antes** de inspecionar o estado `RESERVED`, dentro da mesma transação `BEGIN IMMEDIATE`:

```text
FUNC Confirm(tx_id, idempotency_key, request_digest, result_digest):
    BEGIN IMMEDIATE
    1. existing := SELECT op, request_digest, receipt_blob
                     FROM idempotency_log
                    WHERE idempotency_key = :idempotency_key
    2. IF existing IS NOT NULL:
           IF existing.op == 'CONFIRM' AND constant_time_eq(existing.request_digest, request_digest):
               COMMIT
               RETURN existing.receipt_blob   -- Replay idempotente pós-crash (mesmo com state == CONFIRMED)
           ELSE:
               ROLLBACK
               RAISE ERR_IDEMPOTENCY_CONFLICT
    3. row := SELECT state FROM reservations WHERE tx_id = :tx_id
    4. IF row IS NULL OR row.state != 'RESERVED':
           ROLLBACK
           RAISE ERR_INVALID_STATE_TRANSITION
    5. UPDATE reservations SET state = 'CONFIRMED', result_digest = :result_digest WHERE tx_id = :tx_id
    6. INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_blob)
       VALUES (:idempotency_key, :tx_id, 'CONFIRM', :request_digest, :receipt_blob)
    COMMIT
    RETURN receipt_blob
```

O procedimento `Abandon(tx_id, idempotency_key, request_digest, reason_code)` segue simetricamente os mesmos passos `1..6`, substituindo `op = 'ABANDON'` e `state = 'ABANDONED'`:

1. Consulta `idempotency_log` por `idempotency_key` **antes** de inspecionar `reservations.state`.
2. Se `idempotency_key` existir com `op == 'ABANDON'` e mesmo `request_digest`, retorna o recibo persistido de forma idempotente; se houver divergência de operação ou `request_digest`, executa `ROLLBACK` e retorna `ERR_IDEMPOTENCY_CONFLICT`.
3. Somente para `idempotency_key` inédita, exige `reservations.state == 'RESERVED'`, atualiza atomicamente para `'ABANDONED'` e registra `idempotency_key` no mesmo `COMMIT`.
4. Em `Reserve(tx_id, idempotency_key, request_digest, spec_digest)`, a consulta de idempotência igualmente precede a verificação de recurso já `RESERVED`: replay com mesmo `request_digest` retorna o recibo armazenado (`idempotent_replay = true`); chave inédita sobre recurso `RESERVED` falha fechado (`ERR_INVALID_STATE_TRANSITION` / `REJECTED_RESERVED`).

- **Classificação `τ`:** `τ: LEMMA` (propriedade verificável por máquina de estados determinística e *crash-injection* SQLite WAL).

---

## 5. Bloco B24 — `CauseResolutionEvent` Imutável e Caso Normativo `TC-236`

Todo `CauseResolutionEvent` (`schema_version = "arkhe.aaca.cause-resolution-event.v1"` em `schemas/aaca/aaca-f0.v1.schema.json`) é um registro append-only **estritamente imutável** (`immutable: true`) que vincula o índice lógico de introdução de uma causa (`introduced_index`, `SafeUInt53`) ao índice lógico de resolução (`resolved_index`, `SafeUInt53`) sob uma árvore de tamanho `tree_size`.

### 5.1 Invariante Causal Estrito (`CAUSAL-INDEX-01`)

```text
0 <= introduced_index < resolved_index < tree_size
resolved_index > introduced_index
causal_delta == resolved_index - introduced_index >= 1
```

- A desigualdade é **estrita**: igualdade (`resolved_index == introduced_index`) e inversão temporal (`resolved_index < introduced_index`), bem como `resolved_index >= tree_size`, `causal_delta != resolved_index - introduced_index` ou `immutable != true`, são **PROIBIDAS** e DEVEM ser rejeitadas em modo *fail-closed* com `ERR_CAUSE_RESOLUTION_ORDER`.
- Para registros abertos (ainda não resolvidos no log), `resolved_index` é ausente/`null`; ao emitir um `CauseResolutionEvent`, exige-se ao menos um passo causal posterior (`resolved_index >= introduced_index + 1`).
- Quando acompanhado de prova de consistência RFC 9162 (`B25`) entre o snapshot de introdução (`first = introduced_index + 1`) e o snapshot de resolução (`second = resolved_index + 1`), a condição `0 < first < second <= tree_size` decorre diretamente de `resolved_index > introduced_index`.

### 5.2 Matriz de Casos Normativos `TC-236`

| Caso `TC-236` | `introduced_index` | `resolved_index` | `tree_size` | Condição | Veredito Normativo | Código |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- |
| `TC-236a` | `5` | `5` | `9` | `resolved_index == introduced_index` | `REJECT` (proibido) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236b` | `5` | `4` | `9` | `resolved_index < introduced_index` | `REJECT` (inversão causal) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236c` | `0` | `0` | `9` | `resolved_index == introduced_index` (origem) | `REJECT` (proibido) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236d` | `4` | `5` | `9` | `resolved_index > introduced_index` (`causal_delta = 1`) | `ACCEPT` | `OK` |
| `TC-236e` | `0` | `8` | `9` | `resolved_index > introduced_index` (`causal_delta = 8`) | `ACCEPT` | `OK` |

- **Classificação `τ`:** `τ: LEMMA` (desigualdade estrita e imutabilidade verificáveis mecanicamente via schema + invariante semântico).

---

## 6. Bloco B25 — Árvore de Merkle RFC 9162 Estritamente Iterativa (`RFC9162-ITER-01` + Vetores `1..9`)

### 6.1 Separação de Domínio Criptográfico (RFC 9162 §2.1.1)

Todas as funções de resumo usam `SHA-256` (32 bytes) com prefixo de 1 byte obrigatório para prevenção de ataque de segunda pré-imagem entre folhas e nós internos:

- **Árvore vazia:** `MTH({}) = SHA-256(b"") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Folha (`0x00`):** `HashLeaf(d) = SHA-256(0x00 || d)`
- **Nó interno (`0x01`):** `HashNode(l, r) = SHA-256(0x01 || l || r)` com `len(l) == 32` e `len(r) == 32`

### 6.2 Construção Iterativa de `MTH` (`O(log n)` em pilha explícita, zero recursão)

Para evitar esgotamento de pilha em árvores profundas ou índices adversariais (`u64`):

1. Mantém uma pilha explícita de pares `(altura, digest)`.
2. Para cada folha `d_i`, empilha `(0, HashLeaf(d_i))` e reduz iterativamente enquanto os dois elementos do topo possuírem a mesma altura `h`, substituindo-os por `(h + 1, HashNode(left, right))`.
3. Ao final, dobra os picos remanescentes da direita para a esquerda com `HashNode(left, right)`.

### 6.3 Verificação Iterativa de Prova de Inclusão — RFC 9162 §2.1.3.2 (`reconstruct_iterative()`)

O procedimento iterativo abaixo substitui integralmente qualquer reconstrução recursiva (complexidade `O(log n)` em tempo e `O(1)` em espaço de pilha):

```python
def reconstruct_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.3.2."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError("ERR_B25_INVALID_INDEX")
    if len(leaf_hash) != 32:
        raise ValueError("ERR_B25_INVALID_LEAF_HASH")

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash

    for p in audit_path:
        if len(p) != 32:
            raise ValueError("ERR_B25_INVALID_PATH_NODE")
        if sn == 0:
            raise ValueError("ERR_B25_EXTRA_PATH_NODES")
        if (fn & 1) == 1 or fn == sn:
            r = sha256(b"\x01" + p + r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = sha256(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise ValueError("ERR_B25_INCOMPLETE_PATH")
    return r
```

A verificação de inclusão exige `constant_time_eq(r, expected_root)`; qualquer falha de pré-condição, comprimento de nó, nó excedente, caminho incompleto ou divergência de raiz falha fechado com `REJECTED_RFC9162_INCLUSION`.

### 6.4 Verificação Iterativa de Prova de Consistência — RFC 9162 §2.1.4.2

1. **Pré-condições fail-closed:** `0 < first <= second` e `len(first_hash) == len(second_hash) == 32`. Caso contrário, rejeitar com `REJECTED_RFC9162_CONSISTENCY`.
2. **Igualdade (`first == second`):** válido se e somente se `len(proof) == 0` e `constant_time_eq(first_hash, second_hash)`.
3. **Extensão estrita (`first < second`):**
   - Exigir `len(proof) >= 1` e todos os elementos com exatos 32 bytes.
   - Se `first` é potência exata de 2 (`(first & (first - 1)) == 0`), definir `path = [first_hash] + proof`; caso contrário, `path = list(proof)`.
   - Inicializar `fn = first - 1`, `sn = second - 1`; enquanto `(fn & 1) == 1`: `fn >>= 1; sn >>= 1`.
   - Inicializar `fr = path[0]`, `sr = path[0]`.
   - Para cada `c` em `path[1:]`:
     - Se `sn == 0`: rejeitar com `REJECTED_RFC9162_CONSISTENCY`.
     - Se `(fn & 1) == 1` ou `fn == sn`: `fr = HashNode(c, fr)`, `sr = HashNode(c, sr)`, e enquanto `fn != 0` e `(fn & 1) == 0`: `fn >>= 1; sn >>= 1`.
     - Caso contrário: `sr = HashNode(sr, c)`.
     - `fn >>= 1; sn >>= 1`.
   - **Pós-condição fail-closed:** exigir `sn == 0`, `constant_time_eq(fr, first_hash)` e `constant_time_eq(sr, second_hash)`.

- **Classificação `τ`:** `τ: LEMMA` (equivalência direta à RFC 9162 §2.1.1, §2.1.3.2 e §2.1.4.2, verificada por vetores executáveis).

### 6.5 Vetores de Teste Normativos Completos `1..9`

Os 9 vetores abaixo utilizam folhas canônicas ASCII `leaf_i = "aaca-f01-leaf-" || str(i)` para `i ∈ {0..8}` com `HashLeaf(leaf_i) = SHA-256(0x00 || leaf_i)` e `HashNode(l, r) = SHA-256(0x01 || l || r)`. Cada vetor cobre `tree_size = 1..9` e é verificável deterministicamente por `reconstruct_iterative()`.

<!-- AACA-F0.1-MERKLE-VECTORS-1-9:START -->
```json
{
  "rfc": "RFC 9162 §2.1.3.2 / §2.1.4.2",
  "hash_algorithm": "SHA-256",
  "leaf_prefix_hex": "00",
  "node_prefix_hex": "01",
  "empty_root": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "vectors": [
    {
      "id": 1,
      "tree_size": 1,
      "leaf_index": 0,
      "leaf_utf8": "aaca-f01-leaf-0",
      "leaf_hash": "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
      "audit_path": [],
      "expected_root": "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a"
    },
    {
      "id": 2,
      "tree_size": 2,
      "leaf_index": 0,
      "leaf_utf8": "aaca-f01-leaf-0",
      "leaf_hash": "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
      "audit_path": [
        "f5c8b63ebf8a6e4a7493f2e517dbbfc2f92176641239bb48e3bd3ead22dbd3c4"
      ],
      "expected_root": "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d"
    },
    {
      "id": 3,
      "tree_size": 3,
      "leaf_index": 2,
      "leaf_utf8": "aaca-f01-leaf-2",
      "leaf_hash": "02940631f3cc5cc2cc2c1bbcb2cc106a180f0184c9d7ad12ec821a1d93fac487",
      "audit_path": [
        "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d"
      ],
      "expected_root": "5eba2cba38066973b74cfb7feb6c7a864e55e25389c5c48e0dd430fbbf340238"
    },
    {
      "id": 4,
      "tree_size": 4,
      "leaf_index": 2,
      "leaf_utf8": "aaca-f01-leaf-2",
      "leaf_hash": "02940631f3cc5cc2cc2c1bbcb2cc106a180f0184c9d7ad12ec821a1d93fac487",
      "audit_path": [
        "fd4dc93aab4d2a1aeb26c391e7731c34eac662f8841e9145ffb3d6285fb18129",
        "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d"
      ],
      "expected_root": "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"
    },
    {
      "id": 5,
      "tree_size": 5,
      "leaf_index": 4,
      "leaf_utf8": "aaca-f01-leaf-4",
      "leaf_hash": "db814d4b678263bc0b8a31565285397c21e2cd4de3f531e0c26a34c551feec68",
      "audit_path": [
        "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"
      ],
      "expected_root": "661628dae5ee4904711866771efdb6a0b27149e4664cc1a9a0fb9ec49da6d0a0"
    },
    {
      "id": 6,
      "tree_size": 6,
      "leaf_index": 4,
      "leaf_utf8": "aaca-f01-leaf-4",
      "leaf_hash": "db814d4b678263bc0b8a31565285397c21e2cd4de3f531e0c26a34c551feec68",
      "audit_path": [
        "2a19d288601c4d79db8ae3397ba8785ad2f862fad54405422f8ad2229458397f",
        "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"
      ],
      "expected_root": "9840509f616bde51b82e791058b5b27da76e27253d242e9436eafe80e25616ca"
    },
    {
      "id": 7,
      "tree_size": 7,
      "leaf_index": 6,
      "leaf_utf8": "aaca-f01-leaf-6",
      "leaf_hash": "56197b24ef0b8e603e2dddf0836e842b109d3129936f7c704569903df74790d0",
      "audit_path": [
        "b6193d2a84e61b89bcccdafe8ba5f62a9c9b5ff2cae399e97a42c8cf62c48546",
        "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"
      ],
      "expected_root": "3482e9df13c58b4bed4b7aef12731d64d38b0f510fa55902dbb59bb407933260"
    },
    {
      "id": 8,
      "tree_size": 8,
      "leaf_index": 6,
      "leaf_utf8": "aaca-f01-leaf-6",
      "leaf_hash": "56197b24ef0b8e603e2dddf0836e842b109d3129936f7c704569903df74790d0",
      "audit_path": [
        "99bbd1e88fcdc0ef816fb1047b79256aaf094239eda1c9e659aa41f2696de4b4",
        "b6193d2a84e61b89bcccdafe8ba5f62a9c9b5ff2cae399e97a42c8cf62c48546",
        "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb"
      ],
      "expected_root": "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8"
    },
    {
      "id": 9,
      "tree_size": 9,
      "leaf_index": 8,
      "leaf_utf8": "aaca-f01-leaf-8",
      "leaf_hash": "783f4244c98d4aa7ee6d97d79a623afb7cd46fc0d09e9eb5d31fdcd6d9fb0929",
      "audit_path": [
        "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8"
      ],
      "expected_root": "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050"
    }
  ]
}
```
<!-- AACA-F0.1-MERKLE-VECTORS-1-9:END -->

---

## 7. Bloco B26 — Bootstrap Ed25519, Estados de Disponibilidade e Framing Binário de Preimages (`B26.2`)

### 7.1 `B26.1` — Bootstrap Ed25519 e Estados de Disponibilidade (`BootstrapManifest`)

Todo nó ou verificador `AACA-F0.1` inicializa sua raiz de confiança a partir de um `BootstrapManifest` fechado (`schema_version = "arkhe.aaca.bootstrap-manifest.v1"` em `schemas/aaca/aaca-f0.v1.schema.json`), proibindo qualquer campo `classification` autodeclarado ou propriedades extras:

1. **Âncora criptográfica Ed25519 (RFC 8032):**
   - `ed25519.algorithm = "Ed25519"`, com `key_id` não vazio, `public_key_hex` de 32 bytes (64 hex minúsculos, nunca 64 zeros), `signature_hex` de 64 bytes (128 hex minúsculos, nunca 128 zeros) e `signed_at_utc` em RFC 3339 UTC (`Z`).
   - A assinatura cobre estritamente o preimage enquadrado de `BootstrapManifestInput` definido em §7.2 (`B26.2`), com `subject_digest.subject_type = "bootstrap_bundle"` e `domain_tag = "AACA:SUBJECT:BOOTSTRAP_BUNDLE:v1"`.
2. **Estados normativos de disponibilidade de espelhos (`availability`):**
   - `mirrors`: lista não vazia de 1 a 64 URIs HTTPS canônicas únicas (`https://...`), acompanhada de `min_quorum` (`1..64`), `reachable_mirrors` (`0..64`), `checked_at_utc` e `ttl_seconds` (`1..86400`).
   - A coerência de disponibilidade é **fail-closed**:

| Estado (`availability.status`) | Condição Normativa Obrigatória | Comportamento do Verificador |
| :--- | :--- | :--- |
| `AVAILABLE` | `reachable_mirrors >= 1` (e idealmente `>= min_quorum`) | Bootstrap permitido após verificação Ed25519 bem-sucedida |
| `DEGRADED` | Quórum parcial ou espelhos reduzidos (`0 <= reachable_mirrors < min_quorum` ou degradação sinalizada) | Operação restrita com alerta explícito; exige assinatura Ed25519 válida e TTL não expirado |
| `UNAVAILABLE` | `reachable_mirrors == 0` (qualquer `reachable_mirrors > 0` é rejeitado pelo schema) | Modo *fail-closed*: bloqueia novas admissões até restauração de quórum |

### 7.2 `B26.2` — Framing Binário Inequívoco de Preimages (Gramática Única `LP32_BE`)

Para eliminar colisões por ambiguidade de concatenação (ex.: `("ab", "c")` vs `("a", "bc")` ou `("a:b", "c")` vs `("a", "b:c")`) e evitar qualquer conflito entre gramáticas concorrentes, todo preimage estruturado submetido a `SHA-256` ou assinatura Ed25519 em `AACA-F0.1` DEVE obedecer à **gramática binária única `LP32_BE`**:

1. **Tag de domínio ASCII terminada em `0x00`** no padrão `AACA-F0.1:<TIPO>:v<N>\x00` (única por tipo de preimage e versão de protocolo, alinhada a `BootstrapManifest.preimage_framing.domain_tag`).
2. **Campos de largura fixa** em *big-endian* (`u8`, `u32_be`, `u64_be`, `bytes32`).
3. **Campos de largura variável** prefixados obrigatoriamente por `LP32(x) = u32_be(len(x)) || x`, onde `len(x)` é o número exato de bytes de `x` (strings UTF-8 obrigatoriamente em Unicode 15.0.0 NFC).
4. **Proibição fail-closed:** concatenação direta sem prefixo de comprimento, framing baseado em delimitadores textuais (`:`, `|`, `\n`) ou tag de domínio vazia/desconhecida é estritamente proibida e DEVE falhar fechado com `REJECTED_AMBIGUOUS_PREIMAGE`.

#### `ResultDigestInput`

```text
ResultDigestInput :=
    b"AACA-F0.1:RESULT_DIGEST:v1\x00"
 || u32_be(schema_version)            -- versão inteira fixa (4 bytes)
 || LP32(algorithm_id_utf8)           -- u32_be(len) || UTF-8 NFC
 || LP32(tx_id_utf8)                  -- u32_be(len) || UTF-8 NFC
 || bytes32(input_jcs_sha256)         -- 32 bytes fixos (SHA-256 do payload JCS B22/B27)
 || LP32(outcome_status_utf8)         -- u32_be(len) || "CONFIRMED" | "ABANDONED" | "REJECTED"
 || LP32(canonical_result_jcs_bytes)  -- u32_be(len) || JCS(NFC(result)) conforme B22/B27

ResultDigest := SHA-256(ResultDigestInput)
```

#### `TransitionDigestInput`

```text
TransitionDigestInput :=
    b"AACA-F0.1:TRANSITION_DIGEST:v1\x00"
 || u64_be(introduced_index)          -- 8 bytes big-endian (B24)
 || u64_be(resolved_index)            -- 8 bytes big-endian (exige resolved_index > introduced_index)
 || bytes32(prev_state_root)          -- 32 bytes fixos (raiz Merkle RFC 9162 anterior)
 || bytes32(result_digest)            -- 32 bytes fixos (ResultDigest acima)
 || LP32(from_state_q_utf8)           -- u32_be(len) || estado origem Q
 || LP32(to_state_q_utf8)             -- u32_be(len) || estado destino Q'
 || LP32(from_state_r_utf8)           -- u32_be(len) || estado origem R
 || LP32(to_state_r_utf8)             -- u32_be(len) || estado destino R'
 || LP32(idempotency_key_utf8)        -- u32_be(len) || chave de idempotência B23

TransitionDigest := SHA-256(TransitionDigestInput)
```

#### `BootstrapManifestInput`

```text
BootstrapManifestInput :=
    b"AACA-F0.1:BOOTSTRAP_MANIFEST:v1\x00"
 || LP32(manifest_id_utf8)            -- u32_be(len) || UUID canônico
 || bytes32(bootstrap_bundle_sha256)  -- 32 bytes fixos (subject_digest.digest_hex)
 || LP32(availability_status_utf8)    -- u32_be(len) || "AVAILABLE" | "DEGRADED" | "UNAVAILABLE"
 || u32_be(min_quorum)                -- 4 bytes big-endian
 || u32_be(reachable_mirrors)         -- 4 bytes big-endian
 || u32_be(ttl_seconds)               -- 4 bytes big-endian
 || LP32(canonical_mirrors_jcs_bytes) -- u32_be(len) || JCS(mirrors)

BootstrapSignature := Ed25519_Sign(sk, BootstrapManifestInput)
```

**Propriedade de injetividade (`τ: LEMMA`):** como a tag de domínio termina em `0x00` (fixa), todos os campos de tamanho fixo possuem largura constante e todos os campos variáveis carregam prefixo exato `u32_be(len)`, o decodificador binário recupera unicamente cada campo da esquerda para a direita sem ambiguidade de fronteira; portanto, duas tuplas distintas nunca produzem a mesma sequência de bytes. Os hashes da árvore Merkle RFC 9162 (`B25`) preservam seus prefixos de 1 byte (`0x00` folha, `0x01` nó interno com dois filhos fixos de 32 bytes), já estruturalmente injetivos.

---

## 8. Bloco B27 — Pipeline Unicode 15.0.0 NFC → JCS (RFC 8785) e Âncoras Verificadas

### 8.1 Cadeia Canônica de Normalização

1. Decodificar entrada como UTF-8 estrito (`P1`).
2. Aplicar normalização **Unicode 15.0.0 NFC** (UAX #15) a todas as chaves e strings de valor (`P2`), rejeitando duplicação de chaves pós-NFC (`P3`).
3. Serializar o documento JSON resultante em **RFC 8785 (JCS)** com ordenação lexicográfica de chaves por unidades de código UTF-16 (`P12`) e serialização numérica ECMAScript `binary64` (`P5–P8`).

### 8.2 Âncoras Normativas Verificadas Unicode 15.0.0 (Complementares, Sem Conflito)

Para garantir reprodutibilidade 100% offline **e** rastreabilidade contra o artefato oficial do Unicode Consortium sem nenhum conflito de digest, esta especificação fixa explicitamente **ambas as âncoras verificadas**:

1. **Âncora Offline Recomputável — Projeção UCD 15.0.0 (`AACA-UCD15-PROJECTION-V1`, `τ: LEMMA`):**
   - Alinhada diretamente ao campo `P_v1.canonicalization.ucd_projection_sha256` em `schemas/aaca/aaca-f0.v1.schema.json`.
   - Algoritmo determinístico:
     1. Verificar `unicodedata.unidata_version == "15.0.0"`.
     2. Percorrer todos os valores escalares `cp` em `0x0000..0x10FFFF` excluindo surrogates (`0xD800..0xDFFF`).
     3. Descartar pontos não atribuídos (`unicodedata.category(chr(cp)) == "Cn"`).
     4. Para cada ponto atribuído (exatos **`286719`** codepoints em Unicode `15.0.0`), emitir a linha UTF-8 terminada por `\n`:
        ```text
        {cp:04X};{category};{combining};{bidirectional};{decomposition};{nfc_codepoints_hex}\n
        ```
        onde `nfc_codepoints_hex` é a junção por espaço simples de `{ord(c):04X}` para `c` em `unicodedata.normalize("NFC", chr(cp))`.
     5. Calcular `SHA-256` sobre o fluxo contínuo de bytes UTF-8 das `286719` linhas em ordem crescente de `cp`.
   - **Valores verificados:**
     - `unicode_version`: `15.0.0`
     - `assigned_codepoints`: `286719`
     - `ucd15_projection_sha256`: `4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d`
     - **Classificação `τ`:** `τ: LEMMA` (recomputável offline contra o banco Unicode `15.0.0` e validada ao vivo pela suíte consumidora).

2. **Âncora Oficial Externa — Suíte `NormalizationTest.txt` Unicode 15.0.0:**
   - Qualquer implementação da camada `NFC` de `AACA-F0.1` DEVE passar integralmente na suíte oficial `NormalizationTest.txt` do **Unicode 15.0.0**:
     - **URL oficial:** `https://www.unicode.org/Public/15.0.0/ucd/NormalizationTest.txt`
     - **Versão Unicode:** `15.0.0` (2022-04-02, 19.129 linhas, 2.625.136 bytes)
     - **SHA-256 verificado (64 hex):** `fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326`

3. **Transparência Epistêmica para Espelhos Externos Adicionais:**
   - Hashes de pacotes externos não verificados localmente (como `unicode.org/Public/15.0.0/ucd/UCD.zip`) **jamais são fabricados offline** e permanecem explicitamente marcados como **`τ: PENDING`** até verificação criptográfica direta.

---

## 9. Bloco B28 — Deduplicação em 5 Fases sem Perda de Atestação e Fronteira Epistêmica AACA

### 9.1 Protocolo de Deduplicação em 5 Fases sem Perda de Atestação

Em cenários de reenvio concorrente, *crash* pós-commit (`B23`) ou ingestão redundante de evidências equivalentes, a deduplicação **nunca** pode descartar silenciosamente assinaturas, recibos ou âncoras de atestação já comprometidos. Toda operação de ingestão e reconciliação em `AACA-F0.1` DEVE executar estritamente as **5 fases determinísticas** abaixo:

| Fase | Nome Normativo | Ação Determinística | Garantia de Preservação de Atestação |
| :--- | :--- | :--- | :--- |
| **Fase 1** | **Canonicalização & Digest de Identidade** | Aplica o pipeline `B22/B27` (UTF-8 → Unicode 15.0.0 NFC → JCS RFC 8785) e calcula `request_digest` e `subject_digest` tipado (`aaca-f0.v1.schema.json`). | Impede colisões superficiais por formatação ou ordem de chaves. |
| **Fase 2** | **Lookup Idempotente Pré-Estado (`B23`)** | Dentro de `BEGIN IMMEDIATE`, consulta `idempotency_log` por `idempotency_key` **antes** da guarda `RESERVED`. | Diferencia replay legítimo (mesmo `request_digest`) de conflito (`ERR_IDEMPOTENCY_CONFLICT`) sem mutação. |
| **Fase 3** | **Mesclagem Aditiva de Atestações** | Quando o `subject_digest` já existe no ledger, preserva integralmente o recibo original e anexa novas atestações/provas Merkle não duplicadas (conjunto aditivo monotônico; nunca sobrescreve nem apaga atestação prévia). | **Zero perda de atestação:** toda assinatura Ed25519, prova RFC 9162 e `receipt_digest` comprometido permanece acessível. |
| **Fase 4** | **Commit Atômico WAL + Reconciliação** | Persiste estado atualizado e entrada em `idempotency_log` em um único `COMMIT` sob `journal_mode=WAL` e `synchronous=FULL` (`B23`). | Elimina janelas de estado parcial entre reserva, recibo e log de idempotência. |
| **Fase 5** | **Verificação Pós-Reabertura & Auditoria** | Após reabertura de conexão SQLite WAL ou reinício de processo, valida que o estado persistido e o último `receipt_digest` coincidem bit a bit com o recibo emitido antes do *crash*. | Prova executável de durabilidade e ausência de perda de atestação após falha. |

### 9.2 Promoção de Status Normativo e Invariante de Separação Epistêmica (`AACA-I9` e `AACA-I12`)

Com a consolidação integral dos blocos `B22`, `B23`, `B24`, `B25`, `B26`, `B27` e `B28` neste documento único `v2.2.16-R5` e a validação automatizada contra `schemas/aaca/aaca-f0.v1.schema.json` em `scripts/tests/test_aaca_f01_canonical_spec.py`:

- **Status anterior:** `REVISION REQUIRED` (bloqueado pelos 5 achados R4 e fragmentação em adendo separado).
- **Status atual:** `READY_FOR_IMPLEMENTATION`.

```text
SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED
```

- `READY_FOR_IMPLEMENTATION` atesta exclusivamente que o estágio **`SPECIFIED`** está completo, unificado, sem contradições internas e pronto para implementação.
- Nenhum artefato ou gate pode promover automaticamente `AACA-F0.1` para `IMPLEMENTED`, `VERIFIED` ou `INDEPENDENTLY_VERIFIED` por inferência a partir deste documento (`AACA-I12` / `REJECTED_GATE_INFERENCE`).
- Todo avanço de `epistemic_state` DEVE ser derivado de artefatos executáveis e recibos verificáveis (`AACA-I9` / Seam `S4`), sendo estritamente proibido declarar `epistemic_state` ou `classification` nos manifestos de entrada `P_v1` e `AlgorithmCardV1`.
