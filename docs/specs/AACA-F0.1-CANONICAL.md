# Especificação Canônica `AACA-F0.1 v2.2.16-R4` (Consolidada)

- **Identificador canônico:** `AACA-F0.1`
- **Versão consolidada:** `v2.2.16-R4`
- **Status normativo:** `READY_FOR_IMPLEMENTATION` *(elevado a partir de `REVISION REQUIRED` após o fechamento integral dos 5 addenda bloqueantes nos blocos `B22–B28`)*
- **Invariante epistêmica de estágio:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`
- **Estágio epistêmico atual deste documento:** `SPECIFIED` (este documento fecha a especificação normativa; não constitui evidência de implementação, verificação automatizada de runtime ou auditoria independente).
- **Escopo:** Contratos normativos determinísticos e *fail-closed* do núcleo de persistência, serialização canônica, framing binário de preimages, causalidade de resolução e provas de inclusão Merkle da camada `AACA-F0.1` em `rafael-arkhe/arkhe-chain`.

---

## 1. Disciplina Epistêmica e Escopo de Fechamento

Esta especificação consolida os cinco addenda bloqueantes de `AACA-F0.1 v2.2.16-R4` em um documento único, versionado e testável automaticamente:

1. **B22 (`P1–P13` + Domínio Numérico + Limites Agregados):** restauração da matriz exaustiva `P1–P13`, fechamento do domínio numérico decimal→IEEE 754 `binary64` e tabela normativa de limites agregados.
2. **B23 (SQLite WAL + `synchronous=FULL`):** correção da ordem de checagem em `Confirm()` e `Abandon()` para consultar `idempotency_key` **antes** do estado `RESERVED`, garantindo transições atômicas e *crash-safety*.
3. **B24 (`CauseResolutionEvent` / `TC-236`):** imposição estrita de `resolved_index > introduced_index`, proibindo igualdade (`resolved_index == introduced_index`) e inversão (`resolved_index < introduced_index`).
4. **B25 (Merkle RFC 9162 §2.1.4.2):** substituição integral do `Reconstruct()` recursivo pelo algoritmo **iterativo** compatível com RFC 9162 §2.1.4.2, com separação de domínio `0x00`/`0x01` e vetores de teste completos `1..9`.
5. **B26 (Framing Binário de Preimages):** especificação inequívoca por prefixo de domínio e prefixo de comprimento para `ResultDigestInput` e `TransitionDigestInput`.
6. **B27 (Unicode 15.0.0 NFC → JCS RFC 8785):** fechamento da cadeia normativa de normalização e substituição definitiva do digest abreviado legado pelo SHA-256 real e verificado de `NormalizationTest.txt` Unicode 15.0.0.
7. **B28 (Prontidão e Separação de Estágios):** critérios de promoção de `REVISION REQUIRED` para `READY_FOR_IMPLEMENTATION` sob a disciplina `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`.

---

## 2. Tabelas Normativas de Estados (`Q/R`)

Todas as transições das máquinas de estados `Q` (Reserva/Comprometimento) e `R` (Resultado/Resolução Causal) são estritamente determinísticas e *fail-closed*. Qualquer transição ausente nas tabelas abaixo DEVE ser rejeitada com código determinístico, sem mutação parcial de estado.

### 2.1 Tabela de Estados `Q` — Ciclo de Reserva e Comprometimento

| Estado Origem (`Q`) | Operação | Pré-condição Normativa | Estado Destino (`Q'`) | Efeito / Código de Erro |
| :--- | :--- | :--- | :--- | :--- |
| `UNRESERVED` | `Reserve(idempotency_key, spec_digest)` | `idempotency_key` inédita; limites `B22` satisfeitos | `RESERVED` | Persiste reserva + `idempotency_key` atomicamente |
| `RESERVED` | `Confirm(idempotency_key, result_digest)` | `idempotency_key` inédita (verificada **antes** do estado `RESERVED` em `B23`) | `CONFIRMED` | Persiste confirmação + `idempotency_key` atomicamente |
| `RESERVED` | `Abandon(idempotency_key, reason_code)` | `idempotency_key` inédita (verificada **antes** do estado `RESERVED` em `B23`) | `ABANDONED` | Persiste abandono + `idempotency_key` atomicamente |
| `CONFIRMED` | `Confirm(idempotency_key, result_digest)` | Mesma `idempotency_key` e mesmo `request_digest` | `CONFIRMED` | Replay idempotente: retorna recibo persistido (`B23`) |
| `ABANDONED` | `Abandon(idempotency_key, reason_code)` | Mesma `idempotency_key` e mesmo `request_digest` | `ABANDONED` | Replay idempotente: retorna recibo persistido (`B23`) |
| `CONFIRMED` / `ABANDONED` | `Confirm(...)` / `Abandon(...)` | Mesma `idempotency_key` com `request_digest` divergente | Inalterado | Rejeita com `ERR_IDEMPOTENCY_CONFLICT` |
| `UNRESERVED` / `CONFIRMED` / `ABANDONED` | `Confirm(...)` / `Abandon(...)` | `idempotency_key` inédita e estado atual `!= RESERVED` | Inalterado | Rejeita com `ERR_INVALID_STATE_TRANSITION` |

### 2.2 Tabela de Estados `R` — Ciclo de Resultado e Resolução Causal

| Estado Origem (`R`) | Evento / Operação | Pré-condição Normativa | Estado Destino (`R'`) | Efeito / Código de Erro |
| :--- | :--- | :--- | :--- | :--- |
| `PENDING` | `CauseResolutionEvent(introduced_index, resolved_index)` | `resolved_index > introduced_index` (`B24` / `TC-236`) e `Q == CONFIRMED` | `RESOLVED` | Emite recibo encadeado com `TransitionDigestInput` (`B26`) |
| `PENDING` | `CauseResolutionEvent(introduced_index, resolved_index)` | `resolved_index <= introduced_index` | Inalterado | Rejeita *fail-closed* com `ERR_CAUSE_RESOLUTION_ORDER` |
| `PENDING` | `RejectResult(reason_code)` | Violação de `P1–P13` (`B22`) ou falha de prova `B25` | `REJECTED` | Persiste rejeição assinável com código determinístico |
| `RESOLVED` / `REJECTED` | `Reconcile(audit_receipt)` | Recibo verificado com inclusão Merkle `B25` | `RECONCILED` | Estado terminal auditável (`Seam S6`) |
| `RECONCILED` | Qualquer mutação | Estado terminal imutável | Inalterado | Rejeita com `ERR_TERMINAL_STATE` |

---

## 3. Bloco B22 — Matriz Exaustiva `P1–P13`, Domínio Numérico Decimal→`binary64` e Limites Agregados

### 3.1 Matriz Exaustiva `P1–P13`

Todo artefato de entrada JSON submetido ao pipeline `AACA-F0.1` DEVE satisfazer integralmente os predicados normativos `P1` a `P13`. A violação de qualquer predicado resulta em rejeição *fail-closed* antes de qualquer escrita em ledger ou cálculo de digest.

| ID | Predicado Normativo | Regra de Validação | Código de Rejeição |
| :--- | :--- | :--- | :--- |
| `P1` | Codificação UTF-8 estrita | Sequência de bytes DEVE ser UTF-8 válido (RFC 3629), sem *overlong encodings* nem *lone surrogates* (`U+D800..U+DFFF`). | `ERR_B22_P01_INVALID_UTF8` |
| `P2` | Normalização Unicode 15.0.0 NFC | Toda string JSON (chaves e valores) DEVE ser normalizada para NFC conforme Unicode 15.0.0 (`B27`) antes da ordenação de chaves. | `ERR_B22_P02_NFC_REQUIRED` |
| `P3` | Ausência de chaves duplicadas pós-NFC | Após normalização NFC, um objeto JSON NÃO PODE conter duas chaves com a mesma sequência de unidades de código UTF-16. | `ERR_B22_P03_DUPLICATE_KEY` |
| `P4` | Gramática JSON estrita (RFC 8259) | Sem vírgulas finais, sem comentários, sem strings com aspas simples e sem bytes remanescentes após o valor raiz. | `ERR_B22_P04_INVALID_JSON` |
| `P5` | Fechamento numérico decimal→`binary64` | Todo literal numérico decimal DEVE mapear sem perda para um IEEE 754 `binary64` finito com *round-trip* exato conforme §3.2. | `ERR_B22_P05_NUMERIC_DOMAIN` |
| `P6` | Proibição de `NaN` e `±Infinity` | Valores não finitos (`NaN`, `+Infinity`, `-Infinity`) e literais que causem *overflow* para `±Infinity` são estritamente proibidos. | `ERR_B22_P06_NON_FINITE` |
| `P7` | Normalização canônica de `-0.0` | Qualquer representação numérica de zero negativo (`-0`, `-0.0`, `-0e0`) DEVE ser normalizada para `0` antes do cálculo de digest. | `ERR_B22_P07_NEGATIVE_ZERO` |
| `P8` | Faixa segura para inteiros normativos | Campos declarados como inteiros (`leaf_index`, `tree_size`, `introduced_index`, `resolved_index`, contadores) DEVEM pertencer ao intervalo exato `[-9007199254740991, 9007199254740991]` (`±(2^53 - 1)`), ou `>= 0` quando não-assinados. | `ERR_B22_P08_UNSAFE_INTEGER` |
| `P9` | Profundidade máxima de aninhamento | Profundidade estrutural de objetos/arrays aninhados DEVE ser `<= MAX_JSON_DEPTH`. | `ERR_B22_P09_MAX_DEPTH` |
| `P10` | Limite agregado de bytes do payload | Tamanho total do payload UTF-8 de entrada e da saída JCS DEVE ser `<= MAX_PAYLOAD_BYTES`. | `ERR_B22_P10_MAX_BYTES` |
| `P11` | Limites de cardinalidade e nós totais | Número de chaves por objeto, elementos por array, bytes por string e nós JSON totais DEVEM respeitar §3.3. | `ERR_B22_P11_AGGREGATE_LIMIT` |
| `P12` | Ordenação determinística JCS (RFC 8785) | Chaves de objeto DEVEM ser ordenadas lexicograficamente por unidades de código UTF-16 (RFC 8785 §3.2.3), sem espaços em branco insignificantes. | `ERR_B22_P12_JCS_ORDER` |
| `P13` | Idempotência de canonicalização | Para toda entrada válida `x`, `JCS(NFC(JCS(NFC(x)))) == JCS(NFC(x))` bit a bit. | `ERR_B22_P13_NON_IDEMPOTENT` |

### 3.2 Fechamento do Domínio Numérico Decimal→IEEE 754 `binary64`

1. **Conversão:** todo número JSON é interpretado como IEEE 754 `binary64` (precisão dupla, arredondamento *round-to-nearest-even*).
2. **Serialização canônica:** segue estritamente **ECMAScript `Number::toString` / RFC 8785 §3.2.2.3** (algoritmo Ryu / Grisu3 / Dragonbox com garantia de representação decimal mais curta que reconverte exatamente para o mesmo padrão de bits `binary64`).
3. **Rejeição de perda silenciosa:**
   - Literais decimais cujo valor absoluto exceda `1.7976931348623157e+308` (*overflow* para `±Infinity`) DEVEM ser rejeitados (`ERR_B22_P06_NON_FINITE`).
   - Literais decimais não nulos que sofram *underflow* para `0.0` (magnitude `< 2^-1075`, ou seja, `< 2.4703282292062327e-324`) DEVEM ser rejeitados (`ERR_B22_P05_NUMERIC_DOMAIN`), evitando colapso silencioso para zero.
   - Campos de domínio inteiro NÃO PODEM conter parte fracionária não nula nem exceder `2^53 - 1` (`9007199254740991`); inteiros de 64 bits completos em preimages binários (`B26`) são codificados em `u64` big-endian fora da camada JSON ou como strings decimais ASCII exatas quando transportados em JSON.
   - Zero negativo (`-0.0`) é obrigatoriamente colapsado para `0` (sem sinal negativo).

### 3.3 Limites Agregados Normativos

| Parâmetro | Constante Normativa | Valor Máximo Permitido | Observação |
| :--- | :--- | ---: | :--- |
| Tamanho total do payload UTF-8 | `MAX_PAYLOAD_BYTES` | `1.048.576` bytes (1 MiB) | Verificado antes do parse completo |
| Profundidade de aninhamento | `MAX_JSON_DEPTH` | `32` níveis | Raiz = nível 1 |
| Chaves por objeto JSON | `MAX_OBJECT_KEYS` | `1.024` chaves | Contadas após normalização NFC |
| Elementos por array JSON | `MAX_ARRAY_ELEMENTS` | `4.096` elementos | Aplicado a cada array individualmente |
| Tamanho máximo por string UTF-8 | `MAX_STRING_BYTES` | `65.536` bytes (64 KiB) | Verificado antes e depois de NFC |
| Total agregado de nós JSON | `MAX_TOTAL_NODES` | `16.384` nós | Soma de todos os valores primitivos, objetos e arrays |

---

## 4. Bloco B23 — Persistência SQLite WAL + `synchronous=FULL` e Idempotência Atômica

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

### 4.2 Ordem Obrigatória em `Confirm()` e `Abandon()` (Correção do Addendum B23)

Em revisões anteriores, a verificação do estado `RESERVED` precedia a consulta à tabela de idempotência, provocando falso erro `ERR_INVALID_STATE_TRANSITION` quando um cliente repetia `Confirm(idempotency_key, ...)` ou `Abandon(idempotency_key, ...)` após uma falha ocorrida **depois** do `COMMIT` e **antes** da entrega da resposta.

**Regra normativa corrigida (`B23`):** `Confirm()` e `Abandon()` DEVEM verificar a chave de idempotência (`idempotency_key`) **antes** de verificar se o registro está no estado `RESERVED`, dentro da mesma transação `BEGIN IMMEDIATE`:

```text
FUNC Confirm(tx_id, idempotency_key, request_digest, result_digest):
    BEGIN IMMEDIATE
    1. existing := SELECT op, request_digest, receipt_blob
                     FROM idempotency_log
                    WHERE idempotency_key = :idempotency_key
    2. IF existing IS NOT NULL:
           IF existing.op == 'CONFIRM' AND existing.request_digest == request_digest:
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

---

## 5. Bloco B24 — `CauseResolutionEvent` e Caso Normativo `TC-236`

Todo `CauseResolutionEvent` vincula o índice lógico em que uma causa/pendência foi introduzida (`introduced_index`, inteiro não-negativo) ao índice lógico em que ela foi resolvida (`resolved_index`, inteiro não-negativo).

### 5.1 Invariante Causal Estrita

```text
resolved_index > introduced_index
```

- A desigualdade é **estrita**: igualdade (`resolved_index == introduced_index`) e inversão temporal (`resolved_index < introduced_index`) são **PROIBIDAS** e DEVEM ser rejeitadas em modo *fail-closed* com `ERR_CAUSE_RESOLUTION_ORDER`.
- Nenhum evento pode introduzir e resolver a mesma causa no mesmo índice lógico; a resolução requer ao menos um passo causal estritamente posterior (`resolved_index >= introduced_index + 1`).

### 5.2 Matriz de Casos Normativos `TC-236`

| Caso `TC-236` | `introduced_index` | `resolved_index` | Condição | Veredito Normativo | Código |
| :--- | ---: | ---: | :--- | :--- | :--- |
| `TC-236a` | `5` | `5` | `resolved_index == introduced_index` | `REJECT` (proibido) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236b` | `5` | `4` | `resolved_index < introduced_index` | `REJECT` (inversão causal) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236c` | `0` | `0` | `resolved_index == introduced_index` (origem) | `REJECT` (proibido) | `ERR_CAUSE_RESOLUTION_ORDER` |
| `TC-236d` | `4` | `5` | `resolved_index > introduced_index` | `ACCEPT` | `OK` |
| `TC-236e` | `0` | `8` | `resolved_index > introduced_index` | `ACCEPT` | `OK` |

---

## 6. Bloco B25 — Árvore de Merkle RFC 9162 §2.1.4.2 (`Reconstruct()` Iterativo + Vetores 1..9)

### 6.1 Separação de Domínio Criptográfico (RFC 9162 §2.1)

Todas as funções de resumo usam `SHA-256` (32 bytes) com prefixo de 1 byte obrigatório para prevenção de ataque de segunda pré-imagem entre folhas e nós internos:

- **Árvore vazia:** `MTH({}) = SHA-256(b"") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Folha (`0x00`):** `HashLeaf(d) = SHA-256(0x00 || d)`
- **Nó interno (`0x01`):** `HashNode(l, r) = SHA-256(0x01 || l || r)`

### 6.2 Algoritmo Iterativo `Reconstruct()` Compatível com RFC 9162 §2.1.4.2

O algoritmo recursivo anterior é **substituído integralmente** pelo procedimento iterativo abaixo (compatível com RFC 9162 §2.1.4.2, complexidade `O(log n)` em tempo e `O(1)` em espaço de pilha):

```python
def reconstruct_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.4.2."""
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

### 6.3 Vetores de Teste Normativos Completos `1..9`

Os 9 vetores abaixo utilizam folhas canônicas ASCII `leaf_i = "aaca-f01-leaf-" || str(i)` para `i ∈ {0..8}` com `HashLeaf(leaf_i) = SHA-256(0x00 || leaf_i)` e `HashNode(l, r) = SHA-256(0x01 || l || r)`. Cada vetor cobre `tree_size = 1..9` e é verificável deterministicamente por `reconstruct_iterative()`.

<!-- AACA-F0.1-MERKLE-VECTORS-1-9:START -->
```json
{
  "rfc": "RFC 9162 §2.1.4.2",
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

## 7. Bloco B26 — Framing Binário Inequívoco de Preimages (`ResultDigestInput` e `TransitionDigestInput`)

Para eliminar colisões por ambiguidade de concatenação (ex.: `("ab", "c")` vs `("a", "bc")`), todo preimage submetido a `SHA-256` DEVE usar **framing binário injetivo** composto por:

1. **Tag de domínio ASCII terminada em `0x00`** (única por tipo de preimage e versão de protocolo).
2. **Campos de largura fixa** em *big-endian* (`u8`, `u32`, `u64`, `bytes32`).
3. **Campos de largura variável** prefixados obrigatoriamente por `LP32(x) = u32_be(len(x)) || x`, onde `len(x)` é o número exato de bytes de `x`.

### 7.1 `ResultDigestInput`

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

### 7.2 `TransitionDigestInput`

```text
TransitionDigestInput :=
    b"AACA-F0.1:TRANSITION_DIGEST:v1\x00"
 || u64_be(introduced_index)          -- 8 bytes big-endian (B24)
 || u64_be(resolved_index)            -- 8 bytes big-endian (exige resolved_index > introduced_index)
 || bytes32(prev_state_root)          -- 32 bytes fixos (raiz Merkle RFC 9162 anterior)
 || bytes32(result_digest)            -- 32 bytes fixos (ResultDigest de §7.1)
 || LP32(from_state_q_utf8)           -- u32_be(len) || estado origem Q
 || LP32(to_state_q_utf8)             -- u32_be(len) || estado destino Q'
 || LP32(from_state_r_utf8)           -- u32_be(len) || estado origem R
 || LP32(to_state_r_utf8)             -- u32_be(len) || estado destino R'
 || LP32(idempotency_key_utf8)        -- u32_be(len) || chave de idempotência B23

TransitionDigest := SHA-256(TransitionDigestInput)
```

**Propriedade de injetividade:** como a tag de domínio termina em `0x00` (fixa), todos os campos de tamanho fixo possuem largura constante e todos os campos variáveis carregam prefixo exato `u32_be(len)`, o decodificador binário recupera unicamente cada campo sem ambiguidade de fronteira; portanto, duas tuplas distintas nunca produzem a mesma sequência de bytes `ResultDigestInput` ou `TransitionDigestInput`.

---

## 8. Bloco B27 — Pipeline Unicode 15.0.0 NFC → JCS (RFC 8785) e Digest Verificado

### 8.1 Cadeia Canônica de Normalização

1. Decodificar entrada como UTF-8 estrito (`P1`).
2. Aplicar normalização **Unicode 15.0.0 NFC** (UAX #15) a todas as chaves e strings de valor (`P2`), rejeitando duplicação de chaves pós-NFC (`P3`).
3. Serializar o documento JSON resultante em **RFC 8785 (JCS)** com ordenação lexicográfica de chaves por unidades de código UTF-16 (`P12`) e serialização numérica ECMAScript `binary64` (`P5–P8`).

### 8.2 Âncora Normativa Unicode 15.0.0 (`NormalizationTest.txt`)

Qualquer implementação da camada `NFC` de `AACA-F0.1` DEVE passar integralmente na suíte oficial `NormalizationTest.txt` do **Unicode 15.0.0**, identificada pelo digest SHA-256 verificado abaixo (substituindo definitivamente o marcador truncado de revisões preliminares):

- **URL oficial:** `https://www.unicode.org/Public/15.0.0/ucd/NormalizationTest.txt`
- **Versão Unicode:** `15.0.0` (2022-04-02, 19.129 linhas, 2.625.136 bytes)
- **SHA-256 verificado (64 hex):** `fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326`

---

## 9. Bloco B28 — Fechamento de Prontidão e Fronteira Epistêmica AACA

### 9.1 Promoção de Status Normativo

Com o fechamento integral dos blocos `B22`, `B23`, `B24`, `B25`, `B26` e `B27` nesta especificação consolidada e a verificação automatizada de integridade normativa em `scripts/tests/test_aaca_f01_canonical_spec.py`:

- **Status anterior:** `REVISION REQUIRED` (bloqueado pelos 5 addenda).
- **Status atual:** `READY_FOR_IMPLEMENTATION`.

### 9.2 Invariante de Separação Epistêmica (`AACA-I9` e `AACA-I12`)

```text
SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED
```

- `READY_FOR_IMPLEMENTATION` atesta exclusivamente que o estágio **`SPECIFIED`** está completo, consistente, livre de lacunas e pronto para implementação.
- Nenhum artefato ou gate pode promover automaticamente `AACA-F0.1` para `IMPLEMENTED`, `VERIFIED` ou `INDEPENDENTLY_VERIFIED` por inferência a partir deste documento (`AACA-I12` / `REJECTED_GATE_INFERENCE`).
- Todo avanço de `epistemic_state` DEVE ser derivado de artefatos executáveis e recibos verificáveis (`AACA-I9`).
