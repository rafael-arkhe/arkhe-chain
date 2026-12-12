# AKG-RFC-0002: VerificationRecord, IntegrationAssessment, and BranchIntegrationState

**Versão:** 1.0.0
**Status:** PROPOSAL
**Dependências:** AKG-RFC-0001 v0.1.1; `tor-arkhe.md` v1.1
**Autor:** Arkhe Core

---

## 1. Resumo e Princípios Fundamentais

Esta RFC define os três objetos centrais que governam a verificação e integração de intents no Arkhe:

1. `VerificationRecord`: fato histórico imutável.
2. `IntegrationAssessment`: julgamento contextual derivado.
3. `BranchIntegrationState`: projeção operacional efêmera.

A premissa fundamental, herdada da RFC-0001 (§20) e de `tor-arkhe.md` v1.1 (I-TOR-06), é a separação ontológica estrita:

```text
VerificationRecord (Fato histórico imutável)
       │
       ▼
IntegrationAssessment (Decisão contextual derivada)
       │
       ▼
BranchIntegrationState (Projeção operacional emergente)
```

> **Regra de Ouro:** `Verified` não é uma propriedade intrínseca de um intent. É o resultado de uma avaliação (`IntegrationAssessment`) sobre um conjunto de fatos (`VerificationRecord`), em uma fronteira específica (`BranchFrontier`), sob uma política vigente (`PolicyVersion`):
>
> $$\text{Verified} = f(\text{intent}, \text{frontier}, \text{records}, \text{policy})$$
>
> Falha de transporte (ex.: Tor) é falha de conectividade, nunca de validade evidencial.

---

## 2. Mapa de Dependências

```text
VerificationRecord (Imutável)
  │
  ├── referencia: intentDigest (RFC-0001 §12.2, AX-SIG-2)
  ├── imutabilidade total: nunca é corrigido ou apagado (AX-DEP-2)
  └── multiplicidade: 0..n records por intent
        │
        ▼
IntegrationAssessment (Derivado)
  │
  ├── consome: VerificationRecords[] + BranchFrontier + PolicyVersion
  ├── produz: derivedDecision ("Verified" ≢ estado intrínseco)
  ├── rastreia: supersedesAssessmentId (cadeia canônica de auditoria)
  └── recalculabilidade: avaliável a qualquer momento on-demand
        │
        ▼
BranchIntegrationState (Operacional)
  │
  ├── referencia: IntentDAG + OrderingEdges + Frontier (RFC-0001 §14.1)
  ├── transições: exclusivamente via IntegrationAssessment válido
  ├── projeção efêmera: cache recalculável, nunca fonte de verdade histórica
  └── assessmentHistory: índice de navegação; a verdade canônica é a cadeia supersedes
```

---

## 3. Schema do VerificationRecord

O `VerificationRecord` é a unidade atômica de evidência no Arkhe. Ele estabelece compromisso criptográfico estrito entre:
- O que está sendo avaliado (`intentDigest`);
- O conteúdo exato e canônico da evidência (`canonicalPayloadDigest`);
- Quem atestou a evidência e sob qual credencial (`signature`).

### 3.1 Record de Evidência (Classes A, B e C)

```json
{
  "verificationRecordVersion": "1",
  "recordId": "cid:v1-blake3-...",
  "intentDigest": "blake3:...",
  "recordType": "EVIDENCE",
  "evidenceClass": "A",
  "subject": {
    "kind": "ARTIFACT",
    "cid": "bafy..."
  },
  "claim": {
    "predicate": "INTEGRITY_VERIFIED",
    "object": "blake3:...",
    "methodologyCid": "cid:..."
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "payloadCid": "bafy...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  },
  "provenance": {
    "authorKeyId": "mldsa65:...",
    "entityId": "cid:entity-attestation",
    "environmentId": "cid:sandbox-attestation",
    "networkPathId": "cid:network-path-attestation",
    "independence": {
      "key": true,
      "entity": true,
      "environment": true,
      "networkPath": true,
      "trustLevel": "INDEPENDENT"
    }
  },
  "validity": {
    "observedAt": 1762100000,
    "timeTrust": "ATTESTED",
    "sufficientUntil": null,
    "policyCid": "cid:..."
  },
  "honestyNotice": "A VerificationRecord proves an attested claim at a point in time. It does not prove permanent truth, semantic correctness, safety, or AGI."
}
```

### 3.2 Record de Contestação (CONTESTATION)

Contestações **não mutam** o record original. Um contestador emite um novo `VerificationRecord` do tipo `CONTESTATION` apontando para o `targetRecordId`.

```json
{
  "verificationRecordVersion": "1",
  "recordId": "cid:contest-001",
  "intentDigest": "blake3:intent",
  "recordType": "CONTESTATION",
  "targetRecordId": "cid:positive-record",
  "claim": {
    "predicate": "EVIDENCE_CONTESTED",
    "object": "cid:positive-record",
    "reason": "INVALID_ENVIRONMENT_ATTESTATION",
    "methodologyCid": "cid:methodology"
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "payloadCid": "bafy...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  },
  "provenance": {
    "authorKeyId": "mldsa65:contestant",
    "entityId": "cid:entity-contestant",
    "environmentId": "cid:environment-contestant",
    "networkPathId": "cid:network-path-contestant",
    "independence": {
      "key": true,
      "entity": true,
      "environment": true,
      "networkPath": true,
      "trustLevel": "INDEPENDENT"
    }
  },
  "validity": {
    "observedAt": 1762100500,
    "timeTrust": "ATTESTED",
    "policyCid": "cid:policy"
  }
}
```

---

## 4. Binding Byte-Exact

O `canonicalPayloadDigest` é derivado exclusivamente sobre a serialização determinística em CBOR do record desprovido do campo `binding.signature`.

### 4.1 Derivação Criptográfica

```text
1. Montar VerificationRecord sem o campo "binding.signature"
2. canonical_payload = deterministic_cbor(record_without_signature)
3. canonicalPayloadDigest = BLAKE3(canonical_payload)
4. signature = ML-DSA-65.sign(signer_key, canonical_payload)
5. Inserir signature em binding.signature
6. recordId = CIDv1(BLAKE3(deterministic_cbor(signed_record)))
```

### 4.2 Invariantes de Binding (I-VR-B)

- **I-VR-B1:** `canonicalPayloadDigest` é o hash BLAKE3 exato dos bytes canônicos sem o campo de assinatura.
- **I-VR-B2:** A assinatura pós-quântica ML-DSA-65 cobre exatamente a mensagem `canonical_payload`.
- **I-VR-B3:** `recordId` é o CIDv1 derivado do BLAKE3 do record assinado completo em CBOR determinístico.
- **I-VR-B4:** Qualquer mutação em qualquer campo invalida o digest, a assinatura ou o `recordId`.
- **I-VR-B5:** A ordem de chaves em nível de aplicação não altera o digest devido ao ordenamento determinístico lexicográfico de chaves do perfil CBOR Arkhe.
- **I-VR-B6:** Campos ausentes não devem ser serializados como `null`; campos omitidos não entram no stream binário.
- **I-VR-B7:** A verificação de binding é completamente offline e determinística.

---

## 5. Independência Epistêmica

A independência não é um booleano auto-declarado. Ela é derivada da resolução e comparação dos atestados de proveniência entre o proponente (`proposer`) e o verificador (`verifier`).

### 5.1 Quatro Dimensões Obrigatórias
1. **Chave (`key`):** `authorKeyId` é criptograficamente distinta de `proposer.key`.
2. **Entidade (`entity`):** Entidade governada atestada é distinta de `proposer.entity`.
3. **Ambiente (`environment`):** Sandbox, enclave ou nó de execução é isolado de `proposer.environment`.
4. **Caminho de Rede (`networkPath`):** Perfil de conectividade de rede é isolado de `proposer.networkPath`.

### 5.2 Lógica de Verificação de Independência

```text
FUNCTION verify_independence(record, proposer_resolved_attestations):

    r_atts = resolve_and_verify_attestations(record.provenance)

    IF r_atts == INVALID_OR_UNRESOLVABLE:
        RETURN {
          trustLevel: "UNVERIFIED",
          quorumEligible: false
        }

    IF r_atts.key == proposer_resolved_attestations.key:
        RETURN {
          trustLevel: "SELF_ATTESTED",
          quorumEligible: false
        }

    IF r_atts.entity == proposer_resolved_attestations.entity
       OR r_atts.environment == proposer_resolved_attestations.environment
       OR r_atts.networkPath == proposer_resolved_attestations.networkPath:
        RETURN {
          trustLevel: "PARTIALLY_INDEPENDENT",
          quorumEligible: false
        }

    RETURN {
      trustLevel: "INDEPENDENT",
      quorumEligible: true
    }
```

### 5.3 Invariantes de Independência (I-VR-I)

- **I-VR-I1:** A independência é calculada sobre identidades canônicas resolvidas e atestados verificados, nunca sobre representações textuais brutas de CIDs.
- **I-VR-I2:** A falha em qualquer uma das quatro dimensões rebaixa o nível para `PARTIALLY_INDEPENDENT` (ou `SELF_ATTESTED`), configurando `quorumEligible = false`.
- **I-VR-I3:** Records sem elegibilidade de quórum (`quorumEligible = false`) são evidências contextuais válidas (Classe B ou C), mas nunca satisfazem o quórum mínimo de Classe A.
- **I-VR-I4:** A verificação de independência só é executada após a validação completa do binding (I-VR-B1 a I-VR-B7).
- **I-VR-I5:** Atestados ausentes, corrompidos ou não resolúveis resultam estritamente em `trustLevel: UNVERIFIED`.

---

## 6. Algoritmo de Agregação Determinística

A agregação não acumula "confiança subjetiva" nem valores de ponto flutuante; ela avalia deterministicamente se um conjunto de records imutáveis satisfaz a política vigente em um dado frontier.

### 6.1 Exemplo de Política de Quórum
```json
{
  "policyVersion": "cid:policy-v1",
  "requirements": {
    "minClassA": 2,
    "minIndependentClassA": 2,
    "allowClassBSubstitution": true,
    "classBPerClassA": 2,
    "maxClassCContribution": 0,
    "requireContestationFreeWindow": true,
    "quarantineHours": 72
  }
}
```

### 6.2 Pseudocódigo de Agregação

```text
FUNCTION assess(intent, frontier, policy, records):

    result = apply_contestations(records, policy)

    positives = result.effective_positives
    contests = result.valid_contests

    IF contests.count > 0:
        RETURN "CONTESTED"

    effectiveA = positives WHERE evidenceClass == "A"
    effectiveB = positives WHERE evidenceClass == "B"

    substitutions = MIN(
      floor(effectiveB.count / policy.classBPerClassA),
      MAX(0, policy.minClassA - effectiveA.count)
    )

    sufficient =
      effectiveA.count + substitutions
      >= policy.minClassA

    quarantine_elapsed =
      now - earliest_record.observedAt
      >= policy.quarantineHours

    IF sufficient AND quarantine_elapsed:
      RETURN "VERIFIED"

    IF sufficient AND NOT quarantine_elapsed:
      RETURN "INSUFFICIENT"

    IF positives.count > 0:
      RETURN "INSUFFICIENT"

    RETURN "UNVERIFIED"
```

---

## 7. Contestação

### 7.1 Regras Normativas de Contestação (I-VR-C)

- **I-VR-C1:** Toda contestação é um novo `VerificationRecord` imutável (`recordType: "CONTESTATION"`).
- **I-VR-C2:** Uma contestação referencia exatamente um `targetRecordId`.
- **I-VR-C3:** Deve possuir binding, hash e assinatura válidos.
- **I-VR-C4:** O contestador deve ser estritamente independente do autor do record alvo.
- **I-VR-C5:** A contestação não apaga, altera ou reclassifica o record alvo no histórico.
- **I-VR-C6:** Uma contestação válida remove o record alvo do pool de suficiência do assessment.
- **I-VR-C7:** A presença de pelo menos uma contestação válida força a decisão derivada para `CONTESTED`.
- **I-VR-C8:** Múltiplas contestações não acumulam "peso punitivo": o alvo é simplesmente excluído do pool.
- **I-VR-C9:** Contestações com assinaturas inválidas, emitidas por não-independentes ou expiradas não alteram a decisão derivada.

### 7.2 Algoritmo de Aplicação de Contestações

```text
FUNCTION apply_contestations(records, policy):

    positives = records WHERE recordType == "EVIDENCE"
    contests = records WHERE recordType == "CONTESTATION"

    valid_contests = []
    contested_ids = set()

    FOR c IN contests:
      IF NOT verify_binding(c):
        CONTINUE
      IF NOT verify_signature(c):
        CONTINUE
      IF verify_independence(c).trustLevel != "INDEPENDENT":
        CONTINUE
      IF c.targetRecordId NOT IN ids(positives):
        CONTINUE

      valid_contests.APPEND(c)
      contested_ids.ADD(c.targetRecordId)

    effective_positives =
      positives WHERE recordId NOT IN contested_ids

    RETURN {
      effective_positives,
      valid_contests,
      contested_ids
    }
```

---

## 8. Casos de Expiração

A expiração nunca é uma mutação do registro histórico. Ela é uma propriedade derivada da função de avaliação no tempo corrente e escopo atual.

### 8.1 Três Gatilhos de Expiração
1. **Tempo:** O timestamp atual ultrapassa `validity.sufficientUntil` de um record no pool.
2. **Política:** A `policyVersion` vigente foi atualizada, tornando obsoleto o assessment anterior.
3. **Frontier:** O `branchFrontier` avançou no DAG de integração.

### 8.2 Schema do IntegrationAssessment com Expiração

```json
{
  "assessmentId": "cid:assessment-...",
  "intentDigest": "blake3:...",
  "decisionScope": {
    "branchFrontier": "cid:frontier-...",
    "policyVersion": "cid:policy-..."
  },
  "supersedesAssessmentId": "cid:assessment-anterior",
  "expiration": {
    "expiresAt": 1762186400,
    "reason": "SUFFICIENCY_WINDOW_ELAPSED"
  },
  "derivedDecision": "EXPIRED",
  "decisionRoot": "blake3:...",
  "evaluatedAt": 1762186401
}
```

### 8.3 Invariantes de Expiração (I-VR-E)

- **I-VR-E1:** `sufficientUntil` não altera o `VerificationRecord`; o record permanece eternamente preservado e verificável.
- **I-VR-E2:** A expiração é derivada exclusivamente dentro de um `IntegrationAssessment`.
- **I-VR-E3:** Qualquer alteração na `PolicyVersion` invalida avaliações prévias e exige recálculo.
- **I-VR-E4:** O avanço do `BranchFrontier` encerra a vigência de avaliações vinculadas ao frontier anterior.
- **I-VR-E5:** `EXPIRED` é um estado derivado de avaliação, nunca um status mutável de artefato.

---

## 9. BranchIntegrationState

O `BranchIntegrationState` é uma projeção operacional efêmera (mantida em cache de alto desempenho) gerada deterministicamente a partir do `IntegrationAssessment` mais recente.

### 9.1 Schema

```json
{
  "branchId": "cid:branch-...",
  "intentDigest": "blake3:...",
  "currentState": "VERIFIED",
  "currentAssessmentId": "cid:assessment-latest",
  "assessmentHistory": [
    "cid:assessment-1",
    "cid:assessment-2"
  ],
  "updatedAt": 1762186401,
  "nextReevaluationTrigger": "EVENT_BASED_OR_TIME_BASED"
}
```

### 9.2 Matriz de Transições de Estado

| Estado Atual | Gatilho / Evento | Novo Estado | Justificativa |
|---|---|---|---|
| `UNVERIFIED` | Evidência insuficiente apresentada | `INSUFFICIENT` | Evidência observada, quórum incompleto |
| `UNVERIFIED` | Quórum atingido na primeira submissão | `VERIFIED` | Quórum satisfeito e quarentena cumprida |
| `INSUFFICIENT` | Quórum atingido com novos records | `VERIFIED` | Suficiência atingida |
| `INSUFFICIENT` | Contestação válida recebida | `CONTESTED` | Evidência prévia sob disputa |
| `VERIFIED` | Contestação válida recebida | `CONTESTED` | Nova evidência contesta o conjunto |
| `VERIFIED` | Expiração temporal, política ou frontier | `EXPIRED` | Decisão prévia não é mais suficiente no escopo |
| `EXPIRED` | Novos records restabelecem suficiência | `VERIFIED` | Suficiência restaurada |
| `CONTESTED` | Contestação expira e pool restante satisfaz | `VERIFIED` | Resolução favorável de disputa |
| `CONTESTED` | Contestação expira mas pool é insuficiente | `INSUFFICIENT` | Sem disputa ativa, mas quórum não atingido |
| `REJECTED` | Nova política ou novo intent submetido | Reavaliação | `REJECTED` é terminal apenas no escopo atual |

### 9.3 Invariantes do BranchIntegrationState (I-BIS)

- **I-BIS-01:** `currentState` é a projeção direta do `derivedDecision` do `IntegrationAssessment` mais recente e válido.
- **I-BIS-02:** O histórico de assessments (`assessmentHistory`) é append-only.
- **I-BIS-03:** Estados negativos (`CONTESTED`, `EXPIRED`, `INSUFFICIENT`) não impedem o recebimento de novos `VerificationRecord`s.
- **I-BIS-04:** O estado é deterministicamente recalculável do zero a partir do histórico de evidência.
- **I-BIS-05:** `REJECTED` é terminal estritamente no escopo da tupla `(intentDigest, branchFrontier, policyVersion)`.
- **I-BIS-06:** `assessmentHistory` é um índice de navegação; a cadeia de autoridade canônica é estruturada via `supersedesAssessmentId`.
- **I-BIS-07:** Indisponibilidade de transporte (queda de Tor, timeout de SOCKS5, desconexão de rede) não constitui evento de transição de estado. O estado preserva a última avaliação válida.

---

## 10. Regras de Precedência de Decisão

Ao avaliar o estado derivado, o motor de assessment aplica precedência estrita:

```text
1. Contestação válida ativa           → CONTESTED
2. Reprovação explícita da política   → REJECTED
3. Quórum e quarentena satisfeitos    → VERIFIED
4. Evidência presente mas insuficiente → INSUFFICIENT
5. Suficiência anterior expirada      → EXPIRED
6. Nenhuma evidência válida           → UNVERIFIED
```

---

## 11. Declaração de Honestidade Epistêmica

Esta especificação não afirma que a validação de assinaturas ou a execução de quóruns prova verdade factual, segurança semântica, integridade de modelo de inteligência artificial ou alinhamento permanente.

Ela atesta e prova exclusivamente que:
1. Um registro evidencial imutável foi construído com binding byte-exact.
2. A assinatura ML-DSA-65 confere com a chave do autor.
3. As quatro dimensões de independência foram resolvidas e verificadas.
4. Uma política declarada e auditável considerou a evidência suficiente no escopo de um branch frontier.
