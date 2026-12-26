# P4-ADVERSARIAL-REVIEW-v0.1-draft — `LINEARIZABLE_CHECK` & `ATOMIC_SINK_FENCING`

**Status:** `DRAFT` | `DOCUMENTARY_ONLY` | `NOT_IMPLEMENTED` | `NOT_TESTED` | `NOT_VERIFIED` | `NOT_APPROVED` | `NOT_FROZEN`  
**Escopo:** Revisão adversarial das fronteiras de serialização e irrevogabilidade do efeito em `ARKHE-ASCEND v2.4 — P4 v0.2-draft`.

## 1. Mapa de fronteiras críticas

| Mecanismo | Onde a decisão é serializada | Onde o efeito se torna irrevogável | Janela de divergência (ataque / falha) | Resposta obrigatória |
|---|---|---|---|---|
| `LINEARIZABLE_CHECK` | Autoridade de coordenação linearizável (antes do `dispatch`) | No destino externo (após o check!) | Revogação ocorre **entre** o `check/consume` e o `commit` no destino | Declarar garantia restrita ao consumo; `IN_FLIGHT_EFFECT → RECONCILE_OR_ESCALATE` |
| `ATOMIC_SINK_FENCING` | No próprio sink (transação atômica: valida `epoch >= highest_accepted_epoch` + efeito) | Na mesma transação atômica do sink | Sink não recebeu novo `epoch` antes de aceitar requisição antiga assinada | Declarar que **não** é consistência global; exigir proteção anti-replay + epoch freshness |
| `LEASE_WITH_BOUNDED_STALENESS` | Local (com `clock_error_bound` declarado) | No destino | Consumo dentro da janela de staleness antes da propagação da revogação | Se hipóteses de relógio não forem verificáveis → degradar para `NONE` |
| `NONE` | Inexistente | No destino | Qualquer corrida entre revogação e consumo | **Fail-closed:** `BLOCK` para `UNTIL_REVOKED` / `dispatch` consequente |

## 2. Vetores adversariais (`ADV-P4-01..06`)

1. **`ADV-P4-01` — Check-then-act gap:** worker consulta `revocation_state`, pausa (GC/network), revogação é emitida, worker executa `dispatch`. Mitigação: exigir validação atômica no ponto de efeito ou limitar a garantia ao consumo (`P4-I05`).
2. **`ADV-P4-02` — Uncooperative sink:** `fencing_epoch` existe apenas no ledger local/coordenador; destino ignora o epoch. Mitigação: reclassificar como `NONE` para exclusão de efeito (`P1-I26`).
3. **`ADV-P4-03` — Signed-epoch replay:** requisição antiga com epoch válido na época e assinatura autêntica é retransmitida. Mitigação: exigir `epoch` atual + nonce/anti-replay no sink.
4. **`ADV-P4-04` — Split-brain / partition:** dois nós de coordenação em partição aceitam `consume` e `revoke` concorrentemente. Mitigação: quórum linearizável único ou `BLOCK` em partição (`P4-I07`).
5. **`ADV-P4-05` — Clock skew spoof:** `effective_at` vs `consumed_at` de relógios independentes invertem precedência aparente. Mitigação: nunca ordenar por timestamps independentes sem limite de erro verificável (`T-P4-17`).
6. **`ADV-P4-06` — Policy upgrade confusion:** novo `policy_version` tenta invalidar grant vigente silenciosamente sem evento de revogação. Mitigação: preservar `issued_under_policy_version` (`P4-I20`); invalidação exige evento e fundamento explícitos.

## 3. Veredito
`P4_CONTRACT_BOUNDARIES = EXPLICIT_DOCUMENTARY` | `ENFORCEMENT = NOT_ESTABLISHED` | `TESTS = NOT_RUN`.
