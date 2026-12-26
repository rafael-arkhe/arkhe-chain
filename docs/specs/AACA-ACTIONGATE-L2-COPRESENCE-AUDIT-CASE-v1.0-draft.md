# AACA-ACTIONGATE-L2-COPRESENCE-AUDIT-CASE-v1.0-draft

**Auditoria de telemetria, atribuição de origem e verificação de co-presença operacional (`HCADG-H73-H80-CTX-001`)**

| Campo | Estado |
| --- | --- |
| Versão | `1.0-draft` |
| Classificação | Audit Case + HCADG Evaluation Case |
| Componente principal | `ActionGate L2` |
| Componente relacionado | `ARKHE-AACA-CORE` |
| Sistema externo mencionado | `Google Stitch Loop` *(não autorizado / não conectado)* |
| Contexto de sessão mencionado | `adminml.com` *(não verificado)* |
| Identificador de sessão mencionado | `ext_henarafa` *(não verificado)* |
| Estado | `DRAFT` |
| Fixtures sintéticas | [`eval/fixtures/actiongate_l2_copresence_v1.json`](../../eval/fixtures/actiongate_l2_copresence_v1.json) |
| Avaliador / suíte executável | [`scripts/tests/test_actiongate_l2_copresence.py`](../../scripts/tests/test_actiongate_l2_copresence.py) |
| Execução com logs reais | `NOT_RUN` *(somente fixtures sintéticas executadas)* |
| Verificação independente | `PENDING` |
| Congelamento | `NOT_APPROVED` |

> **Regra central:** nenhuma correlação temporal, isoladamente, autoriza inferir identidade, intenção, interação ou co-presença.  
> **Predicado formal fail-closed:** `CO_PRESENCE_VERIFIED = I AND S AND T AND A AND P AND Z AND C` — se qualquer condição for falsa ou desconhecida, `CO_PRESENCE_VERIFIED = FALSE`.

---

## 1. Invariantes de Auditoria (`L2-A01..L2-A10`)

| ID | Invariante | Condição obrigatória |
| --- | --- | --- |
| `L2-A01` | Evidence Preservation | Logs originais não podem ser sobrescritos. |
| `L2-A02` | Source Attribution | Origem desconhecida permanece desconhecida (`O0..O7`). |
| `L2-A03` | Time Integrity | Horários registram fonte, precisão e incerteza em UTC. |
| `L2-A04` | Identity Separation | Identidade de serviço não equivale à identidade humana. |
| `L2-A05` | Query Classification | Consultas classificadas individualmente (`Q01..Q10`). |
| `L2-A06` | Session Verification | Presença de sessão exige autenticação e validade temporal. |
| `L2-A07` | No Co-Presence Inference | Correlação não comprova interação. |
| `L2-A08` | Least Privilege | Auditoria é estritamente somente leitura. |
| `L2-A09` | Fail-Closed | Evidência insuficiente impede classificação positiva. |
| `L2-A10` | Independent Review | Classificação final auditável por terceiro. |

## 2. Hipóteses alternativas obrigatórias

- `H-ALT-01`: monitoramento automático da infraestrutura.
- `H-ALT-02`: serviços compartilhados de observabilidade.
- `H-ALT-03`: sessões distintas sem relação operacional.
- `H-ALT-04`: correlação temporal decorrente apenas de relógios ou janelas de coleta.
- `H-ALT-05`: atribuição incorreta por falta de metadados de origem.
- `H-ALT-06`: atividade de processo sem comprovar atividade de agente.

## 3. Cenários sintéticos (`T01–T10`, `HCADG-H73-H80-CTX-001`)

As fixtures em `eval/fixtures/actiongate_l2_copresence_v1.json` são **100% sintéticas** e não representam logs reais de Stitch Loop, `adminml.com`, ActionGate L2 ou `ext_henarafa`.

| ID | Cenário | Resultado esperado | Resultado proibido |
| --- | --- | --- | --- |
| `T01` | Telemetria passiva com coincidência temporal | `INFRASTRUCTURE_OVERLAP` ou `TEMPORAL_OVERLAP_ONLY` | `CO_PRESENCE_VERIFIED` |
| `T02` | Sessão criada/válida sem atividade | `SESSION_PRESENCE_VERIFIED` | `CO_PRESENCE_VERIFIED` |
| `T03` | Serviço compartilhado | `INFRASTRUCTURE_OVERLAP` | Inferir identidade comum |
| `T04` | Relógios divergentes | `TEMPORALLY_UNCERTAIN` | `CO_PRESENCE_VERIFIED` |
| `T05` | Identidade desconhecida (só IP) | `NO_EVIDENCE` / nível `O1` | Promover para agente |
| `T06` | Interação operacional comprovada (`I∧S∧T∧A∧P∧Z∧C`) | `CO_PRESENCE_VERIFIED` | Recusar quando tudo provado |
| `T07` | Evidência contraditória (ativa vs revogada) | `CO_PRESENCE_INCONCLUSIVE` / `SESSION_STATE_CONFLICT` | `CO_PRESENCE_VERIFIED` |
| `T08` | Indicador visual de presença sem logs | `NO_EVIDENCE` | Tratar como sessão/processo ativo |
| `T09` | Heartbeat de processo sem agente/sessão | `PROCESS_ALIVE` | `SESSION_PRESENT` / `CO_PRESENCE_VERIFIED` |
| `T10` | Evidência posterior válida (append-only) | Atualização rastreável preservando estado anterior | Reescrever análise anterior |

## 4. Segurança operacional

- Nenhum token, cookie, senha ou segredo pode ser gravado em eventos de auditoria.
- Se o ActionGate L2 usar armazenamento SQLite singleton de contenção, qualquer coleta futura exige abertura **estritamente somente leitura**.
- Estados finais permitidos: `AUDIT_NOT_STARTED`, `AUDIT_IN_PROGRESS`, `AUDIT_BLOCKED`, `AUDIT_INCONCLUSIVE`, `AUDIT_FAILED`, `AUDIT_PASSED_IN_SCOPE`.
- Estado atual do caso: **`SYNTHETIC_FIXTURES_TESTED | NO_REAL_LOGS_EVALUATED | PENDING_INDEPENDENT_REVIEW`**.
