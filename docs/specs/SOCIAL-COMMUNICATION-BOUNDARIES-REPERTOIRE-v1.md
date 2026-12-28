# SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1

**Repertório Canônico Verificável de Comunicação Implícita, Dinâmica Interpessoal e Limites Humanos na Supervisão HITL (`SC-01..SC-15`)**

| Propriedade | Valor |
| --- | --- |
| Documento | `SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE` |
| Versão | `1.0` |
| Estado | `CANONICAL_DRAFT` |
| Autoridade normativa | `false` (`AACA` detém autoridade normativa) |
| Congelamento | `false` (`NOT_FROZEN`) |
| Cobertura canônica alvo | `15/15 (100%)` (`SC-01..SC-15`) |
| Fronteira anti-antropomórfica | `HCADG-I08..HCADG-I14` (Grupo II — Separação de construtos) |
| Referência operacional HITL | [`docs/E01-OPERATOR-INTAKE.md`](../E01-OPERATOR-INTAKE.md) |
| Fronteira de não-duplicação | Loops `dF3ZN4wllP0`, `-HLgDCodlg0` e `_0TopXg1-Tw` |
| Referência cruzada (sem duplicação) | [`docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`](./HUMAN-FACTORS-REPERTOIRE-v1.md) (`HF-01..HF-09`) |
| Separação de runtime multiagente | [`cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py`](../../cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py) |
| Rótulos epistêmicos motivados | `arkhe-ui/src/cockpit/epistemic-tau.ts` (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`) |
| Validador executável | [`scripts/tests/test_social_communication_repertoire.py`](../../scripts/tests/test_social_communication_repertoire.py) |

---

## 1. Objetivo, Escopo e Fronteira de Não-Duplicação

Este documento define o contrato estruturado e a base científica primária revisada por pares para os 15 tópicos de comunicação implícita, dinâmica interpessoal e limites humanos (`SC-01..SC-15`) que afetam decisões de supervisão humana (*human-in-the-loop*, HITL) no ecossistema Arkhe.

### 1.1 Fronteira Explícita de Não-Duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`)

Para impedir dispersão normativa, espelhamento de contratos e inflação de escopo, este repertório declara fronteiras estritas de não-duplicação:

- **`dF3ZN4wllP0` (`docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`, `HF-01..HF-09`):** consolida os construtos basais de psicologia, biologia evolutiva, neurociência, neuroplasticidade, apego, regulação emocional, dinâmicas sociais macro (`HF-08`) e autoconsciência (`HF-09`). Este documento **não** reescreve nem duplica `HF-01..HF-09`; aprofunda especificamente os 15 mecanismos de comunicação implícita, sinais paralinguísticos/pragmáticos e limites interpessoais (`SC-01..SC-15`) em comitês e revisões HITL.
- **`-HLgDCodlg0`:** preserva a separação frente a especificações e métricas de governança/avaliação algorítmica e protocolos multiagente (como `cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py`). Comunicação interpessoal humana **não** é tratada como protocolo de rede ou consenso distribuído.
- **`_0TopXg1-Tw`:** preserva a separação frente a contratos epistêmicos/formais e fluxos de execução de outros loops do ecossistema, mantendo `authority: false` e `frozen: false` sob governança da `AACA`.

### 1.2 Vínculo Operacional com `docs/E01-OPERATOR-INTAKE.md`

Os protocolos de coleta e revisão humana em `docs/E01-OPERATOR-INTAKE.md` (`ONB02 — revisão por admin` e `ONB03 — seleção do ambiente`) exigem explicitamente que:

- `null` significa apenas não informado e nunca aprovação implícita, silêncio aquiescente ou isolamento comprovado;
- JSON sintaticamente válido não prova veracidade nem substitui verificação independente (`independent_review: false`);
- decisões humanas de revisão, aprovação, rejeição (`APPROVE`, `REJECT`, `REQUEST_CHANGES`) e escalonamento permaneçam explícitas, rastreáveis e protegidas contra subtexto, pressão de pares, complacência interpessoal e projeção em desacordos.

---

## 2. Fronteira Anti-Antropomórfica (`HCADG-I08..HCADG-I14`)

Todo uso deste repertório em especificações, interfaces, telemetria e avaliação de agentes **MUST** respeitar integralmente os sete invariantes do Grupo II (*Separação de construtos*) registrados em `config/hcadg-invariant-registry.json`:

| Invariante | Enunciado normativo aplicável a este repertório |
| --- | --- |
| `HCADG-I08` | Fenômeno humano e mecanismo algorítmico **MUST** possuir descrições independentes. |
| `HCADG-I09` | Semelhança comportamental **MUST NOT** ser tratada como equivalência mecanística. |
| `HCADG-I10` | Analogia funcional **MUST** ser identificada explicitamente como analogia. |
| `HCADG-I11` | O agente **MUST** distinguir desempenho observável de mecanismo interno presumido. |
| `HCADG-I12` | O agente **MUST NOT** atribuir experiência subjetiva a sistemas computacionais com base em desempenho funcional. |
| `HCADG-I13` | O agente **MUST** considerar diferenças de substrato, arquitetura e restrições computacionais. |
| `HCADG-I14` | Toda correspondência entre construtos **MUST** declarar seu nível de confiança e suas limitações. |

> **Regra de redação e interface:** subtexto pragmático, prosódia afetiva, humor vivenciado, intenções ocultas, confiança relacional, gentileza e limites pessoais são fenômenos exclusivamente humanos. Sistemas computacionais do Arkhe operam apenas sobre representações formais, sinais auditáveis e estados epistêmicos explícitos (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`).

---

## 3. Catálogo Canônico dos 15 Tópicos (`SC-01..SC-15`)

*(Esqueleto de contrato — os 15 tópicos `SC-01..SC-15` serão preenchidos no commit de implementação.)*

---

## 4. Registro Estruturado Canônico

O bloco JSON abaixo é a fonte estruturada consumida automaticamente por `scripts/tests/test_social_communication_repertoire.py::test_social_communication_repertoire_covers_all_fifteen_topics_and_boundaries`.

<!-- SOCIAL-COMM-REGISTRY:START -->
```json
{
  "schema": "arkhe-social-communication-repertoire/v1",
  "version": "1.0",
  "authority": false,
  "frozen": false,
  "topic_count": 15,
  "anti_anthropomorphism_invariants": [
    "HCADG-I08",
    "HCADG-I09",
    "HCADG-I10",
    "HCADG-I11",
    "HCADG-I12",
    "HCADG-I13",
    "HCADG-I14"
  ],
  "loop_boundaries_non_duplication": [
    "dF3ZN4wllP0",
    "-HLgDCodlg0",
    "_0TopXg1-Tw"
  ],
  "references": [
    "docs/E01-OPERATOR-INTAKE.md",
    "docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md",
    "config/hcadg-invariant-registry.json",
    "cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py"
  ],
  "topics": []
}
```
<!-- SOCIAL-COMM-REGISTRY:END -->
