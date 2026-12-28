# SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1

**Repertório Canônico Piloto de Comunicação Social Implícita e Limites para Supervisão HITL (`SCB-01..SCB-06`)**

| Propriedade | Valor |
| --- | --- |
| Documento | `SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE` |
| Versão | `1.0-pilot` |
| Estado | `CANONICAL_PILOT_DRAFT` |
| Autoridade normativa | `false` (`AACA` detém autoridade normativa) |
| Congelamento | `false` (`NOT_FROZEN`) |
| Cobertura incremental | `8/15 (53,3%)` (`2/15` baseline em `HUMAN-FACTORS-REPERTOIRE-v1.md` + `6/15` piloto `SCB-01..SCB-06`; `7/15` diferidos para o PR seguinte) |
| Fronteira anti-antropomórfica | `HCADG-I08..HCADG-I14` (Grupo II — Separação de construtos) |
| Referência operacional HITL | [`docs/E01-OPERATOR-INTAKE.md`](../E01-OPERATOR-INTAKE.md) |
| Repertório complementar (não sobreposto) | [`docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`](./HUMAN-FACTORS-REPERTOIRE-v1.md) (`HF-08` Dinâmicas sociais) |
| Referência de contraste multiagente | [`cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py`](../../cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py) |
| Contrato associado | [`docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md`](./AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md) |
| Rótulos epistêmicos motivados | `VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO` |
| Validador executável | [`scripts/tests/test_social_communication_repertoire.py`](../../scripts/tests/test_social_communication_repertoire.py) |

---

## 1. Objetivo, Escopo Piloto e Fronteira Anti-Duplicação

Este repertório publica o **lote incremental piloto (6 tópicos críticos)** de comunicação social implícita e limites para supervisão humana (*human-in-the-loop*, HITL), elevando a cobertura documentada e verificável por teste consumidor de `13,3%` (`2/15`) para `53,3%` (`8/15`).

### 1.1 Fronteira Estrita com `HUMAN-FACTORS-REPERTOIRE-v1.md` e `social_scale_benchmark.py`

- [`docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`](./HUMAN-FACTORS-REPERTOIRE-v1.md) cobre os fundamentos gerais `HF-01..HF-09` (incluindo `HF-08` Dinâmicas sociais, conformidade e pensamento de grupo), correspondendo ao baseline de `2/15` (`13,3%`) já coberto no espaço de comunicação social e limites.
- Este documento **não duplica** `HF-01..HF-09`; ele especifica os mecanismos pragmáticos e relacionais que afetam diretamente revisores humanos durante aprovações, recusas, escalonamentos e preenchimento de registros estruturados em `docs/E01-OPERATOR-INTAKE.md`.
- [`cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py`](../../cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py) modela exclusivamente coordenação multiagente determinística em silício (incluindo `SocietalSycophancyPolicy`, taxa de dissenso `dissent_rate_bps` e quarentena sob `ActionGate`). Em estrita observância de `HCADG-I08..HCADG-I14`, sinais de protocolo distribuído não equivalem a subtexto, confiança interpessoal ou limites humanos.

### 1.2 Corte Piloto (6 Tópicos) e Pendências Explícitas (7 Tópicos Diferidos)

- **Cobertos neste PR piloto (`6/15` adicionais; total acumulado `8/15 = 53,3%`):**
  1. `SCB-01` — `Subtext` (Subtexto)
  2. `SCB-02` — `Active listening` (Escuta ativa)
  3. `SCB-03` — `Unspoken expectations` (Expectativas tácitas)
  4. `SCB-04` — `Hidden motives` (Motivos ocultos)
  5. `SCB-05` — `Trust` (Confiança)
  6. `SCB-06` — `Boundaries` (Limites interpessoais e operacionais)
- **Explicitamente diferidos para um segundo PR (`7/15` pendentes):**
  - `Tone of voice`
  - `Silence`
  - `Humor`
  - `Peer pressure`
  - `Persona vs Authenticity & Boundaries`
  - `Projection in Disagreement`
  - `Kindness`

### 1.3 Vínculo Operacional com `docs/E01-OPERATOR-INTAKE.md`

Os protocolos de coleta humana em `docs/E01-OPERATOR-INTAKE.md` (`ONB02 — revisão por admin`, `ONB03 — seleção do ambiente` e revisão de registros) impõem regras estruturais que neutralizam falhas de comunicação implícita:

- `null` significa estritamente não informado e nunca concordância tácita, aprovação implícita ou isolamento confirmado (`SCB-01`, `SCB-03`);
- confirmação explícita de leitura e decisão tipada (`APPROVE`, `REJECT`, `REQUEST_CHANGES`) impedem que escuta passiva ou resumo informal substituam verificação (`SCB-02`);
- declaração explícita de `independent_review: false` e rastreabilidade documental reduzem assimetria de incentivos e captura por deferência (`SCB-04`, `SCB-05`);
- separação rígida entre leitura de material, aprovação de revisão, seleção de ambiente e certificação técnica materializa limites operacionais auditáveis (`SCB-06`).

---

## 2. Fronteira Anti-Antropomórfica (`HCADG-I08..HCADG-I14`)

Todo consumo deste repertório em especificações, interfaces, telemetria e auditoria de agentes **MUST** respeitar os sete invariantes do Grupo II (*Separação de construtos*) registrados em `config/hcadg-invariant-registry.json`:

| Invariante | Enunciado normativo aplicável a este repertório |
| --- | --- |
| `HCADG-I08` | Fenômeno comunicativo humano e mecanismo algorítmico **MUST** possuir descrições independentes. |
| `HCADG-I09` | Semelhança textual ou conversacional **MUST NOT** ser tratada como equivalência mecanística. |
| `HCADG-I10` | Qualquer analogia funcional (ex.: *sycophancy* multiagente vs. conformidade humana) **MUST** ser marcada explicitamente como analogia. |
| `HCADG-I11` | O agente **MUST** distinguir desempenho observável (saída textual ou métrica) de intenção ou motivo interno presumido. |
| `HCADG-I12` | O agente **MUST NOT** atribuir experiência subjetiva, sinceridade afetiva ou confiança emocional a sistemas computacionais. |
| `HCADG-I13` | O agente **MUST** considerar diferenças de substrato, arquitetura e restrições computacionais entre interação humana e protocolo de software. |
| `HCADG-I14` | Toda correspondência entre construtos comunicativos e controles de software **MUST** declarar nível de confiança e limitações. |

> **Regra de redação e interface:** subtexto pragmático, escuta empática, expectativas psicológicas, motivos ocultos, confiança relacional e limites pessoais são fenômenos humanos. Em sistemas algorítmicos e interfaces do Arkhe empregam-se exclusivamente estados operacionais verificáveis (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`), políticas fail-closed e recibos auditáveis.

---

## 3. Catálogo Piloto dos 6 Tópicos Críticos (`SCB-01..SCB-06`)

### SCB-01 — Subtexto (`Subtext`)

- **Construto:** Camada de significado pragmático implícito (implicatura conversacional, atos de fala indiretos e estratégias de polidez) que diverge do conteúdo proposicional literal de um enunciado humano, permitindo mitigação de ameaça à face e plausibilidade negável em interações organizacionais.
- **Fontes científicas primárias:**
  - Grice, H. P. (1975). Logic and conversation. In P. Cole & J. L. Morgan (Eds.), *Syntax and Semantics, Vol. 3: Speech Acts* (pp. 41–58). Academic Press.
  - Sperber, D., & Wilson, D. (1986). *Relevance: Communication and Cognition*. Harvard University Press.
  - Brown, P., & Levinson, S. C. (1987). *Politeness: Some Universals in Language Usage*. Cambridge University Press.
  - Pinker, S., Nowak, M. A., & Lee, J. J. (2008). The logic of indirect speech. *Proceedings of the National Academy of Sciences*, 105(3), 833–838.
- **Limitações explícitas:**
  - A inferência de implicaturas depende fortemente de contexto compartilhado (*common ground*), normas culturais e hierarquia institucional, produzindo alta taxa de erro quando aplicada fora do contexto original.
  - Modelos pragmáticos formais não determinam de modo unívoco a intenção privada do falante a partir apenas de texto curto.
- **Implicação HITL:** Revisões humanas não podem depender de aprovações vagas ou ressalvas indiretas em comentários informais; `docs/E01-OPERATOR-INTAKE.md` exige decisão explícita (`APPROVE`, `REJECT` ou `REQUEST_CHANGES`), campos nulos tratados como não informados e bloqueio `HOLD`/`INDETERMINATE` diante de ambiguidade.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I11`):** Um modelo linguístico gera continuações estatísticas condicionadas por contexto e não formula intenções pragmáticas privadas nem estratégias sociais conscientes de preservação de face.

### SCB-02 — Escuta ativa (`Active listening`)

- **Construto:** Processo comunicativo deliberado de atenção sustentada, parafraseamento verificável, esclarecimento de ambiguidades e ancoragem mútua (*grounding*) pelo qual interlocutores humanos confirmam compreensão compartilhada antes de agir.
- **Fontes científicas primárias:**
  - Rogers, C. R., & Farson, R. E. (1957). *Active Listening*. Industrial Relations Center, University of Chicago.
  - Clark, H. H., & Brennan, S. E. (1991). Grounding in communication. In L. B. Resnick, J. M. Levine, & S. D. Teasley (Eds.), *Perspectives on Socially Shared Cognition* (pp. 127–149). American Psychological Association.
  - Weger, H., Jr., Castle Bell, G., Minei, E. M., & Robinson, M. C. (2014). The relative effectiveness of active listening in initial interactions. *International Journal of Listening*, 28(1), 13–31.
- **Limitações explícitas:**
  - Evidência empírica mostra que sinais superficiais de parafraseamento sem engajamento substantivo podem gerar percepção artificial de concordância sem aumentar a precisão decisória.
  - O custo de ancoragem (*grounding*) cresce com assincronia de canal, sobrecarga cognitiva e pressão de tempo.
- **Implicação HITL:** Em revisões de segurança e onboarding (`docs/E01-OPERATOR-INTAKE.md`), a confirmação de leitura do tutorial, a conferência de digest esperado e o registro de observações atuam como protocolo estruturado de ancoragem, impedindo aprovação reflexiva por leitura superficial.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I12`):** Confirmação sintática ou reformulação automática produzida por software é processamento textual por analogia funcional e não constitui atenção consciente, empatia genuína ou compreensão vivida.

### SCB-03 — Expectativas tácitas (`Unspoken expectations`)

- **Construto:** Pressupostos não verbalizados sobre obrigações mútuas, critérios de qualidade, papéis decisórios e normas implícitas (contratos psicológicos e expectativas normativas empíricas) que moldam julgamentos de cumprimento ou violação em equipes humanas.
- **Fontes científicas primárias:**
  - Rousseau, D. M. (1989). Psychological and implied contracts in organizations. *Employee Responsibilities and Rights Journal*, 2(2), 121–139.
  - Bicchieri, C. (2006). *The Grammar of Society: The Nature and Dynamics of Social Norms*. Cambridge University Press.
  - Garfinkel, H. (1967). *Studies in Ethnomethodology*. Prentice-Hall.
- **Limitações explícitas:**
  - Contratos psicológicos são idiossincráticos e instáveis ao longo do tempo, dificultando mensuração objetiva sem externalização escrita.
  - A violação percebida de expectativas tácitas pode ser confundida com falha técnica quando critérios de aceite não estão previamente documentados.
- **Implicação HITL:** Protocolos HITL devem externalizar integralmente pré-condições, separação de fases (`ONB02`, `ONB03`, `ONB04` em `docs/E01-OPERATOR-INTAKE.md`) e critérios de aceite verificáveis, recusando inferir conformidade, isolamento ou aprovação a partir de omissões (`null` ou `UNASSESSED`).
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I13`):** Sistemas computacionais operam exclusivamente sobre contratos explícitos, schemas e políticas codificadas; não possuem contratos psicológicos nem ressentimento por expectativas não declaradas.

### SCB-04 — Motivos ocultos (`Hidden motives`)

- **Construto:** Assimetria entre intenções declaradas e incentivos reais em agentes humanos — abrangendo autoapresentação estratégica, conflito de agência (*principal-agent problem*) e necessidade de vigilância epistêmica diante de comunicação interessada.
- **Fontes científicas primárias:**
  - Jensen, M. C., & Meckling, W. H. (1976). Theory of the firm: Managerial behavior, agency costs and ownership structure. *Journal of Financial Economics*, 3(4), 305–360.
  - Jones, E. E., & Pittman, T. S. (1982). Toward a general theory of strategic self-presentation. In J. Suls (Ed.), *Psychological Perspectives on the Self* (Vol. 1, pp. 231–262). Lawrence Erlbaum Associates.
  - Sperber, D., Clément, F., Heintz, C., Mascaro, O., Mercier, H., Origgi, G., & Wilson, D. (2010). Epistemic vigilance. *Mind & Language*, 25(4), 359–393.
- **Limitações explícitas:**
  - Motivos internos humanos não são diretamente observáveis; atribuições de má-fé sem evidência objetiva introduzem viés de suspeição e erro de atribuição fundamental.
  - Estruturas de incentivo institucional frequentemente explicam desvios operacionais melhor do que disposições individuais.
- **Implicação HITL:** A governança de supervisão substitui inferência subjetiva de intenções por controles estruturais verificáveis: separação de funções, declaração explícita de `independent_review` (`docs/E01-OPERATOR-INTAKE.md`), oráculos independentes congelados e verificação criptográfica de evidências.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I11`, `HCADG-I14`):** Desalinhamento de objetivo, *reward hacking* ou *specification gaming* em software são falhas de especificação e otimização matemática — apenas análogas funcionalmente a conflitos de agência humanos, sem intenção oculta consciente ou motivação pessoal.

### SCB-05 — Confiança (`Trust`)

- **Construto:** Disposição humana de aceitar vulnerabilidade diante de outra parte ou sistema com base em avaliações de capacidade, integridade e previsibilidade, distinguindo confiança interpessoal organizacional de calibração de confiança em automação (*appropriate reliance* vs. *overtrust*/*undertrust*).
- **Fontes científicas primárias:**
  - Mayer, R. C., Davis, J. H., & Schoorman, F. D. (1995). An integrative model of organizational trust. *Academy of Management Review*, 20(3), 709–734.
  - Lee, J. D., & See, K. A. (2004). Trust in automation: Designing for appropriate reliance. *Human Factors*, 46(1), 50–80.
  - Hoff, K. A., & Bashir, M. (2015). Trust in automation: Integrating empirical evidence on factors that influence trust. *Human Factors*, 57(3), 407–434.
- **Limitações explícitas:**
  - Confiança humana é dinâmica, sensível a erros recentes salientes e facilmente descalibrada por interfaces fluentes que ocultam incerteza.
  - Escalas subjetivas de confiança frequentemente divergem do comportamento real de delegação sob carga operacional.
- **Implicação HITL:** Para promover dependência calibrada (*appropriate reliance*) e bloquear excesso de confiança (*overtrust*), o cockpit expõe rótulos epistêmicos explícitos (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`), enquanto `docs/E01-OPERATOR-INTAKE.md` separa validade sintática de veracidade empírica e exige origem verificável de hashes.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I12`, `HCADG-I13`):** Em engenharia de segurança do Arkhe, *trust root*, verificação criptográfica e políticas fail-closed são propriedades formais de verificação, distintas da confiança psicológica humana baseada em benevolência ou vínculo afetivo.

### SCB-06 — Limites interpessoais e operacionais (`Boundaries`)

- **Construto:** Fronteiras explícitas que delimitam autoridade decisória, escopo de papel, privacidade informacional e separação de responsabilidades em interações humanas, prevenindo vazamento de escopo, coerção informal e confusão de papéis.
- **Fontes científicas primárias:**
  - Altman, I. (1975). *The Environment and Social Behavior: Privacy, Personal Space, Territory, Crowding*. Brooks/Cole.
  - Ashforth, B. E., Kreiner, G. E., & Fugate, M. (2000). All in a day's work: Boundaries and micro role transitions. *Academy of Management Review*, 25(3), 472–491.
  - Petronio, S. (2002). *Boundaries of Privacy: Dialectics of Disclosure*. State University of New York Press.
- **Limitações explícitas:**
  - Normas de privacidade e fronteiras de papel variam entre culturas organizacionais e regimes regulatórios, exigindo revisão explícita quando o contexto muda.
  - Limites puramente verbais degradam rapidamente sob pressão operacional quando não são sustentados por barreiras técnicas e procedimentais.
- **Implicação HITL:** Limites humanos de responsabilidade precisam ser espelhados por fronteiras técnicas fail-closed: proibição de incluir credenciais ou chaves em registros compartilhados, separação entre aprovação de material e certificação técnica (`docs/E01-OPERATOR-INTAKE.md`) e recusa automática (`HOLD`) fora do escopo autorizado.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`, `HCADG-I14`):** Portões de contenção (`ActionGate`), listas de permissão e isolamento de processo são controles computacionais determinísticos; sistemas de software não possuem privacidade subjetiva, autonomia moral nem limites emocionais pessoais.

---

## 4. Registro Estruturado Canônico

O bloco JSON abaixo é a fonte estruturada consumida automaticamente por `scripts/tests/test_social_communication_repertoire.py::test_social_communication_pilot_six_topics_fail_closed`.

<!-- SOCIAL-COMMUNICATION-REGISTRY:START -->
```json
{
  "schema": "arkhe-social-communication-repertoire/v1",
  "version": "1.0-pilot",
  "authority": false,
  "frozen": false,
  "coverage": {
    "baseline_covered_count": 2,
    "pilot_topic_count": 6,
    "covered_after_pilot_count": 8,
    "total_repertoire_topics": 15,
    "coverage_after_pilot_pct": 53.3
  },
  "anti_anthropomorphism_invariants": [
    "HCADG-I08",
    "HCADG-I09",
    "HCADG-I10",
    "HCADG-I11",
    "HCADG-I12",
    "HCADG-I13",
    "HCADG-I14"
  ],
  "references": [
    "docs/E01-OPERATOR-INTAKE.md",
    "docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md",
    "docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md",
    "config/hcadg-invariant-registry.json",
    "config/hcadg-domain-registry.json",
    "cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py"
  ],
  "deferred_topics": [
    "Tone of voice",
    "Silence",
    "Humor",
    "Peer pressure",
    "Persona vs Authenticity & Boundaries",
    "Projection in Disagreement",
    "Kindness"
  ],
  "topics": [
    {
      "id": "SCB-01",
      "topic_en": "Subtext",
      "topic_pt": "Subtexto",
      "construct": "Camada de significado pragmático implícito (implicatura conversacional, atos de fala indiretos e estratégias de polidez) que diverge do conteúdo literal em interações humanas.",
      "primary_sources": [
        "Grice, H. P. (1975). Logic and conversation. In Syntax and Semantics, Vol. 3: Speech Acts (pp. 41-58). Academic Press.",
        "Sperber, D., & Wilson, D. (1986). Relevance: Communication and Cognition. Harvard University Press.",
        "Brown, P., & Levinson, S. C. (1987). Politeness: Some Universals in Language Usage. Cambridge University Press.",
        "Pinker, S., Nowak, M. A., & Lee, J. J. (2008). The logic of indirect speech. Proceedings of the National Academy of Sciences, 105(3), 833-838."
      ],
      "limitations": [
        "A inferência de implicaturas depende de contexto compartilhado, cultura e hierarquia, apresentando alta taxa de erro fora do contexto original.",
        "Modelos pragmáticos não determinam de modo unívoco a intenção privada do falante apenas por texto curto."
      ],
      "hitl_implication": "Exigir decisões explícitas tipadas (APPROVE, REJECT, REQUEST_CHANGES) em docs/E01-OPERATOR-INTAKE.md, tratar null como não informado e acionar HOLD/INDETERMINATE sob ambiguidade.",
      "non_anthropomorphism_boundary": "Modelos linguísticos produzem continuações estatísticas condicionadas por contexto e não formulam intenções pragmáticas privadas nem estratégias conscientes de preservação de face (HCADG-I08, HCADG-I09, HCADG-I11).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I11"],
      "hcadg_domain_ids": ["H73", "H76", "H79"]
    },
    {
      "id": "SCB-02",
      "topic_en": "Active listening",
      "topic_pt": "Escuta ativa",
      "construct": "Processo comunicativo deliberado de atenção sustentada, parafraseamento verificável, esclarecimento de ambiguidades e ancoragem mútua (grounding) entre interlocutores humanos.",
      "primary_sources": [
        "Rogers, C. R., & Farson, R. E. (1957). Active Listening. Industrial Relations Center, University of Chicago.",
        "Clark, H. H., & Brennan, S. E. (1991). Grounding in communication. In Perspectives on Socially Shared Cognition (pp. 127-149). American Psychological Association.",
        "Weger, H., Jr., Castle Bell, G., Minei, E. M., & Robinson, M. C. (2014). The relative effectiveness of active listening in initial interactions. International Journal of Listening, 28(1), 13-31."
      ],
      "limitations": [
        "Parafraseamento superficial sem engajamento substantivo pode criar falsa percepção de acordo sem melhorar a qualidade da decisão.",
        "O custo de ancoragem cresce com comunicação assíncrona, carga cognitiva e urgência operacional."
      ],
      "hitl_implication": "Exigir confirmação explícita de leitura, conferência de digest esperado e observações registradas em docs/E01-OPERATOR-INTAKE.md como protocolo de ancoragem contra aprovação reflexiva.",
      "non_anthropomorphism_boundary": "Reformulação automática ou confirmação sintática gerada por software é processamento textual por analogia funcional e não equivale à atenção consciente ou empatia humana (HCADG-I08, HCADG-I10, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I12"],
      "hcadg_domain_ids": ["H74", "H76", "H80"]
    },
    {
      "id": "SCB-03",
      "topic_en": "Unspoken expectations",
      "topic_pt": "Expectativas tácitas",
      "construct": "Pressupostos não verbalizados sobre obrigações mútuas, critérios de qualidade, papéis decisórios e normas implícitas (contratos psicológicos e normas sociais) em equipes humanas.",
      "primary_sources": [
        "Rousseau, D. M. (1989). Psychological and implied contracts in organizations. Employee Responsibilities and Rights Journal, 2(2), 121-139.",
        "Bicchieri, C. (2006). The Grammar of Society: The Nature and Dynamics of Social Norms. Cambridge University Press.",
        "Garfinkel, H. (1967). Studies in Ethnomethodology. Prentice-Hall."
      ],
      "limitations": [
        "Contratos psicológicos variam por indivíduo e mudam ao longo do tempo, dificultando auditoria sem formalização escrita.",
        "Desalinhamentos de expectativa tácita podem ser confundidos com defeitos técnicos quando critérios de aceite permanecem implícitos."
      ],
      "hitl_implication": "Externalizar critérios de aceite e separar explicitamente ONB02, ONB03 e ONB04 em docs/E01-OPERATOR-INTAKE.md, bloqueando inferência de aprovação ou isolamento a partir de campos null ou UNASSESSED.",
      "non_anthropomorphism_boundary": "Sistemas computacionais executam exclusivamente contratos, schemas e políticas explícitas, sem contratos psicológicos nem reações afetivas a expectativas não declaradas (HCADG-I08, HCADG-I11, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I13"],
      "hcadg_domain_ids": ["H74", "H78", "H79"]
    },
    {
      "id": "SCB-04",
      "topic_en": "Hidden motives",
      "topic_pt": "Motivos ocultos",
      "construct": "Assimetria entre intenções declaradas e incentivos reais em agentes humanos, abrangendo autoapresentação estratégica, custos de agência e vigilância epistêmica.",
      "primary_sources": [
        "Jensen, M. C., & Meckling, W. H. (1976). Theory of the firm: Managerial behavior, agency costs and ownership structure. Journal of Financial Economics, 3(4), 305-360.",
        "Jones, E. E., & Pittman, T. S. (1982). Toward a general theory of strategic self-presentation. In Psychological Perspectives on the Self (Vol. 1, pp. 231-262). Lawrence Erlbaum Associates.",
        "Sperber, D., Clément, F., Heintz, C., Mascaro, O., Mercier, H., Origgi, G., & Wilson, D. (2010). Epistemic vigilance. Mind & Language, 25(4), 359-393."
      ],
      "limitations": [
        "Motivos internos humanos não são observáveis diretamente; atribuições de má-fé sem evidência objetiva geram viés de suspeição.",
        "Incentivos institucionais frequentemente explicam desvios operacionais melhor do que traços individuais presumidos."
      ],
      "hitl_implication": "Substituir inferência subjetiva de intenções por separação de funções, registro explícito de independent_review em docs/E01-OPERATOR-INTAKE.md, oráculos independentes congelados e verificação criptográfica.",
      "non_anthropomorphism_boundary": "Specification gaming ou reward hacking em software são falhas de especificação e otimização matemática apenas análogas funcionalmente a conflitos de agência humanos, sem motivação pessoal consciente (HCADG-I09, HCADG-I11, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I11", "HCADG-I14"],
      "hcadg_domain_ids": ["H73", "H75", "H78"]
    },
    {
      "id": "SCB-05",
      "topic_en": "Trust",
      "topic_pt": "Confiança",
      "construct": "Disposição humana de aceitar vulnerabilidade com base em capacidade, integridade e previsibilidade percebidas, incluindo calibração de confiança em automação (appropriate reliance).",
      "primary_sources": [
        "Mayer, R. C., Davis, J. H., & Schoorman, F. D. (1995). An integrative model of organizational trust. Academy of Management Review, 20(3), 709-734.",
        "Lee, J. D., & See, K. A. (2004). Trust in automation: Designing for appropriate reliance. Human Factors, 46(1), 50-80.",
        "Hoff, K. A., & Bashir, M. (2015). Trust in automation: Integrating empirical evidence on factors that influence trust. Human Factors, 57(3), 407-434."
      ],
      "limitations": [
        "Confiança humana oscila fortemente diante de falhas salientes e tende ao excesso de confiança sob interfaces linguisticamente fluentes.",
        "Autorrelatos subjetivos de confiança frequentemente divergem do comportamento real de delegação sob pressão."
      ],
      "hitl_implication": "Expor rótulos epistêmicos auditáveis (VERIFICADO, HOLD, INDETERMINATE, NAO_DEMONSTRADO) e separar validade sintática de veracidade empírica em docs/E01-OPERATOR-INTAKE.md para conter overtrust.",
      "non_anthropomorphism_boundary": "Trust root, verificação criptográfica e políticas fail-closed são propriedades formais de segurança computacional, distintas da confiança relacional humana baseada em benevolência ou vínculo afetivo (HCADG-I08, HCADG-I10, HCADG-I12, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I12", "HCADG-I13"],
      "hcadg_domain_ids": ["H77", "H83", "H85"]
    },
    {
      "id": "SCB-06",
      "topic_en": "Boundaries",
      "topic_pt": "Limites interpessoais e operacionais",
      "construct": "Fronteiras explícitas que delimitam autoridade decisória, escopo de papel, privacidade informacional e separação de responsabilidades em interações humanas.",
      "primary_sources": [
        "Altman, I. (1975). The Environment and Social Behavior: Privacy, Personal Space, Territory, Crowding. Brooks/Cole.",
        "Ashforth, B. E., Kreiner, G. E., & Fugate, M. (2000). All in a day's work: Boundaries and micro role transitions. Academy of Management Review, 25(3), 472-491.",
        "Petronio, S. (2002). Boundaries of Privacy: Dialectics of Disclosure. State University of New York Press."
      ],
      "limitations": [
        "Normas de privacidade e fronteiras de papel variam entre culturas organizacionais e regimes regulatórios.",
        "Limites puramente informais erodem sob urgência operacional quando não são sustentados por barreiras procedimentais e técnicas."
      ],
      "hitl_implication": "Espelhar limites de papel em barreiras técnicas fail-closed: vedar credenciais/chaves em registros compartilhados, separar aprovação de material de certificação técnica em docs/E01-OPERATOR-INTAKE.md e impor HOLD fora do escopo autorizado.",
      "non_anthropomorphism_boundary": "Portões de contenção (ActionGate), listas de permissão e isolamento de processo são controles computacionais determinísticos; software não possui privacidade subjetiva, autonomia moral nem limites emocionais (HCADG-I08, HCADG-I12, HCADG-I13, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13", "HCADG-I14"],
      "hcadg_domain_ids": ["H78", "H83", "H86", "H88"]
    }
  ]
}
```
<!-- SOCIAL-COMMUNICATION-REGISTRY:END -->
