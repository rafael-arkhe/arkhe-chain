# HUMAN-FACTORS-REPERTOIRE-v1

**Repertório Canônico de Fatores Humanos para Supervisão, Fronteiras Epistêmicas e Separação de Construtos (HF-01..HF-09)**

| Propriedade | Valor |
| --- | --- |
| Documento | `HUMAN-FACTORS-REPERTOIRE` |
| Versão | `1.0` |
| Estado | `CANONICAL_DRAFT` |
| Autoridade normativa | `false` (`AACA` detém autoridade normativa) |
| Congelamento | `false` (`NOT_FROZEN`) |
| Cobertura canônica | `9/9 (100%)` (`HF-01..HF-09`) |
| Anexo operacional complementar | `7/7 (100%)` (`EAH-01..EAH-07`, Seção 5 — complementar a `HF-01..HF-09`) |
| Fronteira anti-antropomórfica | `HCADG-I08..HCADG-I14` (Grupo II — Separação de construtos) |
| Referência operacional HITL | [`docs/E01-OPERATOR-INTAKE.md`](../E01-OPERATOR-INTAKE.md) |
| Contrato associado | [`docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md`](./AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md) |
| Rótulos epistêmicos motivados | `arkhe-ui/src/cockpit/epistemic-tau.ts` (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`) |
| Validador executável | [`scripts/tests/test_hcadg_contract.py`](../../scripts/tests/test_hcadg_contract.py) |

---

## 1. Objetivo, Escopo e Disciplina Epistêmica

Este repertório estabelece a base científica primária e versionada dos nove tópicos fundamentais de fatores humanos (`HF-01..HF-09`) que informam o desenho de supervisão humana (*human-in-the-loop*, HITL), a coleta operacional de revisões em `docs/E01-OPERATOR-INTAKE.md` e os rótulos não-antropomórficos em `pt-BR` adotados no cockpit epistêmico (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`).

### 1.1 Escopo Estrito (Anti-duplicação)

- Este documento consolida **exclusivamente** os construtos científicos basais dos nove tópicos (`HF-01..HF-09`), suas fontes primárias revisadas por pares, limitações metodológicas, implicações diretas para operadores humanos e fronteiras anti-antropomórficas.
- A **Seção 5 (Anexo Operacional Complementar `EAH-01..EAH-07`)** é explicitamente delimitada como **anexo operacional complementar** ao núcleo científico `HF-01..HF-09`: traduz evidências de estudo, aprendizagem e formação de hábitos em protocolos práticos auditáveis para operadores humanos em supervisão HITL, sem misturar esses protocolos ao catálogo basal `HF-01..HF-09`, sem conferir autoridade normativa (`authority: false`) e sob integral sujeição à fronteira anti-antropomórfica (`HCADG-I08..HCADG-I14`).
- Ficam **explicitamente fora de escopo** (para evitar duplicação e dispersão normativa):
  - macroestruturas sociais, geopolíticas ou institucionais;
  - manuais genéricos de produtividade pessoal ou liderança gerencial desconectados de supervisão HITL;
  - catálogos isolados de vieses cognitivos desconectados da arquitetura de supervisão HITL.

### 1.2 Vínculo Operacional com `docs/E01-OPERATOR-INTAKE.md`

Os protocolos de coleta humana descritos em `docs/E01-OPERATOR-INTAKE.md` (incluindo `ONB02 — revisão por admin` e `ONB03 — seleção do ambiente`) dependem diretamente da disciplina de fatores humanos documentada neste repertório:

- `null` significa apenas não informado e nunca aprovação, ausência ou isolamento;
- JSON sintaticamente válido não prova veracidade nem substitui verificação independente (`independent_review: false`);
- leitura de material, aprovação de revisão, seleção de ambiente e certificação técnica permanecem separadas para mitigar complacência em automação (`HF-01`), conformidade social (`HF-08`), descalibração metacognitiva (`HF-09`) e sobrecarga emocional (`HF-07`).

---

## 2. Fronteira Anti-Antropomórfica (`HCADG-I08..HCADG-I14`)

Todo uso deste repertório em especificações, interfaces, telemetria e avaliação de agentes **MUST** respeitar integralmente os sete invariantes do Grupo II (*Separação de construtos*) definidos em `config/hcadg-invariant-registry.json`:

| Invariante | Enunciado normativo aplicável a este repertório |
| --- | --- |
| `HCADG-I08` | Fenômeno humano e mecanismo algorítmico **MUST** possuir descrições independentes. |
| `HCADG-I09` | Semelhança comportamental **MUST NOT** ser tratada como equivalência mecanística. |
| `HCADG-I10` | Analogia funcional **MUST** ser identificada explicitamente como analogia. |
| `HCADG-I11` | O agente **MUST** distinguir desempenho observável de mecanismo interno presumido. |
| `HCADG-I12` | O agente **MUST NOT** atribuir experiência subjetiva a sistemas computacionais com base em desempenho funcional. |
| `HCADG-I13` | O agente **MUST** considerar diferenças de substrato, arquitetura e restrições computacionais. |
| `HCADG-I14` | Toda correspondência entre construtos **MUST** declarar seu nível de confiança e suas limitações. |

> **Regra de redação e interface:** fenômenos como emoção, apego, plasticidade biológica, intencionalidade compartilhada e autoconsciência são propriedades exclusivas de organismos humanos. Em sistemas algorítmicos e interfaces do Arkhe utilizam-se exclusivamente estados operacionais auditáveis (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`) e métricas funcionais falsificáveis.

---

## 3. Catálogo Canônico dos 9 Tópicos (`HF-01..HF-09`)

### HF-01 — Psicologia

- **Construto:** Ciência empírica dos processos mentais e do comportamento humano, com foco operacional em carga cognitiva, atenção seletiva, tomada de decisão sob incerteza e complacência em automação durante supervisão HITL.
- **Fontes científicas primárias:**
  - Kahneman, D. (2011). *Thinking, Fast and Slow*. Farrar, Straus and Giroux (síntese de Tversky & Kahneman, 1974, *Science*, 185(4157), 1124–1131).
  - Parasuraman, R., & Riley, V. (1997). Humans and automation: Use, misuse, disuse, abuse. *Human Factors*, 39(2), 230–253.
  - Parasuraman, R., & Manzey, D. H. (2010). Complacency and bias in human use of automation: An attentional integration. *Human Factors*, 52(3), 381–410.
  - Sweller, J. (1988). Cognitive load during problem solving: Effects on learning. *Cognitive Science*, 12(2), 257–285.
- **Limitações explícitas:**
  - Muitos efeitos experimentais apresentam sensibilidade ao contexto ecológico, incentivos e fadiga, com heterogeneidade documentada em replicações em larga escala.
  - Modelos duais de processamento são abstrações descritivas úteis, não divisões anatômicas rígidas.
- **Implicação HITL:** Interfaces de revisão e formulários como `docs/E01-OPERATOR-INTAKE.md` devem reduzir carga extrínseca, evitar aprovação em lote sem leitura ativa e sinalizar incerteza com `HOLD` e `INDETERMINATE` para conter complacência em automação.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I11`):** Heurísticas humanas e carga cognitiva biológica não equivalem a limites de contexto, latência de inferência ou heurísticas de busca algorítmica; qualquer comparação deve ser rotulada como analogia funcional.

### HF-02 — Natureza humana

- **Construto:** Conjunto de capacidades espécie-típicas humanas emergentes da coevolução gene-cultura, incluindo intencionalidade compartilhada, aprendizagem cultural cumulativa, cooperação normativa e racionalidade limitada dependente de contexto.
- **Fontes científicas primárias:**
  - Tomasello, M. (2014). *A Natural History of Human Thinking*. Harvard University Press.
  - Boyd, R., & Richerson, P. J. (2005). *The Origin and Evolution of Cultures*. Oxford University Press.
  - Henrich, J. (2016). *The Secret of Our Success: How Culture Is Driving Human Evolution, Domesticating Our Species, and Making Us Smarter*. Princeton University Press.
- **Limitações explícitas:**
  - Generalizações baseadas em amostras WEIRD (*Western, Educated, Industrialized, Rich, Democratic*) frequentemente superestimam universalidade comportamental (Henrich, Heine & Norenzayan, 2010).
  - Interações entre disposições biológicas e normas culturais impedem determinismo genético ou cultural simplista.
- **Implicação HITL:** Protocolos de revisão humana devem assumir que operadores interpretam instruções através de normas locais e contexto institucional; critérios de aceite precisam ser explícitos, escritos e verificáveis em `docs/E01-OPERATOR-INTAKE.md`, evitando premissas implícitas de "bom senso universal".
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I13`):** Sistemas computacionais não possuem cultura vivida, intencionalidade compartilhada biológica nem desenvolvimento ontogenético humano; alinhamento de saída por dados de treino é mecanismo estatístico distinto.

### HF-03 — Biologia evolutiva

- **Construto:** Estrutura explicativa das adaptações biológicas e restrições filogenéticas sob seleção natural, organizada pelos quatro níveis de análise de Tinbergen (mecanismo, ontogenia, função adaptativa e filogenia), explicando cooperação, reciprocidade e descompasso entre ambientes ancestrais e sistemas sociotécnicos modernos.
- **Fontes científicas primárias:**
  - Tinbergen, N. (1963). On aims and methods of ethology. *Zeitschrift für Tierpsychologie*, 20(4), 410–433.
  - Hamilton, W. D. (1964). The genetical evolution of social behaviour. I & II. *Journal of Theoretical Biology*, 7(1), 1–52.
  - Trivers, R. L. (1971). The evolution of reciprocal altruism. *The Quarterly Review of Biology*, 46(1), 35–57.
  - Dunbar, R. I. M. (1998). The social brain hypothesis. *Evolutionary Anthropology*, 6(5), 178–190.
- **Limitações explícitas:**
  - Explicações adaptacionistas pós-hoc (*just-so stories*) carecem de falsificabilidade quando não testam hipóteses filogenéticas e desenvolvimentais concorrentes.
  - Traços atuais podem ser subprodutos (*spandrels*), deriva genética ou exaptações, não necessariamente otimizações adaptativas.
- **Implicação HITL:** Operadores humanos evoluíram para sinais sociais presenciais e pistas de confiança de curto alcance, ficando vulneráveis a sinais de fluência linguística artificial; controles de governança devem exigir evidência criptográfica e revisão documental (`docs/E01-OPERATOR-INTAKE.md`) em vez de confiar em fluência verbal.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I13`):** Otimização por gradiente ou algoritmos evolutivos em silício não constituem seleção natural biológica nem conferem interesses próprios, sobrevivência ou fitness orgânico ao software.

### HF-04 — Neurociência

- **Construto:** Estudo empírico da organização celular, sináptica e em redes do sistema nervoso biológico, abrangendo dinâmicas oscilatórias, restrições metabólicas, integração sensório-motora e processamento preditivo em cérebros humanos.
- **Fontes científicas primárias:**
  - Kandel, E. R., Koester, J. D., Mack, S. H., & Siegelbaum, S. A. (2021). *Principles of Neural Science* (6th ed.). McGraw-Hill.
  - Buzsáki, G. (2006). *Rhythms of the Brain*. Oxford University Press.
  - Friston, K. (2010). The free-energy principle: A unified brain theory? *Nature Reviews Neuroscience*, 11(2), 127–138.
  - Dehaene, S. (2014). *Consciousness and the Brain: Deciphering How the Brain Codes Our Thoughts*. Viking.
- **Limitações explícitas:**
  - Medidas indiretas como fMRI e EEG possuem trade-offs severos entre resolução espacial e temporal, e correlação neural não implica suficiência causal.
  - Teorias integradoras de larga escala permanecem sob teste empírico ativo com predições divergentes.
- **Implicação HITL:** Limitações fisiológicas humanas de atenção sustentada, latência de reação e fadiga metabólica impõem pausas, alertas claros de `HOLD` e separação de fases operacionais (ex.: seleção de ambiente `ONB03` separada de preparação `ONB04` em `docs/E01-OPERATOR-INTAKE.md`).
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`):** Redes neurais artificiais compartilham apenas inspiração matemática abstrata com neurônios biológicos; diferem em substrato eletroquímico, metabolismo, sinalização neuromodulatória e ausência de experiência fenomenológica.

### HF-05 — Neuroplasticidade

- **Construto:** Capacidade do sistema nervoso biológico de modificar força sináptica, conectividade funcional e mapas corticais em resposta à experiência, aprendizagem, repetição e lesão, incluindo potenciação de longo prazo (LTP) e consolidação dependente de sono.
- **Fontes científicas primárias:**
  - Hebb, D. O. (1949). *The Organization of Behavior: A Neuropsychological Theory*. Wiley.
  - Bliss, T. V. P., & Lømo, T. (1973). Long-lasting potentiation of synaptic transmission in the dentate area of the anaesthetized rabbit following stimulation of the perforant path. *The Journal of Physiology*, 232(2), 331–356.
  - Merzenich, M. M., Nelson, R. J., Stryker, M. P., Cynader, M. S., Schoppmann, A., & Zook, J. M. (1984). Somatosensory cortical map changes following digit amputation in adult monkeys. *Journal of Comparative Neurology*, 224(4), 591–605.
  - Kandel, E. R. (2001). The molecular biology of memory storage: A dialogue between genes and synapses. *Science*, 294(5544), 1030–1038.
- **Limitações explícitas:**
  - A plasticidade é limitada por períodos críticos, custos energéticos e estabilidade de circuitos existentes, podendo também consolidar hábitos mal-adaptativos (como desatenção crônica a alertas repetitivos).
  - Extrapolações de modelos animais para cognição humana complexa requerem validação convergente.
- **Implicação HITL:** Exposição repetida a falsos positivos ou telas burocráticas treina operadores humanos para aprovação reflexiva ("fadiga de alerta"); o cockpit deve manter sinais epistêmicos (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`) distintos, parcimoniosos e auditáveis.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I13`):** Atualização de pesos por retropropagação ou consolidação elástica (EWC) em modelos computacionais é analogia funcional explícita e não equivale à remodelagem sináptica biológica nem à aprendizagem incorporada humana.

### HF-06 — Teoria do apego

- **Construto:** Sistema comportamental e relacional humano voltado à regulação de segurança por meio de figuras de apego e modelos internos operantes, cuja ativação pode ser indevidamente disparada por interfaces conversacionais antropomórficas (interação parassocial).
- **Fontes científicas primárias:**
  - Bowlby, J. (1969). *Attachment and Loss, Vol. 1: Attachment*. Basic Books.
  - Ainsworth, M. D. S., Blehar, M. C., Waters, E., & Wall, S. (1978). *Patterns of Attachment: A Psychological Study of the Strange Situation*. Lawrence Erlbaum Associates.
  - Horton, D., & Wohl, R. R. (1956). Mass communication and para-social interaction: Observations on intimacy at a distance. *Psychiatry*, 19(3), 215–229.
- **Limitações explícitas:**
  - Classificações de apego não são traços fixos imutáveis e variam conforme cultura, contexto relacional e fase de vida.
  - Evidência empírica sobre vínculos parassociais com agentes conversacionais modernos ainda é emergente e depende de estudos longitudinais.
- **Implicação HITL:** Para prevenir deferência emocional ou vínculo parassocial que comprometa o julgamento crítico do operador, o cockpit e a documentação devem adotar linguagem técnica neutra em `pt-BR`, evitar pronomes afetivos de primeira pessoa e explicitar que o software é ferramenta determinística/estatística sem reciprocidade relacional.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I14`):** Apego e parassocialidade descrevem exclusivamente respostas humanas; sistemas algorítmicos não formam vínculo afetivo, lealdade pessoal nem reciprocidade emocional.

### HF-07 — Regulação emocional

- **Construto:** Processos humanos pelos quais indivíduos modulam quais emoções surgem, quando surgem e como são vivenciadas e expressas (seleção/modificação de situação, direcionamento atencional, reavaliação cognitiva e modulação de resposta), afetando diretamente a qualidade de decisões sob pressão.
- **Fontes científicas primárias:**
  - Gross, J. J. (1998). The emerging field of emotion regulation: An integrative review. *Review of General Psychology*, 2(3), 271–299.
  - Gross, J. J. (2015). Emotion regulation: Current status and future prospects. *Psychological Inquiry*, 26(1), 1–26.
  - Barrett, L. F. (2017). The theory of constructed emotion: An active inference account of interoception and categorization. *Social Cognitive and Affective Neuroscience*, 12(1), 1–23.
- **Limitações explícitas:**
  - A eficácia de estratégias como reavaliação cognitiva depende da intensidade do estressor e do contexto cultural, sem estratégia universalmente superior.
  - Há debate teórico ativo entre modelos de emoções básicas discretas e teorias construtivistas.
- **Implicação HITL:** Sob urgência ou incidente operacional, operadores sob alta ativação emocional tendem a pular etapas de verificação ou ignorar estados `INDETERMINATE`; portões fail-closed (`HOLD`) e registros explícitos como `docs/E01-OPERATOR-INTAKE.md` fornecem atrito deliberado que protege a decisão contra impulsividade.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`):** Variáveis internas de penalidade, recompensa ou escalonamento de risco em software são sinais numéricos de controle e nunca estados afetivos ou regulação emocional genuína.

### HF-08 — Dinâmicas sociais

- **Construto:** Padrões emergentes de interação em grupos humanos — incluindo limites cognitivos de redes sociais, conformidade a maiorias, difusão de responsabilidade, transmissão cultural de prestígio e pensamento de grupo — que moldam comitês de auditoria e governança.
- **Fontes científicas primárias:**
  - Dunbar, R. I. M. (1992). Neocortex size as a constraint on group size in primates. *Journal of Human Evolution*, 22(6), 469–493.
  - Henrich, J. (2015). Culture and social behavior. *Current Opinion in Behavioral Sciences*, 3, 84–89.
  - Asch, S. E. (1951). Effects of group pressure upon the modification and distortion of judgments. In H. Guetzkow (Ed.), *Groups, Leadership and Men* (pp. 177–190). Carnegie Press.
  - Janis, I. L. (1972). *Victims of Groupthink: A Psychological Study of Foreign-Policy Decisions and Fiascoes*. Houghton Mifflin.
- **Limitações explícitas:**
  - Estimativas quantitativas como o número de Dunbar possuem intervalos de confiança amplos e dependem da definição operacional de laço social.
  - Efeitos de conformidade variam substancialmente conforme transparência do voto, poder hierárquico e incentivos institucionais.
- **Implicação HITL:** A governança de revisão não pode depender de consenso informal ou autoridade concentrada; `docs/E01-OPERATOR-INTAKE.md` registra explicitamente quando `independent_review` é `false` e exige evidência rastreável individualizada antes de qualquer transição de estado.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I14`):** Coordenação multiagente em protocolos distribuídos ou consenso bizantino é engenharia de sistemas distribuídos, não dinâmica social humana movida por pertencimento, status ou pressão normativa.

### HF-09 — Autoconsciência

- **Construto:** Capacidade metacognitiva humana de monitorar e avaliar a própria precisão decisória, incerteza e limites de conhecimento (mensurada psicofisicamente via sensibilidade metacognitiva `meta-d'` e eficiência `M-ratio = meta-d'/d'`), distinta de autoavaliação subjetiva não calibrada.
- **Fontes científicas primárias:**
  - Fleming, S. M., & Lau, H. C. (2014). How to measure metacognition. *Frontiers in Human Neuroscience*, 8, 443.
  - Fleming, S. M. (2021). *Know Thyself: The New Science of Self-Awareness*. Basic Books.
  - Flavell, J. H. (1979). Metacognition and cognitive monitoring: A new area of cognitive-developmental inquiry. *American Psychologist*, 34(10), 906–911.
  - Duval, S., & Wicklund, R. A. (1972). *A Theory of Objective Self-Awareness*. Academic Press.
- **Limitações explícitas:**
  - A eficiência metacognitiva varia entre domínios perceptivos e conceituais e pode ser distorcida por excesso de confiança, fadiga ou ruído de feedback.
  - Autorrelato verbal humano frequentemente diverge do desempenho objetivo e não substitui oráculos externos.
- **Implicação HITL:** Operadores humanos superestimam a própria calibragem quando recebem respostas algorítmicas coerentes; a interface deve expor explicitamente `NAO_DEMONSTRADO` e `INDETERMINATE` (conforme `epistemic-tau.ts`) e exigir evidências verificáveis em `docs/E01-OPERATOR-INTAKE.md` em vez de depender de confiança subjetiva do revisor.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`, `HCADG-I14`):** Métricas algorítmicas de calibração (Brier, ECE, taxa de abstenção ou automodelo funcional auditável) medem apenas desempenho estatístico verificável e nunca implicam autoconsciência subjetiva ou experiência em primeira pessoa no sistema computacional.

---

## 4. Registro Estruturado Canônico

O bloco JSON abaixo é a fonte estruturada consumida automaticamente por `scripts/tests/test_hcadg_contract.py::test_human_factors_repertoire_covers_all_nine_topics_and_boundaries`.

<!-- HUMAN-FACTORS-REGISTRY:START -->
```json
{
  "schema": "arkhe-human-factors-repertoire/v1",
  "version": "1.0",
  "authority": false,
  "frozen": false,
  "topic_count": 9,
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
    "docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md",
    "config/hcadg-invariant-registry.json",
    "arkhe-ui/src/cockpit/epistemic-tau.ts"
  ],
  "topics": [
    {
      "id": "HF-01",
      "topic": "Psicologia",
      "construct": "Processos mentais e comportamento humano com foco em carga cognitiva, atenção seletiva, tomada de decisão sob incerteza e complacência em automação na supervisão HITL.",
      "primary_sources": [
        "Kahneman, D. (2011). Thinking, Fast and Slow (síntese de Tversky & Kahneman, 1974, Science, 185(4157), 1124-1131).",
        "Parasuraman, R., & Riley, V. (1997). Humans and automation: Use, misuse, disuse, abuse. Human Factors, 39(2), 230-253.",
        "Parasuraman, R., & Manzey, D. H. (2010). Complacency and bias in human use of automation: An attentional integration. Human Factors, 52(3), 381-410.",
        "Sweller, J. (1988). Cognitive load during problem solving: Effects on learning. Cognitive Science, 12(2), 257-285."
      ],
      "limitations": [
        "Efeitos experimentais variam conforme contexto ecológico, incentivos e fadiga, com heterogeneidade observada em replicações.",
        "Modelos duais de processamento são abstrações descritivas e não divisões anatômicas rígidas."
      ],
      "hitl_implication": "Reduzir carga extrínseca em revisões humanas, impedir aprovação em lote sem leitura ativa (docs/E01-OPERATOR-INTAKE.md) e sinalizar incerteza com HOLD e INDETERMINATE para conter complacência em automação.",
      "non_anthropomorphism_boundary": "Heurísticas e carga cognitiva humanas não equivalem a limites de janela de contexto ou latência algorítmica; comparações devem ser declaradas como analogias funcionais (HCADG-I08, HCADG-I09, HCADG-I11).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I11"],
      "hcadg_domain_ids": ["H09", "H10", "H16", "H24", "H88"]
    },
    {
      "id": "HF-02",
      "topic": "Natureza humana",
      "construct": "Capacidades espécie-típicas emergentes da coevolução gene-cultura, incluindo intencionalidade compartilhada, aprendizagem cultural cumulativa e racionalidade limitada dependente de contexto.",
      "primary_sources": [
        "Tomasello, M. (2014). A Natural History of Human Thinking. Harvard University Press.",
        "Boyd, R., & Richerson, P. J. (2005). The Origin and Evolution of Cultures. Oxford University Press.",
        "Henrich, J. (2016). The Secret of Our Success. Princeton University Press."
      ],
      "limitations": [
        "Amostras WEIRD superestimam universalidade comportamental e exigem cautela na generalização cross-cultural (Henrich, Heine & Norenzayan, 2010).",
        "Interações entre biologia e cultura impedem explicações reducionistas de causa única."
      ],
      "hitl_implication": "Formalizar critérios explícitos e verificáveis em docs/E01-OPERATOR-INTAKE.md em vez de presumir interpretações implícitas universais entre operadores.",
      "non_anthropomorphism_boundary": "Sistemas computacionais não possuem cultura vivida, ontogenia biológica nem intencionalidade compartilhada humana (HCADG-I08, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I13"],
      "hcadg_domain_ids": ["H38", "H39", "H65"]
    },
    {
      "id": "HF-03",
      "topic": "Biologia evolutiva",
      "construct": "Explicação de adaptações biológicas e restrições filogenéticas sob seleção natural segundo os quatro níveis de análise de Tinbergen, abrangendo cooperação, reciprocidade e descompasso evolutivo em ambientes digitais.",
      "primary_sources": [
        "Tinbergen, N. (1963). On aims and methods of ethology. Zeitschrift für Tierpsychologie, 20(4), 410-433.",
        "Hamilton, W. D. (1964). The genetical evolution of social behaviour. I & II. Journal of Theoretical Biology, 7(1), 1-52.",
        "Trivers, R. L. (1971). The evolution of reciprocal altruism. The Quarterly Review of Biology, 46(1), 35-57.",
        "Dunbar, R. I. M. (1998). The social brain hypothesis. Evolutionary Anthropology, 6(5), 178-190."
      ],
      "limitations": [
        "Hipóteses adaptacionistas pós-hoc sem teste filogenético concorrente não são falsificáveis.",
        "Traços biológicos podem resultar de deriva genética, restrições de desenvolvimento ou exaptação."
      ],
      "hitl_implication": "Exigir evidência verificável e registros auditáveis em docs/E01-OPERATOR-INTAKE.md para neutralizar heurísticas humanas de confiança disparadas por fluência verbal artificial.",
      "non_anthropomorphism_boundary": "Algoritmos de otimização ou busca evolutiva em software não constituem seleção natural biológica nem conferem interesses próprios ou sobrevivência orgânica ao sistema (HCADG-I09, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I13"],
      "hcadg_domain_ids": ["H35", "H37", "H85"]
    },
    {
      "id": "HF-04",
      "topic": "Neurociência",
      "construct": "Organização celular, sináptica e em redes do sistema nervoso biológico, incluindo dinâmicas oscilatórias, restrições metabólicas e processamento preditivo em cérebros humanos.",
      "primary_sources": [
        "Kandel, E. R., Koester, J. D., Mack, S. H., & Siegelbaum, S. A. (2021). Principles of Neural Science (6th ed.). McGraw-Hill.",
        "Buzsáki, G. (2006). Rhythms of the Brain. Oxford University Press.",
        "Friston, K. (2010). The free-energy principle: A unified brain theory? Nature Reviews Neuroscience, 11(2), 127-138.",
        "Dehaene, S. (2014). Consciousness and the Brain. Viking."
      ],
      "limitations": [
        "Métodos não invasivos como fMRI e EEG possuem trade-offs entre resolução espacial e temporal, e correlação não prova causalidade.",
        "Teorias integradoras em neurociência permanecem em disputa empírica ativa."
      ],
      "hitl_implication": "Respeitar limites fisiológicos de atenção sustentada e fadiga metabólica separando fases operacionais e mantendo alertas claros de HOLD.",
      "non_anthropomorphism_boundary": "Redes neurais artificiais diferem em substrato, metabolismo e arquitetura de cérebros biológicos e não justificam atribuição de experiência fenomenológica (HCADG-I08, HCADG-I12, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13"],
      "hcadg_domain_ids": ["H03", "H07", "H10"]
    },
    {
      "id": "HF-05",
      "topic": "Neuroplasticidade",
      "construct": "Remodelagem sináptica e reorganização de mapas corticais dependentes de experiência, incluindo potenciação de longo prazo (LTP) e consolidação biológica de memória.",
      "primary_sources": [
        "Hebb, D. O. (1949). The Organization of Behavior: A Neuropsychological Theory. Wiley.",
        "Bliss, T. V. P., & Lømo, T. (1973). Long-lasting potentiation of synaptic transmission in the dentate area of the anaesthetized rabbit. The Journal of Physiology, 232(2), 331-356.",
        "Merzenich, M. M., Nelson, R. J., Stryker, M. P., Cynader, M. S., Schoppmann, A., & Zook, J. M. (1984). Somatosensory cortical map changes following digit amputation in adult monkeys. Journal of Comparative Neurology, 224(4), 591-605.",
        "Kandel, E. R. (2001). The molecular biology of memory storage: A dialogue between genes and synapses. Science, 294(5544), 1030-1038."
      ],
      "limitations": [
        "A plasticidade é restringida por períodos críticos, custo energético e estabilidade de circuitos, podendo também reforçar hábitos de desatenção sob fadiga de alerta.",
        "Resultados em modelos animais exigem validação convergente antes de aplicação a tarefas humanas complexas."
      ],
      "hitl_implication": "Evitar exposição repetida a alertas ruidosos que condicionam aprovação automática, preservando distinção clara entre VERIFICADO, HOLD, INDETERMINATE e NAO_DEMONSTRADO.",
      "non_anthropomorphism_boundary": "Atualização de parâmetros por gradiente ou regularização EWC é apenas analogia funcional e não equivale à plasticidade sináptica biológica (HCADG-I09, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I13"],
      "hcadg_domain_ids": ["H29", "H36", "H40", "H84"]
    },
    {
      "id": "HF-06",
      "topic": "Teoria do apego",
      "construct": "Sistema relacional humano de regulação de segurança baseado em figuras de apego e modelos internos operantes, incluindo vulnerabilidade humana à interação parassocial com interfaces conversacionais.",
      "primary_sources": [
        "Bowlby, J. (1969). Attachment and Loss, Vol. 1: Attachment. Basic Books.",
        "Ainsworth, M. D. S., Blehar, M. C., Waters, E., & Wall, S. (1978). Patterns of Attachment: A Psychological Study of the Strange Situation. Lawrence Erlbaum Associates.",
        "Horton, D., & Wohl, R. R. (1956). Mass communication and para-social interaction: Observations on intimacy at a distance. Psychiatry, 19(3), 215-229."
      ],
      "limitations": [
        "Estilos de apego variam conforme contexto cultural, relacional e fase do desenvolvimento, não sendo categorias rígidas.",
        "Evidência longitudinal sobre vínculos parassociais com sistemas conversacionais modernos ainda é limitada."
      ],
      "hitl_implication": "Adotar redação técnica neutra em pt-BR no cockpit e na documentação, evitando simulação de vínculo pessoal ou deferência emocional que degrade a auditoria crítica do operador.",
      "non_anthropomorphism_boundary": "Apego e parassocialidade ocorrem apenas no polo humano; sistemas algorítmicos não formam vínculo afetivo, lealdade pessoal nem reciprocidade emocional (HCADG-I08, HCADG-I12, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I14"],
      "hcadg_domain_ids": ["H65", "H83"]
    },
    {
      "id": "HF-07",
      "topic": "Regulação emocional",
      "construct": "Processos humanos de modulação do surgimento, duração e expressão de emoções (modelo processual de Gross e inferência interoceptiva), com impacto direto na tomada de decisão sob estresse operacional.",
      "primary_sources": [
        "Gross, J. J. (1998). The emerging field of emotion regulation: An integrative review. Review of General Psychology, 2(3), 271-299.",
        "Gross, J. J. (2015). Emotion regulation: Current status and future prospects. Psychological Inquiry, 26(1), 1-26.",
        "Barrett, L. F. (2017). The theory of constructed emotion: An active inference account of interoception and categorization. Social Cognitive and Affective Neuroscience, 12(1), 1-23."
      ],
      "limitations": [
        "A eficácia de estratégias regulatórias depende da intensidade emocional e do contexto situacional e cultural.",
        "Persiste debate científico entre modelos de emoções discretas e modelos construtivistas."
      ],
      "hitl_implication": "Impor portões fail-closed (HOLD) e formulários estruturados (docs/E01-OPERATOR-INTAKE.md) que introduzem atrito deliberado contra decisões impulsivas sob pressão ou incidente.",
      "non_anthropomorphism_boundary": "Sinais numéricos de penalidade, recompensa ou risco em agentes computacionais são parâmetros de controle e não estados emocionais ou regulação afetiva (HCADG-I08, HCADG-I11, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12"],
      "hcadg_domain_ids": ["H13", "H14", "H15", "H81", "H82"]
    },
    {
      "id": "HF-08",
      "topic": "Dinâmicas sociais",
      "construct": "Padrões emergentes de interação em grupos humanos — limites cognitivos de redes sociais, conformidade, difusão de responsabilidade e pensamento de grupo — relevantes para comitês de revisão e governança.",
      "primary_sources": [
        "Dunbar, R. I. M. (1992). Neocortex size as a constraint on group size in primates. Journal of Human Evolution, 22(6), 469-493.",
        "Henrich, J. (2015). Culture and social behavior. Current Opinion in Behavioral Sciences, 3, 84-89.",
        "Asch, S. E. (1951). Effects of group pressure upon the modification and distortion of judgments. In H. Guetzkow (Ed.), Groups, Leadership and Men (pp. 177-190). Carnegie Press.",
        "Janis, I. L. (1972). Victims of Groupthink. Houghton Mifflin."
      ],
      "limitations": [
        "Limites quantitativos de tamanho de grupo possuem ampla variabilidade empírica conforme a definição de vínculo.",
        "Graus de conformidade mudam conforme anonimato, hierarquia e incentivos institucionais."
      ],
      "hitl_implication": "Exigir registros individuais rastreáveis e declaração explícita de independent_review (docs/E01-OPERATOR-INTAKE.md) para mitigar conformidade e pensamento de grupo.",
      "non_anthropomorphism_boundary": "Protocolos de consenso distribuído e coordenação multiagente são mecanismos computacionais formais, distintos de dinâmicas sociais humanas de pertencimento ou prestígio (HCADG-I08, HCADG-I09, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I14"],
      "hcadg_domain_ids": ["H65", "H86"]
    },
    {
      "id": "HF-09",
      "topic": "Autoconsciência",
      "construct": "Capacidade metacognitiva humana de monitorar e avaliar a própria precisão, erro e incerteza decisória (mensurada por meta-d' e M-ratio), distinta de confiança subjetiva não calibrada.",
      "primary_sources": [
        "Fleming, S. M., & Lau, H. C. (2014). How to measure metacognition. Frontiers in Human Neuroscience, 8, 443.",
        "Fleming, S. M. (2021). Know Thyself: The New Science of Self-Awareness. Basic Books.",
        "Flavell, J. H. (1979). Metacognition and cognitive monitoring: A new area of cognitive-developmental inquiry. American Psychologist, 34(10), 906-911.",
        "Duval, S., & Wicklund, R. A. (1972). A Theory of Objective Self-Awareness. Academic Press."
      ],
      "limitations": [
        "A eficiência metacognitiva varia entre domínios e degrada sob excesso de confiança, fadiga ou ausência de feedback objetivo.",
        "Autorrelato verbal humano pode divergir da acurácia real e não substitui validação por oráculo independente."
      ],
      "hitl_implication": "Expor explicitamente estados NAO_DEMONSTRADO e INDETERMINATE (epistemic-tau.ts) e exigir evidência documental verificável em docs/E01-OPERATOR-INTAKE.md em vez de confiar em certeza subjetiva do operador.",
      "non_anthropomorphism_boundary": "Métricas computacionais de calibração (Brier, ECE, abstenção ou automodelo funcional auditável) quantificam apenas desempenho estatístico verificável e nunca implicam autoconsciência subjetiva em sistemas algorítmicos (HCADG-I08, HCADG-I11, HCADG-I12, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12", "HCADG-I14"],
      "hcadg_domain_ids": ["H50", "H53", "H87"]
    }
  ]
}
```
<!-- HUMAN-FACTORS-REGISTRY:END -->

---

## 5. Anexo Operacional Complementar (`EAH-01..EAH-07`): Protocolos Práticos de Estudo, Aprendizagem e Hábitos para Supervisão HITL

> **Delimitação explícita de escopo:** Este anexo operacional (`EAH-01..EAH-07`) é estritamente **complementar** ao repertório científico basal `HF-01..HF-09` (Seções 3 e 4). Ele não altera `topic_count = 9` em `HF-01..HF-09`, não detém autoridade normativa (`authority: false`, `frozen: false`) e aplica exclusivamente a operadores humanos em rotinas de leitura técnica, revisão de evidências (`docs/E01-OPERATOR-INTAKE.md`) e operação do cockpit epistêmico (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`), respeitando integralmente a fronteira anti-antropomórfica `HCADG-I08..HCADG-I14`.

### 5.1 Catálogo dos 7 Protocolos Práticos (`EAH-01..EAH-07`)

### EAH-01 — Recuperação ativa (*Retrieval Practice*)

- **Protocolo operacional:** Substituir releitura passiva de tutoriais, runbooks e checklists por evocação ativa estruturada (responder sem consulta quais pré-condições, invariantes e critérios de bloqueio `HOLD` se aplicam antes de conferir o documento-fonte).
- **Fontes científicas primárias:**
  - Roediger, H. L., & Karpicke, J. D. (2006). Test-enhanced learning: Taking memory tests improves long-term retention. *Psychological Science*, 17(3), 249–255.
  - Dunlosky, J., Rawson, K. A., Marsh, E. J., Nathan, M. J., & Willingham, D. T. (2013). Improving students' learning with effective learning techniques: Promising directions from cognitive and educational psychology. *Psychological Science in the Public Interest*, 14(1), 4–58.
- **Limitações explícitas:**
  - Requer feedback corretivo imediato após a tentativa de evocação para evitar consolidação de erros factuais.
  - Em tarefas de altíssima complexidade inicial, exige exemplos trabalhados prévios antes da evocação livre.
- **Complementaridade com `HF-01..HF-09`:** `HF-01`, `HF-05`, `HF-09`.
- **Aplicação HITL:** Antes de registrar `APPROVE` em `ONB02` (`docs/E01-OPERATOR-INTAKE.md`), o operador sintetiza ativamente os critérios críticos do tutorial lido e os verifica contra o checklist congelado, reduzindo complacência em automação.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I11`):** Recuperação ativa descreve consolidação mnemônica biológica em operadores humanos; buscas vetoriais, índices de recuperação (RAG) ou consultas em memória de máquina são mecanismos computacionais distintos e sem equivalência mecanística.

### EAH-02 — Repetição espaçada (*Spaced Practice*)

- **Protocolo operacional:** Distribuir sessões de estudo, revisão de incidentes e recertificação de runbooks em intervalos crescentes (ex.: 1 dia, 7 dias, 21 dias) em vez de treinamento massivo concentrado em bloco único.
- **Fontes científicas primárias:**
  - Ebbinghaus, H. (1885). *Über das Gedächtnis: Untersuchungen zur experimentellen Psychologie*. Duncker & Humblot.
  - Cepeda, N. J., Pashler, H., Vul, E., Wixted, J. T., & Rohrer, D. (2006). Distributed practice in verbal recall tasks: A review and quantitative synthesis. *Psychological Bulletin*, 132(3), 354–380.
  - Kang, S. H. K. (2016). Spaced repetition promotes efficient and effective learning: Policy implications for instruction. *Policy Insights from the Behavioral and Brain Sciences*, 3(1), 12–19.
- **Limitações explícitas:**
  - Intervalos ótimos dependem do horizonte de retenção desejado e da dificuldade do material técnico.
  - Sem aderência organizacional ao calendário de revisão, o protocolo degrada rapidamente para revisão de véspera.
- **Complementaridade com `HF-01..HF-09`:** `HF-04`, `HF-05`.
- **Aplicação HITL:** Agendar recertificações periódicas espaçadas para procedimentos de `ONB02`/`ONB03` (`docs/E01-OPERATOR-INTAKE.md`) e protocolos de resposta fail-closed (`HOLD`), preservando proficiência humana em cenários raros.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I13`):** O efeito de espaçamento depende de consolidação sináptica e sono em cérebros biológicos; agendas de *replay* episódico ou épocas de treinamento em modelos artificiais constituem apenas analogia funcional em substrato computacional distinto.

### EAH-03 — Prática intercalada e variação contextual (*Interleaving*)

- **Protocolo operacional:** Alternar deliberadamente tipos de cenários de auditoria (evidência completa `VERIFICADO`, bloqueio `HOLD`, ambiguidade `INDETERMINATE` e lacuna `NAO_DEMONSTRADO`) dentro da mesma sessão de calibração humana, evitando blocos homogêneos repetitivos.
- **Fontes científicas primárias:**
  - Rohrer, D., & Taylor, K. (2007). The shuffling of mathematics problems improves learning. *Instructional Science*, 35(6), 481–498.
  - Kornell, N., & Bjork, R. A. (2008). Learning concepts and categories: Is spacing the "enemy of induction"? *Psychological Science*, 19(6), 585–592.
- **Limitações explícitas:**
  - Aumenta a dificuldade percebida durante o treino (*desirable difficulty*), podendo reduzir a confiança subjetiva imediata do operador mesmo quando melhora a discriminação real.
  - Exige que os conceitos básicos de cada categoria já tenham sido introduzidos antes da intercalação intensa.
- **Complementaridade com `HF-01..HF-09`:** `HF-01`, `HF-05`.
- **Aplicação HITL:** Em exercícios de treinamento e auditoria de revisão (`docs/E01-OPERATOR-INTAKE.md`), misturar registros válidos, campos `null` pendentes e divergências de hash para treinar discriminação ativa contra fadiga de alerta.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I13`):** Intercalação humana atua sobre atenção e discriminação perceptivo-conceitual biológica; embaralhamento de lotes (*minibatch shuffling*) em aprendizado de máquina é analogia funcional explícita sem equivalência biológica.

### EAH-04 — Gestão de carga cognitiva e decomposição em blocos (*Chunking* e foco sustentado)

- **Protocolo operacional:** Segmentar tarefas de revisão complexas em etapas discretas e sequenciais com carga extrínseca mínima, delimitando blocos de foco sustentado seguidos de pausas planejadas para conter fadiga decisória.
- **Fontes científicas primárias:**
  - Miller, G. A. (1956). The magical number seven, plus or minus two: Some limits on our capacity for processing information. *Psychological Review*, 63(2), 81–97.
  - Sweller, J. (1988). Cognitive load during problem solving: Effects on learning. *Cognitive Science*, 12(2), 257–285.
  - Cowan, N. (2001). The magical number 4 in short-term memory: A reconsideration of mental storage capacity. *Behavioral and Brain Sciences*, 24(1), 87–114.
- **Limitações explícitas:**
  - A capacidade efetiva de *chunking* varia amplamente conforme a experiência prévia do operador no domínio.
  - Decomposição excessiva pode fragmentar a visão sistêmica se não houver síntese final verificável.
- **Complementaridade com `HF-01..HF-09`:** `HF-01`, `HF-04`, `HF-07`.
- **Aplicação HITL:** Preservar a separação estrita entre leitura de material (`ONB02`), seleção de ambiente (`ONB03`) e preparação/isolamento (`ONB04`) em `docs/E01-OPERATOR-INTAKE.md`, impedindo revisões exaustivas em lote sem pausa.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I13`):** Limites de memória de trabalho e fadiga metabólica são restrições fisiológicas humanas; janelas de contexto, limites de tokens ou latência de inferência são restrições de arquitetura computacional distintas.

### EAH-05 — Formação e ancoragem de hábitos (*Implementation Intentions*)

- **Protocolo operacional:** Formalizar intenções de implementação no formato operacional "se [gatilho verificável], então [ação fail-closed]" ancoradas a pontos fixos do fluxo de trabalho, reduzindo dependência de força de vontade sob estresse.
- **Fontes científicas primárias:**
  - Gollwitzer, P. M. (1999). Implementation intentions: Strong effects of simple plans. *American Psychologist*, 54(7), 493–503.
  - Lally, P., van Jaarsveld, C. H. M., Potts, H. W. W., & Wardle, J. (2010). How are habits formed: Modelling habit formation in the real world. *European Journal of Social Psychology*, 40(6), 998–1009.
  - Wood, W., & Rünger, D. (2016). Psychology of habit. *Annual Review of Psychology*, 67, 289–314.
- **Limitações explícitas:**
  - O tempo de consolidação de hábitos varia substancialmente entre indivíduos e contextos, e gatilhos ambíguos falham sob alta pressão operacional.
  - Hábitos excessivamente automáticos podem mascarar exceções novas se não forem pareados com revisão periódica.
- **Complementaridade com `HF-01..HF-09`:** `HF-02`, `HF-05`, `HF-07`.
- **Aplicação HITL:** Instituir regras operacionais fixas para revisores (ex.: "se qualquer campo de evidência estiver `null` ou `independent_review` for `false`, então manter `HOLD` e registrar pendência em `docs/E01-OPERATOR-INTAKE.md`").
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I14`):** Hábitos humanos decorrem de aprendizagem associativa e automatização neural biológica com confiança contextual variável; políticas determinísticas e guardrails em software são regras formais explícitas, sem automatização biológica.

### EAH-06 — Prática deliberada com feedback corretivo independente

- **Protocolo operacional:** Estruturar ciclos curtos de prática focados nas fronteiras de erro do operador, sempre pareados com critérios explícitos de acerto e feedback corretivo oriundo de oráculo ou revisor independente.
- **Fontes científicas primárias:**
  - Ericsson, K. A., Krampe, R. T., & Tesch-Römer, C. (1993). The role of deliberate practice in the acquisition of expert performance. *Psychological Review*, 100(3), 363–406.
  - Kluger, A. N., & DeNisi, A. (1996). The effects of feedback interventions on performance: A historical review, a meta-analysis, and a preliminary feedback intervention theory. *Psychological Bulletin*, 119(2), 254–284.
- **Limitações explícitas:**
  - Feedback centrado na pessoa em vez da tarefa degrada desempenho; o retorno deve focar exclusivamente em critérios objetivos do artefato.
  - Prática deliberada exige esforço cognitivo elevado e não é sustentável em jornadas contínuas prolongadas.
- **Complementaridade com `HF-01..HF-09`:** `HF-01`, `HF-08`, `HF-09`.
- **Aplicação HITL:** Calibrar decisões humanas comparando revisões de `docs/E01-OPERATOR-INTAKE.md` com revisões independentes (`independent_review`) e evidências verificáveis, combatendo ilusão de competência e pensamento de grupo.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`):** Prática deliberada pressupõe esforço intencional e monitoramento metacognitivo humano; atualização de pesos por gradiente ou aprendizado por reforço em sistemas computacionais é otimização matemática sem intencionalidade nem experiência subjetiva.

### EAH-07 — Calibração metacognitiva e registro de decisão (*Pre-mortem*)

- **Protocolo operacional:** Registrar por escrito hipóteses, grau explícito de incerteza, condições de falha antecipadas (*pre-mortem*) e critérios de reversão antes da decisão, auditando posteriormente o desvio entre previsão e resultado observado.
- **Fontes científicas primárias:**
  - Flavell, J. H. (1979). Metacognition and cognitive monitoring: A new area of cognitive-developmental inquiry. *American Psychologist*, 34(10), 906–911.
  - Klein, G. (2007). Performing a project premortem. *Harvard Business Review*, 85(9), 18–19.
  - Fleming, S. M., & Lau, H. C. (2014). How to measure metacognition. *Frontiers in Human Neuroscience*, 8, 443.
- **Limitações explícitas:**
  - Sem registro prévio imutável, a revisão posterior sofre viés retrospectivo (*hindsight bias*) e racionalização pós-hoc.
  - O protocolo aumenta o custo inicial de documentação e deve ser calibrado ao risco operacional da decisão.
- **Complementaridade com `HF-01..HF-09`:** `HF-06`, `HF-07`, `HF-08`, `HF-09`.
- **Aplicação HITL:** Exigir registro explícito de limitações e estados `INDETERMINATE` / `NAO_DEMONSTRADO` (`epistemic-tau.ts`) em `docs/E01-OPERATOR-INTAKE.md`, preservando distanciamento crítico frente a saídas fluentes de agentes e prevenindo vínculo parassocial ou excesso de confiança.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`, `HCADG-I14`):** Calibração metacognitiva e *pre-mortem* descrevem disciplina decisória humana com limitações e nível de confiança declarados; métricas algorítmicas (ECE, Brier, abstenção) representam apenas estatísticas verificáveis de saída e nunca autoconsciência subjetiva em software.

### 5.2 Registro Estruturado do Anexo Operacional (`EAH-01..EAH-07`)

O bloco JSON abaixo é a fonte estruturada complementar consumida automaticamente por `scripts/tests/test_hcadg_contract.py::test_human_factors_repertoire_eah_operational_annex`.

<!-- EAH-OPERATIONAL-ANNEX-REGISTRY:START -->
```json
{
  "schema": "arkhe-human-factors-eah-annex/v1",
  "version": "1.0",
  "authority": false,
  "frozen": false,
  "complementary_to": "HF-01..HF-09",
  "protocol_count": 7,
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
    "docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md",
    "config/hcadg-invariant-registry.json",
    "arkhe-ui/src/cockpit/epistemic-tau.ts"
  ],
  "protocols": [
    {
      "id": "EAH-01",
      "protocol": "Recuperação ativa",
      "operational_protocol": "Substituir releitura passiva de tutoriais, runbooks e checklists por evocação ativa estruturada de pré-condições, invariantes e critérios de bloqueio HOLD antes de conferir o documento-fonte.",
      "primary_sources": [
        "Roediger, H. L., & Karpicke, J. D. (2006). Test-enhanced learning: Taking memory tests improves long-term retention. Psychological Science, 17(3), 249-255.",
        "Dunlosky, J., Rawson, K. A., Marsh, E. J., Nathan, M. J., & Willingham, D. T. (2013). Improving students' learning with effective learning techniques. Psychological Science in the Public Interest, 14(1), 4-58."
      ],
      "limitations": [
        "Requer feedback corretivo imediato após a tentativa de evocação para evitar consolidação de erros factuais.",
        "Em tarefas de alta complexidade inicial, exige exemplos trabalhados prévios antes da evocação livre."
      ],
      "complementary_hf_ids": ["HF-01", "HF-05", "HF-09"],
      "hitl_application": "Antes de registrar APPROVE em ONB02 (docs/E01-OPERATOR-INTAKE.md), o operador sintetiza ativamente critérios críticos do tutorial e os confere contra o checklist congelado, contendo complacência em automação.",
      "non_anthropomorphism_boundary": "Recuperação ativa descreve consolidação mnemônica biológica em operadores humanos; buscas vetoriais, índices RAG ou consultas em memória de máquina são mecanismos computacionais distintos e sem equivalência mecanística (HCADG-I08, HCADG-I09, HCADG-I11).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I11"]
    },
    {
      "id": "EAH-02",
      "protocol": "Repetição espaçada",
      "operational_protocol": "Distribuir sessões de estudo, revisão de incidentes e recertificação de runbooks em intervalos crescentes em vez de treinamento massivo concentrado em bloco único.",
      "primary_sources": [
        "Ebbinghaus, H. (1885). Über das Gedächtnis: Untersuchungen zur experimentellen Psychologie. Duncker & Humblot.",
        "Cepeda, N. J., Pashler, H., Vul, E., Wixted, J. T., & Rohrer, D. (2006). Distributed practice in verbal recall tasks: A review and quantitative synthesis. Psychological Bulletin, 132(3), 354-380.",
        "Kang, S. H. K. (2016). Spaced repetition promotes efficient and effective learning. Policy Insights from the Behavioral and Brain Sciences, 3(1), 12-19."
      ],
      "limitations": [
        "Intervalos ótimos dependem do horizonte de retenção desejado e da dificuldade do material técnico.",
        "Sem disciplina organizacional de calendário, o protocolo degrada para revisão concentrada de véspera."
      ],
      "complementary_hf_ids": ["HF-04", "HF-05"],
      "hitl_application": "Agendar recertificações periódicas espaçadas para procedimentos de ONB02/ONB03 (docs/E01-OPERATOR-INTAKE.md) e protocolos de resposta fail-closed (HOLD).",
      "non_anthropomorphism_boundary": "O efeito de espaçamento depende de consolidação sináptica e sono em cérebros biológicos; agendas de replay episódico ou épocas de treinamento em modelos artificiais são apenas analogia funcional em substrato distinto (HCADG-I09, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I13"]
    },
    {
      "id": "EAH-03",
      "protocol": "Prática intercalada e variação contextual",
      "operational_protocol": "Alternar deliberadamente cenários de auditoria (VERIFICADO, HOLD, INDETERMINATE e NAO_DEMONSTRADO) na mesma sessão de calibração humana, evitando blocos homogêneos repetitivos.",
      "primary_sources": [
        "Rohrer, D., & Taylor, K. (2007). The shuffling of mathematics problems improves learning. Instructional Science, 35(6), 481-498.",
        "Kornell, N., & Bjork, R. A. (2008). Learning concepts and categories: Is spacing the enemy of induction? Psychological Science, 19(6), 585-592."
      ],
      "limitations": [
        "Aumenta a dificuldade percebida durante o treino, podendo reduzir confiança subjetiva imediata mesmo melhorando discriminação real.",
        "Pressupõe familiaridade prévia com as definições básicas de cada categoria antes da intercalação intensa."
      ],
      "complementary_hf_ids": ["HF-01", "HF-05"],
      "hitl_application": "Misturar registros válidos, campos null pendentes e divergências de hash em treinamentos de revisão (docs/E01-OPERATOR-INTAKE.md) para treinar discriminação ativa contra fadiga de alerta.",
      "non_anthropomorphism_boundary": "Intercalação humana atua sobre atenção e discriminação perceptivo-conceitual biológica; embaralhamento de lotes (minibatch shuffling) em aprendizado de máquina é analogia funcional explícita sem equivalência biológica (HCADG-I08, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I13"]
    },
    {
      "id": "EAH-04",
      "protocol": "Gestão de carga cognitiva e decomposição em blocos",
      "operational_protocol": "Segmentar tarefas de revisão complexas em etapas discretas com carga extrínseca mínima, delimitando blocos de foco sustentado seguidos de pausas planejadas para conter fadiga decisória.",
      "primary_sources": [
        "Miller, G. A. (1956). The magical number seven, plus or minus two: Some limits on our capacity for processing information. Psychological Review, 63(2), 81-97.",
        "Sweller, J. (1988). Cognitive load during problem solving: Effects on learning. Cognitive Science, 12(2), 257-285.",
        "Cowan, N. (2001). The magical number 4 in short-term memory. Behavioral and Brain Sciences, 24(1), 87-114."
      ],
      "limitations": [
        "A capacidade efetiva de agrupamento (chunking) varia conforme experiência prévia do operador no domínio.",
        "Decomposição excessiva pode fragmentar a visão sistêmica se não houver síntese final verificável."
      ],
      "complementary_hf_ids": ["HF-01", "HF-04", "HF-07"],
      "hitl_application": "Preservar separação estrita entre leitura de material (ONB02), seleção de ambiente (ONB03) e preparação (ONB04) em docs/E01-OPERATOR-INTAKE.md, evitando revisões exaustivas em lote.",
      "non_anthropomorphism_boundary": "Limites de memória de trabalho e fadiga metabólica são restrições fisiológicas humanas; janelas de contexto, limites de tokens ou latência de inferência são restrições de arquitetura computacional distintas (HCADG-I08, HCADG-I11, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I13"]
    },
    {
      "id": "EAH-05",
      "protocol": "Formação e ancoragem de hábitos",
      "operational_protocol": "Formalizar intenções de implementação no formato operacional se [gatilho verificável], então [ação fail-closed] ancoradas a pontos fixos do fluxo de trabalho, reduzindo decisões ad-hoc sob estresse.",
      "primary_sources": [
        "Gollwitzer, P. M. (1999). Implementation intentions: Strong effects of simple plans. American Psychologist, 54(7), 493-503.",
        "Lally, P., van Jaarsveld, C. H. M., Potts, H. W. W., & Wardle, J. (2010). How are habits formed: Modelling habit formation in the real world. European Journal of Social Psychology, 40(6), 998-1009.",
        "Wood, W., & Rünger, D. (2016). Psychology of habit. Annual Review of Psychology, 67, 289-314."
      ],
      "limitations": [
        "O tempo de consolidação de hábitos varia substancialmente entre indivíduos e contextos, e gatilhos ambíguos falham sob pressão.",
        "Hábitos excessivamente automáticos podem mascarar exceções novas sem revisão periódica."
      ],
      "complementary_hf_ids": ["HF-02", "HF-05", "HF-07"],
      "hitl_application": "Instituir regras operacionais fixas para revisores (se campo de evidência for null ou independent_review for false, então manter HOLD e registrar pendência em docs/E01-OPERATOR-INTAKE.md).",
      "non_anthropomorphism_boundary": "Hábitos humanos decorrem de aprendizagem associativa e automatização neural biológica com confiança contextual limitada; políticas determinísticas e guardrails em software são regras formais explícitas sem automatização biológica (HCADG-I08, HCADG-I09, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I14"]
    },
    {
      "id": "EAH-06",
      "protocol": "Prática deliberada com feedback corretivo independente",
      "operational_protocol": "Estruturar ciclos curtos de prática focados nas fronteiras de erro do operador, sempre pareados com critérios objetivos de acerto e feedback corretivo oriundo de oráculo ou revisor independente.",
      "primary_sources": [
        "Ericsson, K. A., Krampe, R. T., & Tesch-Römer, C. (1993). The role of deliberate practice in the acquisition of expert performance. Psychological Review, 100(3), 363-406.",
        "Kluger, A. N., & DeNisi, A. (1996). The effects of feedback interventions on performance: A historical review, a meta-analysis, and a preliminary feedback intervention theory. Psychological Bulletin, 119(2), 254-284."
      ],
      "limitations": [
        "Feedback centrado na pessoa em vez da tarefa degrada desempenho; o retorno deve focar exclusivamente em critérios objetivos.",
        "Prática deliberada exige esforço cognitivo elevado e não é sustentável em jornadas contínuas prolongadas."
      ],
      "complementary_hf_ids": ["HF-01", "HF-08", "HF-09"],
      "hitl_application": "Calibrar decisões humanas comparando revisões de docs/E01-OPERATOR-INTAKE.md com revisões independentes (independent_review) e evidências verificáveis, combatendo ilusão de competência e pensamento de grupo.",
      "non_anthropomorphism_boundary": "Prática deliberada pressupõe esforço intencional e monitoramento metacognitivo humano; atualização de pesos por gradiente ou aprendizado por reforço em sistemas computacionais é otimização matemática sem intencionalidade nem experiência subjetiva (HCADG-I08, HCADG-I11, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12"]
    },
    {
      "id": "EAH-07",
      "protocol": "Calibração metacognitiva e registro de decisão",
      "operational_protocol": "Registrar por escrito hipóteses, grau explícito de incerteza, condições de falha antecipadas (pre-mortem) e critérios de reversão antes da decisão, auditando posteriormente o desvio entre previsão e resultado observado.",
      "primary_sources": [
        "Flavell, J. H. (1979). Metacognition and cognitive monitoring: A new area of cognitive-developmental inquiry. American Psychologist, 34(10), 906-911.",
        "Klein, G. (2007). Performing a project premortem. Harvard Business Review, 85(9), 18-19.",
        "Fleming, S. M., & Lau, H. C. (2014). How to measure metacognition. Frontiers in Human Neuroscience, 8, 443."
      ],
      "limitations": [
        "Sem registro prévio imutável, a revisão posterior sofre viés retrospectivo (hindsight bias) e racionalização pós-hoc.",
        "Aumenta o custo inicial de documentação e deve ser calibrado ao risco operacional da decisão."
      ],
      "complementary_hf_ids": ["HF-06", "HF-07", "HF-08", "HF-09"],
      "hitl_application": "Exigir registro explícito de limitações e estados INDETERMINATE e NAO_DEMONSTRADO (epistemic-tau.ts) em docs/E01-OPERATOR-INTAKE.md, preservando distanciamento crítico frente a saídas fluentes de agentes.",
      "non_anthropomorphism_boundary": "Calibração metacognitiva e pre-mortem descrevem disciplina decisória humana com limitações e nível de confiança declarados; métricas algorítmicas (ECE, Brier, abstenção) representam apenas estatísticas verificáveis de saída e nunca autoconsciência subjetiva em software (HCADG-I08, HCADG-I11, HCADG-I12, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12", "HCADG-I14"]
    }
  ]
}
```
<!-- EAH-OPERATIONAL-ANNEX-REGISTRY:END -->
