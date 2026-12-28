# EMOTION-ATTENTION-HABITS-PLAYBOOK-v1

**Playbook Operacional Canônico de Emoção, Atenção, Autodiálogo e Hábitos para Operadores Humanos sob Supervisão HITL (`EAH-01..EAH-09`)**

| Propriedade | Valor |
| --- | --- |
| Documento | `EMOTION-ATTENTION-HABITS-PLAYBOOK` |
| Versão | `1.0` |
| Estado | `CANONICAL_DRAFT` |
| Autoridade normativa | `false` (`AACA` detém autoridade normativa) |
| Congelamento | `false` (`NOT_FROZEN`) |
| Loop de origem | `VFg88tEJ9Mo` |
| Métrica de cobertura vinculada | `emotion-attention-habits-coverage-pct` (`7/7` tópicos da métrica + `Self-talk` + `Small wins & consistency` = `9/9`, `100%`) |
| Cobertura canônica | `9/9 (100%)` (`EAH-01..EAH-09`) |
| Fronteira anti-antropomórfica | `HCADG-I08..HCADG-I14` (Grupo II — Separação de construtos) |
| Não-duplicação declarada | Não duplica [`docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`](./HUMAN-FACTORS-REPERTOIRE-v1.md) nem o escopo dos loops `dF3ZN4wllP0`, `uWlEVOLNeic`, `_0TopXg1-Tw` e `-HLgDCodlg0` |
| Referências operacionais HITL | [`docs/E01-OPERATOR-INTAKE.md`](../E01-OPERATOR-INTAKE.md), [`cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`](../../cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py) (`HumanEscalationBudget`) |
| Validador executável | [`scripts/tests/test_emotion_attention_habits_contract.py`](../../scripts/tests/test_emotion_attention_habits_contract.py) |

---

## 1. Objetivo, Escopo Estrito e Não-Duplicação

Este playbook consolida os nove protocolos operacionais práticos (`EAH-01..EAH-09`) do loop `VFg88tEJ9Mo`, voltados exclusivamente a **operadores humanos** em ciclos de revisão, triagem de incidentes, deliberação sob pressão e supervisão *human-in-the-loop* (HITL) no ecossistema Arkhe.

Ele cobre integralmente:
- os **7 tópicos** auditados pela métrica `emotion-attention-habits-coverage-pct`: `Emotional triggers`, `Emotional regulation`, `Delayed gratification`, `Habits`, `Attention`, `Rumination` e `Boredom`;
- os **2 tópicos complementares** do loop `VFg88tEJ9Mo`: `Self-talk` e `Small wins & consistency`.

### 1.1 Fronteira de Não-Duplicação

Para evitar dispersão normativa e sobreposição entre loops:
- **Relação com `docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md`:** o repertório `HF-01..HF-09` define os construtos científicos basais de fatores humanos e suas limitações epistemológicas. Este playbook traduz o recorte operacional de emoção, atenção, autodiálogo e hábitos em protocolos práticos executáveis por operadores humanos, sem reescrever `HF-01..HF-09`.
- **Separação de escopo frente a loops vizinhos:**
  - `dF3ZN4wllP0`: fora do escopo deste playbook (sem duplicar definições estruturais ou catálogos de fatores humanos basais).
  - `uWlEVOLNeic`: fora do escopo deste playbook (sem duplicar governança macroinstitucional ou políticas de sistema externo).
  - `_0TopXg1-Tw`: fora do escopo deste playbook (sem duplicar catálogos isolados de vieses ou técnicas genéricas de estudo/produtividade desconectadas do HITL).
  - `-HLgDCodlg0`: fora do escopo deste playbook (sem duplicar protocolos clínicos, terapêuticos ou de gestão organizacional fora da supervisão operacional).

### 1.2 Vínculo Operacional com Controles HITL Reais

Os protocolos deste documento conectam-se diretamente a dois mecanismos auditáveis do repositório:
1. [`docs/E01-OPERATOR-INTAKE.md`](../E01-OPERATOR-INTAKE.md): impõe registro explícito de leitura, decisão (`APPROVE`, `REJECT`, `REQUEST_CHANGES`), preservação de `null` como não informado (nunca aprovação), declaração de `independent_review: false` e separação entre seleção de ambiente (`ONB03`) e preparação (`ONB04`).
2. [`cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`](../../cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py): aplica `HumanEscalationBudget` (com `min_deliberation_ms`, `max_resolutions_per_reviewer_per_window`, detecção `HUMAN_ESCALATION_RUBBER_STAMP_DETECTED`, limite de fadiga `HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT` e transição fail-closed para `HOLD` / `OodHoldState.OOD_HOLD`).

---

## 2. Fronteira Anti-Antropomórfica (`HCADG-I08..HCADG-I14`)

Todo protocolo deste playbook aplica-se **estritamente a operadores humanos** e **MUST** respeitar os sete invariantes do Grupo II (*Separação de construtos*) registrados em [`config/hcadg-invariant-registry.json`](../../config/hcadg-invariant-registry.json):

| Invariante | Regra operacional aplicada neste playbook |
| --- | --- |
| `HCADG-I08` | Fenômeno afetivo/atencional humano e mecanismo algorítmico **MUST** possuir descrições independentes. |
| `HCADG-I09` | Semelhança comportamental em software **MUST NOT** ser tratada como equivalência mecanística com emoção, atenção ou hábito humano. |
| `HCADG-I10` | Qualquer analogia funcional (ex.: orçamento de escalação, temporizador de pausa, filtro de prioridade) **MUST** ser declarada explicitamente como analogia. |
| `HCADG-I11` | Desempenho observável de runtime **MUST** permanecer distinto de mecanismo interno presumido. |
| `HCADG-I12` | É vedado atribuir experiência subjetiva, emoção, tédio, ruminação ou autodiálogo consciente a sistemas computacionais. |
| `HCADG-I13` | Diferenças de substrato biológico, metabolismo, arquitetura e restrições computacionais **MUST** ser consideradas explicitamente. |
| `HCADG-I14` | Toda correspondência operacional entre construto humano e controle técnico **MUST** declarar limitações e nível de confiança. |

---

## 3. Catálogo Operacional dos 9 Protocolos (`EAH-01..EAH-09`)

### EAH-01 — Emotional triggers

- **Sinal / Estímulo:** Gatilho situacional (alerta crítico, prazo comprimido, pressão hierárquica ou falha inesperada em produção) que altera rapidamente a valência afetiva do operador humano e distorce a avaliação de risco antes da inspeção documental.
- **Protocolo prático:**
  1. Mapear explicitamente o par `estímulo -> resposta automática -> impulso de ação` antes de alterar estado de revisão ou promover artefato.
  2. Registrar o fato observável separado da reação afetiva no campo de observações da revisão humana.
  3. Reclassificar qualquer decisão tomada sob ativação aguda como pendente até conferência dos critérios objetivos.
- **Vínculo operacional HITL:** Exige que revisões registradas em `docs/E01-OPERATOR-INTAKE.md` vinculem decisão (`APPROVE`, `REJECT`, `REQUEST_CHANGES`) a evidência documental e digest verificável, bloqueando aprovações reativas baseadas apenas em urgência percebida.
- **Modo de falha:** Aprovação apressada ou rejeição defensiva disparada por gatilho emocional, ignorando inconsistências entre artefato, hash esperado e critérios de aceite.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`):** Gatilhos emocionais pertencem exclusivamente à neurobiologia humana; alertas, eventos de telemetria e limiares numéricos em software são sinais determinísticos de controle e nunca reações afetivas.
- **Fontes científicas primárias:**
  - Lerner, J. S., Li, Y., Valdesolo, P., & Kassam, K. S. (2015). Emotion and decision making. *Annual Review of Psychology*, 66, 799–823.
  - Loewenstein, G., & Lerner, J. S. (2003). The role of affect in decision making. In R. J. Davidson, K. R. Scherer, & H. H. Goldsmith (Eds.), *Handbook of Affective Sciences* (pp. 619–642). Oxford University Press.
  - Damasio, A. R. (1994). *Descartes' Error: Emotion, Reason, and the Human Brain*. Putnam.

### EAH-02 — Emotional regulation

- **Sinal / Estímulo:** Sobrecarga afetiva sustentada, frustração acumulada ou urgência aguda durante incidente operacional ou fila extensa de escalações humanas.
- **Protocolo prático:**
  1. Aplicar seleção/modificação de situação (reduzir entradas simultâneas e isolar um único registro por vez) antes de deliberar.
  2. Executar pausa estruturada mínima e reavaliação cognitiva orientada por evidência (separando risco verificado de hipótese catastrófica).
  3. Acionar escalonamento ou rotação de revisor quando o teto de resoluções por janela for atingido, mantendo o estado em `HOLD` em vez de forçar liberação.
- **Vínculo operacional HITL:** Conecta-se diretamente ao contrato `HumanEscalationBudget` em `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`: respeita `min_deliberation_ms` (bloqueando aprovação reflexiva via `HUMAN_ESCALATION_RUBBER_STAMP_DETECTED`), limita carga por operador via `max_resolutions_per_reviewer_per_window` (`HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT`) e transiciona em modo fail-closed para `HOLD` (`OodHoldState.OOD_HOLD`) quando o orçamento de revisão humana é excedido.
- **Modo de falha:** Degradação progressiva da qualidade decisória sob estresse ou fadiga, levando a *rubber-stamping*, supressão de alertas `HOLD` ou flexibilização indevida de requisitos de segurança.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I12`):** Regulação emocional é processo psicofisiológico humano; `HumanEscalationBudget` é um limite operacional externo por analogia funcional que protege a decisão humana, e não um estado emocional do runtime.
- **Fontes científicas primárias:**
  - Gross, J. J. (1998). The emerging field of emotion regulation: An integrative review. *Review of General Psychology*, 2(3), 271–299.
  - Gross, J. J. (2015). Emotion regulation: Current status and future prospects. *Psychological Inquiry*, 26(1), 1–26.
  - Ochsner, K. N., & Gross, J. J. (2005). The cognitive control of emotion. *Trends in Cognitive Sciences*, 9(5), 242–249.

### EAH-03 — Delayed gratification

- **Sinal / Estímulo:** Tentação de encerrar rapidamente uma revisão, pular validação independente ou aceitar evidência parcial para obter alívio imediato de fila ou fechamento prematuro de tarefa.
- **Protocolo prático:**
  1. Introduzir atrito deliberado obrigatório (checklist explícito e tempo mínimo de inspeção) antes de qualquer decisão irreversível.
  2. Tornar explícito o custo futuro de regressão ou retrabalho em comparação ao ganho aparente de velocidade imediata.
  3. Pré-comprometer critérios objetivos de passagem antes de abrir o artefato em revisão, impedindo negociação pós-hoc sob impulso.
- **Vínculo operacional HITL:** Reforça `docs/E01-OPERATOR-INTAKE.md` (proibição de avançar `ONB02`/`ONB03` sem evidência completa e verificação de correspondência com o kit fixado) e o piso `min_deliberation_ms` de `HumanEscalationBudget` em `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`.
- **Modo de falha:** Desconto hiperbólico operacional — aceitar atalhos sem verificação independente para fechar um item hoje, acumulando risco silencioso de incidente ou quebra de contrato.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I13`):** Adiamento de recompensa envolve controle inibitório humano; fatores de desconto temporal ou filas de espera em software são parâmetros matemáticos/operacionais distintos sem desejo nem impulsividade biológica.
- **Fontes científicas primárias:**
  - Mischel, W., Shoda, Y., & Rodriguez, M. L. (1989). Delay of gratification in children. *Science*, 244(4907), 933–938.
  - Ainslie, G. (1975). Specious reward: A behavioral theory of impulsiveness and impulse control. *Psychological Bulletin*, 82(4), 463–496.
  - Duckworth, A. L., Milkman, K. L., & Laibson, D. (2018). Beyond willpower: Strategies for reducing failures of self-control. *Psychological Science in the Public Interest*, 19(3), 102–129.

### EAH-04 — Habits

- **Sinal / Estímulo:** Padrão recorrente de comportamento observável no ciclo diário do operador (*Habits reveal patterns*), disparado por deixa contextual repetitiva (notificação, início de turno, abertura de PR ou formulário de revisão).
- **Protocolo prático:**
  1. Decompor hábitos operacionais existentes na tríade `deixa -> rotina -> recompensa`, substituindo rotinas automáticas arriscadas (ex.: aprovar sem ler diff completo) por rotinas auditáveis.
  2. Realizar auditoria semanal de consistência sobre registros concretos (*Habits reveal patterns*): verificar se desvios repetidos apontam falha de desenho do ambiente de trabalho e não apenas lapso pontual.
  3. Redesenhar a deixa ambiental (templates explícitos, separação visual de estados pendentes) para tornar o caminho verificável o padrão de menor atrito.
- **Vínculo operacional HITL:** Alinha-se ao uso disciplinado dos templates em `docs/E01-OPERATOR-INTAKE.md` (copiar modelos preservando o original e manter `null` até observação real) e à detecção de padrões repetitivos de aprovação apressada em `HumanEscalationBudget` (`cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`).
- **Modo de falha:** Automação comportamental mal-adaptativa ("piloto automático" de revisão), em que o operador repete cliques e aprovações por hábito contextual mesmo diante de anomalias visíveis.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I13`):** Formação de hábitos humanos depende de circuitos estriatais e reforço biológico dependente de contexto; rotinas agendadas, caches ou políticas fixas em software são instruções determinísticas e não hábitos vividos.
- **Fontes científicas primárias:**
  - Wood, W., & Rünger, D. (2016). Psychology of habit. *Annual Review of Psychology*, 67, 289–314.
  - Lally, P., van Jaarsveld, C. H. M., Potts, H. W. W., & Wardle, J. (2010). How are habits formed: Modelling habit formation in the real world. *European Journal of Social Psychology*, 40(6), 998–1009.
  - Neal, D. T., Wood, W., & Quinn, J. M. (2006). Habits—A repeat performance. *Current Directions in Psychological Science*, 15(4), 198–202.

### EAH-05 — Self-talk

- **Sinal / Estímulo:** Monólogo interno difuso, autocrítico ou apressado durante diagnóstico complexo ou revisão ambígua, capaz de reforçar viés de confirmação ou paralisia decisória.
- **Protocolo prático:**
  1. Converter narrativas internas vagas em autodiálogo instrucional e distanciado ("qual evidência falsifica esta hipótese?", "qual campo ainda está `UNASSESSED`?").
  2. Externalizar premissas e contra-hipóteses em registro escrito objetivo antes de consolidar o parecer final.
  3. Substituir rótulos globais ("isto sempre falha", "parece certo") por afirmações verificáveis ancoradas em artefatos e hashes.
- **Vínculo operacional HITL:** Sustenta a qualidade do campo de observações humanas em `docs/E01-OPERATOR-INTAKE.md`, garantindo que o raciocínio do revisor seja registrado em linguagem técnica verificável e não como impressão subjetiva.
- **Modo de falha:** Autodiálogo ruminativo ou excessivamente confiante que mascara lacunas de verificação e conduz a decisões sem rastreabilidade documental.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`):** Autodiálogo é discurso interno autorregulatório humano; cadeias de tokens, logs estruturados ou traços de raciocínio gerados por modelos computacionais são saídas estatísticas e não diálogo interno consciente.
- **Fontes científicas primárias:**
  - Kross, E., Bruehlman-Senecal, E., Park, J., Burson, A., Dougherty, A., Shablack, H., Bremner, R., Moser, J., & Ayduk, O. (2014). Self-talk as a regulatory mechanism: How you do it matters. *Journal of Personality and Social Psychology*, 106(2), 304–324.
  - Hardy, J. (2006). Speaking clearly: A critical review of the self-talk literature. *Psychology of Sport and Exercise*, 7(1), 81–97.
  - Hatzigeorgiadis, A., Zourbanos, N., Galanis, E., & Theodorakis, Y. (2011). Self-talk and sports performance: A meta-analysis. *Perspectives on Psychological Science*, 6(4), 348–356.

### EAH-06 — Attention

- **Sinal / Estímulo:** Interrupções frequentes, notificações paralelas e alternância rápida entre múltiplas tarefas durante revisão de segurança ou triagem de escalação, gerando resíduo atencional e custo mensurável de troca de contexto.
- **Protocolo prático:**
  1. Reservar blocos protegidos de foco profundo para revisões críticas, silenciando canais assíncronos não emergenciais durante a leitura do artefato.
  2. Encerrar ou registrar explicitamente o ponto de parada de uma tarefa antes de iniciar outra para reduzir resíduo atencional.
  3. Agrupar triagens de baixa criticidade em janelas dedicadas, preservando atenção sustentada para decisões de alto impacto.
- **Vínculo operacional HITL:** Protege a integridade da leitura ativa exigida em `docs/E01-OPERATOR-INTAKE.md` (separando revisão documental `ONB02` de seleção de ambiente `ONB03`) e reduz erros por troca de contexto dentro das janelas de `HumanEscalationBudget` em `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`.
- **Modo de falha:** Fragmentação atencional e omissão de detalhes críticos (ex.: divergência de digest SHA-256, campo `null` tratado como válido ou confusão entre host e VM).
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I13`):** Atenção humana é recurso neurocognitivo limitado com custo fisiológico de alternância; mecanismos de *self-attention* em redes neurais ou escalonadores de CPU são operações algébricas/computacionais homônimas apenas por analogia funcional.
- **Fontes científicas primárias:**
  - Monsell, S. (2003). Task switching. *Trends in Cognitive Sciences*, 7(3), 134–140.
  - Rubinstein, J. S., Meyer, D. E., & Evans, J. E. (2001). Executive control of cognitive processes in task switching. *Journal of Experimental Psychology: Human Perception and Performance*, 27(4), 763–797.
  - Leroy, S. (2009). Why is it so hard to do my work? The challenge of attention residue when switching between work tasks. *Organizational Behavior and Human Decision Processes*, 109(2), 168–181.

### EAH-07 — Rumination

- **Sinal / Estímulo:** Repetição improdutiva das mesmas dúvidas, cenários de falha ou erros passados sem geração de nova evidência, experimento ou critério de decisão.
- **Protocolo prático:**
  1. Impor limite explícito de tempo de análise (*timebox*) para investigação antes de classificar o item como `INDETERMINATE` ou `HOLD`.
  2. Converter cada preocupação recorrente em uma pergunta testável única ("qual evidência concreta resolve esta dúvida?") ou registrar explicitamente a lacuna como pendência aberta.
  3. Interromper o ciclo repetitivo encerrando a sessão de análise quando o *timebox* expirar sem dado novo, transferindo a decisão para revisão posterior com critério objetivo.
- **Vínculo operacional HITL:** Conecta-se ao limite `review_sla_ms` de `HumanEscalationBudget` em `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py` (evitando bloqueios indefinidos por paralisia analítica, mantendo fail-closed em `HOLD` quando o SLA expira) e à regra de `docs/E01-OPERATOR-INTAKE.md` de registrar explicitamente o que permanece `UNASSESSED` sem inventar estimativas.
- **Modo de falha:** Paralisia analítica e estouro de SLA de revisão, drenando energia cognitiva do operador sem produzir evidência adicional nem decisão auditável.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I12`):** Ruminação é processo cognitivo-afetivo perseverativo humano; loops infinitos, *retries* ou limites de iteração em software são condições de controle de fluxo sem angústia ou sofrimento subjetivo.
- **Fontes científicas primárias:**
  - Nolen-Hoeksema, S., Wisco, B. E., & Lyubomirsky, S. (2008). Rethinking rumination. *Perspectives on Psychological Science*, 3(5), 400–424.
  - Watkins, E. R. (2008). Constructive and unconstructive repetitive thought. *Psychological Bulletin*, 134(2), 163–206.
  - Lyubomirsky, S., & Nolen-Hoeksema, S. (1995). Effects of self-focused rumination on negative thinking and interpersonal problem solving. *Journal of Personality and Social Psychology*, 69(1), 176–190.

### EAH-08 — Boredom

- **Sinal / Estímulo:** Estado humano de baixa estimulação ou subutilização percebida durante rotinas repetitivas de auditoria (conferência de hashes, verificação de templates vazios ou checagem de pré-requisitos), gerando impulso de busca por novidade ou fuga atencional.
- **Protocolo prático:**
  1. Reconhecer o tédio como sinal informacional de baixa estimulação — e não como emergência a ser aliviada com troca impulsiva de aba ou atalho operacional.
  2. Praticar tolerância estruturada ao tédio em intervalos curtos e definidos, mantendo a verificação item a item até o fechamento do bloco.
  3. Alternar conscientemente tarefas de auditoria repetitiva com revisões analíticas planejadas somente nos limites entre blocos, preservando a integridade do checklist atual.
- **Vínculo operacional HITL:** Mitiga a negligência em verificações mecânicas críticas de `docs/E01-OPERATOR-INTAKE.md` (conferência de hashes SHA-256 de 64 caracteres, datas ISO 8601 UTC e preservação de campos `UNASSESSED`) e previne aceleração impulsiva abaixo de `min_deliberation_ms` em `HumanEscalationBudget` (`cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`).
- **Modo de falha:** Fuga impulsiva para distrações ou salto de etapas monótonas de auditoria, deixando passar erros triviais porém críticos em digests, permissões ou isolamento de ambiente.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`):** Tédio é estado afetivo-atencional exclusivamente humano; ociosidade de processo (*idle*), *backoff* ou baixa entropia em métricas de software não constituem tédio nem motivação intrínseca por novidade.
- **Fontes científicas primárias:**
  - Eastwood, J. D., Frischen, A., Fenske, M. J., & Smilek, D. (2012). The unengaged mind: Defining boredom in terms of attention. *Perspectives on Psychological Science*, 7(5), 482–495.
  - Bench, S. W., & Lench, H. C. (2013). On the function of boredom. *Behavioral Sciences*, 3(3), 459–472.
  - Danckert, J., & Merrifield, C. (2018). Boredom, sustained attention and the default mode network. *Experimental Brain Research*, 236(9), 2507–2518.

### EAH-09 — Small wins & consistency

- **Sinal / Estímulo:** Escopo operacional extenso, backlog longo ou sensação de sobrecarga frente a entregas grandes, com risco de procrastinação, abandono de rotina ou tentativas de "lote gigante" sem verificação adequada.
- **Protocolo prático:**
  1. Decompor o trabalho em micro-entregas verificáveis e reversíveis com critério binário de conclusão em janela curta.
  2. Registrar cada micro-entrega concluída com evidência objetiva, reforçando consistência diária sustentável em vez de picos esporádicos de esforço.
  3. Revisar periodicamente a cadência acumulada de pequenas vitórias para ajustar escopo antes que fadiga ou acúmulo degrade a disciplina de verificação.
- **Vínculo operacional HITL:** Espelha a progressão faseada de `docs/E01-OPERATOR-INTAKE.md` (`ONB02` -> `ONB03` -> `ONB04`, cada etapa com registro independente verificável) e o controle de cadência sustentável por janela em `HumanEscalationBudget` (`max_resolutions_per_reviewer_per_window` em `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`).
- **Modo de falha:** Acúmulo de trabalho não verificado seguido de revisões em lote apressadas ("efeito sprint final"), elevando falhas de conformidade e exaustão do operador.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I14`):** Reforço motivacional por pequenas vitórias e consistência comportamental descrevem dinâmica psicológica humana; commits incrementais e janelas de orçamento em software são controles de engenharia por analogia funcional, com limitações declaradas.
- **Fontes científicas primárias:**
  - Weick, K. E. (1984). Small wins: Redefining the scale of social problems. *American Psychologist*, 39(1), 40–49.
  - Amabile, T. M., & Kramer, S. J. (2011). The power of small wins. *Harvard Business Review*, 89(5), 70–80.
  - Locke, E. A., & Latham, G. P. (2002). Building a practically useful theory of goal setting and task motivation: A 35-year odyssey. *American Psychologist*, 57(9), 705–717.

---

## 4. Registro Estruturado Canônico

O bloco JSON abaixo é a fonte estruturada consumida automaticamente por `scripts/tests/test_emotion_attention_habits_contract.py::test_eah_playbook_covers_all_nine_topics_and_boundaries` e `scripts/tests/test_emotion_attention_habits_contract.py::test_eah_playbook_rejects_anthropomorphic_or_incomplete_entries`.

<!-- EAH-REGISTRY:START -->
```json
{
  "schema": "arkhe-emotion-attention-habits-playbook/v1",
  "version": "1.0",
  "authority": false,
  "frozen": false,
  "loop_id": "VFg88tEJ9Mo",
  "metric_name": "emotion-attention-habits-coverage-pct",
  "protocol_count": 9,
  "metric_topics": [
    "Emotional triggers",
    "Emotional regulation",
    "Delayed gratification",
    "Habits",
    "Attention",
    "Rumination",
    "Boredom"
  ],
  "supplementary_topics": [
    "Self-talk",
    "Small wins & consistency"
  ],
  "anti_anthropomorphism_invariants": [
    "HCADG-I08",
    "HCADG-I09",
    "HCADG-I10",
    "HCADG-I11",
    "HCADG-I12",
    "HCADG-I13",
    "HCADG-I14"
  ],
  "non_duplication_loops": [
    "dF3ZN4wllP0",
    "uWlEVOLNeic",
    "_0TopXg1-Tw",
    "-HLgDCodlg0"
  ],
  "references": [
    "docs/E01-OPERATOR-INTAKE.md",
    "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py",
    "docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md",
    "config/hcadg-invariant-registry.json"
  ],
  "protocols": [
    {
      "id": "EAH-01",
      "topic": "Emotional triggers",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Gatilho situacional (alerta crítico, prazo comprimido, pressão hierárquica ou falha inesperada) que altera a valência afetiva do operador humano antes da inspeção documental.",
      "practical_protocol": [
        "Mapear explicitamente estímulo -> resposta automática -> impulso de ação antes de alterar estado de revisão ou promover artefato.",
        "Registrar o fato observável separado da reação afetiva no campo de observações da revisão humana.",
        "Manter a decisão pendente até conferência objetiva dos critérios de aceite e hashes esperados."
      ],
      "operational_hitl_link": "Exige que decisões registradas em docs/E01-OPERATOR-INTAKE.md (APPROVE, REJECT, REQUEST_CHANGES) sejam ancoradas em evidência documental e digest verificável, bloqueando aprovações reativas.",
      "failure_mode": "Aprovação apressada ou rejeição defensiva disparada por gatilho emocional, ignorando divergências entre artefato, hash esperado e critérios de aceite.",
      "non_anthropomorphism_boundary": "Gatilhos emocionais pertencem exclusivamente à neurobiologia humana; alertas e limiares numéricos em software são sinais determinísticos de controle e nunca reações afetivas (HCADG-I08, HCADG-I12, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13"],
      "primary_sources": [
        "Lerner, J. S., Li, Y., Valdesolo, P., & Kassam, K. S. (2015). Emotion and decision making. Annual Review of Psychology, 66, 799-823.",
        "Loewenstein, G., & Lerner, J. S. (2003). The role of affect in decision making. In Handbook of Affective Sciences (pp. 619-642). Oxford University Press.",
        "Damasio, A. R. (1994). Descartes' Error: Emotion, Reason, and the Human Brain. Putnam."
      ]
    },
    {
      "id": "EAH-02",
      "topic": "Emotional regulation",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Sobrecarga afetiva sustentada, frustração acumulada ou urgência aguda durante incidente operacional ou fila extensa de escalações humanas.",
      "practical_protocol": [
        "Reduzir entradas simultâneas e isolar um único registro por vez antes de deliberar.",
        "Executar pausa estruturada mínima e reavaliação cognitiva orientada por evidência observável.",
        "Acionar rotação de revisor e preservar estado fail-closed HOLD quando o limite de carga da janela for atingido."
      ],
      "operational_hitl_link": "Vincula-se diretamente ao contrato HumanEscalationBudget em cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py (min_deliberation_ms, max_resolutions_per_reviewer_per_window, HUMAN_ESCALATION_RUBBER_STAMP_DETECTED, HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT e transição fail-closed para HOLD).",
      "failure_mode": "Degradação decisória sob estresse ou fadiga, resultando em rubber-stamping, supressão de estados HOLD ou flexibilização indevida de controles de segurança.",
      "non_anthropomorphism_boundary": "Regulação emocional é processo psicofisiológico humano; HumanEscalationBudget atua como limite operacional externo por analogia funcional e nunca como estado afetivo do software (HCADG-I08, HCADG-I10, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I12"],
      "primary_sources": [
        "Gross, J. J. (1998). The emerging field of emotion regulation: An integrative review. Review of General Psychology, 2(3), 271-299.",
        "Gross, J. J. (2015). Emotion regulation: Current status and future prospects. Psychological Inquiry, 26(1), 1-26.",
        "Ochsner, K. N., & Gross, J. J. (2005). The cognitive control of emotion. Trends in Cognitive Sciences, 9(5), 242-249."
      ]
    },
    {
      "id": "EAH-03",
      "topic": "Delayed gratification",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Impulso de encerrar rapidamente uma revisão, pular validação independente ou aceitar evidência parcial para obter alívio imediato de fila.",
      "practical_protocol": [
        "Aplicar atrito deliberado obrigatório (checklist completo e tempo mínimo de inspeção) antes de qualquer decisão irreversível.",
        "Explicitar o custo futuro de regressão ou retrabalho diante do ganho aparente de velocidade imediata.",
        "Pré-comprometer critérios objetivos de passagem antes de inspecionar o artefato, evitando negociação pós-hoc sob impulso."
      ],
      "operational_hitl_link": "Reforça docs/E01-OPERATOR-INTAKE.md (não avançar ONB02/ONB03 sem evidência completa e conferência com o kit fixado) e o piso min_deliberation_ms em HumanEscalationBudget (cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py).",
      "failure_mode": "Desconto hiperbólico operacional que aceita atalhos sem verificação independente, acumulando risco silencioso de incidente ou quebra de contrato.",
      "non_anthropomorphism_boundary": "Adiamento de recompensa envolve controle inibitório humano; fatores de desconto temporal ou filas de espera em software são parâmetros matemáticos/operacionais sem impulsividade biológica (HCADG-I09, HCADG-I10, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I13"],
      "primary_sources": [
        "Mischel, W., Shoda, Y., & Rodriguez, M. L. (1989). Delay of gratification in children. Science, 244(4907), 933-938.",
        "Ainslie, G. (1975). Specious reward: A behavioral theory of impulsiveness and impulse control. Psychological Bulletin, 82(4), 463-496.",
        "Duckworth, A. L., Milkman, K. L., & Laibson, D. (2018). Beyond willpower: Strategies for reducing failures of self-control. Psychological Science in the Public Interest, 19(3), 102-129."
      ]
    },
    {
      "id": "EAH-04",
      "topic": "Habits",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Padrão recorrente de comportamento observável (Habits reveal patterns) disparado por deixa contextual repetitiva em turnos, alertas ou revisões.",
      "practical_protocol": [
        "Mapear a arquitetura deixa -> rotina -> recompensa de hábitos operacionais existentes e substituir rotinas automáticas arriscadas por rotinas auditáveis.",
        "Auditar semanalmente registros concretos de revisão (Habits reveal patterns) para identificar desvios recorrentes induzidos pelo desenho do ambiente.",
        "Redesenhar deixas ambientais (modelos explícitos e estados pendentes visíveis) para tornar o caminho verificável o padrão de menor atrito."
      ],
      "operational_hitl_link": "Sustenta a disciplina de preenchimento dos modelos em docs/E01-OPERATOR-INTAKE.md (preservar templates originais e manter null até observação real) e a detecção de padrões de aprovação reflexiva em HumanEscalationBudget (cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py).",
      "failure_mode": "Automação comportamental mal-adaptativa em que o operador aprova artefatos em piloto automático contextual mesmo diante de anomalias visíveis.",
      "non_anthropomorphism_boundary": "Hábitos humanos emergem de aprendizagem associativa biológica dependente de contexto; rotinas agendadas, caches ou políticas fixas em software são instruções determinísticas e não hábitos vividos (HCADG-I08, HCADG-I09, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I13"],
      "primary_sources": [
        "Wood, W., & Rünger, D. (2016). Psychology of habit. Annual Review of Psychology, 67, 289-314.",
        "Lally, P., van Jaarsveld, C. H. M., Potts, H. W. W., & Wardle, J. (2010). How are habits formed: Modelling habit formation in the real world. European Journal of Social Psychology, 40(6), 998-1009.",
        "Neal, D. T., Wood, W., & Quinn, J. M. (2006). Habits—A repeat performance. Current Directions in Psychological Science, 15(4), 198-202."
      ]
    },
    {
      "id": "EAH-05",
      "topic": "Self-talk",
      "in_coverage_metric": false,
      "stimulus_or_signal": "Monólogo interno difuso, autocrítico ou excessivamente confiante durante diagnóstico complexo ou revisão ambígua.",
      "practical_protocol": [
        "Reformular narrativas internas vagas em autodiálogo instrucional e distanciado focado em critérios verificáveis.",
        "Externalizar premissas, dúvidas e contra-hipóteses em registro escrito objetivo antes de consolidar o parecer.",
        "Substituir avaliações globais subjetivas por verificações ancoradas em evidências, artefatos e digests."
      ],
      "operational_hitl_link": "Eleva a qualidade auditável do campo de observações humanas em docs/E01-OPERATOR-INTAKE.md, separando justificativa verificável de certeza subjetiva do revisor.",
      "failure_mode": "Autodiálogo enviesado ou ruminativo que mascara lacunas de evidência e produz justificativas subjetivas sem rastreabilidade documental.",
      "non_anthropomorphism_boundary": "Autodiálogo é discurso interno autorregulatório humano; cadeias de tokens ou logs estruturados gerados por modelos computacionais são saídas estatísticas e não diálogo interno consciente (HCADG-I08, HCADG-I11, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12"],
      "primary_sources": [
        "Kross, E., Bruehlman-Senecal, E., Park, J., Burson, A., Dougherty, A., Shablack, H., Bremner, R., Moser, J., & Ayduk, O. (2014). Self-talk as a regulatory mechanism: How you do it matters. Journal of Personality and Social Psychology, 106(2), 304-324.",
        "Hardy, J. (2006). Speaking clearly: A critical review of the self-talk literature. Psychology of Sport and Exercise, 7(1), 81-97.",
        "Hatzigeorgiadis, A., Zourbanos, N., Galanis, E., & Theodorakis, Y. (2011). Self-talk and sports performance: A meta-analysis. Perspectives on Psychological Science, 6(4), 348-356."
      ]
    },
    {
      "id": "EAH-06",
      "topic": "Attention",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Interrupções paralelas, notificações concorrentes e troca frequente de contexto durante revisão crítica, gerando resíduo atencional.",
      "practical_protocol": [
        "Proteger blocos dedicados de foco profundo para revisões críticas, silenciando canais assíncronos não emergenciais.",
        "Registrar explicitamente o ponto de parada antes de alternar tarefas para mitigar resíduo atencional.",
        "Agrupar triagens de baixa criticidade em janelas separadas, preservando atenção sustentada para decisões de alto impacto."
      ],
      "operational_hitl_link": "Preserva a leitura ativa exigida em docs/E01-OPERATOR-INTAKE.md (separação entre ONB02 e ONB03) e reduz erros por fragmentação dentro das janelas controladas por HumanEscalationBudget em cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py.",
      "failure_mode": "Fragmentação atencional que provoca omissão de divergências de digest SHA-256, confusão entre host e VM ou validação superficial de campos obrigatórios.",
      "non_anthropomorphism_boundary": "Atenção humana é recurso neurocognitivo finito com custo metabólico de alternância; camadas de self-attention em redes neurais ou escalonadores de CPU são operações computacionais distintas por analogia funcional (HCADG-I08, HCADG-I09, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I13"],
      "primary_sources": [
        "Monsell, S. (2003). Task switching. Trends in Cognitive Sciences, 7(3), 134-140.",
        "Rubinstein, J. S., Meyer, D. E., & Evans, J. E. (2001). Executive control of cognitive processes in task switching. Journal of Experimental Psychology: Human Perception and Performance, 27(4), 763-797.",
        "Leroy, S. (2009). Why is it so hard to do my work? The challenge of attention residue when switching between work tasks. Organizational Behavior and Human Decision Processes, 109(2), 168-181."
      ]
    },
    {
      "id": "EAH-07",
      "topic": "Rumination",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Ciclo cognitivo repetitivo sobre dúvidas ou falhas passadas sem aquisição de nova evidência ou critério objetivo de decisão.",
      "practical_protocol": [
        "Definir limite explícito de tempo de análise (timebox) antes de reclassificar o item como INDETERMINATE ou HOLD.",
        "Transformar preocupações repetitivas em uma única pergunta testável ou registrar formalmente a lacuna como pendência aberta.",
        "Encerrar a sessão quando o timebox expirar sem novo dado, retomando apenas com evidência adicional."
      ],
      "operational_hitl_link": "Alinha-se ao limite review_sla_ms de HumanEscalationBudget em cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py (transição fail-closed para HOLD quando o SLA expira) e ao registro explícito de pendências UNASSESSED em docs/E01-OPERATOR-INTAKE.md.",
      "failure_mode": "Paralisia analítica e estouro de SLA de revisão sem ganho informacional, degradando a disponibilidade do operador para decisões críticas.",
      "non_anthropomorphism_boundary": "Ruminação é processo cognitivo-afetivo perseverativo humano; loops de execução, retries ou timeouts em software são controles de fluxo sem angústia ou experiência subjetiva (HCADG-I08, HCADG-I11, HCADG-I12).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I12"],
      "primary_sources": [
        "Nolen-Hoeksema, S., Wisco, B. E., & Lyubomirsky, S. (2008). Rethinking rumination. Perspectives on Psychological Science, 3(5), 400-424.",
        "Watkins, E. R. (2008). Constructive and unconstructive repetitive thought. Psychological Bulletin, 134(2), 163-206.",
        "Lyubomirsky, S., & Nolen-Hoeksema, S. (1995). Effects of self-focused rumination on negative thinking and interpersonal problem solving. Journal of Personality and Social Psychology, 69(1), 176-190."
      ]
    },
    {
      "id": "EAH-08",
      "topic": "Boredom",
      "in_coverage_metric": true,
      "stimulus_or_signal": "Baixa estimulação percebida em verificações repetitivas de auditoria, acompanhada de impulso por distração ou atalho operacional.",
      "practical_protocol": [
        "Reconhecer o tédio como sinal de baixa estimulação sem responder com troca impulsiva de contexto ou salto de checklist.",
        "Aplicar tolerância estruturada ao tédio em blocos curtos e delimitados até concluir a conferência item a item.",
        "Alternar verificações mecânicas com tarefas analíticas apenas nas fronteiras planejadas entre blocos."
      ],
      "operational_hitl_link": "Protege a conferência minuciosa de hashes SHA-256, datas ISO 8601 UTC e campos UNASSESSED em docs/E01-OPERATOR-INTAKE.md e evita aceleração impulsiva abaixo de min_deliberation_ms em HumanEscalationBudget (cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py).",
      "failure_mode": "Fuga impulsiva para distrações ou omissão de conferências monótonas essenciais, permitindo falhas silenciosas em integridade de digest ou isolamento de ambiente.",
      "non_anthropomorphism_boundary": "Tédio é estado afetivo-atencional exclusivamente humano; estados idle, backoff ou baixa entropia em sistemas computacionais não configuram tédio nem busca subjetiva por novidade (HCADG-I08, HCADG-I12, HCADG-I13).",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13"],
      "primary_sources": [
        "Eastwood, J. D., Frischen, A., Fenske, M. J., & Smilek, D. (2012). The unengaged mind: Defining boredom in terms of attention. Perspectives on Psychological Science, 7(5), 482-495.",
        "Bench, S. W., & Lench, H. C. (2013). On the function of boredom. Behavioral Sciences, 3(3), 459-472.",
        "Danckert, J., & Merrifield, C. (2018). Boredom, sustained attention and the default mode network. Experimental Brain Research, 236(9), 2507-2518."
      ]
    },
    {
      "id": "EAH-09",
      "topic": "Small wins & consistency",
      "in_coverage_metric": false,
      "stimulus_or_signal": "Backlog extenso ou entrega monolítica que induz procrastinação, acúmulo de pendências ou revisão tardia em lote.",
      "practical_protocol": [
        "Quebrar objetivos extensos em micro-entregas verificáveis e reversíveis com critério binário de conclusão.",
        "Registrar cada micro-entrega concluída com evidência objetiva para sustentar consistência diária sem sobrecarga.",
        "Ajustar o ritmo de trabalho pela cadência observada de entregas verificadas antes que a fadiga comprometa a qualidade."
      ],
      "operational_hitl_link": "Corresponde à progressão incremental em docs/E01-OPERATOR-INTAKE.md (etapas independentes ONB02, ONB03 e ONB04) e ao teto sustentável max_resolutions_per_reviewer_per_window em HumanEscalationBudget (cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py).",
      "failure_mode": "Acúmulo de pendências seguido de revisão em lote apressada sob pressão de prazo, elevando taxa de erro e exaustão do operador.",
      "non_anthropomorphism_boundary": "Motivação por pequenas vitórias e consistência comportamental descrevem fenômeno psicológico humano; commits incrementais e janelas de orçamento em software são controles de engenharia por analogia funcional com limitações declaradas (HCADG-I09, HCADG-I10, HCADG-I14).",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I14"],
      "primary_sources": [
        "Weick, K. E. (1984). Small wins: Redefining the scale of social problems. American Psychologist, 39(1), 40-49.",
        "Amabile, T. M., & Kramer, S. J. (2011). The power of small wins. Harvard Business Review, 89(5), 70-80.",
        "Locke, E. A., & Latham, G. P. (2002). Building a practically useful theory of goal setting and task motivation: A 35-year odyssey. American Psychologist, 57(9), 705-717."
      ]
    }
  ]
}
```
<!-- EAH-REGISTRY:END -->
