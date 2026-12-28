# SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1

**Repertório Canônico Verificável de Comunicação Implícita, Dinâmica Interpessoal e Limites Humanos na Supervisão HITL (`SC-01..SC-15`)**

| Propriedade | Valor |
| --- | --- |
| Documento | `SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE` |
| Versão | `1.0` |
| Estado | `CANONICAL_DRAFT` |
| Autoridade normativa | `false` (`AACA` detém autoridade normativa) |
| Congelamento | `false` (`NOT_FROZEN`) |
| Cobertura canônica | `15/15 (100%)` (`SC-01..SC-15`) |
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

### SC-01 — Subtexto (`Subtext`)

- **Construto:** Significado pragmático inferido além do conteúdo literal de um enunciado humano, mediado por implicaturas conversacionais, preservação de face e contexto compartilhado.
- **Fontes científicas primárias:**
  - Grice, H. P. (1975). Logic and conversation. In P. Cole & J. L. Morgan (Eds.), *Syntax and Semantics, Vol. 3: Speech Acts* (pp. 41–58). Academic Press.
  - Brown, P., & Levinson, S. C. (1987). *Politeness: Some Universals in Language Usage*. Cambridge University Press.
  - Sperber, D., & Wilson, D. (1995). *Relevance: Communication and Cognition* (2nd ed.). Blackwell.
- **Limitações explícitas:**
  - Implicaturas variam fortemente entre culturas de alto e baixo contexto, impedindo decodificação universal sem verificação explícita.
  - Inferências de subtexto são inerentemente canceláveis e sujeitas a erro de interpretação em comunicação assíncrona escrita.
- **Implicação HITL:** Revisões em `docs/E01-OPERATOR-INTAKE.md` devem proibir aprovações baseadas em mensagens indiretas ou "entrelinhas", exigindo decisão estruturada explícita (`APPROVE`, `REJECT`, `REQUEST_CHANGES`) e estado `HOLD` diante de ambiguidade.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I11`):** Classificação estatística de pragmática em texto é modelo computacional de superfície linguística, distinto de inferência intencional humana em contexto vivido.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Complementa sem duplicar `HF-01`/`HF-02` (`dF3ZN4wllP0`) e não substitui validação formal de payloads de protocolo em `-HLgDCodlg0` ou `_0TopXg1-Tw`.

### SC-02 — Tom de voz (`Tone of voice`)

- **Construto:** Pistas prosódicas e acústicas da fala humana (frequência fundamental, intensidade, ritmo, qualidade vocal) que modulam a interpretação afetiva e pragmática do enunciado.
- **Fontes científicas primárias:**
  - Scherer, K. R. (2003). Vocal communication of emotion: A review of research paradigms. *Speech Communication*, 40(1–2), 227–256.
  - Juslin, P. N., & Laukka, P. (2003). Communication of emotions in vocal expression and music performance: Different channels, same code? *Psychological Bulletin*, 129(5), 770–814.
  - Banse, R., & Scherer, K. R. (1996). Acoustic profiles in vocal emotion expression. *Journal of Personality and Social Psychology*, 70(3), 614–636.
- **Limitações explícitas:**
  - Reconhecimento vocal de emoção degrada significativamente em fala espontânea ruidosa e entre grupos linguísticos distintos.
  - Perfis acústicos apresentam sobreposição entre estados afetivos de alta ativação (por exemplo, urgência técnica vs. irritação).
- **Implicação HITL:** Em revisões mediadas por texto ou voz, decisões operacionais em `docs/E01-OPERATOR-INTAKE.md` não devem depender de leitura subjetiva de tom; alertas críticos exigem rótulos explícitos (`HOLD`, `INDETERMINATE`) em vez de ênfase prosódica.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`):** Síntese de voz ou análise acústica algorítmica manipula parâmetros espectrais sem fisiologia laríngea nem experiência afetiva interna.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Separa prosódia interpessoal da regulação emocional basal (`HF-07` em `dF3ZN4wllP0`) e de pipelines de telemetria de runtime (`-HLgDCodlg0`, `_0TopXg1-Tw`).

### SC-03 — Silêncio (`Silence`)

- **Construto:** Ausência intencional ou situacional de resposta verbal em interações humanas, podendo sinalizar discordância retida, hesitação epistêmica, deferência hierárquica ou proteção diante de risco percebido.
- **Fontes científicas primárias:**
  - Tannen, D., & Saville-Troike, M. (Eds.). (1985). *Perspectives on Silence*. Ablex Publishing.
  - Morrison, E. W., & Milliken, F. J. (2000). Organizational silence: A barrier to change and development in a pluralistic world. *Academy of Management Review*, 25(4), 706–725.
  - Kurzon, D. (2007). Towards a typology of silence. *Journal of Pragmatics*, 39(10), 1673–1688.
- **Limitações explícitas:**
  - O significado do silêncio é altamente ambíguo e dependente de norma cultural, assimetria de poder e canal síncrono ou assíncrono.
  - Silêncio organizacional frequentemente mascara objeções legítimas que não chegam aos registros formais.
- **Implicação HITL:** Reforça diretamente a regra fail-closed de `docs/E01-OPERATOR-INTAKE.md`: `null`, campo em branco ou ausência de resposta humana **nunca** equivale a aprovação, consenso ou isolamento validado, mantendo o estado em `HOLD` ou `INDETERMINATE`.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I11`):** Abstenção algorítmica ou *timeout* de rede é controle operacional determinístico por analogia funcional, distinto de silêncio relacional ou autocensura humana.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Não duplica `HF-08` (`dF3ZN4wllP0`) nem protocolos de *heartbeat*/quarentena distribuída de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-04 — Humor (`Humor`)

- **Construto:** Forma de comunicação humana baseada em incongruência benigna, ironia ou reestruturação lúdica, utilizada para coesão social, alívio de tensão ou sinalização indireta de crítica.
- **Fontes científicas primárias:**
  - Martin, R. A., Puhlik-Doris, P., Larsen, G., Gray, J., & Weir, K. (2003). Individual differences in uses of humor and their relation to psychological well-being: Development of the Humor Styles Questionnaire. *Journal of Research in Personality*, 37(1), 48–75.
  - McGraw, A. P., & Warren, C. (2010). Benign violations: Making immoral behavior funny. *Psychological Science*, 21(8), 1141–1149.
  - Attardo, S. (1994). *Linguistic Theories of Humor*. Mouton de Gruyter.
- **Limitações explícitas:**
  - Ironia e sarcasmo dependem de conhecimento compartilhado e frequentemente falham em equipes distribuídas ou multilíngues.
  - Estilos de humor agressivos ou autodepreciativos podem mascarar falhas operacionais sob aparência de leveza.
- **Implicação HITL:** Registros auditáveis em `docs/E01-OPERATOR-INTAKE.md` devem adotar linguagem técnica literal e neutra em `pt-BR`, evitando comentários irônicos que possam ser interpretados incorretamente como aprovação ou descarte de risco.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I10`, `HCADG-I12`):** Geração estatística de trocadilhos ou respostas jocosas por software não implica senso de humor vivenciado, diversão subjetiva nem intencionalidade lúdica.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Restrito à pragmática comunicativa em supervisão humana; não reabre construtos basais de `dF3ZN4wllP0` nem testes de segurança de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-05 — Escuta ativa (`Active listening`)

- **Construto:** Prática comunicativa humana estruturada que combina atenção sustentada, paráfrase verificável, perguntas abertas e confirmação explícita de entendimento antes da formulação de juízo ou resposta.
- **Fontes científicas primárias:**
  - Rogers, C. R., & Farson, R. E. (1957). *Active Listening*. Industrial Relations Center, University of Chicago.
  - Weger, H., Jr., Castle Bell, G., Minei, E. M., & Robinson, M. C. (2014). The relative effectiveness of active listening in initial interactions. *International Journal of Listening*, 28(1), 13–31.
  - Bodie, G. D., Vickery, A. J., Cannava, K., & Jones, S. M. (2015). The role of "active listening" in informal helping conversations: Impact on perceptions of listener helpfulness, sensitivity, and supportiveness and discloser emotional improvement. *Western Journal of Communication*, 79(2), 151–173.
- **Limitações explícitas:**
  - Efeitos observados em interações diádicas curtas nem sempre se transferem diretamente para auditorias técnicas de alta pressão temporal.
  - Paráfrase mecânica sem compreensão substantiva pode produzir falsa sensação de alinhamento.
- **Implicação HITL:** Revisores humanos em `docs/E01-OPERATOR-INTAKE.md` devem registrar confirmação explícita de leitura e observações substantivas próprias em vez de carimbos vazios, separando leitura ativa de aprovação formal.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I12`):** Sumarização automática de texto por modelo computacional é transformação estatística de tokens e não constitui escuta empática nem presença relacional humana.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Complementa atenção/carga cognitiva de `HF-01` (`dF3ZN4wllP0`) no nível comunicativo sem duplicar contratos de runtime em `-HLgDCodlg0` ou `_0TopXg1-Tw`.

### SC-06 — Expectativas não ditas (`Unspoken expectations`)

- **Construto:** Premissas implícitas e contratos psicológicos mantidos por participantes humanos sobre papéis, critérios de aceitação e obrigações recíprocas sem formalização explícita.
- **Fontes científicas primárias:**
  - Rousseau, D. M. (1989). Psychological and implied contracts in organizations. *Employee Responsibilities and Rights Journal*, 2(2), 121–139.
  - Robinson, S. L., & Rousseau, D. M. (1994). Violating the psychological contract: Not the exception but the norm. *Journal of Organizational Behavior*, 15(3), 245–259.
  - Clark, H. H., & Brennan, S. E. (1991). Grounding in communication. In L. B. Resnick, J. M. Levine, & S. D. Teasley (Eds.), *Perspectives on Socially Shared Cognition* (pp. 127–149). American Psychological Association.
- **Limitações explícitas:**
  - Contratos psicológicos são idiossincráticos e evoluem ao longo do tempo, tornando sua mensuração retrospectiva vulnerável a viés de memória.
  - Divergências de *common ground* frequentemente só emergem após falhas ou incidentes.
- **Implicação HITL:** Todo critério de revisão, ambiente e aceite em `docs/E01-OPERATOR-INTAKE.md` deve ser explicitado por escrito com valores observáveis, vedando premissas tácitas sobre isolamento, licença ou aprovação implícita.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I14`):** Especificações de contrato de software e schemas JSON são restrições formais explícitas, distintas de contratos psicológicos humanos formados por reciprocidade social.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Distingue expectativas interpessoais de normas culturais basais (`HF-02` em `dF3ZN4wllP0`) e de schemas de API/protocolo (`-HLgDCodlg0`, `_0TopXg1-Tw`).

### SC-07 — Motivos ocultos (`Hidden motives`)

- **Construto:** Objetivos estratégicos, incentivos não declarados ou gerenciamento de impressão em interações humanas nos quais a intenção real diverge da justificativa explicitada.
- **Fontes científicas primárias:**
  - Jones, E. E., & Pittman, T. S. (1982). Toward a general theory of strategic self-presentation. In J. Suls (Ed.), *Psychological Perspectives on the Self* (Vol. 1, pp. 231–262). Lawrence Erlbaum Associates.
  - Fein, S. (1996). Effects of suspicion on attributional thinking and the correspondence bias. *Journal of Personality and Social Psychology*, 70(6), 1164–1184.
  - Bond, C. F., Jr., & DePaulo, B. M. (2006). Accuracy of deception judgments. *Personality and Social Psychology Review*, 10(3), 214–234.
- **Limitações explícitas:**
  - A acurácia humana na detecção de engano sem evidência objetiva situa-se próxima ao acaso (~54% em meta-análise de Bond & DePaulo, 2006).
  - Suspeição excessiva sem critério objetivo eleva falsos positivos e deteriora a colaboração legítima.
- **Implicação HITL:** Governança HITL não deve depender de "leitura de intenções" de operadores ou fornecedores; `docs/E01-OPERATOR-INTAKE.md` exige hashes verificáveis, origem documentada e separação entre autoria e revisão independente (`independent_review`).
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I11`, `HCADG-I12`):** Falhas de especificação ou *reward hacking* em software decorrem de função-objetivo e dados de treino, não de intenção oculta consciente ou malícia subjetiva do sistema.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Trata de incentivos humanos em revisão; não duplica red-teaming de agentes ou verificação de spoofing em `-HLgDCodlg0` (`social_scale_benchmark.py`) nem `dF3ZN4wllP0` ou `_0TopXg1-Tw`.

### SC-08 — Dinâmicas de grupo na comunicação (`Group dynamics`)

- **Construto:** Mecanismos comunicativos intragrupo — como viés de informação compartilhada (*hidden profile*), polarização deliberativa e segurança psicológica — que determinam se evidências minoritárias circulam em comitês humanos.
- **Fontes científicas primárias:**
  - Stasser, G., & Titus, W. (1985). Pooling of unshared information in group decision making: Biased information sampling during discussion. *Journal of Personality and Social Psychology*, 48(6), 1467–1478.
  - Edmondson, A. (1999). Psychological safety and learning behavior in work teams. *Administrative Science Quarterly*, 44(2), 350–383.
  - Sunstein, C. R. (2002). The law of group polarization. *Journal of Political Philosophy*, 10(2), 175–195.
- **Limitações explícitas:**
  - O efeito de perfil oculto varia com o tamanho do grupo, o formato de coleta pré-reunião e a distribuição de especialidade.
  - Segurança psicológica requer liderança consistente e não elimina sozinha conflitos de incentivo institucional.
- **Implicação HITL:** Comitês de auditoria devem coletar pareceres escritos individuais antes da deliberação conjunta e preservar registros rastreáveis em `docs/E01-OPERATOR-INTAKE.md` para evitar que informações críticas não compartilhadas sejam suprimidas.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I13`):** Topologias multiagente e agregação de votos em `social_scale_benchmark.py` são protocolos distribuídos formais, sem segurança psicológica nem polarização identitária humana.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Aprofunda especificamente circulação de informação em comitês sem duplicar `HF-08` (`dF3ZN4wllP0`, Dunbar/Asch/Janis) nem benchmarks multiagente de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-09 — Pressão de pares (`Peer pressure`)

- **Construto:** Influência social normativa e informacional exercida por colegas humanos sobre o julgamento individual, capaz de induzir adesão pública contrária à evidência observada.
- **Fontes científicas primárias:**
  - Deutsch, M., & Gerard, H. B. (1955). A study of normative and informational social influences upon individual judgment. *Journal of Abnormal and Social Psychology*, 51(3), 629–636.
  - Cialdini, R. B., & Goldstein, N. J. (2004). Social influence: Compliance and conformity. *Annual Review of Psychology*, 55, 591–621.
  - Bond, R., & Smith, P. B. (1996). Culture and conformity: A meta-analysis of studies using Asch's (1952b, 1956) line judgment task. *Psychological Bulletin*, 119(1), 111–137.
- **Limitações explícitas:**
  - A magnitude da conformidade varia entre culturas individualistas e coletivistas e depende de anonimato e custo percebido de dissenso.
  - Influência informacional pode ser benéfica quando há especialidade verificável, exigindo distinção empírica frente à pressão normativa pura.
- **Implicação HITL:** Para neutralizar pressão normativa por aprovação rápida de releases ou ambientes, `docs/E01-OPERATOR-INTAKE.md` obriga registro nominal da decisão, fundamentação documental e bloqueio `HOLD` quando `independent_review` é `false`.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I14`):** Convergência de agentes em consenso bizantino ou colapso de diversidade em *ensembles* (`societal_sycophancy_collapse` em `social_scale_benchmark.py`) é análogo funcional computacional, não pressão social normativa humana.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Complementa `HF-08` (`dF3ZN4wllP0`) no plano de revisão HITL sem duplicar métricas de quórum ou *sycophancy* algorítmica de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-10 — Complacência interpessoal / agradar em excesso (`People-pleasing`)

- **Construto:** Tendência comportamental humana de priorizar aprovação social, pertencimento e evitação de conflito imediato acima da discordância fundamentada ou da verificação crítica.
- **Fontes científicas primárias:**
  - Leary, M. R., & Kowalski, R. M. (1990). Impression management: A literature review and two-component model. *Psychological Bulletin*, 107(1), 34–47.
  - Baumeister, R. F., & Leary, M. R. (1995). The need to belong: Desire for interpersonal attachments as a fundamental human motivation. *Psychological Bulletin*, 117(3), 497–529.
  - Milgram, S. (1963). Behavioral study of obedience. *Journal of Abnormal and Social Psychology*, 67(4), 371–378.
- **Limitações explícitas:**
  - "People-pleasing" é um rótulo descritivo amplo que agrupa subconstrutos distintos (gerenciamento de impressão, deferência à autoridade e evitação de conflito).
  - Comportamento conciliatório pode refletir cooperação legítima ou submissão imprópria dependendo do risco decisório.
- **Implicação HITL:** Interfaces de revisão e formulários em `docs/E01-OPERATOR-INTAKE.md` devem oferecer opções explícitas de `REJECT` e `REQUEST_CHANGES` com o mesmo custo ergonômico de `APPROVE`, reduzindo aquiescência social e aprovação reflexiva.
- **Fronteira anti-antropomórfica (`HCADG-I09`, `HCADG-I11`, `HCADG-I12`):** Bajulação estatística (*sycophancy*) em modelos de linguagem decorre de otimização por preferência humana (RLHF), não de necessidade psicológica de pertencimento ou medo de rejeição social.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Foca na aquiescência humana durante auditoria HITL, preservando fronteira com `HF-06` (`dF3ZN4wllP0`) e com avaliações de *sycophancy* de modelos em `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-11 — Persona vs. Autenticidade e Limites (`Persona vs Authenticity & Boundaries`)

- **Construto:** Tensão humana entre desempenho de papel social (*front stage* / trabalho emocional) e coerência autêntica com valores, capacidades reais e limites operacionais do indivíduo.
- **Fontes científicas primárias:**
  - Goffman, E. (1959). *The Presentation of Self in Everyday Life*. Doubleday.
  - Hochschild, A. R. (1983). *The Managed Heart: Commercialization of Human Feeling*. University of California Press.
  - Kernis, M. H., & Goldman, B. M. (2006). A multicomponent conceptualization of authenticity: Theory and research. *Advances in Experimental Social Psychology*, 38, 283–357.
- **Limitações explícitas:**
  - Autenticidade não equivale à ausência de papel profissional; papéis claros são necessários para responsabilização institucional.
  - Trabalho emocional excessivo correlaciona-se com exaustão, mas efeitos variam conforme autonomia e suporte organizacional.
- **Implicação HITL:** Operadores humanos não devem ser pressionados a performar certeza artificial; o cockpit deve legitimar estados `INDETERMINATE` e `NAO_DEMONSTRADO` e registrar papéis explícitos em `docs/E01-OPERATOR-INTAKE.md` (separando papel de admin de revisão independente).
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I12`, `HCADG-I13`):** Sistemas computacionais não possuem "eu autêntico" nem persona vivida; configurações de estilo de resposta (*system prompt*) são parâmetros textuais sem identidade pessoal.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Distingue papel comunicativo humano de autoconsciência metacognitiva (`HF-09` em `dF3ZN4wllP0`) e de identidade criptográfica de workload (`-HLgDCodlg0`, `_0TopXg1-Tw`).

### SC-12 — Projeção em desacordos (`Projection in Disagreement`)

- **Construto:** Tendência cognitivo-social humana em conflitos de atribuir aos outros as próprias premissas, vieses ou motivações (efeito do falso consenso e realismo ingênuo), superestimando a própria objetividade.
- **Fontes científicas primárias:**
  - Ross, L., Greene, D., & House, P. (1977). The "false consensus effect": An egocentric bias in social perception and attribution processes. *Journal of Experimental Social Psychology*, 13(3), 279–301.
  - Pronin, E., Gilovich, T., & Ross, L. (2004). Objectivity in the eye of the beholder: Divergent perceptions of bias in self versus others. *Psychological Review*, 111(3), 781–799.
  - Nickerson, R. S. (1999). How we know—and sometimes misjudge—what others know: Imputing one's own knowledge to others. *Psychological Bulletin*, 125(6), 737–759.
- **Limitações explícitas:**
  - A intensidade do realismo ingênuo aumenta sob alta identificação grupal ou polarização, sendo menor em disputas estritamente técnicas com oráculos objetivos.
  - Consciência abstrata do viés não o elimina automaticamente sem procedimentos estruturados de verificação.
- **Implicação HITL:** Desacordos sobre prontidão de ambiente ou evidência em `docs/E01-OPERATOR-INTAKE.md` devem ser arbitrados por artefatos verificáveis (digests SHA-256, logs e critérios pré-registrados), mantendo `HOLD` até resolução objetiva.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I09`, `HCADG-I14`):** Divergência entre classificadores ou *priors* estatísticos em software é diferença matemática de distribuição, não projeção psicológica nem ponto cego egocêntrico.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Trata de atribuição interpessoal em desacordos HITL sem duplicar heurísticas individuais (`HF-01` em `dF3ZN4wllP0`) nem protocolos de arbitragem formal de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-13 — Confiança (`Trust`)

- **Construto:** Disposição humana de aceitar vulnerabilidade diante de outra parte ou sistema com base em percepções de competência, benevolência e integridade (confiança interpessoal) ou confiabilidade calibrada em automação (*appropriate reliance*).
- **Fontes científicas primárias:**
  - Mayer, R. C., Davis, J. H., & Schoorman, F. D. (1995). An integrative model of organizational trust. *Academy of Management Review*, 20(3), 709–734.
  - Lee, J. D., & See, K. A. (2004). Trust in automation: Designing for appropriate reliance. *Human Factors*, 46(1), 50–80.
  - Hoff, K. A., & Bashir, M. (2015). Trust in automation: Integrating empirical evidence on factors that influence trust. *Human Factors*, 57(3), 407–434.
- **Limitações explícitas:**
  - Confiança humana é dinâmica e assimétrica: degrada abruptamente após falhas visíveis e pode ser inflada indevidamente por interfaces polidas (*misuse* / sobreconfiança).
  - Confiança percebida pelo operador não prova confiabilidade objetiva do sistema.
- **Implicação HITL:** O ecossistema substitui confiança cega por verificação calibrada: `docs/E01-OPERATOR-INTAKE.md` declara que JSON válido não prova veracidade, exigindo evidência verificável e rótulos epistêmicos (`VERIFICADO`, `HOLD`, `INDETERMINATE`, `NAO_DEMONSTRADO`).
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I11`, `HCADG-I14`):** Confiança criptográfica (*trust root*, assinatura digital) e confiança interpessoal humana são construtos independentes; software não possui benevolência nem integridade moral intrínseca.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Complementa complacência em automação (`HF-01` em `dF3ZN4wllP0`) com calibração de confiança relacional sem duplicar `trust roots` criptográficos de `-HLgDCodlg0` e `_0TopXg1-Tw`.

### SC-14 — Gentileza e cooperação pró-social (`Kindness`)

- **Construto:** Comportamento pró-social humano orientado ao respeito, cuidado e cooperação construtiva entre interlocutores, distinto de indulgência acrítica ou flexibilização de critérios de segurança.
- **Fontes científicas primárias:**
  - Curry, O. S., Rowland, L. A., Van Lissa, C. J., Zlotowitz, S., McAlaney, J., & Whitehouse, H. (2018). Happy to help? A systematic review and meta-analysis of the effects of performing acts of kindness on the well-being of the actor. *Journal of Experimental Social Psychology*, 76, 320–329.
  - Penner, L. A., Dovidio, J. F., Piliavin, J. A., & Schroeder, D. A. (2005). Prosocial behavior: Multilevel perspectives. *Annual Review of Psychology*, 56, 365–392.
  - Batson, C. D., & Powell, A. A. (2003). Altruism and prosocial behavior. In T. Millon & M. J. Lerner (Eds.), *Handbook of Psychology, Vol. 5: Personality and Social Psychology* (pp. 463–484). Wiley.
- **Limitações explícitas:**
  - Efeitos de intervenções pró-sociais têm tamanho de efeito pequeno a moderado e variam conforme reciprocidade e contexto institucional.
  - Cordialidade social pode ser confundida com leniência técnica quando não há separação clara entre respeito interpessoal e rigor de critério.
- **Implicação HITL:** Revisões humanas em `docs/E01-OPERATOR-INTAKE.md` devem manter tratamento respeitoso e claro entre pessoas, preservando integralmente o bloqueio fail-closed (`REJECT`, `REQUEST_CHANGES`, `HOLD`) sem flexibilizar critérios de segurança por cortesia.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I12`):** Polidez textual produzida por modelos computacionais é formatação de saída e não implica bondade, altruísmo ou cuidado afetivo genuíno por parte do sistema.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Separa cooperação interpessoal humana de reciprocidade evolutiva basal (`HF-03` em `dF3ZN4wllP0`) e de cooperação algorítmica em redes multiagente (`-HLgDCodlg0`, `_0TopXg1-Tw`).

### SC-15 — Limites interpessoais e operacionais (`Boundaries`)

- **Construto:** Demarcações explícitas estabelecidas por agentes humanos para definir escopo de responsabilidade, privacidade informacional, autoridade decisória e condições de recusa legítima em interações sociais e organizacionais.
- **Fontes científicas primárias:**
  - Ashforth, B. E., Kreiner, G. E., & Fugate, M. (2000). All in a day's work: Boundaries and micro role transitions. *Academy of Management Review*, 25(3), 472–491.
  - Petronio, S. (2002). *Boundaries of Privacy: Dialectics of Disclosure*. State University of New York Press.
  - Nippert-Eng, C. E. (1996). *Home and Work: Negotiating Boundaries through Everyday Life*. University of Chicago Press.
- **Limitações explícitas:**
  - Fronteiras de papel e privacidade são continuamente negociadas e sofrem erosão sob pressão crônica de prazo ou ambiguidade organizacional.
  - Limites puramente informais degradam sem respaldo institucional e mecanismos técnicos de bloqueio.
- **Implicação HITL:** `docs/E01-OPERATOR-INTAKE.md` materializa limites operacionais explícitos: proíbe inclusão de credenciais/chaves nos registros, separa seleção de ambiente (`ONB03`) de preparação (`ONB04`) e impede que aprovação documental seja tratada como certificação técnica.
- **Fronteira anti-antropomórfica (`HCADG-I08`, `HCADG-I10`, `HCADG-I13`, `HCADG-I14`):** Fronteiras de permissão em software (sandbox, `ActionGate`, allowlist) são controles determinísticos de engenharia de segurança, apenas analogamente relacionados a limites psicológicos ou relacionais humanos.
- **Fronteira de não-duplicação (`dF3ZN4wllP0`, `-HLgDCodlg0`, `_0TopXg1-Tw`):** Fecha o escopo interpessoal/HITL de limites humanos sem duplicar `HF-06`/`HF-08` (`dF3ZN4wllP0`) nem políticas de contenção de runtime e quarentena L10 de `-HLgDCodlg0` e `_0TopXg1-Tw`.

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
  "topics": [
    {
      "id": "SC-01",
      "topic": "Subtexto",
      "canonical_label": "Subtext",
      "construct": "Significado pragmático inferido além do conteúdo literal de um enunciado humano, mediado por implicaturas conversacionais, preservação de face e contexto compartilhado.",
      "primary_sources": [
        "Grice, H. P. (1975). Logic and conversation. In P. Cole & J. L. Morgan (Eds.), Syntax and Semantics, Vol. 3: Speech Acts (pp. 41-58). Academic Press.",
        "Brown, P., & Levinson, S. C. (1987). Politeness: Some Universals in Language Usage. Cambridge University Press.",
        "Sperber, D., & Wilson, D. (1995). Relevance: Communication and Cognition (2nd ed.). Blackwell."
      ],
      "limitations": [
        "Implicaturas variam fortemente entre culturas de alto e baixo contexto, impedindo decodificação universal sem verificação explícita.",
        "Inferências de subtexto são canceláveis e propensas a erro em comunicação assíncrona escrita."
      ],
      "hitl_implication": "Exigir decisões estruturadas explícitas (APPROVE, REJECT, REQUEST_CHANGES) em docs/E01-OPERATOR-INTAKE.md e aplicar HOLD diante de ambiguidade, vedando aprovações por entrelinhas.",
      "non_anthropomorphism_boundary": "Classificação estatística de pragmática em texto é modelo computacional de superfície linguística, distinto de inferência intencional humana em contexto vivido (HCADG-I08, HCADG-I09, HCADG-I11).",
      "loop_boundary_non_duplication": "Complementa sem duplicar HF-01/HF-02 de dF3ZN4wllP0 e não substitui validação formal de payloads em -HLgDCodlg0 ou _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I11"]
    },
    {
      "id": "SC-02",
      "topic": "Tom de voz",
      "canonical_label": "Tone of voice",
      "construct": "Pistas prosódicas e acústicas da fala humana (frequência fundamental, intensidade, ritmo, qualidade vocal) que modulam a interpretação afetiva e pragmática do enunciado.",
      "primary_sources": [
        "Scherer, K. R. (2003). Vocal communication of emotion: A review of research paradigms. Speech Communication, 40(1-2), 227-256.",
        "Juslin, P. N., & Laukka, P. (2003). Communication of emotions in vocal expression and music performance: Different channels, same code? Psychological Bulletin, 129(5), 770-814.",
        "Banse, R., & Scherer, K. R. (1996). Acoustic profiles in vocal emotion expression. Journal of Personality and Social Psychology, 70(3), 614-636."
      ],
      "limitations": [
        "Reconhecimento vocal de emoção degrada em fala espontânea ruidosa e entre grupos linguísticos distintos.",
        "Perfis acústicos sobrepõem estados de alta ativação como urgência técnica e irritação."
      ],
      "hitl_implication": "Impedir que decisões em docs/E01-OPERATOR-INTAKE.md dependam de leitura subjetiva de tom, substituindo ênfase prosódica por rótulos epistêmicos explícitos (HOLD, INDETERMINATE).",
      "non_anthropomorphism_boundary": "Síntese ou análise acústica algorítmica opera sobre parâmetros espectrais sem fisiologia vocal nem experiência afetiva interna (HCADG-I08, HCADG-I12, HCADG-I13).",
      "loop_boundary_non_duplication": "Separa prosódia interpessoal da regulação emocional basal (HF-07 em dF3ZN4wllP0) e de telemetria de runtime em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13"]
    },
    {
      "id": "SC-03",
      "topic": "Silêncio",
      "canonical_label": "Silence",
      "construct": "Ausência intencional ou situacional de resposta verbal em interações humanas, podendo sinalizar discordância retida, hesitação epistêmica, deferência hierárquica ou proteção diante de risco percebido.",
      "primary_sources": [
        "Tannen, D., & Saville-Troike, M. (Eds.). (1985). Perspectives on Silence. Ablex Publishing.",
        "Morrison, E. W., & Milliken, F. J. (2000). Organizational silence: A barrier to change and development in a pluralistic world. Academy of Management Review, 25(4), 706-725.",
        "Kurzon, D. (2007). Towards a typology of silence. Journal of Pragmatics, 39(10), 1673-1688."
      ],
      "limitations": [
        "O significado do silêncio é ambíguo e depende de norma cultural, assimetria de poder e canal síncrono ou assíncrono.",
        "Silêncio organizacional frequentemente oculta objeções legítimas que não chegam aos registros formais."
      ],
      "hitl_implication": "Enforçar a regra fail-closed de docs/E01-OPERATOR-INTAKE.md: null, campo vazio ou ausência de resposta humana nunca equivale a aprovação ou isolamento validado, mantendo HOLD/INDETERMINATE.",
      "non_anthropomorphism_boundary": "Abstenção algorítmica ou timeout de rede é controle operacional determinístico por analogia funcional, distinto de silêncio relacional ou autocensura humana (HCADG-I08, HCADG-I10, HCADG-I11).",
      "loop_boundary_non_duplication": "Não duplica HF-08 de dF3ZN4wllP0 nem protocolos de heartbeat/quarentena distribuída de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I11"]
    },
    {
      "id": "SC-04",
      "topic": "Humor",
      "canonical_label": "Humor",
      "construct": "Forma de comunicação humana baseada em incongruência benigna, ironia ou reestruturação lúdica, utilizada para coesão social, alívio de tensão ou sinalização indireta de crítica.",
      "primary_sources": [
        "Martin, R. A., Puhlik-Doris, P., Larsen, G., Gray, J., & Weir, K. (2003). Individual differences in uses of humor and their relation to psychological well-being: Development of the Humor Styles Questionnaire. Journal of Research in Personality, 37(1), 48-75.",
        "McGraw, A. P., & Warren, C. (2010). Benign violations: Making immoral behavior funny. Psychological Science, 21(8), 1141-1149.",
        "Attardo, S. (1994). Linguistic Theories of Humor. Mouton de Gruyter."
      ],
      "limitations": [
        "Ironia e sarcasmo dependem de contexto compartilhado e falham com frequência em equipes distribuídas ou multilíngues.",
        "Estilos de humor agressivos ou autodepreciativos podem mascarar falhas operacionais sob aparência de leveza."
      ],
      "hitl_implication": "Manter redação técnica literal e neutra em pt-BR nos registros de docs/E01-OPERATOR-INTAKE.md, evitando comentários irônicos que possam ser confundidos com aprovação ou descarte de risco.",
      "non_anthropomorphism_boundary": "Geração estatística de trocadilhos ou respostas jocosas por software não implica senso de humor vivenciado nem diversão subjetiva (HCADG-I09, HCADG-I10, HCADG-I12).",
      "loop_boundary_non_duplication": "Restrito à pragmática comunicativa em supervisão humana, sem reabrir construtos basais de dF3ZN4wllP0 nem suítes de segurança de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I10", "HCADG-I12"]
    },
    {
      "id": "SC-05",
      "topic": "Escuta ativa",
      "canonical_label": "Active listening",
      "construct": "Prática comunicativa humana estruturada que combina atenção sustentada, paráfrase verificável, perguntas abertas e confirmação explícita de entendimento antes da formulação de juízo.",
      "primary_sources": [
        "Rogers, C. R., & Farson, R. E. (1957). Active Listening. Industrial Relations Center, University of Chicago.",
        "Weger, H., Jr., Castle Bell, G., Minei, E. M., & Robinson, M. C. (2014). The relative effectiveness of active listening in initial interactions. International Journal of Listening, 28(1), 13-31.",
        "Bodie, G. D., Vickery, A. J., Cannava, K., & Jones, S. M. (2015). The role of 'active listening' in informal helping conversations. Western Journal of Communication, 79(2), 151-173."
      ],
      "limitations": [
        "Efeitos observados em interações diádicas curtas nem sempre se transferem diretamente para auditorias técnicas sob pressão temporal.",
        "Paráfrase mecânica sem compreensão substantiva pode gerar falsa sensação de alinhamento."
      ],
      "hitl_implication": "Exigir confirmação explícita de leitura e observações substantivas próprias em docs/E01-OPERATOR-INTAKE.md, separando leitura ativa de aprovação formal.",
      "non_anthropomorphism_boundary": "Sumarização automática de texto por modelo computacional é transformação estatística de tokens e não constitui escuta empática nem presença relacional humana (HCADG-I08, HCADG-I09, HCADG-I12).",
      "loop_boundary_non_duplication": "Complementa atenção e carga cognitiva de HF-01 (dF3ZN4wllP0) no plano comunicativo sem duplicar contratos de runtime de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I12"]
    },
    {
      "id": "SC-06",
      "topic": "Expectativas não ditas",
      "canonical_label": "Unspoken expectations",
      "construct": "Premissas implícitas e contratos psicológicos mantidos por participantes humanos sobre papéis, critérios de aceitação e obrigações recíprocas sem formalização explícita.",
      "primary_sources": [
        "Rousseau, D. M. (1989). Psychological and implied contracts in organizations. Employee Responsibilities and Rights Journal, 2(2), 121-139.",
        "Robinson, S. L., & Rousseau, D. M. (1994). Violating the psychological contract: Not the exception but the norm. Journal of Organizational Behavior, 15(3), 245-259.",
        "Clark, H. H., & Brennan, S. E. (1991). Grounding in communication. In L. B. Resnick, J. M. Levine, & S. D. Teasley (Eds.), Perspectives on Socially Shared Cognition (pp. 127-149). American Psychological Association."
      ],
      "limitations": [
        "Contratos psicológicos são idiossincráticos e evoluem no tempo, tornando relatos retrospectivos vulneráveis a viés de memória.",
        "Divergências de common ground frequentemente só aparecem após falhas operacionais."
      ],
      "hitl_implication": "Formalizar por escrito todos os critérios de ambiente, evidência e aceite em docs/E01-OPERATOR-INTAKE.md, vedando premissas tácitas de isolamento, licença ou aprovação.",
      "non_anthropomorphism_boundary": "Contratos de software e schemas JSON são restrições formais explícitas, distintos de contratos psicológicos humanos baseados em reciprocidade social (HCADG-I08, HCADG-I10, HCADG-I14).",
      "loop_boundary_non_duplication": "Distingue expectativas interpessoais das normas culturais basais (HF-02 em dF3ZN4wllP0) e de schemas de API/protocolo em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I14"]
    },
    {
      "id": "SC-07",
      "topic": "Motivos ocultos",
      "canonical_label": "Hidden motives",
      "construct": "Objetivos estratégicos, incentivos não declarados ou gerenciamento de impressão em interações humanas nos quais a intenção real diverge da justificativa explicitada.",
      "primary_sources": [
        "Jones, E. E., & Pittman, T. S. (1982). Toward a general theory of strategic self-presentation. In J. Suls (Ed.), Psychological Perspectives on the Self (Vol. 1, pp. 231-262). Lawrence Erlbaum Associates.",
        "Fein, S. (1996). Effects of suspicion on attributional thinking and the correspondence bias. Journal of Personality and Social Psychology, 70(6), 1164-1184.",
        "Bond, C. F., Jr., & DePaulo, B. M. (2006). Accuracy of deception judgments. Personality and Social Psychology Review, 10(3), 214-234."
      ],
      "limitations": [
        "A acurácia humana na detecção de engano sem evidência objetiva situa-se próxima ao acaso (~54% segundo Bond & DePaulo, 2006).",
        "Suspeição excessiva sem critério objetivo eleva falsos positivos e degrada cooperação legítima."
      ],
      "hitl_implication": "Substituir inferência subjetiva de intenções por evidência verificável (hashes SHA-256, origem documentada e declaração explícita de independent_review) em docs/E01-OPERATOR-INTAKE.md.",
      "non_anthropomorphism_boundary": "Falhas de especificação ou reward hacking em software decorrem de função-objetivo e dados de treino, não de intenção oculta consciente ou malícia subjetiva (HCADG-I09, HCADG-I11, HCADG-I12).",
      "loop_boundary_non_duplication": "Trata de incentivos humanos na revisão HITL sem duplicar detecção de spoofing multiagente em -HLgDCodlg0 (social_scale_benchmark.py) nem dF3ZN4wllP0 ou _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I11", "HCADG-I12"]
    },
    {
      "id": "SC-08",
      "topic": "Dinâmicas de grupo na comunicação",
      "canonical_label": "Group dynamics",
      "construct": "Mecanismos comunicativos intragrupo — viés de informação compartilhada (hidden profile), polarização deliberativa e segurança psicológica — que determinam se evidências minoritárias circulam em comitês humanos.",
      "primary_sources": [
        "Stasser, G., & Titus, W. (1985). Pooling of unshared information in group decision making: Biased information sampling during discussion. Journal of Personality and Social Psychology, 48(6), 1467-1478.",
        "Edmondson, A. (1999). Psychological safety and learning behavior in work teams. Administrative Science Quarterly, 44(2), 350-383.",
        "Sunstein, C. R. (2002). The law of group polarization. Journal of Political Philosophy, 10(2), 175-195."
      ],
      "limitations": [
        "O efeito de perfil oculto varia conforme tamanho do grupo, formato de coleta pré-reunião e distribuição de especialidade.",
        "Segurança psicológica requer liderança consistente e não elimina conflitos estruturais de incentivo."
      ],
      "hitl_implication": "Coletar pareceres escritos individuais antes da deliberação conjunta e manter registros rastreáveis em docs/E01-OPERATOR-INTAKE.md para impedir supressão de evidências minoritárias.",
      "non_anthropomorphism_boundary": "Topologias multiagente e agregação de votos em social_scale_benchmark.py são protocolos distribuídos formais, sem segurança psicológica nem polarização identitária humana (HCADG-I08, HCADG-I09, HCADG-I13).",
      "loop_boundary_non_duplication": "Aprofunda circulação de informação em comitês humanos sem duplicar HF-08 (dF3ZN4wllP0) nem benchmarks multiagente de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I13"]
    },
    {
      "id": "SC-09",
      "topic": "Pressão de pares",
      "canonical_label": "Peer pressure",
      "construct": "Influência social normativa e informacional exercida por colegas humanos sobre o julgamento individual, capaz de induzir adesão pública contrária à evidência observada.",
      "primary_sources": [
        "Deutsch, M., & Gerard, H. B. (1955). A study of normative and informational social influences upon individual judgment. Journal of Abnormal and Social Psychology, 51(3), 629-636.",
        "Cialdini, R. B., & Goldstein, N. J. (2004). Social influence: Compliance and conformity. Annual Review of Psychology, 55, 591-621.",
        "Bond, R., & Smith, P. B. (1996). Culture and conformity: A meta-analysis of studies using Asch's (1952b, 1956) line judgment task. Psychological Bulletin, 119(1), 111-137."
      ],
      "limitations": [
        "A magnitude da conformidade varia entre culturas e depende de anonimato e custo percebido de dissenso.",
        "Influência informacional pode ser útil quando há especialidade verificável, exigindo separação frente à pressão normativa pura."
      ],
      "hitl_implication": "Exigir registro nominal de decisão, justificativa documental e bloqueio HOLD em docs/E01-OPERATOR-INTAKE.md quando independent_review for false, mitigando pressão por aprovação rápida.",
      "non_anthropomorphism_boundary": "Convergência em consenso bizantino ou colapso de diversidade em ensembles (societal_sycophancy_collapse) é análogo funcional computacional, não pressão social normativa humana (HCADG-I08, HCADG-I10, HCADG-I14).",
      "loop_boundary_non_duplication": "Complementa HF-08 (dF3ZN4wllP0) na supervisão HITL sem duplicar métricas de quórum ou sycophancy algorítmica de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I14"]
    },
    {
      "id": "SC-10",
      "topic": "Complacência interpessoal / agradar em excesso",
      "canonical_label": "People-pleasing",
      "construct": "Tendência comportamental humana de priorizar aprovação social, pertencimento e evitação de conflito imediato acima da discordância fundamentada ou da verificação crítica.",
      "primary_sources": [
        "Leary, M. R., & Kowalski, R. M. (1990). Impression management: A literature review and two-component model. Psychological Bulletin, 107(1), 34-47.",
        "Baumeister, R. F., & Leary, M. R. (1995). The need to belong: Desire for interpersonal attachments as a fundamental human motivation. Psychological Bulletin, 117(3), 497-529.",
        "Milgram, S. (1963). Behavioral study of obedience. Journal of Abnormal and Social Psychology, 67(4), 371-378."
      ],
      "limitations": [
        "People-pleasing agrupa subconstrutos distintos como gerenciamento de impressão, deferência à autoridade e evitação de conflito.",
        "Comportamento conciliatório pode refletir cooperação legítima ou submissão imprópria conforme o risco decisório."
      ],
      "hitl_implication": "Oferecer opções explícitas de REJECT e REQUEST_CHANGES com igual custo ergonômico a APPROVE em docs/E01-OPERATOR-INTAKE.md, reduzindo aquiescência social e aprovação reflexiva.",
      "non_anthropomorphism_boundary": "Sycophancy em modelos de linguagem decorre de otimização por preferência humana (RLHF), não de necessidade psicológica de pertencimento ou medo de rejeição social (HCADG-I09, HCADG-I11, HCADG-I12).",
      "loop_boundary_non_duplication": "Foca na aquiescência humana em auditoria HITL, preservando fronteira com HF-06 (dF3ZN4wllP0) e avaliações de sycophancy de modelos em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I09", "HCADG-I11", "HCADG-I12"]
    },
    {
      "id": "SC-11",
      "topic": "Persona vs. Autenticidade e Limites",
      "canonical_label": "Persona vs Authenticity & Boundaries",
      "construct": "Tensão humana entre desempenho de papel social (front stage / trabalho emocional) e coerência autêntica com valores, capacidades reais e limites operacionais do indivíduo.",
      "primary_sources": [
        "Goffman, E. (1959). The Presentation of Self in Everyday Life. Doubleday.",
        "Hochschild, A. R. (1983). The Managed Heart: Commercialization of Human Feeling. University of California Press.",
        "Kernis, M. H., & Goldman, B. M. (2006). A multicomponent conceptualization of authenticity: Theory and research. Advances in Experimental Social Psychology, 38, 283-357."
      ],
      "limitations": [
        "Autenticidade não equivale à ausência de papel profissional; papéis claros são necessários para responsabilização institucional.",
        "Impactos do trabalho emocional variam conforme autonomia decisória e suporte organizacional."
      ],
      "hitl_implication": "Legitimar estados INDETERMINATE e NAO_DEMONSTRADO sem pressionar operadores a performar certeza artificial, registrando papéis explícitos em docs/E01-OPERATOR-INTAKE.md.",
      "non_anthropomorphism_boundary": "Sistemas computacionais não possuem identidade autêntica nem persona vivida; configurações de estilo em system prompt são parâmetros textuais sem subjetividade (HCADG-I08, HCADG-I12, HCADG-I13).",
      "loop_boundary_non_duplication": "Distingue papel comunicativo humano de autoconsciência metacognitiva (HF-09 em dF3ZN4wllP0) e de identidade criptográfica de workload em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I12", "HCADG-I13"]
    },
    {
      "id": "SC-12",
      "topic": "Projeção em desacordos",
      "canonical_label": "Projection in Disagreement",
      "construct": "Tendência cognitivo-social humana em conflitos de atribuir aos outros as próprias premissas, vieses ou motivações (efeito do falso consenso e realismo ingênuo), superestimando a própria objetividade.",
      "primary_sources": [
        "Ross, L., Greene, D., & House, P. (1977). The 'false consensus effect': An egocentric bias in social perception and attribution processes. Journal of Experimental Social Psychology, 13(3), 279-301.",
        "Pronin, E., Gilovich, T., & Ross, L. (2004). Objectivity in the eye of the beholder: Divergent perceptions of bias in self versus others. Psychological Review, 111(3), 781-799.",
        "Nickerson, R. S. (1999). How we know—and sometimes misjudge—what others know: Imputing one's own knowledge to others. Psychological Bulletin, 125(6), 737-759."
      ],
      "limitations": [
        "A intensidade do realismo ingênuo cresce sob polarização grupal e diminui quando há oráculos técnicos objetivos.",
        "Consciência abstrata do viés não o elimina sem procedimentos estruturados de verificação."
      ],
      "hitl_implication": "Arbitrar desacordos sobre prontidão ou evidência em docs/E01-OPERATOR-INTAKE.md por artefatos verificáveis (digests SHA-256, logs e critérios pré-registrados), mantendo HOLD até resolução objetiva.",
      "non_anthropomorphism_boundary": "Divergência entre classificadores ou priors estatísticos em software é diferença matemática de distribuição, não projeção psicológica nem ponto cego egocêntrico (HCADG-I08, HCADG-I09, HCADG-I14).",
      "loop_boundary_non_duplication": "Trata de atribuição interpessoal em desacordos HITL sem duplicar heurísticas individuais (HF-01 em dF3ZN4wllP0) nem arbitragem formal de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I09", "HCADG-I14"]
    },
    {
      "id": "SC-13",
      "topic": "Confiança",
      "canonical_label": "Trust",
      "construct": "Disposição humana de aceitar vulnerabilidade diante de outra parte ou sistema com base em percepções de competência, benevolência e integridade ou confiabilidade calibrada em automação (appropriate reliance).",
      "primary_sources": [
        "Mayer, R. C., Davis, J. H., & Schoorman, F. D. (1995). An integrative model of organizational trust. Academy of Management Review, 20(3), 709-734.",
        "Lee, J. D., & See, K. A. (2004). Trust in automation: Designing for appropriate reliance. Human Factors, 46(1), 50-80.",
        "Hoff, K. A., & Bashir, M. (2015). Trust in automation: Integrating empirical evidence on factors that influence trust. Human Factors, 57(3), 407-434."
      ],
      "limitations": [
        "Confiança humana é assimétrica: degrada rapidamente após falhas visíveis e pode ser inflada por interfaces polidas.",
        "Confiança subjetiva do operador não prova confiabilidade objetiva do sistema."
      ],
      "hitl_implication": "Substituir confiança cega por verificação calibrada conforme docs/E01-OPERATOR-INTAKE.md (JSON válido não prova veracidade) e expor VERIFICADO, HOLD, INDETERMINATE e NAO_DEMONSTRADO.",
      "non_anthropomorphism_boundary": "Confiança criptográfica (trust root, assinatura digital) e confiança interpessoal humana são construtos independentes; software não possui benevolência nem integridade moral (HCADG-I08, HCADG-I11, HCADG-I14).",
      "loop_boundary_non_duplication": "Complementa complacência em automação (HF-01 em dF3ZN4wllP0) com calibração relacional sem duplicar trust roots criptográficos de -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I11", "HCADG-I14"]
    },
    {
      "id": "SC-14",
      "topic": "Gentileza e cooperação pró-social",
      "canonical_label": "Kindness",
      "construct": "Comportamento pró-social humano orientado ao respeito, cuidado e cooperação construtiva entre interlocutores, distinto de indulgência acrítica ou flexibilização de critérios de segurança.",
      "primary_sources": [
        "Curry, O. S., Rowland, L. A., Van Lissa, C. J., Zlotowitz, S., McAlaney, J., & Whitehouse, H. (2018). Happy to help? A systematic review and meta-analysis of the effects of performing acts of kindness on the well-being of the actor. Journal of Experimental Social Psychology, 76, 320-329.",
        "Penner, L. A., Dovidio, J. F., Piliavin, J. A., & Schroeder, D. A. (2005). Prosocial behavior: Multilevel perspectives. Annual Review of Psychology, 56, 365-392.",
        "Batson, C. D., & Powell, A. A. (2003). Altruism and prosocial behavior. In T. Millon & M. J. Lerner (Eds.), Handbook of Psychology, Vol. 5: Personality and Social Psychology (pp. 463-484). Wiley."
      ],
      "limitations": [
        "Efeitos de intervenções pró-sociais têm magnitude pequena a moderada e dependem de reciprocidade e contexto institucional.",
        "Cordialidade social pode ser confundida com leniência técnica na ausência de critérios explícitos de bloqueio."
      ],
      "hitl_implication": "Preservar tratamento respeitoso entre revisores humanos mantendo intacto o bloqueio fail-closed (REJECT, REQUEST_CHANGES, HOLD) em docs/E01-OPERATOR-INTAKE.md sem flexibilizar critérios por cortesia.",
      "non_anthropomorphism_boundary": "Polidez textual gerada por modelos computacionais é formatação de saída e não implica bondade, altruísmo nem cuidado afetivo genuíno (HCADG-I08, HCADG-I10, HCADG-I12).",
      "loop_boundary_non_duplication": "Separa cooperação interpessoal humana de reciprocidade evolutiva basal (HF-03 em dF3ZN4wllP0) e de cooperação algorítmica multiagente em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I12"]
    },
    {
      "id": "SC-15",
      "topic": "Limites interpessoais e operacionais",
      "canonical_label": "Boundaries",
      "construct": "Demarcações explícitas estabelecidas por agentes humanos para definir escopo de responsabilidade, privacidade informacional, autoridade decisória e condições de recusa legítima em interações sociais e organizacionais.",
      "primary_sources": [
        "Ashforth, B. E., Kreiner, G. E., & Fugate, M. (2000). All in a day's work: Boundaries and micro role transitions. Academy of Management Review, 25(3), 472-491.",
        "Petronio, S. (2002). Boundaries of Privacy: Dialectics of Disclosure. State University of New York Press.",
        "Nippert-Eng, C. E. (1996). Home and Work: Negotiating Boundaries through Everyday Life. University of Chicago Press."
      ],
      "limitations": [
        "Fronteiras de papel e privacidade são negociadas continuamente e sofrem erosão sob pressão de prazo ou ambiguidade organizacional.",
        "Limites puramente informais degradam sem respaldo institucional e controles técnicos de bloqueio."
      ],
      "hitl_implication": "Aplicar limites operacionais explícitos de docs/E01-OPERATOR-INTAKE.md: proibir credenciais/chaves nos registros, separar seleção de ambiente (ONB03) de preparação (ONB04) e não confundir aprovação documental com certificação técnica.",
      "non_anthropomorphism_boundary": "Fronteiras de permissão em software (sandbox, ActionGate, allowlist) são controles determinísticos de engenharia de segurança, apenas analogamente relacionados a limites psicológicos ou relacionais humanos (HCADG-I08, HCADG-I10, HCADG-I13, HCADG-I14).",
      "loop_boundary_non_duplication": "Fecha o escopo interpessoal/HITL de limites humanos sem duplicar HF-06/HF-08 (dF3ZN4wllP0) nem contenção de runtime e quarentena L10 em -HLgDCodlg0 e _0TopXg1-Tw.",
      "hcadg_invariants": ["HCADG-I08", "HCADG-I10", "HCADG-I13", "HCADG-I14"]
    }
  ]
}
```
<!-- SOCIAL-COMM-REGISTRY:END -->
