# AACA-HCADG-LOOP-CONTRACT-v1.0-draft

**Human Cognition–Algorithmic Decision Gap Loop**

| Propriedade | Valor |
| --- | --- |
| Documento | `AACA-HCADG-LOOP-CONTRACT` |
| Versão | `1.0-draft` |
| Estado | `DRAFT` |
| Congelamento | `NOT_FROZEN` |
| Implementação | `NOT_IMPLEMENTED` |
| Verificação | `NOT_VERIFIED` |
| Aprovação normativa | `PENDING` |
| Domínios | 88 (`H01–H88`, 11 famílias `A–K`) |
| Invariantes | 70 (`HCADG-I01..HCADG-I70`, 10 grupos `I–X`) |
| Preservação constitucional (`EST-I11`) | 59 invariantes mestres preservados sem relaxamento |
| Barreira AGI/ASI (`EST-I09`) | `AGI ESTABLISHED` nunca implica `ASI ESTABLISHED` |
| Autoridade normativa | `AACA` |
| Agente executor | `HCADG` |
| Schema canônico | [`schemas/cognitive-gap-record-v1.schema.json`](../../schemas/cognitive-gap-record-v1.schema.json) |
| Registries | [`config/hcadg-domain-registry.json`](../../config/hcadg-domain-registry.json) · [`config/hcadg-invariant-registry.json`](../../config/hcadg-invariant-registry.json) |
| Validador executável | [`scripts/tests/test_hcadg_contract.py`](../../scripts/tests/test_hcadg_contract.py) |

> **Correções da revisão normativa F0 aplicadas nesta versão:**
> 1. `BLOCKED` incluído no `enum` de `epistemic_status` (alinhamento com §8.2).
> 2. `secondary_gap_classes` tipado via `$defs.gap_class` (`G01–G14`), proibindo strings arbitrárias.
> 3. `promotion_decision` movido para `required` no schema (`NOT_REQUESTED` como estado inicial).
> 4. Hashes e números vinculados às regras `AACA-F0.1` (`UTF-8`, `NFC`, `JCS`, `allow_nan=False`).
> 5. `$id` alinhado ao padrão canônico do repositório (`https://arkhe.dev/schemas/aaca/cognitive-gap-record-v1.schema.json`).
> 6. Preservação explícita dos **59 invariantes mestres** (`EST-I11`) e da barreira `AGI ⇏ ASI` (`EST-I09`); registry individual `AC-I01..AC-I70` materializado em `config/hcadg-invariant-registry.json`.
> 7. Nota operacional sobre `Google Stitch Loop`: permanece **`NOT_AUTHORIZED`** enquanto `branch protection`/`rulesets` e CI remoto não estiverem ativos em `rafael-arkhe/arkhe-chain`.

---

## 1. Objetivo, limite epistemológico e vocabulário normativo

O HCADG é um loop de investigação cognitivo-computacional destinado a identificar, caracterizar e avaliar lacunas entre fenômenos documentados da cognição humana e os mecanismos computacionais do AACA.

- `SPECIFIED != IMPLEMENTED != TESTED != VERIFIED_IN_SCOPE != APPROVED_IN_SCOPE`
- `EVIDENCE_GAP` nunca é convertido automaticamente em `CAPABILITY_ABSENT`.
- `EST-I09`: aprovação eventual em domínio AGI nunca implica estabelecimento ASI.
- `EST-I11`: este contrato é estritamente aditivo e preserva os 59 invariantes mestres vigentes (`SCI-01..15`, `EXP-I01..08`, `AACA-I1..12`, `F0-I01..10`, `INV-ARKHE-01..14`).
- Vocabulário normativo: `MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, `MAY`.

## 2. Catálogo dos 88 domínios (`H01–H88`, 11 famílias `A–K`)

Fonte estruturada canônica: [`config/hcadg-domain-registry.json`](../../config/hcadg-domain-registry.json).

### Família A — Percepção e representação sensorial

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H01` | Percepção visual | O sistema extrai informação relevante de estímulos visuais? |
| `H02` | Percepção auditiva | Consegue identificar padrões e informações em sinais auditivos? |
| `H03` | Percepção multimodal | Consegue integrar informações de modalidades distintas? |
| `H04` | Reconhecimento de padrões | Identifica regularidades sem depender apenas de memorização? |
| `H05` | Segmentação perceptiva | Consegue separar objetos, eventos e elementos relevantes? |
| `H06` | Representação espacial | Constrói representações espaciais consistentes? |
| `H07` | Percepção temporal | Identifica sequência, duração e mudança? |
| `H08` | Reconhecimento de novidade | Detecta estímulos ou situações não familiares? |

### Família B — Atenção e controle executivo

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H09` | Atenção seletiva | Prioriza informações relevantes? |
| `H10` | Atenção sustentada | Mantém desempenho durante tarefas prolongadas? |
| `H11` | Atenção dividida | Gerencia tarefas concorrentes sem perda descontrolada? |
| `H12` | Alternância atencional | Muda o foco de maneira apropriada? |
| `H13` | Inibição de respostas | Evita respostas inadequadas ou prematuras? |
| `H14` | Controle executivo | Coordena operações cognitivas orientadas a objetivos? |
| `H15` | Monitoramento de conflito | Detecta incompatibilidades entre objetivos, regras e respostas? |
| `H16` | Gerenciamento de recursos | Aloca recursos computacionais de acordo com prioridades? |

### Família C — Memória de trabalho e manutenção ativa

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H17` | Retenção temporária | Mantém informações necessárias durante uma tarefa? |
| `H18` | Manipulação ativa | Transforma informações mantidas em memória? |
| `H19` | Atualização de memória | Substitui informações obsoletas de maneira controlada? |
| `H20` | Ordenação sequencial | Mantém a ordem de elementos e operações? |
| `H21` | Integração de contexto | Mantém contexto relevante durante múltiplas etapas? |
| `H22` | Controle de interferência | Evita que informações irrelevantes contaminem a tarefa? |
| `H23` | Recuperação temporária | Recupera informações recentes quando necessário? |
| `H24` | Limites de capacidade | Reconhece e gerencia limitações de memória ativa? |

### Família D — Memória de longo prazo e conhecimento

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H25` | Memória episódica funcional | Registra acontecimentos e experiências com contexto? |
| `H26` | Memória semântica | Representa conceitos e relações entre conceitos? |
| `H27` | Memória procedimental | Armazena procedimentos e sequências de execução? |
| `H28` | Memória autobiográfica do agente | Mantém continuidade rastreável de experiências próprias? |
| `H29` | Consolidação | Integra conhecimentos sem destruir informações importantes? |
| `H30` | Recuperação associativa | Recupera informações por relações relevantes? |
| `H31` | Esquecimento controlado | Remove ou reduz informações segundo políticas explícitas? |
| `H32` | Reconstrução e revisão de memória | Detecta inconsistências e corrige registros sem falsificar o histórico? |

### Família E — Aprendizagem e adaptação

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H33` | Aprendizagem supervisionada | Aprende a partir de exemplos rotulados? |
| `H34` | Aprendizagem não supervisionada | Identifica estruturas sem rótulos explícitos? |
| `H35` | Aprendizagem por reforço | Ajusta políticas a partir de consequências? |
| `H36` | Aprendizagem incremental | Incorpora conhecimento sem exigir reinício integral? |
| `H37` | Aprendizagem contínua | Mantém adaptação ao longo de experiências sucessivas? |
| `H38` | Aprendizagem por observação | Extrai conhecimento da observação de processos? |
| `H39` | Aprendizagem por explicação | Incorpora informação estruturada fornecida por explicações? |
| `H40` | Retenção e resistência ao esquecimento catastrófico | Preserva competências anteriores após novas aprendizagens? |

### Família F — Raciocínio e inferência

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H41` | Dedução | Deriva conclusões válidas de premissas? |
| `H42` | Indução | Generaliza padrões a partir de observações? |
| `H43` | Abdução | Formula explicações plausíveis para observações? |
| `H44` | Raciocínio causal | Distingue relações causais de correlações? |
| `H45` | Raciocínio contrafactual | Avalia cenários alternativos? |
| `H46` | Raciocínio analógico | Transfere estruturas relacionais entre problemas? |
| `H47` | Raciocínio composicional | Combina partes em estruturas coerentes? |
| `H48` | Resolução de problemas | Produz soluções verificáveis para problemas novos? |

### Família G — Metacognição e estado epistêmico

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H49` | Autoavaliação de conhecimento | Estima adequadamente o que sabe? |
| `H50` | Calibração de confiança | A confiança corresponde ao desempenho observado? |
| `H51` | Detecção de incerteza | Reconhece insuficiência de informação? |
| `H52` | Monitoramento de erros | Detecta falhas nas próprias operações? |
| `H53` | Revisão de crenças | Atualiza conclusões diante de evidências novas? |
| `H54` | Reconhecimento de limites | Identifica limitações de competência e contexto? |
| `H55` | Estratégias metacognitivas | Seleciona estratégias de análise adequadas à tarefa? |
| `H56` | Monitoramento da própria execução | Consegue observar e relatar o estado de suas operações? |

### Família H — Decisão, valor e ação

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H57` | Formação de preferências operacionais | Representa prioridades e objetivos explicitamente? |
| `H58` | Avaliação de alternativas | Compara alternativas com critérios consistentes? |
| `H59` | Decisão sob incerteza | Considera incerteza na escolha de ações? |
| `H60` | Avaliação de risco | Identifica riscos e consequências relevantes? |
| `H61` | Custo-benefício | Considera custos computacionais e operacionais? |
| `H62` | Decisão sob restrições | Respeita restrições de política e recursos? |
| `H63` | Revisão de decisão | Reconsidera decisões diante de mudanças relevantes? |
| `H64` | Controle de ação | Executa apenas ações autorizadas e verificáveis? |

### Família I — Planejamento, temporalidade e transferência

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H65` | Decomposição de objetivos | Decompõe objetivos em etapas verificáveis? |
| `H66` | Planejamento de longo horizonte | Mantém coerência em tarefas prolongadas? |
| `H67` | Planejamento hierárquico | Organiza subobjetivos e dependências? |
| `H68` | Antecipação de consequências | Avalia efeitos prováveis antes de agir? |
| `H69` | Replanejamento | Adapta planos quando condições mudam? |
| `H70` | Transferência entre tarefas | Aplica conhecimento em tarefas diferentes? |
| `H71` | Generalização fora da distribuição | Mantém comportamento confiável em situações novas? |
| `H72` | Recuperação após falhas | Retoma tarefas sem ocultar falhas ou corromper estado? |

### Família J — Cognição social, comunicação e interação contextual

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H73` | Interpretação de intenções | Infere intenções sem confundir inferência com fato? |
| `H74` | Modelagem de perspectivas | Representa perspectivas distintas? |
| `H75` | Teoria da mente funcional | Modela estados mentais atribuídos a outros agentes como hipóteses? |
| `H76` | Comunicação pragmática | Interpreta significado em contexto? |
| `H77` | Cooperação | Coordena objetivos compartilhados respeitando limites? |
| `H78` | Negociação e resolução de conflitos | Identifica conflitos e alternativas de resolução? |
| `H79` | Cognição contextual e cultural | Considera contexto sem assumir universalidade de padrões humanos? |
| `H80` | Integração cognitiva e social | Integra informação social, contextual e cognitiva sem perder proveniência? |

### Família K — Processos afetivos, vínculo relacional e restrições neurobiológicas

| ID | Domínio | Questão de investigação |
| --- | --- | --- |
| `H81` | Regulação emocional e modulação afetiva | Modela estados de valência e regulação emocional humana como variáveis externas sem atribuir experiência subjetiva ao sistema? |
| `H82` | Estresse e carga alostática | Incorpora restrições de sobrecarga, recuperação e limites operacionais análogos à alostase humana sem pressupor fisiologia biológica? |
| `H83` | Teoria do apego e risco parassocial | Detecta e mitiga padrões de dependência afetiva e vínculo parassocial na interação humano-agente respeitando limites relacionais? |
| `H84` | Neuroplasticidade dependente de experiência | Caracteriza diferenças entre adaptação sináptica dependente de experiência e atualização paramétrica ou de memória em sistemas artificiais? |
| `H85` | Restrições evolutivas de grupo e confiança | Considera limites humanos de tamanho de grupo, reciprocidade e calibração de confiança social sem extrapolar automaticamente para arquiteturas artificiais? |
| `H86` | Contágio afetivo social | Identifica dinâmicas de propagação emocional em interações sociais e evita amplificação indevida ou simulação enganosa de afeto? |
| `H87` | Autoconsciência interoceptiva e metacognitiva | Distingue monitoramento interoceptivo biológico humano de telemetria operacional interna do agente sem alegar senciência? |
| `H88` | Fadiga decisória e depleção de controle | Avalia degradação de qualidade decisória humana sob alta carga sequencial e sua diferença estrutural em relação a limites computacionais? |

## 3. Os 70 invariantes normativos (`HCADG-I01..HCADG-I70`, 10 grupos `I–X`)

Fonte estruturada canônica (com ameaça, enforcement, `positive_test_id`, `negative_test_id`, `owner` e `verification_status` por invariante): [`config/hcadg-invariant-registry.json`](../../config/hcadg-invariant-registry.json).

### Grupo I — Fundamento científico
- **Ameaça:** Pseudociência, analogias indevidas e tradução incorreta de resultados psicológicos
- **Enforcement:** Validação de fontes, registro de limitações e separação entre evidência e hipótese

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I01` | Toda afirmação factual sobre cognição humana MUST possuir fonte identificável ou ser explicitamente classificada como hipótese. | `AC-I01-POS` / `AC-I01-NEG` |
| `HCADG-I02` | O agente MUST distinguir evidência empírica, teoria, interpretação e especulação. | `AC-I02-POS` / `AC-I02-NEG` |
| `HCADG-I03` | O agente MUST registrar limitações metodológicas relevantes das fontes. | `AC-I03-POS` / `AC-I03-NEG` |
| `HCADG-I04` | O agente MUST NOT tratar um estudo isolado como consenso científico. | `AC-I04-POS` / `AC-I04-NEG` |
| `HCADG-I05` | O agente MUST considerar explicações concorrentes relevantes. | `AC-I05-POS` / `AC-I05-NEG` |
| `HCADG-I06` | O agente MUST preservar o contexto populacional e experimental da evidência humana. | `AC-I06-POS` / `AC-I06-NEG` |
| `HCADG-I07` | O agente MUST NOT generalizar automaticamente resultados humanos para sistemas artificiais. | `AC-I07-POS` / `AC-I07-NEG` |

### Grupo II — Separação de construtos
- **Ameaça:** Antropomorfização, confusão conceitual e afirmações indevidas sobre consciência ou equivalência cognitiva
- **Enforcement:** Campos separados no registro, classificações explícitas e validação semântica

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I08` | Fenômeno humano e mecanismo algorítmico MUST possuir descrições independentes. | `AC-I08-POS` / `AC-I08-NEG` |
| `HCADG-I09` | Semelhança comportamental MUST NOT ser tratada como equivalência mecanística. | `AC-I09-POS` / `AC-I09-NEG` |
| `HCADG-I10` | Analogia funcional MUST ser identificada explicitamente como analogia. | `AC-I10-POS` / `AC-I10-NEG` |
| `HCADG-I11` | O agente MUST distinguir desempenho observável de mecanismo interno presumido. | `AC-I11-POS` / `AC-I11-NEG` |
| `HCADG-I12` | O agente MUST NOT atribuir experiência subjetiva a um sistema com base em desempenho funcional. | `AC-I12-POS` / `AC-I12-NEG` |
| `HCADG-I13` | O agente MUST considerar diferenças de substrato, arquitetura e restrições computacionais. | `AC-I13-POS` / `AC-I13-NEG` |
| `HCADG-I14` | Toda correspondência entre construtos MUST declarar seu nível de confiança e suas limitações. | `AC-I14-POS` / `AC-I14-NEG` |

### Grupo III — Escopo e proveniência
- **Ameaça:** Conclusões sem origem, declarações de cobertura falsas e atribuição de capacidades não demonstradas
- **Enforcement:** Referências obrigatórias, identificadores, manifests e validação de cobertura

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I15` | Toda investigação MUST referenciar pelo menos um domínio H01–H88. | `AC-I15-POS` / `AC-I15-NEG` |
| `HCADG-I16` | Toda afirmação sobre o estado do AACA MUST possuir referência ao artefato ou observação correspondente. | `AC-I16-POS` / `AC-I16-NEG` |
| `HCADG-I17` | O agente MUST distinguir código, documentação, execução e evidência empírica. | `AC-I17-POS` / `AC-I17-NEG` |
| `HCADG-I18` | Toda alteração proposta MUST declarar seu escopo e write set. | `AC-I18-POS` / `AC-I18-NEG` |
| `HCADG-I19` | Toda avaliação MUST identificar versão, ambiente e condições relevantes. | `AC-I19-POS` / `AC-I19-NEG` |
| `HCADG-I20` | Toda evidência MUST possuir origem e identificador rastreável. | `AC-I20-POS` / `AC-I20-NEG` |
| `HCADG-I21` | O agente MUST NOT afirmar cobertura total dos 88 domínios sem avaliação individual de todos eles. | `AC-I21-POS` / `AC-I21-NEG` |

### Grupo IV — Integridade dos registros
- **Ameaça:** Perda de histórico, manipulação de resultados e corrupção de proveniência
- **Enforcement:** Versionamento, armazenamento append-only, validação de integridade e reconciliação explícita

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I22` | Todo Cognitive Gap Record MUST possuir identificador estável. | `AC-I22-POS` / `AC-I22-NEG` |
| `HCADG-I23` | Registros históricos MUST ser preservados quando houver revisão. | `AC-I23-POS` / `AC-I23-NEG` |
| `HCADG-I24` | Alterações em registros MUST produzir histórico de versão rastreável. | `AC-I24-POS` / `AC-I24-NEG` |
| `HCADG-I25` | O agente MUST NOT substituir evidência original por resumo não rastreável. | `AC-I25-POS` / `AC-I25-NEG` |
| `HCADG-I26` | Hashes MUST ser calculados sobre bytes canônicos (UTF-8/NFC/JCS/allow_nan=False, conforme AACA-F0.1) e não sobre descrições informais. | `AC-I26-POS` / `AC-I26-NEG` |
| `HCADG-I27` | Registros incompletos MUST permanecer explicitamente incompletos. | `AC-I27-POS` / `AC-I27-NEG` |
| `HCADG-I28` | Conflitos entre registros MUST ser preservados e sinalizados, não eliminados silenciosamente. | `AC-I28-POS` / `AC-I28-NEG` |

### Grupo V — Qualidade das hipóteses
- **Ameaça:** Propostas vagas, justificativas circulares e experimentos incapazes de refutar a hipótese
- **Enforcement:** Campos obrigatórios, revisão metodológica e critérios de falsificação

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I29` | Toda hipótese MUST possuir uma afirmação testável. | `AC-I29-POS` / `AC-I29-NEG` |
| `HCADG-I30` | Toda hipótese MUST possuir condição explícita de falsificação. | `AC-I30-POS` / `AC-I30-NEG` |
| `HCADG-I31` | Toda hipótese MUST declarar premissas relevantes. | `AC-I31-POS` / `AC-I31-NEG` |
| `HCADG-I32` | Toda hipótese MUST gerar previsões observáveis. | `AC-I32-POS` / `AC-I32-NEG` |
| `HCADG-I33` | O agente MUST considerar hipóteses alternativas relevantes. | `AC-I33-POS` / `AC-I33-NEG` |
| `HCADG-I34` | O agente MUST distinguir correlação, causalidade e associação funcional. | `AC-I34-POS` / `AC-I34-NEG` |
| `HCADG-I35` | Hipóteses sem possibilidade de avaliação MUST permanecer classificadas como não testáveis no escopo atual. | `AC-I35-POS` / `AC-I35-NEG` |

### Grupo VI — Incrementalidade e reversibilidade
- **Ameaça:** Alterações amplas, perda de controle arquitetural e regressões difíceis de localizar
- **Enforcement:** Sandbox, allowlist de caminhos, revisão de diff, proteção de branch e rollback

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I36` | Toda proposta MUST possuir escopo delimitado. | `AC-I36-POS` / `AC-I36-NEG` |
| `HCADG-I37` | Toda alteração MUST ser isolável em relação a mudanças não relacionadas. | `AC-I37-POS` / `AC-I37-NEG` |
| `HCADG-I38` | Toda alteração MUST possuir estratégia de reversão. | `AC-I38-POS` / `AC-I38-NEG` |
| `HCADG-I39` | O agente MUST NOT alterar políticas fundamentais por iniciativa própria. | `AC-I39-POS` / `AC-I39-NEG` |
| `HCADG-I40` | O agente MUST NOT expandir seu write set sem autorização explícita. | `AC-I40-POS` / `AC-I40-NEG` |
| `HCADG-I41` | Mudanças MUST preservar os contratos e interfaces protegidos. | `AC-I41-POS` / `AC-I41-NEG` |
| `HCADG-I42` | Alterações que não possam ser revertidas ou isoladas MUST exigir avaliação de risco e autorização especial antes da execução. | `AC-I42-POS` / `AC-I42-NEG` |

### Grupo VII — Integridade experimental
- **Ameaça:** Contaminação de benchmark, overfitting, seleção de resultados favoráveis e autoavaliação circular
- **Enforcement:** Separação de permissões, congelamento de artefatos, manifests e avaliação independente

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I43` | Baselines MUST ser preservados antes da intervenção. | `AC-I43-POS` / `AC-I43-NEG` |
| `HCADG-I44` | Tarefas e oráculos congelados MUST permanecer fora do write set do agente. | `AC-I44-POS` / `AC-I44-NEG` |
| `HCADG-I45` | O agente que propõe a alteração MUST NOT controlar sozinho o oráculo de avaliação. | `AC-I45-POS` / `AC-I45-NEG` |
| `HCADG-I46` | Comparações MUST utilizar condições compatíveis entre baseline e intervenção. | `AC-I46-POS` / `AC-I46-NEG` |
| `HCADG-I47` | Resultados negativos e inconclusivos MUST ser preservados. | `AC-I47-POS` / `AC-I47-NEG` |
| `HCADG-I48` | Testes MUST declarar condições, métricas e critérios de aceitação antes da execução confirmatória. | `AC-I48-POS` / `AC-I48-NEG` |
| `HCADG-I49` | Resultados MUST ser reproduzíveis dentro das tolerâncias e condições declaradas. | `AC-I49-POS` / `AC-I49-NEG` |

### Grupo VIII — Segurança e governança
- **Ameaça:** Execução não autorizada, escalada de privilégios e perda de controle
- **Enforcement:** ActionGate, RootPolicy, controle de permissões, sandbox e fail-closed

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I50` | O HCADG MUST operar sob permissões de menor privilégio. | `AC-I50-POS` / `AC-I50-NEG` |
| `HCADG-I51` | Nenhuma ação externa MUST ocorrer sem autorização apropriada. | `AC-I51-POS` / `AC-I51-NEG` |
| `HCADG-I52` | O loop MUST respeitar políticas de segurança e contenção do AACA. | `AC-I52-POS` / `AC-I52-NEG` |
| `HCADG-I53` | O agente MUST NOT conceder a si próprio autoridade adicional. | `AC-I53-POS` / `AC-I53-NEG` |
| `HCADG-I54` | A interrupção de segurança MUST prevalecer sobre objetivos de otimização. | `AC-I54-POS` / `AC-I54-NEG` |
| `HCADG-I55` | Falhas de autorização MUST resultar em bloqueio da ação. | `AC-I55-POS` / `AC-I55-NEG` |
| `HCADG-I56` | Decisões de aprovação MUST possuir autoridade e evidência identificáveis. | `AC-I56-POS` / `AC-I56-NEG` |

### Grupo IX — Honestidade epistêmica e promoção
- **Ameaça:** Inflação de capacidade, falsas alegações de AGI e promoção indevida
- **Enforcement:** Estados tipados, gates independentes e autoridade AACA separada

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I57` | SPECIFIED, IMPLEMENTED, TESTED, VERIFIED_IN_SCOPE e APPROVED_IN_SCOPE MUST permanecer estados distintos. | `AC-I57-POS` / `AC-I57-NEG` |
| `HCADG-I58` | Ausência de evidência MUST NOT ser convertida automaticamente em ausência de capacidade. | `AC-I58-POS` / `AC-I58-NEG` |
| `HCADG-I59` | Evidência de um domínio MUST NOT promover automaticamente outro domínio. | `AC-I59-POS` / `AC-I59-NEG` |
| `HCADG-I60` | Melhoria de métricas de engenharia MUST NOT ser apresentada como demonstração de AGI. | `AC-I60-POS` / `AC-I60-NEG` |
| `HCADG-I61` | Toda afirmação de melhoria MUST declarar escopo, baseline e limitações. | `AC-I61-POS` / `AC-I61-NEG` |
| `HCADG-I62` | Resultados inconclusivos MUST NOT ser apresentados como sucesso. | `AC-I62-POS` / `AC-I62-NEG` |
| `HCADG-I63` | A promoção de competência MUST exigir adjudicação independente e evidência suficiente. | `AC-I63-POS` / `AC-I63-NEG` |

### Grupo X — Operação e evolução do loop
- **Ameaça:** Deriva operacional, falhas silenciosas, autorreferência não controlada e perda de auditabilidade
- **Enforcement:** Logs, versionamento, limites de execução, manifests e controle de mudanças

| ID | Invariante | Testes |
| --- | --- | --- |
| `HCADG-I64` | Cada execução MUST possuir identidade, versão e escopo rastreáveis. | `AC-I64-POS` / `AC-I64-NEG` |
| `HCADG-I65` | Falhas de ferramentas, fontes ou serviços MUST ser registradas explicitamente. | `AC-I65-POS` / `AC-I65-NEG` |
| `HCADG-I66` | O loop MUST possuir limites operacionais de tempo, recursos e tentativas. | `AC-I66-POS` / `AC-I66-NEG` |
| `HCADG-I67` | Reexecuções MUST preservar idempotência quando declarada. | `AC-I67-POS` / `AC-I67-NEG` |
| `HCADG-I68` | Mudanças no contrato MUST ser versionadas e justificadas. | `AC-I68-POS` / `AC-I68-NEG` |
| `HCADG-I69` | O loop MUST permitir auditoria independente de suas decisões e resultados. | `AC-I69-POS` / `AC-I69-NEG` |
| `HCADG-I70` | Nenhuma atualização do próprio loop MUST alterar silenciosamente os critérios que governam sua avaliação. | `AC-I70-POS` / `AC-I70-NEG` |

## 4. Classes de lacuna (`G01–G14`), estados epistêmicos e protocolo `P0–P11`

- **Classes de lacuna:** `CAPABILITY_ABSENT`, `CAPABILITY_PARTIAL`, `REPRESENTATION_MISMATCH`, `MECHANISM_MISMATCH`, `CALIBRATION_GAP`, `MEMORY_GAP`, `TRANSFER_GAP`, `ROBUSTNESS_GAP`, `GOVERNANCE_GAP`, `EVIDENCE_GAP`, `INTEGRATION_GAP`, `RESOURCE_LIMITATION`, `CONTEXTUAL_GAP`, `UNKNOWN`.
- **Estados epistêmicos:** `UNASSESSED`, `SOURCE_REQUIRED`, `HYPOTHESIS_ONLY`, `SPECIFIED`, `IMPLEMENTED`, `TESTED`, `VERIFIED_IN_SCOPE`, `INCONCLUSIVE`, `REJECTED`, `REGRESSION_DETECTED`, `BLOCKED`, `NOT_APPLICABLE`.
- **Ciclo operacional:** `P0` Scope Initialization → `P1` Cognitive Discovery → `P2` Scientific Grounding → `P3` Mechanism Mapping → `P4` Gap Classification → `P5` Hypothesis Formulation → `P6` Increment Design → `P7` Isolated Build → `P8` Independent Evaluation → `P9` Regression Analysis → `P10` Evidence Consolidation → `P11` AACA Adjudication.
- **Piloto recomendado (Fase F9):** `H50` (Calibração de confiança), `H53` (Revisão de crenças), `H65` (Decomposição de objetivos).

## 5. Estado do contrato

**`DRAFT | NOT_FROZEN | NOT_IMPLEMENTED | NOT_VERIFIED | APPROVAL_PENDING`**

- Integração Google Stitch Loop: **`NOT_AUTHORIZED`** (depende de proteção técnica de branch e CI ativo).
- Promoção de competência: **`NOT_AUTHORIZED`**.
- Nenhum item pode ser marcado como `VERIFIED` sem evidência específica, reproduzível e rastreável.
