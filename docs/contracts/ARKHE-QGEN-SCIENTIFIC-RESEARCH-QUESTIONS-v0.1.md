# ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1 — Perguntas Científicas Testáveis e Falsificáveis

- **document_id:** `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`
- **architecture_ref:** `ARKHE-QGEN-QUANTUM-GENOMICS-ARCHITECTURE-v0.1`
- **loop_canonico:** `5AbRU8ztsm4` — `ARKHE-QGEN — Quantum Genomics & Molecular Observatory (QG-I01..I10)`
- **repositorio_canonico:** `rafael-arkhe/arkhe-chain`
- **teste_consumidor:** `tests/test_arkhe_qgen_research_questions_contract.py`
- **idioma:** `pt-BR`
- **proximo_artefato_recomendado:** `ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`

---

## 1. Princípio Estruturante e Cabeçalho de Travas de Não-Autorização

> **Princípio Estruturante Obrigatório:** **`Integração de infraestrutura ≠ equivalência científica`**

A coexistência de componentes de genômica clássica, computação quântica/híbrida, química quântica molecular, inteligência artificial e trilha de evidência em uma mesma infraestrutura **não** implica equivalência científica entre domínios, **não** demonstra vantagem quântica, **não** substitui evidência experimental e **não** autoriza implementação, execução experimental ou uso de dados genômicos humanos.

### 1.1 Bloco Normativo Legível por Máquina (Travas de Não-Autorização)

```text
DOCUMENT_ID=ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1
ARCHITECTURE_REF=ARKHE-QGEN-QUANTUM-GENOMICS-ARCHITECTURE-v0.1
STATUS=RESEARCH_QUESTIONS_SPECIFIED_DRAFT
ESTADO=ARCHITECTURE_DRAFT
SPECIFICATION=PROPOSED
LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW
LITERATURE_REVIEW_QUALIFIER=TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW
IMPLEMENTATION=NOT_AUTHORIZED
EXPERIMENTS=NOT_AUTHORIZED
TESTS=NOT_RUN
CLASSICAL_BASELINE=NOT_IMPLEMENTED
QUANTUM_EXPERIMENTS=NOT_AUTHORIZED
MOLECULAR_SIMULATION=NOT_AUTHORIZED
AI_INTEGRATION=NOT_AUTHORIZED
HUMAN_GENOMIC_DATA=NOT_AUTHORIZED
EXPERIMENTAL_RESULTS=NONE
EXPERIMENTAL_VALIDATION=NOT_ESTABLISHED
QUANTUM_ADVANTAGE=NOT_DEMONSTRATED
INDEPENDENT_REPRODUCTION=NOT_PERFORMED
HOMOLOGATION=NOT_ESTABLISHED
FREEZE=NOT_AUTHORIZED
```

### 1.2 Regra de Enforcement *Fail-Closed* (`INDETERMINATE`)

Qualquer entrada obrigatória ausente, trava normativa relaxada ou omitida, identidade não verificada, consentimento incompatível ou proveniência incompleta **impede promoção de estado** e gera obrigatoriamente o veredito **`INDETERMINATE`**. Nenhuma etapa subsequente (implementação, experimento computacional, experimento em hardware quântico, simulação molecular, integração de IA ou processamento de dados humanos) pode ser desbloqueada por inferência implícita, ausência de erro ou auto-relato.

---

## 2. Alinhamento com os 6 Domínios (`QG-1..QG-6`), 10 Invariantes (`QG-I01..I10`), 8 Contratos e 4 Estados de Backend

### 2.1 Os 6 Domínios Canônicos (`QG-1`–`QG-6`)

| Domínio | Nome | Escopo Normativo e Padrões |
| --- | --- | --- |
| `QG-1` | Genômica Clássica | Módulos `GEN-01..08`; baseline operacional e referência obrigatória para todas as comparações. Formatos e padrões suportados: `FASTA`, `FASTQ`, `SAM/BAM`, `CRAM`, `VCF/BCF`, `BED` e especificações `GA4GH` (incluindo `GA4GH VRS v2.0`). |
| `QG-2` | Genômica Quântica/Híbrida | Módulos `QNT-01..08`; governado pelo gate científico obrigatório **`QNT-08`** com métrica de tempo ponta a ponta `T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`. **É estritamente proibido usar número de qubits como substituto de desempenho científico ou computacional.** |
| `QG-3` | Química Quântica Molecular | Módulos `MOL-01..08`; métodos `Hartree–Fock`, `DFT`, `Coupled Cluster`, seleção de espaço ativo e `VQE`. Fronteira física obrigatória: **fragmento ≠ cromossomo/célula/organismo** (resultados em fragmentos moleculares isolados não se extrapolam automaticamente para escalas celulares ou clínicas). |
| `QG-4` | IA & Integração Epistêmica | Módulos `AI-01..08`; *Cross-Domain Knowledge Graph* estritamente tipado seguindo a cadeia causal/epistêmica `GENOMIC_VARIANT → GENE → RNA → PROTEIN → MOLECULAR_STRUCTURE → INTERACTION → EXPERIMENTAL_EVIDENCE`, preservando separação entre hipótese gerada por IA e evidência experimental. |
| `QG-5` | Evidência & Reprodução | 5 domínios de armazenamento (dados brutos/referências imutáveis, artefatos de método/código versionados, registros de execução/telemetria, saídas científicas com digests e registros de avaliação independente), `Evidence Ledger` com cadeia `Input → Method → Execution → Output → Evaluation`, e conformidade obrigatória para dados humanos sob política **NIH Genomic Data Sharing (GDS)** e **LGPD Lei 13.709/2018 art. 11**. |
| `QG-6` | Observatório Científico | Painel auditável de resultados, limites conhecidos, hipóteses ativas, falhas, encerramentos negativos, incertezas quantificadas e maturidade científica classificada estritamente nos 7 estados normativos. |

### 2.2 Os 10 Invariantes Normativos (`QG-I01`–`QG-I10`)

| Invariante | Regra Normativa *Fail-Closed* |
| --- | --- |
| `QG-I01` | **Objetos distintos:** variantes genômicas, formulações matemáticas QUBO/HOBO, fragmentos moleculares, hipóteses de IA e evidências experimentais são objetos epistemicamente distintos e nunca equivalentes por mera coexistência na infraestrutura. |
| `QG-I02` | **Simulado ≠ hardware quântico:** resultados obtidos em simuladores clássicos ou métodos *quantum-inspired* nunca podem ser reportados como resultados de hardware quântico físico (`QUANTUM_HARDWARE`). |
| `QG-I03` | **IA ≠ evidência experimental:** predições, hipóteses ou pontuações produzidas por modelos de IA nunca equivalem a evidência experimental validada. |
| `QG-I04` | **Vantagem quântica exige comparação clássica justa:** nenhuma alegação de vantagem quântica é válida sem comparação justa, reproduzível e no mesmo problema contra baselines clássicos fortes e atualizados. |
| `QG-I05` | **Rastreabilidade total:** todo resultado científico deve manter trilha completa e verificável no `Evidence Ledger` (`Input → Method → Execution → Output → Evaluation`), incluindo versões, sementes, parâmetros, calibração e digests. |
| `QG-I06` | **Consentimento e acesso em dados humanos:** qualquer uso futuro de dados genômicos humanos exige autorização explícita, base legal, consentimento compatível e controle de acesso sob **LGPD Lei 13.709/2018 art. 11** e política **NIH GDS** (atualmente bloqueado por `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`). |
| `QG-I07` | **Correlação ≠ causalidade biológica:** associações estatísticas ou ligações no grafo `GENOMIC_VARIANT → ... → EXPERIMENTAL_EVIDENCE` não estabelecem causalidade biológica sem validação experimental independente. |
| `QG-I08` | **IA não aprova próprios resultados:** nenhum modelo ou agente de IA pode adjudicar, validar ou promover automaticamente suas próprias hipóteses ou saídas científicas. |
| `QG-I09` | **Hardware quântico opcional com fallback clássico:** toda arquitetura e fluxo científico deve operar integralmente com fallback clássico determinístico, sem dependência crítica de disponibilidade de QPU. |
| `QG-I10` | **Nenhuma saída autoriza automaticamente diagnóstico, tratamento ou intervenção:** nenhuma saída do `ARKHE-QGEN` autoriza automaticamente diagnóstico clínico, prescrição, tratamento ou intervenção externa via `ActionGate`. |

### 2.3 Os 8 Contratos da Família `ARKHE-QGEN`

1. **`ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`** (este documento) — Perguntas científicas testáveis e falsificáveis (`QGEN-SRQ-001..012`), travas de não-autorização e regras de decisão.
2. **`ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`** (próximo artefato recomendado) — Contrato de baseline clássico (`QG-1`, GIAB HG002 v5.0q, GA4GH VRS v2.0, formatos `FASTA`/`FASTQ`/`SAM/BAM`/`CRAM`/`VCF/BCF`/`BED`).
3. **`ARKHE-QGEN-QUANTUM-HYBRID-BENCHMARK-CONTRACT-v0.1`** — Contrato de formulação QUBO/HOBO, gate `QNT-08` (`T_total`), comparação contra CP-SAT/OR-Tools e separação estrita dos 4 estados de backend (`QG-2`).
4. **`ARKHE-QGEN-MOLECULAR-QUANTUM-CHEMISTRY-CONTRACT-v0.1`** — Contrato de química quântica molecular (`QG-3`: `Hartree–Fock`, `DFT`, `Coupled Cluster`, espaço ativo, `VQE`, 32 duplexes e efeitos de ambiente).
5. **`ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`** — Contrato do *Cross-Domain Knowledge Graph* tipado e calibração epistêmica de IA sob avaliação independente (`QG-4`, `QG-I03`, `QG-I07`, `QG-I08`).
6. **`ARKHE-QGEN-EVIDENCE-LEDGER-REPRODUCIBILITY-CONTRACT-v0.1`** — Contrato dos 5 domínios de armazenamento e da cadeia `Input → Method → Execution → Output → Evaluation` (`QG-5`, `QG-I05`).
7. **`ARKHE-QGEN-HUMAN-GENOMIC-PRIVACY-CONTRACT-v0.1`** — Contrato de governança, consentimento e acesso a dados humanos sob LGPD Lei 13.709/2018 art. 11 e política NIH GDS (`QG-5`, `QG-I06`).
8. **`ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1`** — Contrato de publicação de resultados, limites, falhas, incertezas, encerramentos negativos e máquina de 7 estados (`QG-6`, `QG-I10`).

### 2.4 Os 4 Estados Estritos de Backend

Todo experimento computacional futuro vinculado a `QG-2` ou `QG-3` deve declarar explicitamente exatamente um dos 4 estados de backend (em conformidade com `QG-I02` e `QG-I09`):

1. `CLASSICAL_SIMULATOR` — Simulador clássico ideal ou ruidoso executando em CPU/GPU convencional.
2. `QUANTUM_INSPIRED_CLASSICAL` — Algoritmo puramente clássico inspirado em formulações quânticas (ex.: *simulated annealing*, *tensor networks*, heurísticas clássicas sobre QUBO).
3. `QUANTUM_HARDWARE` — Execução física em unidade de processamento quântico (QPU ou *annealer* físico) com carimbo de calibração, ruído real e proveniência assinada.
4. `HYBRID_QUANTUM_CLASSICAL` — Fluxo acoplado entre otimizador/pré-pós-processamento clássico e chamadas reais a `QUANTUM_HARDWARE` (nunca confundido com `CLASSICAL_SIMULATOR`).

---

## 3. As 12 Perguntas Científicas Testáveis e Falsificáveis (`QGEN-SRQ-001`–`QGEN-SRQ-012`)

Todas as perguntas iniciam obrigatoriamente no estado **`HYPOTHESIS`** e permanecem bloqueadas para execução enquanto vigorarem as travas `IMPLEMENTATION=NOT_AUTHORIZED` e `EXPERIMENTS=NOT_AUTHORIZED`.

### Grupo P0 — Fundamentos (`QGEN-SRQ-001`–`QGEN-SRQ-002`)

#### `QGEN-SRQ-001` — Classical Genomics Reproducibility
- **ID:** `QGEN-SRQ-001`
- **Prioridade:** `P0`
- **Domínios:** `QG-1`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Um pipeline clássico determinístico de chamada e normalização de variantes sobre o benchmark público **GIAB HG002 v5.0q** usando representação canônica **GA4GH VRS v2.0** não alcança reprodutibilidade bit-a-bit / variante-a-variante entre execuções independentes sob ambiente conteinerizado fixado.
- **Hipótese alternativa (`H1`):** O pipeline clássico determinístico alcança reprodutibilidade verificável de chamada de variantes (`VCF/BCF` + identificadores `GA4GH VRS v2.0`) com digest idêntico no `Evidence Ledger` e métricas F1/precisão/revocação estáveis dentro de tolerância pré-registrada.
- **Critérios de falsificação:** Divergência não explicada de chamadas de variantes em regiões de alta confiança do GIAB HG002 v5.0q, falha na normalização canônica `GA4GH VRS v2.0` ou quebra de rastreabilidade `Input → Method → Execution → Output → Evaluation`.
- **Baseline clássico obrigatório:** Alinhamento e chamada de variantes clássicos padronizados sobre `FASTA`/`FASTQ`/`BAM`/`CRAM`/`VCF`/`BED` com conjunto de verdade GIAB HG002 v5.0q e normalização `GA4GH VRS v2.0`.
- **Métricas quantitativas:** F1-score, precisão e revocação para SNPs e Indels (estratificados por região `BED`), taxa de concordância de identificadores `GA4GH VRS v2.0` (meta: `100%`), variância inter-execução (`0` divergências em modo determinístico) e tempo de parede ponta a ponta.
- **Escopo e limites:** Restrito a dados públicos de referência (GIAB HG002 v5.0q); não envolve dados clínicos privados nem autoriza interpretação diagnóstica (`QG-I10`).
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-002` — Difficult Genomic Assembly Regions
- **ID:** `QGEN-SRQ-002`
- **Prioridade:** `P0`
- **Domínios:** `QG-1`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I04`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** A caracterização quantitativa de regiões genômicas difíceis (regiões repetitivas, duplicações segmentares, variações estruturais e montagem *de novo*) no baseline clássico não identifica gargalos combinatórios bem definidos e mensuráveis que justifiquem investigação de formulações alternativas.
- **Hipótese alternativa (`H1`):** A estratificação clássica delimita quantitativamente subproblemas de montagem *de novo* e resolução de variações estruturais com métricas de erro, fragmentação e custo computacional reproduzíveis, estabelecendo o teto e o piso de referência para `QG-2`.
- **Critérios de falsificação:** Incapacidade de reproduzir taxas de erro de montagem (*switch/hamming error*, *misassemblies*) ou ausência de diferença mensurável entre regiões de alta confiança e regiões repetitivas/estruturais.
- **Baseline clássico obrigatório:** Montadores clássicos modernos de grafo de sobreposição/de Bruijn e chamadores clássicos de variações estruturais avaliados sobre regiões estratificadas (`BED`) de referência pública.
- **Métricas quantitativas:** NG50/N50, taxa de *misassemblies*, precisão/revocação em variações estruturais (SV), taxa de erro de faseamento (*switch error rate*), memória de pico e tempo de parede.
- **Escopo e limites:** Caracterização estritamente clássica de limites do estado da arte; não pressupõe que regiões difíceis sejam resolvíveis por computação quântica.
- **Estado inicial:** `HYPOTHESIS`

### Grupo P1 — Otimização Quântica (`QGEN-SRQ-003`–`QGEN-SRQ-006`)

#### `QGEN-SRQ-003` — QUBO/HOBO Formulation
- **ID:** `QGEN-SRQ-003`
- **Prioridade:** `P1`
- **Domínios:** `QG-2`, `QG-1`, `QG-5`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I02`, `QG-I04`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** A tradução de subproblemas genômicos (ex.: montagem de contigs, *haplotype phasing* ou seleção de características) para formulações QUBO/HOBO não preserva equivalência matemática com o problema genômico original ou incorre em sobrecarga de variáveis auxiliares e *minor-embedding* que inviabiliza instâncias biologicamente relevantes.
- **Hipótese alternativa (`H1`):** Existe formulação QUBO/HOBO matematicamente verificável cujo mínimo global corresponde à solução ótima do subproblema genômico original, com crescimento de variáveis, pesos de penalidade e custo de *embedding* quantificados e auditáveis.
- **Critérios de falsificação:** Violação de equivalência entre ótimo da QUBO/HOBO e solução factível do problema genômico (`FORMULATION_INVALID`), explosão quadrática/exponencial de qubits lógicos/físicos sem ganho estrutural ou sensibilidade patológica a constantes de penalidade.
- **Baseline clássico obrigatório:** Formulação exata de Programação Linear Inteira Mista (MILP) / Programação por Restrições (`CP-SAT`/`OR-Tools`) sobre as mesmas instâncias de teste.
- **Métricas quantitativas:** Taxa de preservação de factibilidade e otimalidade (`%`), razão de variáveis auxiliares por variável original, densidade da matriz `Q`, overhead de *minor-embedding* (*chain length* médio/máximo) e tempo `T_preparação + T_codificação` sob `QNT-08`.
- **Escopo e limites:** Instâncias sintéticas controladas e subinstâncias extraídas do baseline `QGEN-SRQ-002`; equivalência matemática de subproblema não implica utilidade genômica em escala de genoma inteiro.
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-004` — Quantum Annealing vs CP-SAT/OR-Tools
- **ID:** `QGEN-SRQ-004`
- **Prioridade:** `P1`
- **Domínios:** `QG-2`, `QG-1`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I02`, `QG-I04`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Sob o gate científico `QNT-08` (`T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`), o *Quantum Annealing* (em `QUANTUM_HARDWARE` ou `HYBRID_QUANTUM_CLASSICAL`) não supera solvers clássicos fortes como **CP-SAT/OR-Tools** em qualidade de solução ou tempo até a solução alvo (*time-to-solution*).
- **Hipótese alternativa (`H1`):** Existe regime de instâncias claramente delimitado no qual *Quantum Annealing* real supera **CP-SAT/OR-Tools** em qualidade de solução ou `T_total` com significância estatística e reprodutibilidade independente, sem omissão de custos de preparação, codificação ou pós-processamento.
- **Critérios de falsificação:** `CP-SAT/OR-Tools` iguala ou supera o *annealer* em `T_total` ou *optimality gap* (`CLASSICAL_METHOD_SUPERIOR` / `NO_ADVANTAGE_DEMONSTRATED`), ou o desempenho reportado depender de excluir `T_preparação`/`T_codificação`/`T_pós-processamento`.
- **Baseline clássico obrigatório:** **CP-SAT/OR-Tools** (e *simulated annealing* / *tabu search* como referência `QUANTUM_INSPIRED_CLASSICAL`) configurados com orçamento de tempo equivalente e sem restrição artificial.
- **Métricas quantitativas:** `T_total` decomposto nas 5 parcelas de `QNT-08`, *time-to-solution* (`TTS_99`), *optimality gap* relativo ao ótimo clássico, taxa de soluções factíveis e intervalos de confiança multi-semente.
- **Escopo e limites:** Proibição absoluta de usar número de qubits como métrica de vantagem; distinção estrita entre `CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE` e `HYBRID_QUANTUM_CLASSICAL`.
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-005` — Gate-Based VQE/QAOA
- **ID:** `QGEN-SRQ-005`
- **Prioridade:** `P1`
- **Domínios:** `QG-2`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I02`, `QG-I04`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Algoritmos variacionais baseados em portas (`VQE`/`QAOA`) para subproblemas genômicos não atingem viabilidade operacional competitiva devido à profundidade de circuito, ruído de portas de dois qubits, *barren plateaus*, sobrecarga de mitigação de erros e `T_total` sob `QNT-08`.
- **Hipótese alternativa (`H1`):** Circuitos `VQE`/`QAOA` de profundidade controlada com mitigação calibrada convergem de forma reproduzível e competitiva em simulação ruidosa (`CLASSICAL_SIMULATOR`) e em QPU física (`QUANTUM_HARDWARE`), mantendo transparência completa do custo `T_total`.
- **Critérios de falsificação:** Divergência entre simulação ideal e ruidosa sem recuperação por mitigação, custo `T_mitigação` e contagem de *shots* dominando `T_total` sem ganho sobre o baseline clássico (`NO_ADVANTAGE_DEMONSTRATED`), ou perda de fidelidade em hardware real.
- **Baseline clássico obrigatório:** Solvers clássicos exatos e heurísticos (`CP-SAT/OR-Tools`, *branch-and-bound*, otimização contínua clássica) no mesmo conjunto de instâncias.
- **Métricas quantitativas:** Profundidade de circuito transpilado, contagem de portas de 2 qubits, número de *shots*, erro após mitigação, taxa de convergência do otimizador clássico, razão de aproximação e `T_total` completo (`QNT-08`).
- **Escopo e limites:** Separação estrita entre resultados de simulador ideal/ruidoso (`CLASSICAL_SIMULATOR`) e hardware físico (`QUANTUM_HARDWARE`), conforme `QG-I02` e `schemas/quantum-execution-envelope.schema.json`.
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-006` — QML vs DNA Foundation Models/CNNs/XGBoost/LogReg
- **ID:** `QGEN-SRQ-006`
- **Prioridade:** `P1`
- **Domínios:** `QG-2`, `QG-4`, `QG-1`, `QG-5`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I02`, `QG-I03`, `QG-I04`, `QG-I05`, `QG-I08`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Modelos de Aprendizado de Máquina Quântico (*Quantum Machine Learning* — QML, incluindo *quantum kernels* e circuitos variacionais) não superam baselines clássicos fortes (**DNA Foundation Models**, **CNNs**, **XGBoost** e **Regressão Logística / LogReg**) em tarefas genômicas supervisionadas quando avaliados com validação cruzada rigorosa e custo `T_total`.
- **Hipótese alternativa (`H1`):** Modelos QML demonstram ganho estatisticamente significativo de generalização, eficiência amostral ou calibração sobre todos os baselines clássicos fortes no mesmo particionamento de dados sem vazamento (*data leakage*).
- **Critérios de falsificação:** Igualdade estatística ou inferioridade frente a `LogReg`, `XGBoost`, `CNNs` ou `DNA Foundation Models` (`CLASSICAL_METHOD_SUPERIOR` / `NO_ADVANTAGE_DEMONSTRATED`), ou detecção de *overclaiming* por compressão artificial de dimensões (ex.: PCA agressivo que favorece o circuito pequeno mas degrada o baseline clássico).
- **Baseline clássico obrigatório:** Regressão Logística (`LogReg`), `XGBoost`, redes convolucionais (`CNNs`) sobre sequências de DNA e `DNA Foundation Models` pré-treinados, todos avaliados nas mesmas partições estratificadas sem redução artificial de entrada.
- **Métricas quantitativas:** AUROC, AUPRC, F1-score, *Brier score*, *Expected Calibration Error* (ECE), testes estatísticos pareados multi-semente e `T_total` (`QNT-08`).
- **Escopo e limites:** Exclusivamente conjuntos de dados públicos sem dados humanos não autorizados; prevenção explícita contra *overclaiming* em QML (alinhado a Maurizio & Mazzola, 2025).
- **Estado inicial:** `HYPOTHESIS`

### Grupo P1 — Ciência Molecular (`QGEN-SRQ-007`–`QGEN-SRQ-009`)

#### `QGEN-SRQ-007` — Sequence-Dependent Molecular Stability
- **ID:** `QGEN-SRQ-007`
- **Prioridade:** `P1`
- **Domínios:** `QG-3`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Cálculos de Teoria do Funcional da Densidade (**DFT**) sobre os **32 duplexes / passos de dinucleotídeos-base** (e combinações canônicas de pares de bases) não reproduzem ordenação físico-química consistente e auditável de energia de empilhamento (*stacking*) e estabilidade dependente de sequência frente a referências experimentais/termodinâmicas publicadas.
- **Hipótese alternativa (`H1`):** Protocolos **DFT** padronizados (com correção de dispersão e conjunto de bases fixado) sobre os **32 duplexes / passos de dinucleotídeos-base** produzem perfis reproduzíveis de estabilidade molecular dependente de sequência com erro quantificado contra dados termodinâmicos de referência e métodos *wavefunction* (`Coupled Cluster`).
- **Critérios de falsificação:** Divergência sistemática de ordenação energética acima do limiar pré-registrado, instabilidade numérica entre funcionais/bases sem convergência ou falha de reprodutibilidade dos arquivos de entrada/geometria no `Evidence Ledger`.
- **Baseline clássico obrigatório:** `Hartree–Fock`, `DFT` com correção de dispersão (ex.: D3/D4) e referência de alta precisão `Coupled Cluster` (ex.: DLPNO-CCSD(T)) sobre fragmentos padronizados.
- **Métricas quantitativas:** Energia de interação/empilhamento (`kcal/mol`), erro médio absoluto (MAE) e RMSE contra referência termodinâmica/CCSD(T), correlação de postos (Spearman) e convergência de geometria.
- **Escopo e limites:** **Fragmento ≠ cromossomo/célula/organismo** (`QG-3`); resultados em 32 duplexes/passos curtos não equivalem à estabilidade cromossômica *in vivo*.
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-008` — Environmental Effects
- **ID:** `QGEN-SRQ-008`
- **Prioridade:** `P1`
- **Domínios:** `QG-3`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I05`, `QG-I07`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** A inclusão explícita ou implícita de efeitos ambientais — **solvente** (água implícita/explícita), **contraíons** (ex.: `Na+`, `Mg2+`) e **esqueleto açúcar-fosfato** — não altera significativamente a ordenação ou magnitude de estabilidade molecular obtida em cálculos em vácuo sobre fragmentos isolados.
- **Hipótese alternativa (`H1`):** Solvente, contraíons e o esqueleto açúcar-fosfato modificam substancialmente energias relativas e barreiras conformacionais, delimitando quantitativamente os erros de extrapolação de cálculos em vácuo/fragmento isolado.
- **Critérios de falsificação:** Diferenças energéticas entre modelos em vácuo e modelos solvatados/com contraíons/com esqueleto inferiores ao ruído numérico do método, ou incapacidade de isolar a contribuição de cada componente ambiental.
- **Baseline clássico obrigatório:** Cálculos `DFT` e campos de força moleculares clássicos comparando sistematicamente (i) vácuo/fragmento mínimo, (ii) solvente implícito (PCM/SMD), (iii) solvente explícito + contraíons e (iv) inclusão do esqueleto açúcar-fosfato.
- **Métricas quantitativas:** Desvio energético `ΔΔE` e `ΔΔG` (`kcal/mol`) entre regimes ambientais, variação RMSD estrutural (`Å`), sensibilidade de ordenação (Kendall/Spearman) e custo computacional por regime.
- **Escopo e limites:** Estabelece limites físicos de validade para modelos de fragmento; reforça que fragmento molecular em vácuo não representa o microambiente celular completo.
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-009` — Quantum Molecular Simulation Feasibility
- **ID:** `QGEN-SRQ-009`
- **Prioridade:** `P1`
- **Domínios:** `QG-3`, `QG-2`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I02`, `QG-I04`, `QG-I05`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Métodos quânticos/híbridos de estrutura eletrônica (seleção de **espaço ativo** + **`VQE`** / algoritmos híbridos) sobre fragmentos de ácidos nucleicos não atingem precisão química (`<= 1.6 mHa` / `~1 kcal/mol`) nem competitividade em `T_total` (`QNT-08`) frente a **`Hartree–Fock`**, **`DFT`** e **`Coupled Cluster`** clássicos.
- **Hipótese alternativa (`H1`):** Para espaços ativos fortemente correlacionados bem delimitados em fragmentos moleculares, protocolos `VQE`/híbridos atingem precisão química verificável com orçamento de circuitos, *shots*, mitigação e `T_total` documentados e comparáveis a métodos clássicos de referência.
- **Critérios de falsificação:** Erro energético acima da precisão química (`> 1.6 mHa`), colapso sob ruído físico/mitigação ou superioridade inequívoca de `Hartree–Fock`/`DFT`/`Coupled Cluster` clássicos em precisão e `T_total` (`CLASSICAL_METHOD_SUPERIOR` / `NO_ADVANTAGE_DEMONSTRATED`).
- **Baseline clássico obrigatório:** `Hartree–Fock`, `DFT`, `CASCI`/`CASSCF` clássico no mesmo espaço ativo e `Coupled Cluster` (CCSD/CCSD(T)).
- **Métricas quantitativas:** Erro de energia em `mHa` e `kcal/mol` relativo ao limite exato do espaço ativo (FCI/CASCI), número de spin-orbitais ativos, profundidade de circuito, *shots*, `T_total` (`QNT-08`) e estado de backend declarado (`CLASSICAL_SIMULATOR` vs `QUANTUM_HARDWARE` vs `HYBRID_QUANTUM_CLASSICAL`).
- **Escopo e limites:** Estritamente restrito a fragmentos moleculares com espaço ativo formalmente justificado; proíbe extrapolar resultados de fragmento para cromossomo, célula ou organismo.
- **Estado inicial:** `HYPOTHESIS`

### Grupo P2 — Integração Científica (`QGEN-SRQ-010`–`QGEN-SRQ-012`)

#### `QGEN-SRQ-010` — Variant to Molecular Perturbation
- **ID:** `QGEN-SRQ-010`
- **Prioridade:** `P2`
- **Domínios:** `QG-4`, `QG-1`, `QG-3`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I03`, `QG-I05`, `QG-I07`, `QG-I08`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** A ponte tipada do *Cross-Domain Knowledge Graph* (`GENOMIC_VARIANT → GENE → RNA → PROTEIN → MOLECULAR_STRUCTURE → INTERACTION → EXPERIMENTAL_EVIDENCE`) não preserva rastreabilidade semântica e separação epistêmica entre correlação estrutural e causalidade biológica (`QG-I07`).
- **Hipótese alternativa (`H1`):** A ponte tipada integra variantes normalizadas (`QG-1`) e perturbações físico-químicas (`QG-3`) sob regras de tipagem estritas e proveniência auditável, distinguindo explicitamente arestas correlacionais de arestas com `EXPERIMENTAL_EVIDENCE` independente.
- **Critérios de falsificação:** Promoção indevida de correlação estatística ou perturbação simulada como causalidade biológica confirmada (`QG-I07`), quebra de tipagem no grafo ou ausência de proveniência verificável em qualquer aresta.
- **Baseline clássico obrigatório:** Anotação clássica de variantes e pontuação físico-química/estrutural auditável com verificação cruzada em bancos experimentais públicos (sem inferência causal automática).
- **Métricas quantitativas:** Taxa de integridade referencial e tipagem das 7 camadas do grafo (`100%`), taxa de falsos positivos de alegação causal (`0%` permitido), cobertura de proveniência no `Evidence Ledger` e concordância com evidência experimental publicada.
- **Escopo e limites:** Restrito a casos de estudo públicos com literatura experimental estabelecida; nenhuma aresta do grafo autoriza decisão clínica via `ActionGate` (`QG-I10`).
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-011` — AI Epistemic Calibration
- **ID:** `QGEN-SRQ-011`
- **Prioridade:** `P2`
- **Domínios:** `QG-4`, `QG-5`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I03`, `QG-I05`, `QG-I07`, `QG-I08`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Modelos de IA utilizados para propor ou priorizar hipóteses científicas no `ARKHE-QGEN` apresentam descalibração epistêmica (excesso de confiança fora da distribuição) ou falham em manter separação estrita entre geração de hipótese (`QG-I03`) e avaliação independente (`QG-I08`).
- **Hipótese alternativa (`H1`):** Mecanismos de calibração epistêmica com abstenção *fail-closed* (`INDETERMINATE`) e avaliação estritamente independente (`QG-I08`) mantêm erro de calibração dentro do limiar pré-registrado e bloqueiam qualquer autoaprovação de resultados por IA.
- **Critérios de falsificação:** ECE ou *Brier score* acima do limiar sob deslocamento de domínio (OOD), qualquer instância de modelo de IA aprovando própria saída (`QG-I08`) ou classificação de saída de IA como evidência experimental (`QG-I03`).
- **Baseline clássico obrigatório:** Modelos estatísticos calibrados clássicos (regressão logística calibrada / *Platt scaling* / *conformal prediction*) sob o mesmo protocolo de avaliação independente.
- **Métricas quantitativas:** ECE, *Brier score*, taxa de abstenção correta em regimes OOD (`INDETERMINATE`), taxa de bloqueio de autoaprovação (`100%`) e concordância com avaliadores independentes.
- **Escopo e limites:** Governa estritamente a camada epistêmica de priorização de hipóteses; IA nunca substitui experimento nem libera ação externa (`QG-I10`).
- **Estado inicial:** `HYPOTHESIS`

#### `QGEN-SRQ-012` — Privacy-Preserving Scientific Reproducibility
- **ID:** `QGEN-SRQ-012`
- **Prioridade:** `P2`
- **Domínios:** `QG-5`, `QG-1`, `QG-6`
- **Invariantes aplicáveis:** `QG-I01`, `QG-I05`, `QG-I06`, `QG-I09`, `QG-I10`
- **Hipótese nula (`H0`):** Não é possível manter reprodutibilidade científica auditável no `Evidence Ledger` (`Input → Method → Execution → Output → Evaluation`) preservando simultaneamente conformidade estrita com a **LGPD Lei 13.709/2018 art. 11** e a política **NIH Genomic Data Sharing (GDS)** para dados genômicos humanos controlados.
- **Hipótese alternativa (`H1`):** Arquitetura de metadados segregados, comprovação criptográfica de integridade sem vazamento de dados pessoais sensíveis, controle de consentimento granular e acesso escalonado permite reprodutibilidade auditável com conformidade verificável sob **LGPD Lei 13.709/2018 art. 11** e **NIH GDS**.
- **Critérios de falsificação:** Qualquer vazamento de identificadores ou variantes reidentificáveis em artefatos públicos, execução sem prova de consentimento compatível (`QG-I06`) ou quebra da capacidade de verificação independente da cadeia de evidência.
- **Baseline clássico obrigatório:** Protocolos padrão de acesso controlado (ex.: fluxos de aprovação estilo dbGaP / GA4GH Passports + registros imutáveis de metadados sem exposição de dados brutos) avaliados exclusivamente sobre dados sintéticos/públicos de teste enquanto vigorar `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`.
- **Métricas quantitativas:** Taxa de bloqueio *fail-closed* para consentimento ausente/incompatível (`100%`), zero vazamento de atributos sensíveis em artefatos públicos (`0` incidentes), verificabilidade de digests no `Evidence Ledger` (`100%`) e latência de auditoria de conformidade.
- **Escopo e limites:** Enquanto `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`, toda validação de design deve operar exclusivamente com dados sintéticos ou benchmarks públicos abertos; nenhum dado genômico humano privado é admitido nesta fase.
- **Estado inicial:** `HYPOTHESIS`

---

## 4. Programa Experimental (`Etapas A–D`), Regras de Decisão, Fronteiras e Bibliografia

### 4.1 Programa Experimental em 4 Etapas (`Etapas A–D`)

| Etapa | Nome | Escopo e Pré-Condições *Fail-Closed* |
| --- | --- | --- |
| **Etapa A** | Definição Formal e Baseline Clássico | Especificação dos contratos subsequentes (iniciando por `ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`), fixação de benchmarks públicos (`GIAB HG002 v5.0q`, `GA4GH VRS v2.0`, 32 duplexes `DFT`) e estabelecimento de baselines clássicos reproduzíveis (`QGEN-SRQ-001`, `QGEN-SRQ-002`, `QGEN-SRQ-007`). |
| **Etapa B** | Formulação Matemática, Ambiente Molecular e Simulação Controlada | Verificação de equivalência QUBO/HOBO (`QGEN-SRQ-003`), quantificação de efeitos ambientais moleculares (`QGEN-SRQ-008`) e avaliação inicial em `CLASSICAL_SIMULATOR` e `QUANTUM_INSPIRED_CLASSICAL` contra `CP-SAT/OR-Tools` e `Hartree–Fock`/`DFT`/`Coupled Cluster`, sem alegação de vantagem quântica. |
| **Etapa C** | Experimentação Quântica/Híbrida e Integração Epistêmica sob Gates | Somente após autorização explícita que revogue `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED` e `AI_INTEGRATION=NOT_AUTHORIZED`: execução em `QUANTUM_HARDWARE` / `HYBRID_QUANTUM_CLASSICAL` sob `QNT-08` (`T_total`), avaliação de `QGEN-SRQ-004`, `QGEN-SRQ-005`, `QGEN-SRQ-006`, `QGEN-SRQ-009` e validação controlada da ponte epistêmica (`QGEN-SRQ-010`, `QGEN-SRQ-011`, `QGEN-SRQ-012`). |
| **Etapa D** | Avaliação Independente, Reprodução e Síntese no Observatório | Reprodução independente de terceiros (revogando `INDEPENDENT_REPRODUCTION=NOT_PERFORMED` somente com evidência auditada), registro obrigatório de resultados positivos e negativos no `Evidence Ledger` (`QG-5`) e publicação transparente de limites, incertezas e estado de maturidade no Observatório Científico (`QG-6`). |

### 4.2 Regra de Vantagem Quântica em 7 Condições

Uma alegação de vantagem quântica no `ARKHE-QGEN` só pode ser considerada candidata à análise (e nunca por padrão, dado `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`) se **TODAS as 7 condições** forem satisfeitas simultaneamente:

1. **Contabilidade completa `QNT-08` (`T_total`):** o tempo comparado inclui integralmente `T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`, sem exclusão seletiva de etapas clássicas de suporte.
2. **Comparação clássica justa (`QG-I04`):** comparação direta no mesmo problema contra baselines clássicos fortes, atualizados e bem ajustados (ex.: `CP-SAT/OR-Tools`, `DNA Foundation Models`/`CNNs`/`XGBoost`/`LogReg`, `DFT`/`Coupled Cluster`).
3. **Execução em hardware quântico real (`QG-I02`):** evidência proveniente de `QUANTUM_HARDWARE` ou `HYBRID_QUANTUM_CLASSICAL` físico real — resultados de `CLASSICAL_SIMULATOR` ou `QUANTUM_INSPIRED_CLASSICAL` nunca demonstram vantagem quântica.
4. **Significância estatística pré-registrada:** superioridade demonstrada com múltiplas sementes/execuções, intervalos de confiança explícitos e poder estatístico pré-registrado.
5. **Reprodutibilidade independente (`QG-I05`):** trilha completa no `Evidence Ledger` permitindo reprodução independente por grupo ou infraestrutura distinta.
6. **Análise de sensibilidade a ruído e mitigação:** caracterização explícita de degradação sob ruído real, variação de calibração e custo de mitigação de erros.
7. **Ausência de atalho por contagem de qubits:** proibição estrita de usar contagem de qubits físicos/lógicos, volume quântico isolado ou métricas de marketing como substituto de desempenho científico no problema alvo.

### 4.3 Escala de Promoção em 7 Estados

Todo resultado ou pergunta científica avança estritamente na ordem linear abaixo (qualquer falha ou lacuna de evidência bloqueia a transição e retorna `INDETERMINATE`):

`HYPOTHESIS → SPECIFIED → IMPLEMENTED → COMPUTATIONALLY_TESTED → EXPERIMENTALLY_VALIDATED → REPLICATED → INDEPENDENTLY_REPRODUCED`

1. `HYPOTHESIS` — Pergunta e hipóteses `H0`/`H1` formalizadas com critérios de falsificação (estado inicial obrigatório das 12 SRQs).
2. `SPECIFIED` — Contrato executável, schema, métricas e baseline clássico formalmente especificados.
3. `IMPLEMENTED` — Código e pipeline reproduzível implementados após autorização formal.
4. `COMPUTATIONALLY_TESTED` — Executado em ambiente computacional controlado com registros íntegros no `Evidence Ledger`.
5. `EXPERIMENTALLY_VALIDATED` — Validado frente a referência experimental física ou benchmark empírico independente.
6. `REPLICATED` — Replicado com sucesso sob novas execuções, sementes ou amostras independentes pela equipe original.
7. `INDEPENDENTLY_REPRODUCED` — Reproduzido por avaliador independente externo com cadeia completa de proveniência verificada.

### 4.4 Os 7 Critérios de Encerramento Negativo Explícitos

Resultados negativos são saídas científicas de primeira classe e **devem** ser publicados no Observatório Científico (`QG-6`) sem supressão. Uma SRQ pode ser encerrada formalmente sob um dos 7 critérios abaixo:

1. `NO_ADVANTAGE_DEMONSTRATED` — O método quântico/híbrido ou de IA não demonstrou vantagem estatisticamente significativa sobre o baseline clássico sob `T_total`.
2. `CLASSICAL_METHOD_SUPERIOR` — O baseline clássico (`CP-SAT/OR-Tools`, `DFT`/`Coupled Cluster`, `XGBoost`/`CNNs`/`DNA Foundation Models`) superou de forma inequívoca a abordagem proposta.
3. `FORMULATION_INVALID` — A formulação matemática (ex.: mapeamento QUBO/HOBO ou espaço ativo) não preserva equivalência com o problema científico original.
4. `INSUFFICIENT_EVIDENCE` — Os resultados obtidos não permitem rejeitar `H0` com poder estatístico ou rigor metodológico suficiente.
5. `DATA_INSUFFICIENT` — Os dados disponíveis (públicos ou autorizados) não possuem cobertura, qualidade ou tamanho amostral suficientes para teste conclusivo.
6. `EXPERIMENT_NOT_REPRODUCIBLE` — O experimento falhou na replicação ou na verificação independente da cadeia `Evidence Ledger`.
7. `OUT_OF_SCOPE` — A investigação extrapola os limites físicos, legais ou de segurança do escopo autorizado (ex.: inferência clínica ou extrapolação de fragmento para organismo).

### 4.5 Ordem de Execução Recomendada

**Ordem recomendada:** **`QGEN-SRQ-001 → QGEN-SRQ-007 → QGEN-SRQ-004/009`**

**Justificativa científica:**
1. **`QGEN-SRQ-001` primeiro:** sem um baseline clássico determinístico, reproduzível e auditável (`GIAB HG002 v5.0q` + `GA4GH VRS v2.0`), não existe referência válida para avaliar qualquer ganho posterior (`QG-I04`, `QG-I05`).
2. **`QGEN-SRQ-007` em segundo:** a física molecular clássica de referência (`DFT` nos 32 duplexes / passos de dinucleotídeos-base) estabelece a base físico-química e os limites de fragmento antes de introduzir ruído e complexidade de circuitos quânticos (`QG-3`).
3. **`QGEN-SRQ-004/009` somente depois:** experimentos de otimização quântica (*Quantum Annealing* vs `CP-SAT/OR-Tools`) e simulação molecular quântica (`VQE`/espaço ativo vs `Hartree–Fock`/`DFT`/`Coupled Cluster`) dependem diretamente de instâncias, baselines e critérios de comparação justa construídos nas etapas anteriores, evitando *hype* e gasto prematuro de recursos quânticos.

### 4.6 Fronteiras de Não-Duplicação (Consumo de Infraestrutura de Loops Canônicos)

O loop `5AbRU8ztsm4` (`ARKHE-QGEN`) **não duplica** infraestrutura horizontal já governada por outros loops canônicos do ecossistema Arkhe; consome exclusivamente suas interfaces contratadas:

| Loop Canônico | Domínio Consumido | Regra de Não-Duplicação |
| --- | --- | --- |
| `iY9itmBSEs0` | Computação Quântica | Consome adaptadores de QPU/simulador, `schemas/quantum-execution-envelope.schema.json` e `arkhe-quantum-validator` sem reimplementar drivers ou envelopes quânticos. |
| `yCnepnbMC1c` | Reality Compiler / VVUQ | Consome protocolos de Verificação, Validação e Quantificação de Incertezas (VVUQ) e calibração de modelos físicos sem duplicar o motor de incerteza. |
| `dHi93Ie89Sc` | Arkhe-OS / `Evidence Ledger` | Consome primitivas canônicas de registro imutável, assinatura e trilha `Evidence Ledger` (`Input → Method → Execution → Output → Evaluation`) do Arkhe-OS. |
| `Zxm3ID9Ng70` | `AGI.go` | Consome disciplina epistêmica, calibração de hipóteses e avaliação independente de agentes sem delegar validação científica a auto-relato de IA (`QG-I08`). |
| `u9d5cRrs1Gw` | `AACA` | Consome contratos de auditoria, proveniência e verificação independente da arquitetura AACA sem criar trilha paralela incompatível. |
| `7JuoNEQC2Xs` | `ActionGate` | Consome a barreira *fail-closed* do `ActionGate` garantindo que nenhuma saída do `ARKHE-QGEN` autorize automaticamente diagnóstico, tratamento ou intervenção (`QG-I10`). |

### 4.7 Bibliografia Prioritária (`TARGETED_INITIAL_REVIEW` — `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`)

Esta revisão bibliográfica é estritamente uma revisão inicial direcionada (`TARGETED_INITIAL_REVIEW`, explicitamente `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`) e serve como âncora inicial para formulação das hipóteses:

1. **Maurizio & Mazzola (2025)** — Avaliação crítica de computação quântica e QML aplicada a ciências da vida/otimização, enfatizando comparação clássica justa, custos ponta a ponta e prevenção de *overclaiming*.
2. **GIAB HG002 v5.0q** — *Genome in a Bottle Consortium* (NIST), benchmark de referência para avaliação determinística de chamada de variantes e estratificação de regiões genômicas difíceis.
3. **GA4GH VRS v2.0** — *Global Alliance for Genomics and Health — Variation Representation Specification v2.0*, padrão canônico para identificação computável e interoperável de variantes genômicas.
4. **LGPD — Lei nº 13.709/2018, art. 11** — Marco legal brasileiro para tratamento de dados pessoais sensíveis (incluindo dados genéticos e biométricos), exigindo base legal específica, consentimento qualificado e garantias de segurança.
5. **Política NIH Genomic Data Sharing (GDS)** — Diretrizes do *National Institutes of Health* para compartilhamento controlado, consentimento informado e governança de acesso a dados genômicos humanos.
6. **Referências base de DFT e Química Quântica Molecular** — Fundamentos de `Hartree–Fock`, `DFT` com correções de dispersão para empilhamento de pares de bases/duplexes de DNA, `Coupled Cluster` (CCSD(T)) e métodos de espaço ativo (`CASSCF`/`VQE`) com efeitos de solvente e contraíons.
7. **Referências base de Otimização Clássica (`CP-SAT` / `OR-Tools`)** — Solvers clássicos de programação por restrições e programação inteira mista (Google OR-Tools CP-SAT) como referência obrigatória de desempenho clássico frente a QUBO/HOBO e *Quantum Annealing*.

### 4.8 Próximo Artefato Recomendado e Roadmap de Contratos

- **Próximo artefato recomendado:** **`ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`**
- **Sequência subsequente recomendada:**
  1. `ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1` (habilita especificação detalhada de `QGEN-SRQ-001` e `QGEN-SRQ-002`).
  2. `ARKHE-QGEN-MOLECULAR-QUANTUM-CHEMISTRY-CONTRACT-v0.1` (habilita especificação de `QGEN-SRQ-007` e `QGEN-SRQ-008`).
  3. `ARKHE-QGEN-QUANTUM-HYBRID-BENCHMARK-CONTRACT-v0.1` (habilita especificação de `QGEN-SRQ-003`, `QGEN-SRQ-004`, `QGEN-SRQ-005`, `QGEN-SRQ-006` e `QGEN-SRQ-009` sob `QNT-08`).
  4. `ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`, `ARKHE-QGEN-EVIDENCE-LEDGER-REPRODUCIBILITY-CONTRACT-v0.1`, `ARKHE-QGEN-HUMAN-GENOMIC-PRIVACY-CONTRACT-v0.1` e `ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1` (habilitam especificação de `QGEN-SRQ-010`, `QGEN-SRQ-011` e `QGEN-SRQ-012`).

---

## 5. Guardrail Mecânico

- **Se o contrato `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` for removido, ou se qualquer trava de não-autorização, pergunta científica (`QGEN-SRQ-001..012`), invariante (`QG-I01..I10`), critério negativo ou fronteira de loop for removida ou relaxada, qual teste consumidor falha imediatamente?**
  - `tests/test_arkhe_qgen_research_questions_contract.py` falha imediatamente em modo *fail-closed* (retornando `INDETERMINATE` nas verificações estruturais e de mutação negativa).
