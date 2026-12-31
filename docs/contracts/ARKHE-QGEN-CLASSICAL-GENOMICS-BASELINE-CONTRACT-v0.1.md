# ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1 — Contrato Normativo de Baseline Clássico de Genômica (`QGEN-SRQ-001`)

- **contract_id:** `ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`
- **research_question_id:** `QGEN-SRQ-001`
- **srq_ssot:** `rafael-arkhe/arkhe-os/docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`
- **teste_consumidor:** `tests/test_arkhe_qgen_classical_baseline_contract.py`
- **idioma:** `pt-BR`
- **proximo_artefato_recomendado:** `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1`

---

## 1. Travas Obrigatórias de Governança (19 Travas Canônicas)

Este documento estabelece exclusivamente a especificação normativa em rascunho (`SPECIFIED_DRAFT`) do baseline clássico de chamada de variantes germinativas pequenas para `QGEN-SRQ-001`. Nenhuma execução, fixação de dados, congelamento ou homologação está autorizada por este artefato. Todas as 19 travas canônicas abaixo são normativas e *fail-closed*:

```text
ESTADO=SPECIFIED_DRAFT
REVISAO_BIBLIOGRAFICA=COMPLETED_TARGETED_REVIEW
IMPLEMENTATION=NOT_AUTHORIZED
EXECUTION=NOT_PERFORMED
TESTS=NOT_RUN
RESULTS=NONE
REPRODUCTION=NOT_PERFORMED
INDEPENDENT_VALIDATION=NOT_PERFORMED
HOMOLOGATION=NOT_ESTABLISHED
QUANTUM_ADVANTAGE=NOT_APPLICABLE_TO_THIS_BASELINE
FREEZE=NOT_AUTHORIZED
DATASETS=NOT_PINNED
DATA_HASHES=NOT_AVAILABLE
REFERENCE_HASH=NOT_AVAILABLE
TRUTH_SET_HASHES=NOT_AVAILABLE
CONTAINER_DIGESTS=NOT_PINNED
WORKFLOW_ENGINE=NOT_SELECTED
TOOL_VERSIONS=CANDIDATE
HAP_PY=NOT_PINNED
```

Regras epistêmicas de transição de trava:

1. Nenhuma trava pode ser promovida prematuramente sem o respectivo artefato de evidência assinado e auditado.
2. Qualquer divergência entre o estado declarado nas travas acima e o conteúdo restante deste contrato deve ser tratada como violação *fail-closed*.
3. Este baseline é estritamente clássico; qualquer alegação de superioridade ou ganho quântico é proibida sob `QUANTUM_ADVANTAGE=NOT_APPLICABLE_TO_THIS_BASELINE`.

---

## 2. Escopo Delimitado (`QGEN-SRQ-001`)

O escopo científico e operacional de `QGEN-SRQ-001` é estritamente limitado aos parâmetros abaixo:

- **Classe de variantes:** pequenas variantes germinativas (`SNV_AND_SMALL_INDEL`).
- **Modalidade de sequenciamento:** sequenciamento de genoma completo de leituras curtas (*short-read WGS*).
- **Amostra de referência:** `HG002` / `NA24385` com cobertura nominal `APPROXIMATELY_30X`.
- **Genoma de referência para alinhamento:** `GRCh38`.
- **Conjunto verdade (*truth set*) para benchmarking:** `GIAB_V4.2.1`.

### 2.1 Separação Explícita de Extensão Futura e Proibição de Mistura de Coordenadas

- **Extensão futura separada (fora do baseline atual):** a avaliação contra `GIAB_V5.0Q` sobre a montagem `T2T-HG002 v1.1` fica explicitamente separada como extensão futura independente e **não** integra o escopo executável de `QGEN-SRQ-001` nesta versão (`v0.1`).
- **Proibição normativa de mistura de coordenadas:** é **estritamente proibido** misturar coordenadas, arquivos de alinhamento (BAM/CRAM), VCFs ou regiões BED entre `GRCh38` e `T2T-CHM13` (ou entre `GRCh38` e `T2T-HG002 v1.1`) em qualquer estágio de alinhamento, chamada de variantes, estratificação ou avaliação. Qualquer detecção de contaminação entre sistemas de coordenadas aciona falha imediata (`FAIL_REFERENCE_ASSEMBLY_MISMATCH`).

---

## 3. Dois Pipelines Clássicos Independentes

Para eliminar viés de implementação única e estabelecer referência empírica comparável, o contrato define exatamente dois pipelines clássicos independentes. Todas as versões listadas são candidatas (`TOOL_VERSIONS=CANDIDATE`), sujeitas à fixação posterior de digests OCI (`CONTAINER_DIGESTS=NOT_PINNED`) e escolha formal de motor de fluxo (`WORKFLOW_ENGINE=NOT_SELECTED`):

### 3.1 `QGEN-CLASSICAL-DV-001` (Baseline DeepVariant)

| Estágio | Ferramenta / Versão Candidata | Parâmetros / Estado Normativo |
| --- | --- | --- |
| Alinhamento | `BWA-MEM2 2.3` | Alinhamento *short-read* contra `GRCh38` |
| Manipulação de alinhamento | `SAMtools 1.25` | Ordenação, indexação e estatísticas BAM/CRAM |
| Biblioteca de formatos | `HTSlib 1.25` | Camada de suporte BGZF/tabix/CRAM |
| Manipulação de variantes | `BCFtools 1.25` | Normalização, estatísticas e inspeção VCF/BCF |
| Chamada de variantes | `DeepVariant 1.10.0` | `MODEL_TYPE=WGS` |
| Avaliação / Benchmarking | `hap.py` (`PENDING_PIN`) | Comparação contra `GIAB_V4.2.1` sob `HAP_PY=NOT_PINNED` |

### 3.2 `QGEN-CLASSICAL-GATK-001` (Baseline GATK HaplotypeCaller)

| Estágio | Ferramenta / Versão Candidata | Parâmetros / Estado Normativo |
| --- | --- | --- |
| Alinhamento | `BWA-MEM2 2.3` | Alinhamento *short-read* contra `GRCh38` |
| Manipulação de alinhamento | `SAMtools 1.25` | Ordenação, indexação e estatísticas BAM/CRAM |
| Chamada de variantes | `GATK HaplotypeCaller 4.7.0.0` | Chamada germinativa para `SNV_AND_SMALL_INDEL` em `GRCh38` |
| Avaliação / Benchmarking | `hap.py` (`PENDING_PIN`) | Comparação contra `GIAB_V4.2.1` sob `HAP_PY=NOT_PINNED` |

---

## 4. Hipóteses Científicas e Hipóteses Não Assumidas

### 4.1 Hipóteses Falsificáveis do Escopo (`H-SRQ001-01`–`H-SRQ001-04`)

- **`H-SRQ001-01`:** Após a fixação formal de entradas, referência, truth set e contêineres OCI, o pipeline `QGEN-CLASSICAL-DV-001` alcança métricas reproduzíveis dentro da tolerância definida em `HG002`/`NA24385` (`APPROXIMATELY_30X`) alinhado a `GRCh38` e avaliado contra `GIAB_V4.2.1` para `SNV_AND_SMALL_INDEL`.
- **`H-SRQ001-02`:** Sob as mesmas entradas fixadas e o mesmo ambiente-alvo, o pipeline independente `QGEN-CLASSICAL-GATK-001` alcança métricas reproduzíveis dentro da tolerância definida em `GRCh38` contra `GIAB_V4.2.1` para `SNV_AND_SMALL_INDEL`.
- **`H-SRQ001-03`:** A execução paralela e independente de `QGEN-CLASSICAL-DV-001` e `QGEN-CLASSICAL-GATK-001` produz separação empírica auditável em acurácia estratificada (SNV vs. pequenos INDELs e regiões difíceis) e em perfil computacional, estabelecendo uma linha de base clássica robusta sem dependência de um único chamador.
- **`H-SRQ001-04`:** Ambos os pipelines podem ser operados e auditados dentro do envelope computacional especificado (`ARKHE_LINUX_TARGET`, `UBUNTU_26.04_LTS`, `AMD64`, `OCI_CONTAINERIZED`, `16 vCPU`, `64 GiB RAM`, `500 GB`) emitindo `baseline_manifest.json` completo com os 27 campos mínimos obrigatórios e sem mistura de coordenadas de referência.

### 4.2 Hipóteses Não Assumidas e Fora de Escopo

As afirmações abaixo são **explicitamente não assumidas** e permanecem fora do escopo deste contrato:

1. **Sem utilidade clínica presumida (`NO_PRESUMED_CLINICAL_UTILITY`):** validação analítica em `HG002`/`NA24385` não estabelece validade diagnóstica, acurácia clínica ou autorização regulatória de uso em pacientes.
2. **Sem vantagem quântica presumida (`NO_PRESUMED_QUANTUM_ADVANTAGE`):** este contrato define exclusivamente um baseline clássico; nenhuma vantagem quântica é presumida, testada ou inferida (`QUANTUM_ADVANTAGE=NOT_APPLICABLE_TO_THIS_BASELINE`).
3. **Sem equivalência presumida entre montagens de referência (`NO_PRESUMED_CROSS_ASSEMBLY_EQUIVALENCE`):** resultados obtidos em `GRCh38` contra `GIAB_V4.2.1` não implicam equivalência em `T2T-CHM13`, `T2T-HG002 v1.1` ou `GIAB_V5.0Q`.
4. **Sem generalização presumida para outras classes de variantes ou tecnologias:** variantes estruturais (SV), variações de número de cópias (CNV), leituras longas (*long-read*), variantes somáticas, amostras FFPE ou coortes multi-ancestrais estão fora do escopo.
5. **Sem equivalência presumida entre versões não fixadas:** resultados preliminares com ferramentas não pinadas por digest OCI ou com `hap.py` (`PENDING_PIN`) não são considerados evidência válida de baseline.

---

## 5. Ambiente-Alvo, Métricas e Estados de Resultado

### 5.1 Envelope do Ambiente-Alvo

| Atributo | Especificação Normativa |
| --- | --- |
| Perfil de plataforma | `ARKHE_LINUX_TARGET` |
| Sistema operacional | `UBUNTU_26.04_LTS` |
| Arquitetura | `AMD64` |
| Empacotamento / Isolamento | `OCI_CONTAINERIZED` |
| CPU | `16 vCPU` |
| Memória RAM | `64 GiB RAM` |
| Armazenamento (*storage*) | `500 GB` |

### 5.2 Métricas Primárias de Acurácia

Toda avaliação via `hap.py` contra `GIAB_V4.2.1` deve reportar obrigatoriamente as 3 métricas primárias (para `SNV` e `INDEL`, filtro `PASS`, em regiões de alta confiança):

1. `Precision`
2. `Recall`
3. `F1`

### 5.3 11 Métricas Complementares Genômicas e de Avaliação (`CM-01`–`CM-11`)

| Código | Identificador Canônico | Descrição Normativa |
| --- | --- | --- |
| `CM-01` | `SNV_PRECISION_RECALL_F1` | `Precision`, `Recall` e `F1` estratificados exclusivamente para SNVs (`PASS`). |
| `CM-02` | `INDEL_PRECISION_RECALL_F1` | `Precision`, `Recall` e `F1` estratificados exclusivamente para pequenos INDELs (`PASS`). |
| `CM-03` | `GENOTYPE_CONCORDANCE` | Taxa de concordância de genótipo (`GT`) nas chamadas verdadeiras positivas contra `GIAB_V4.2.1`. |
| `CM-04` | `TI_TV_RATIO` | Razão Transição/Transversão (`Ti/Tv`) em SNVs chamados nas regiões de alta confiança. |
| `CM-05` | `HET_HOM_RATIO` | Razão Heterozigoto/Homozigoto Alternativo (`Het/Hom`) para SNVs e pequenos INDELs. |
| `CM-06` | `FP_FN_COUNT_BY_TYPE` | Contagens absolutas de Falsos Positivos (`FP`) e Falsos Negativos (`FN`) separadas por SNV e INDEL. |
| `CM-07` | `STRATIFIED_DIFFICULT_REGIONS_F1` | `F1` estratificado pelo `hap.py` em regiões difíceis do GIAB (baixa mapeabilidade, homopolímeros, repetições em tandem e duplicações segmentares). |
| `CM-08` | `MEAN_AND_MEDIAN_DEPTH_OF_COVERAGE` | Profundidade média e mediana de cobertura efetiva no alinhamento em `GRCh38`. |
| `CM-09` | `COVERAGE_BREADTH_AT_10X_20X_30X` | Percentual do genoma de referência coberto com profundidade `>= 10x`, `>= 20x` e `>= 30x`. |
| `CM-10` | `MAPPING_AND_PROPER_PAIR_RATE` | Taxa de leituras mapeadas e taxa de pares adequadamente pareados (*proper pair*) obtidas via `SAMtools`. |
| `CM-11` | `DUPLICATE_AND_UNMAPPED_RATE` | Taxa de leituras marcadas como duplicadas e taxa de leituras não mapeadas no BAM/CRAM final. |

### 5.4 9 Métricas Computacionais e de Recursos (`RM-01`–`RM-09`)

| Código | Identificador Canônico | Descrição Normativa |
| --- | --- | --- |
| `RM-01` | `WALL_CLOCK_TIME_SECONDS` | Tempo total de relógio (*wall-clock*) ponta a ponta e discriminado por estágio do pipeline. |
| `RM-02` | `CPU_TIME_USER_SYS_SECONDS` | Tempo acumulado de CPU (`user + sys`) por estágio e no agregado da execução. |
| `RM-03` | `PEAK_RSS_MEMORY_GIB` | Pico de memória residente (*Peak RSS*) em GiB observado frente ao teto de `64 GiB RAM`. |
| `RM-04` | `MEAN_CPU_UTILIZATION_PCT` | Percentual médio de utilização de CPU nos `16 vCPU` alocados. |
| `RM-05` | `PEAK_STORAGE_FOOTPRINT_GB` | Pico de ocupação de armazenamento (temporários, intermediários e saídas) em GB frente ao teto de `500 GB`. |
| `RM-06` | `DISK_IO_READ_WRITE_GB` | Volume total de leitura e escrita em disco (I/O) em GB por estágio. |
| `RM-07` | `THROUGHPUT_GBASE_PER_HOUR` | Vazão efetiva de processamento expressa em gigabases processadas por hora. |
| `RM-08` | `CONTAINER_STARTUP_OVERHEAD_SECONDS` | Sobrecarga de inicialização de contêineres OCI e transferência de dados entre estágios. |
| `RM-09` | `RUN_TO_RUN_REPRODUCIBILITY_DELTA` | Variação entre execuções repetidas em tempo, pico de memória e divergência de chamadas VCF/métricas. |

### 5.5 Estados de Resultado Normativos

#### Estados Válidos / Positivos (2)

- `PIPELINE_VALIDATED_WITHIN_SCOPE`: execução concluída com todas as entradas, referência, truth set, contêineres e `hap.py` fixados, dentro do orçamento de recursos e dos critérios de acurácia do escopo `QGEN-SRQ-001`.
- `REPRODUCED_WITHIN_TOLERANCE`: reexecução independente reproduzida dentro das tolerâncias pré-registradas de acurácia e determinismo.

#### Estados Explícitos de Falha (9)

1. `FAIL_INPUT_INTEGRITY_MISMATCH`: divergência de integridade ou hash SHA-256 nos arquivos FASTQ de entrada (`HG002`/`NA24385`).
2. `FAIL_REFERENCE_ASSEMBLY_MISMATCH`: divergência de hash da referência `GRCh38` ou tentativa de mistura de coordenadas entre `GRCh38` e `T2T-CHM13`.
3. `FAIL_TRUTH_SET_MISMATCH`: divergência de integridade, versão ou região de alta confiança do truth set `GIAB_V4.2.1`.
4. `FAIL_CONTAINER_DIGEST_UNVERIFIED`: execução tentada com imagem OCI sem digest imutável verificado ou com digest divergente.
5. `FAIL_TOOL_VERSION_DRIFT`: versão observada em tempo de execução diverge da versão candidata fixada no manifesto.
6. `FAIL_PIPELINE_EXECUTION_ERROR`: erro de processo, código de saída diferente de zero ou corrupção de artefato intermediário (BAM/VCF).
7. `FAIL_ACCURACY_BELOW_THRESHOLD`: `Precision`, `Recall` ou `F1` em `hap.py` abaixo do limiar mínimo definido no protocolo de validação.
8. `FAIL_REPRODUCIBILITY_OUT_OF_TOLERANCE`: divergência entre execuções repetidas excede a tolerância pré-registrada.
9. `FAIL_RESOURCE_BUDGET_EXCEEDED`: consumo excede o envelope do ambiente-alvo (`16 vCPU`, `64 GiB RAM` ou `500 GB` de armazenamento).

#### Estados Explícitos Indeterminados (5)

1. `INDETERMINATE_INPUTS_NOT_PINNED`: datasets FASTQ, referência ou truth set ainda não possuem hashes fixados (`DATASETS=NOT_PINNED`).
2. `INDETERMINATE_EVALUATOR_NOT_PINNED`: versão ou digest do avaliador `hap.py` ainda não foi fixado (`HAP_PY=NOT_PINNED`).
3. `INDETERMINATE_ENVIRONMENT_UNVERIFIED`: telemetria de conformidade do ambiente `ARKHE_LINUX_TARGET` / `UBUNTU_26.04_LTS` (`AMD64`, `OCI_CONTAINERIZED`) ausente ou incompleta.
4. `INDETERMINATE_EVIDENCE_INCOMPLETE`: `baseline_manifest.json` incompleto ou ausente de qualquer um dos 27 campos mínimos obrigatórios.
5. `INDETERMINATE_EXECUTION_NOT_PERFORMED`: nenhuma execução foi realizada sob este contrato (`EXECUTION=NOT_PERFORMED`).

---

## 6. Especificação de Evidência: `baseline_manifest.json` (27 Campos Mínimos Obrigatórios)

Toda execução futura autorizada deve emitir um arquivo `baseline_manifest.json` contendo, no mínimo, os **27 campos obrigatórios** abaixo.

**Regra normativa anti-presunção:** **nenhum** hash SHA-256 ou digest de contêiner OCI pode ser pré-preenchido por presunção, estimado, copiado de memória ou substituído por valor fictício neste contrato ou em execuções não realizadas. Enquanto não houver fixação verificada, campos de hash permanecem explicitamente como `NOT_AVAILABLE` ou `NOT_PINNED` conforme as travas da Seção 1.

| # | Campo Obrigatório (`baseline_manifest.json`) | Tipo / Semântica | Regra de Preenchimento |
| --- | --- | --- | --- |
| `M-01` | `schema_version` | string | Versão do schema do manifesto de baseline. |
| `M-02` | `contract_id` | string | Deve ser `ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1`. |
| `M-03` | `research_question_id` | string | Deve ser `QGEN-SRQ-001`. |
| `M-04` | `pipeline_id` | string | `QGEN-CLASSICAL-DV-001` ou `QGEN-CLASSICAL-GATK-001`. |
| `M-05` | `run_id` | string | Identificador único da execução. |
| `M-06` | `execution_status` | string | Estado canônico da execução (`NOT_PERFORMED` antes da autorização). |
| `M-07` | `outcome_state` | string | Um dos estados normativos da Seção 5.5. |
| `M-08` | `timestamp_utc_start` | string (ISO-8601 UTC) | Instante de início da execução. |
| `M-09` | `timestamp_utc_end` | string (ISO-8601 UTC) | Instante de término da execução. |
| `M-10` | `sample_id` | string | Identificador da amostra (`HG002` / `NA24385`). |
| `M-11` | `coverage_target` | string | Alvo nominal de cobertura (`APPROXIMATELY_30X`). |
| `M-12` | `fastq_r1_uri` | string | URI imutável do arquivo FASTQ R1 após fixação. |
| `M-13` | `fastq_r1_sha256` | string | SHA-256 calculado em tempo de verificação (`NOT_AVAILABLE` até fixação; proibido pré-preencher). |
| `M-14` | `fastq_r2_uri` | string | URI imutável do arquivo FASTQ R2 após fixação. |
| `M-15` | `fastq_r2_sha256` | string | SHA-256 calculado em tempo de verificação (`NOT_AVAILABLE` até fixação; proibido pré-preencher). |
| `M-16` | `reference_assembly_id` | string | Identificador da montagem (`GRCh38`; mistura com `T2T-CHM13` proibida). |
| `M-17` | `reference_fasta_sha256` | string | SHA-256 do FASTA de referência `GRCh38` (`NOT_AVAILABLE` até fixação; proibido pré-preencher). |
| `M-18` | `truth_set_id` | string | Identificador do conjunto verdade (`GIAB_V4.2.1`). |
| `M-19` | `truth_vcf_sha256` | string | SHA-256 do VCF verdade `GIAB_V4.2.1` (`NOT_AVAILABLE` até fixação; proibido pré-preencher). |
| `M-20` | `truth_bed_sha256` | string | SHA-256 do BED de regiões de alta confiança (`NOT_AVAILABLE` até fixação; proibido pré-preencher). |
| `M-21` | `workflow_engine_id_and_version` | string | Motor de workflow selecionado e versão (`NOT_SELECTED` até decisão formal). |
| `M-22` | `tool_versions_manifest` | object | Mapa das versões efetivas das ferramentas executadas no pipeline. |
| `M-23` | `container_image_digests` | object | Mapa de digests OCI verificados (`NOT_PINNED` até fixação; proibido pré-preencher). |
| `M-24` | `evaluator_happy_version_and_digest` | string | Versão e digest do `hap.py` (`PENDING_PIN` até fixação; proibido pré-preencher). |
| `M-25` | `target_environment_profile` | object | Snapshot verificado de `ARKHE_LINUX_TARGET`, `UBUNTU_26.04_LTS`, `AMD64`, `OCI_CONTAINERIZED`, vCPU, RAM e armazenamento. |
| `M-26` | `accuracy_metrics_summary` | object | `Precision`, `Recall`, `F1` e as 11 métricas complementares (`CM-01`–`CM-11`). |
| `M-27` | `computational_metrics_summary` | object | As 9 métricas computacionais e de recursos (`RM-01`–`RM-09`). |

---

## 7. Testes de Aceitação (`QGEN-CB-AT-001`–`QGEN-CB-AT-018`)

Todos os 18 testes de aceitação definidos abaixo permanecem estritamente em estado `NOT_RUN`, coerentes com `TESTS=NOT_RUN` e `EXECUTION=NOT_PERFORMED`:

| ID do Teste | Critério de Aceitação | Estado |
| --- | --- | --- |
| `QGEN-CB-AT-001` | Verificação de integridade SHA-256 dos FASTQs R1/R2 da amostra `HG002`/`NA24385` (`APPROXIMATELY_30X`). | `NOT_RUN` |
| `QGEN-CB-AT-002` | Verificação de integridade SHA-256 da referência `GRCh38` e bloqueio de contaminação `T2T-CHM13`. | `NOT_RUN` |
| `QGEN-CB-AT-003` | Verificação de integridade SHA-256 do VCF e BED de alta confiança do truth set `GIAB_V4.2.1`. | `NOT_RUN` |
| `QGEN-CB-AT-004` | Validação de digests OCI imutáveis de todos os contêineres de `QGEN-CLASSICAL-DV-001`. | `NOT_RUN` |
| `QGEN-CB-AT-005` | Validação de digests OCI imutáveis de todos os contêineres de `QGEN-CLASSICAL-GATK-001`. | `NOT_RUN` |
| `QGEN-CB-AT-006` | Validação da versão e do digest fixado do avaliador `hap.py` (`PENDING_PIN`). | `NOT_RUN` |
| `QGEN-CB-AT-007` | Verificação do envelope do ambiente-alvo (`ARKHE_LINUX_TARGET`, `UBUNTU_26.04_LTS`, `AMD64`, `OCI_CONTAINERIZED`, `16 vCPU`, `64 GiB RAM`, `500 GB`). | `NOT_RUN` |
| `QGEN-CB-AT-008` | Execução ponta a ponta de `QGEN-CLASSICAL-DV-001` (`BWA-MEM2 2.3`, `SAMtools 1.25`, `HTSlib 1.25`, `BCFtools 1.25`, `DeepVariant 1.10.0`, `MODEL_TYPE=WGS`). | `NOT_RUN` |
| `QGEN-CB-AT-009` | Execução ponta a ponta de `QGEN-CLASSICAL-GATK-001` (`BWA-MEM2 2.3`, `SAMtools 1.25`, `GATK HaplotypeCaller 4.7.0.0`). | `NOT_RUN` |
| `QGEN-CB-AT-010` | Avaliação por `hap.py` de `QGEN-CLASSICAL-DV-001` contra `GIAB_V4.2.1` com emissão de `Precision`, `Recall`, `F1` e `CM-01`–`CM-11`. | `NOT_RUN` |
| `QGEN-CB-AT-011` | Avaliação por `hap.py` de `QGEN-CLASSICAL-GATK-001` contra `GIAB_V4.2.1` com emissão de `Precision`, `Recall`, `F1` e `CM-01`–`CM-11`. | `NOT_RUN` |
| `QGEN-CB-AT-012` | Verificação de conformidade de recursos (`RM-01`–`RM-09`) dentro dos tetos de `16 vCPU`, `64 GiB RAM` e `500 GB`. | `NOT_RUN` |
| `QGEN-CB-AT-013` | Teste de reprodutibilidade repetida de `QGEN-CLASSICAL-DV-001` dentro da tolerância pré-registrada (`REPRODUCED_WITHIN_TOLERANCE`). | `NOT_RUN` |
| `QGEN-CB-AT-014` | Teste de reprodutibilidade repetida de `QGEN-CLASSICAL-GATK-001` dentro da tolerância pré-registrada (`REPRODUCED_WITHIN_TOLERANCE`). | `NOT_RUN` |
| `QGEN-CB-AT-015` | Validação estrutural e semântica de `baseline_manifest.json` com todos os 27 campos mínimos preenchidos sem valores presumidos. | `NOT_RUN` |
| `QGEN-CB-AT-016` | Teste negativo *fail-closed* de mistura de coordenadas `GRCh38` com `T2T-CHM13` acionando `FAIL_REFERENCE_ASSEMBLY_MISMATCH`. | `NOT_RUN` |
| `QGEN-CB-AT-017` | Teste negativo *fail-closed* de corrupção de hash de entrada/truth set acionando `FAIL_INPUT_INTEGRITY_MISMATCH` ou `FAIL_TRUTH_SET_MISMATCH`. | `NOT_RUN` |
| `QGEN-CB-AT-018` | Validação independente por terceiro sem compartilhamento de artefatos intermediários mutáveis. | `NOT_RUN` |

---

## 8. Bloqueios Ativos (`QGEN-CB-B01`–`QGEN-CB-B14`)

Os 14 bloqueios abaixo impedem qualquer promoção de estado, implementação ou execução até resolução formal com evidência auditável:

| ID do Bloqueio | Descrição do Bloqueio |
| --- | --- |
| `QGEN-CB-B01` | Implementação ainda não autorizada (`IMPLEMENTATION=NOT_AUTHORIZED`). |
| `QGEN-CB-B02` | Datasets FASTQ de `HG002`/`NA24385` (~30x) ainda não fixados (`DATASETS=NOT_PINNED`). |
| `QGEN-CB-B03` | Hashes SHA-256 dos arquivos de entrada FASTQ indisponíveis (`DATA_HASHES=NOT_AVAILABLE`). |
| `QGEN-CB-B04` | Hash SHA-256 do genoma de referência `GRCh38` indisponível (`REFERENCE_HASH=NOT_AVAILABLE`). |
| `QGEN-CB-B05` | Hashes SHA-256 do truth set `GIAB_V4.2.1` (VCF e BED) indisponíveis (`TRUTH_SET_HASHES=NOT_AVAILABLE`). |
| `QGEN-CB-B06` | Digests imutáveis de imagens OCI dos dois pipelines ainda não fixados (`CONTAINER_DIGESTS=NOT_PINNED`). |
| `QGEN-CB-B07` | Motor de orquestração de workflow ainda não selecionado (`WORKFLOW_ENGINE=NOT_SELECTED`). |
| `QGEN-CB-B08` | Versões de ferramentas ainda em estágio candidato (`TOOL_VERSIONS=CANDIDATE`), sem trava definitiva de build. |
| `QGEN-CB-B09` | Versão e digest OCI do avaliador `hap.py` pendentes de fixação (`HAP_PY=NOT_PINNED`, `PENDING_PIN`). |
| `QGEN-CB-B10` | Limiares numéricos de aprovação de `Precision`, `Recall`, `F1` e tolerâncias de reprodutibilidade ainda não congelados em protocolo complementar. |
| `QGEN-CB-B11` | Ambiente-alvo `ARKHE_LINUX_TARGET` / `UBUNTU_26.04_LTS` (`AMD64`, `OCI_CONTAINERIZED`, `16 vCPU`, `64 GiB RAM`, `500 GB`) ainda não provisionado nem atestado. |
| `QGEN-CB-B12` | Nenhuma execução foi realizada e todos os 18 testes de aceitação permanecem em `NOT_RUN` (`EXECUTION=NOT_PERFORMED`, `TESTS=NOT_RUN`, `RESULTS=NONE`). |
| `QGEN-CB-B13` | Reprodução e validação independente ainda não realizadas (`REPRODUCTION=NOT_PERFORMED`, `INDEPENDENT_VALIDATION=NOT_PERFORMED`). |
| `QGEN-CB-B14` | Congelamento e homologação não autorizados enquanto permanecerem abertos `QGEN-CB-B01`–`QGEN-CB-B13` (`FREEZE=NOT_AUTHORIZED`, `HOMOLOGATION=NOT_ESTABLISHED`). |

---

## 9. Próximo Artefato Recomendado e Guardrail Mecânico

- **Próximo artefato recomendado:** `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1` — contrato dedicado à fixação verificável das URIs, licenças, proveniência e hashes SHA-256 reais dos FASTQs `HG002`/`NA24385` (~30x), da referência `GRCh38` e do truth set `GIAB_V4.2.1`, mantendo separação estrita em relação a `GIAB_V5.0Q` / `T2T-HG002 v1.1`.
- **Guardrail mecânico (teste consumidor *fail-closed*):** se `docs/contracts/ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1.md` for removido, truncado, corrompido ou promovido prematuramente, `tests/test_arkhe_qgen_classical_baseline_contract.py` falha imediatamente.
