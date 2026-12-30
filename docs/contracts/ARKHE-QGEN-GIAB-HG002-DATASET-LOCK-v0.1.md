# ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1 — Contrato Normativo de Trava de Dataset GIAB HG002 (`QGEN-SRQ-001`)

- **contract_id:** `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1`
- **srq_id:** `QGEN-SRQ-001`
- **programa:** `ARKHE-QGEN` — Quantum Genomics & Molecular Observatory
- **manifesto_canonico:** `qgen_hg002_dataset_lock.json`
- **teste_consumidor:** `tests/test_arkhe_qgen_giab_hg002_dataset_lock_contract.py`
- **idioma:** `pt-BR`

---

## 1. Travas Epistêmicas e de Não-Autorização Obrigatórias

Este documento constitui **exclusivamente** uma especificação normativa em rascunho (*draft*). Nenhuma aquisição de dados, cálculo de checksum local, fixação de digest OCI, execução de pipeline bioinformático, execução de teste de aceitação ou emissão de resultado científico foi realizada ou autorizada por este contrato.

Todas as **25 travas epistêmicas e de não-autorização** abaixo são normativas, imutáveis neste estado e devem ser verificadas literalmente em modo *fail-closed*:

- `ESTADO=DATASET_LOCK_SPECIFIED_DRAFT`
- `INTEGRIDADE_CRIPTOGRAFICA=SHA256_PENDING_ACQUISITION`
- `COMPATIBILIDADE_ASSEMBLY=REQUIRES_LOCAL_VALIDATION`
- `IMPLEMENTATION=NOT_AUTHORIZED`
- `DOWNLOAD=NOT_PERFORMED`
- `EXECUTION=NOT_PERFORMED`
- `TESTS=NOT_RUN`
- `FREEZE=NOT_AUTHORIZED`
- `READ_INDEX=IDENTIFIED`
- `READ_INDEX_SHA256=NOT_COMPUTED`
- `FASTQ_ACQUISITION=NOT_PERFORMED`
- `FASTQ_SHA256=NOT_COMPUTED`
- `REFERENCE_SHA256=NOT_COMPUTED`
- `TRUTH_VCF_SHA256=NOT_COMPUTED`
- `TRUTH_TBI_SHA256=NOT_COMPUTED`
- `TRUTH_BED_SHA256=NOT_COMPUTED`
- `OCI_DIGESTS=NOT_PINNED`
- `MODEL_SHA256=NOT_COMPUTED`
- `SBOM=NOT_GENERATED`
- `DATASET_ACQUISITION=NOT_PERFORMED`
- `DATASET_INTEGRITY=NOT_VERIFIED`
- `ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`
- `DATASET_LOCK=NOT_ESTABLISHED`
- `SCIENTIFIC_RESULTS=NONE`
- `HOMOLOGATION=NOT_ESTABLISHED`

### Regra Absoluta de Zero Hashes Fabricados e Zero Downloads Reais

1. **Zero downloads reais:** nenhum arquivo FASTQ, FASTA de referência, VCF/TBI/BED de verdade-base, imagem OCI ou peso de modelo foi baixado durante a redação deste contrato (`DOWNLOAD=NOT_PERFORMED`, `DATASET_ACQUISITION=NOT_PERFORMED`).
2. **Zero hashes fabricados ou presumidos:** é estritamente proibido inserir digests SHA-256 hexadecimais de 64 caracteres, digests MD5 hexadecimais de 32 caracteres ou digests OCI no formato `sha256:...` fabricados, copiados de memória ou presumidos neste documento ou no template `qgen_hg002_dataset_lock.json`. Todo campo criptográfico permanece obrigatoriamente com valor pendente (`NOT_COMPUTED` ou `NOT_PINNED`) até aquisição local auditável.

---

## 2. Escopo Científico e Separação Estrita `v4.2.1` vs `v5.0q` (`QGEN-SRQ-001`)

Este contrato especifica o congelamento futuro dos insumos de dados e ferramentas para a questão de pesquisa `QGEN-SRQ-001`, ancorada no genoma de referência do consórcio GIAB (*Genome in a Bottle*) para a amostra **HG002**.

### 2.1 Identificação da Amostra, Sequenciamento e Referência (Trilha Legada `GRCh38` / `GIAB_V4.2.1`)

| Dimensão | Especificação Normativa Literal | Observação |
| --- | --- | --- |
| Pergunta de Pesquisa | `QGEN-SRQ-001` | Escopo de linha de base clássica WGS humana |
| Amostra | `SAMPLE=HG002` | Filho do trio Ashkenazim (GIAB / NIST) |
| Acesso da Amostra | `SAMPLE_ACCESSION=NA24385` | Coriell / NIST RM 8391 |
| Tecnologia de Sequenciamento | `SEQUENCING=ILLUMINA_WGS`, `PAIRED_END`, `2X250_BP` | Leituras pareadas Illumina 2x250 pb |
| Cardinalidade de Leituras | `EXPECTED_READ_PAIRS=34`, `EXPECTED_FASTQ_FILES=68` | Lanes `L001`/`L002`, `chunks 001..017` (`2 lanes × 17 chunks × 2 extremidades R1/R2 = 68 arquivos`) |
| Coleção Canônica | `AJtrio_Illumina_2x250bps_06012016_updated` | Índice de reads identificado (`READ_INDEX=IDENTIFIED`), aquisição não realizada (`FASTQ_ACQUISITION=NOT_PERFORMED`) |
| Assembly de Referência | `ASSEMBLY=GRCh38` | Sistema de coordenadas desta trilha |
| Acesso da Referência | `REFERENCE_ACCESSION=GCA_000001405.15` | GenBank / INSDC GRCh38 |
| Perfil da Referência | `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET` | Conjunto de análise sem contigs alternativos (*no-alt*) |
| Conjunto de Verdade-Base | `TRUTH_BENCHMARK=GIAB_V4.2.1` | Classificado como `LEGACY_COMPATIBILITY_TRACK` e `DEPRECATED_FOR_HG002` |

### 2.2 Isolamento Rígido de Trilha: `GRCh38` / `GIAB_V4.2.1` vs `T2T_HG002_V1.1` / `GIAB_V5.0Q`

O consórcio GIAB promoveu o benchmark `GIAB_V5.0Q` ancorado na montagem diploide telômero-a-telômero `T2T_HG002_V1.1`, marcando `GIAB_V4.2.1` como `DEPRECATED_FOR_HG002` e mantendo-o apenas como `LEGACY_COMPATIBILITY_TRACK` para reprodutibilidade comparativa histórica com pipelines clássicos em `GRCh38`.

**Proibição Estrita de Mistura de Trilhas (*Hard Isolation Rule*):**

1. `GIAB_V4.2.1` (`ASSEMBLY=GRCh38`, `REFERENCE_ACCESSION=GCA_000001405.15`, `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET`) e `GIAB_V5.0Q` (`T2T_HG002_V1.1`) pertencem a **trilhas de benchmark mutuamente exclusivas**.
2. É **terminantemente proibido** misturar coordenadas genômicas, arquivos FASTA de referência, índices `.fai`/`.dict`/BWA-MEM2, VCFs de verdade-base, índices `.tbi`, regiões de alta confiança BED ou métricas de avaliação entre `GRCh38`/`GIAB_V4.2.1` e `T2T_HG002_V1.1`/`GIAB_V5.0Q`.
3. Qualquer tentativa de validar chamadas alinhadas em `GRCh38` contra VCF/BED de `GIAB_V5.0Q`, ou chamadas alinhadas em `T2T_HG002_V1.1` contra VCF/BED de `GIAB_V4.2.1`, deve ser rejeitada imediatamente em modo *fail-closed*.
4. A adoção da trilha `GIAB_V5.0Q` (`T2T_HG002_V1.1`) exige um contrato de trava de dataset dedicado e independente, não sendo coberta pelo lock de artefatos desta trilha `LEGACY_COMPATIBILITY_TRACK`.

---

## 3. Invariantes Normativos (`QGEN-DL-I01..I10`) e Ferramentas Candidatas

### 3.1 Catálogo de Invariantes (`QGEN-DL-I01` a `QGEN-DL-I10`)

| ID | Título Normativo | Regra *Fail-Closed* |
| --- | --- | --- |
| `QGEN-DL-I01` | `MD5 ≠ SHA-256` | Somas MD5 publicadas em índices upstream servem apenas como verificação auxiliar de transporte e **jamais** substituem o cálculo e a verificação local de integridade criptográfica por SHA-256 (`INTEGRIDADE_CRIPTOGRAFICA=SHA256_PENDING_ACQUISITION`). |
| `QGEN-DL-I02` | `no silent substitution` | É proibida qualquer substituição silenciosa de referência FASTA, arquivos FASTQ, arquivos de verdade-base (VCF/TBI/BED), pesos de modelo ou imagens OCI de ferramentas. Qualquer alteração de URI, versão ou digest invalida o lock e exige nova versão de contrato. |
| `QGEN-DL-I03` | `epistemic separation` | Separação epistêmica estrita entre especificação (`DATASET_LOCK_SPECIFIED_DRAFT`), aquisição (`DOWNLOAD=NOT_PERFORMED`), verificação criptográfica (`DATASET_INTEGRITY=NOT_VERIFIED`), execução (`EXECUTION=NOT_PERFORMED`) e resultado científico (`SCIENTIFIC_RESULTS=NONE`). Nenhuma etapa pode inferir ou presumir a conclusão da etapa seguinte. |
| `QGEN-DL-I04` | Isolamento Estrito `v4.2.1` vs `v5.0q` | Proibição absoluta de cruzamento de coordenadas, FASTAs, VCFs ou BEDs entre a trilha `GRCh38` / `GIAB_V4.2.1` (`LEGACY_COMPATIBILITY_TRACK`, `DEPRECATED_FOR_HG002`) e a trilha separada `T2T_HG002_V1.1` / `GIAB_V5.0Q`. |
| `QGEN-DL-I05` | Completude Paired-End (`34` pares / `68` FASTQs) | A coleção `AJtrio_Illumina_2x250bps_06012016_updated` exige exatamente `EXPECTED_READ_PAIRS=34` pares e `EXPECTED_FASTQ_FILES=68` arquivos (`R1` e `R2`) distribuídos nas lanes `L001` e `L002`, cobrindo integralmente `chunks 001..017`, sem lacunas, duplicatas ou extremidades órfãs. |
| `QGEN-DL-I06` | Compatibilidade de Assembly, Cabeçalhos e Dicionário | Os cabeçalhos de contigs (`.fai`, `.dict`, `@SQ` em BAM/CRAM, `##contig` em VCF e nomes de cromossomos em BED) devem corresponder exatamente ao perfil `ASSEMBLY=GRCh38` / `REFERENCE_ACCESSION=GCA_000001405.15` / `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET` (`COMPATIBILIDADE_ASSEMBLY=REQUIRES_LOCAL_VALIDATION`). |
| `QGEN-DL-I07` | Pré-Condição de Lock Imutável Antes de Benchmark | Nenhuma execução de alinhamento, chamada de variantes ou avaliação (`hap.py`) é permitida enquanto `DATASET_LOCK=NOT_ESTABLISHED` ou `EXECUTION=NOT_PERFORMED` não forem formalmente promovidos mediante evidência verificada. |
| `QGEN-DL-I08` | Fixação de Digests OCI, SHA-256 de Modelo e SBOM | Antes de qualquer execução, todas as imagens OCI candidatas devem ter digest imutável fixado (saindo de `OCI_DIGESTS=NOT_PINNED`), os pesos do modelo DeepVariant devem ter `MODEL_SHA256` computado localmente e um SBOM verificável deve ser emitido (saindo de `SBOM=NOT_GENERATED`). |
| `QGEN-DL-I09` | Rejeição *Fail-Closed* em Checksums Ausentes ou Divergentes | Qualquer artefato da matriz `DL-001..DL-013` com SHA-256 ausente, `NOT_COMPUTED`, corrompido ou divergente do manifesto bloqueia imediatamente a promoção de estágio e aborta qualquer operação dependente. |
| `QGEN-DL-I10` | Não-Autorização de Freeze e Homologação Prematuros | Enquanto qualquer bloqueador `DL-B01..DL-B16` permanecer aberto ou qualquer teste `QGEN-DL-AT-001..020` permanecer `NOT_RUN`, prevalecem obrigatoriamente `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` e `HOMOLOGATION=NOT_ESTABLISHED`. |

### 3.2 Ferramentas Candidatas (Somente Candidatas — `OCI_DIGESTS=NOT_PINNED`)

As versões listadas abaixo são **candidatas normativas** para a trilha clássica `QGEN-SRQ-001`. Nenhum digest OCI foi fixado (`OCI_DIGESTS=NOT_PINNED`) e nenhuma execução foi autorizada (`IMPLEMENTATION=NOT_AUTHORIZED`, `EXECUTION=NOT_PERFORMED`):

| Ferramenta Candidata | Papel na Pipeline | Restrição de Escopo | Estado OCI / Binário |
| --- | --- | --- | --- |
| `BWA-MEM2 2.3` | Alinhamento de leituras curtas `ILLUMINA_WGS` (`PAIRED_END`, `2X250_BP`) contra `GRCh38` (`NO_ALT_ANALYSIS_SET`) | Sem substituição silenciosa de versão ou parâmetros de índice | `OCI_DIGESTS=NOT_PINNED` |
| `DeepVariant 1.10.0` | Chamada de variantes germinativas (`WGS`) | Exige fixação do perfil de modelo `WGS` com `MODEL_SHA256=NOT_COMPUTED` | `OCI_DIGESTS=NOT_PINNED` |
| `GATK 4.7.0.0` | Pré-processamento / marcação de duplicatas / linha de base HaplotypeCaller | Apenas trilha `GRCh38` com `.dict` compatível | `OCI_DIGESTS=NOT_PINNED` |
| `SAMtools/BCFtools/HTSlib 1.25` | Indexação `.fai`, manipulação BAM/CRAM/VCF, verificação de cabeçalhos `@SQ` e integridade BGZF | Paridade obrigatória entre componentes da suíte 1.25 | `OCI_DIGESTS=NOT_PINNED` |
| `hap.py 0.3.15` | Avaliação comparativa germinativa contra `GIAB_V4.2.1` | `SOM_PY=OUT_OF_SCOPE` (avaliação somática via `som.py` está estritamente fora de escopo) | `OCI_DIGESTS=NOT_PINNED` |

---

## 4. Matriz de Artefatos (`DL-001..DL-013`)

Todos os 13 artefatos abaixo encontram-se em estado pendente de aquisição, geração ou verificação local. Nenhum digest criptográfico é declarado ou presumido.

| ID | Artefato | Escopo / Especificação | Estado de Aquisição / Geração | Estado Criptográfico / Pin |
| --- | --- | --- | --- | --- |
| `DL-001` | Índice de Reads GIAB HG002 | Índice da coleção `AJtrio_Illumina_2x250bps_06012016_updated` (`READ_INDEX=IDENTIFIED`) | `DOWNLOAD=NOT_PERFORMED` | `READ_INDEX_SHA256=NOT_COMPUTED` |
| `DL-002` | Conjunto FASTQ `L001` (`chunks 001..017`, `R1`/`R2`) | 17 pares / 34 arquivos FASTQ da lane `L001` (`SAMPLE=HG002`, `NA24385`) | `FASTQ_ACQUISITION=NOT_PERFORMED` | `FASTQ_SHA256=NOT_COMPUTED` |
| `DL-003` | Conjunto FASTQ `L002` (`chunks 001..017`, `R1`/`R2`) | 17 pares / 34 arquivos FASTQ da lane `L002` (totalizando `EXPECTED_READ_PAIRS=34`, `EXPECTED_FASTQ_FILES=68`) | `FASTQ_ACQUISITION=NOT_PERFORMED` | `FASTQ_SHA256=NOT_COMPUTED` |
| `DL-004` | Referência FASTA `GRCh38` | `ASSEMBLY=GRCh38`, `REFERENCE_ACCESSION=GCA_000001405.15`, `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET` | `DATASET_ACQUISITION=NOT_PERFORMED` | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-005` | Índice FASTA `.fai` (`SAMtools 1.25`) | Índice de contigs derivado exclusivamente de `DL-004` (`COMPATIBILIDADE_ASSEMBLY=REQUIRES_LOCAL_VALIDATION`) | `EXECUTION=NOT_PERFORMED` | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-006` | Dicionário de Sequência `.dict` (`GATK 4.7.0.0`) | Dicionário `@SQ` (nomes, comprimentos e MD5 de contig) derivado exclusivamente de `DL-004` | `EXECUTION=NOT_PERFORMED` | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-007` | Índices de Alinhamento `BWA-MEM2 2.3` | Conjunto de arquivos de índice BWA-MEM2 construídos deterministicamente sobre `DL-004` | `EXECUTION=NOT_PERFORMED` | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-008` | Truth VCF `GIAB_V4.2.1` (`HG002`, `GRCh38`) | Conjunto de variantes verdade-base da trilha `LEGACY_COMPATIBILITY_TRACK` (`DEPRECATED_FOR_HG002`) | `DATASET_ACQUISITION=NOT_PERFORMED` | `TRUTH_VCF_SHA256=NOT_COMPUTED` |
| `DL-009` | Índice Tabix `.tbi` do Truth VCF `GIAB_V4.2.1` | Índice BGZF/Tabix pareado exclusivamente a `DL-008` | `DATASET_ACQUISITION=NOT_PERFORMED` | `TRUTH_TBI_SHA256=NOT_COMPUTED` |
| `DL-010` | BED de Regiões de Alta Confiança `GIAB_V4.2.1` | Intervalos de alta confiança em coordenadas `GRCh38` pareados a `DL-008` | `DATASET_ACQUISITION=NOT_PERFORMED` | `TRUTH_BED_SHA256=NOT_COMPUTED` |
| `DL-011` | Imagens OCI das Ferramentas Candidatas | `BWA-MEM2 2.3`, `DeepVariant 1.10.0`, `GATK 4.7.0.0`, `SAMtools/BCFtools/HTSlib 1.25`, `hap.py 0.3.15` (`SOM_PY=OUT_OF_SCOPE`) | `DOWNLOAD=NOT_PERFORMED` | `OCI_DIGESTS=NOT_PINNED` |
| `DL-012` | Pesos do Modelo `DeepVariant 1.10.0` (`WGS`) | Artefato de checkpoint/pesos do modelo germinativo `WGS` correspondente à versão candidata | `DOWNLOAD=NOT_PERFORMED` | `MODEL_SHA256=NOT_COMPUTED` |
| `DL-013` | SBOM e Manifesto de Lock (`qgen_hg002_dataset_lock.json`) | Lista de materiais de software (`SBOM=NOT_GENERATED`) e manifesto consolidado (`DATASET_LOCK=NOT_ESTABLISHED`) | `FREEZE=NOT_AUTHORIZED` | `DATASET_INTEGRITY=NOT_VERIFIED` |

---

## 5. Schema Obrigatório por Entrada FASTQ (14 Campos)

Cada um dos `EXPECTED_FASTQ_FILES=68` arquivos FASTQ (organizados em `EXPECTED_READ_PAIRS=34` pares nas lanes `L001`/`L002`, `chunks 001..017`) deve ser representado no manifesto `qgen_hg002_dataset_lock.json` contendo obrigatoriamente os **14 campos** abaixo, sem omissões nem propriedades extras não declaradas:

| # | Campo | Tipo Esperado | Regra Normativa |
| --- | --- | --- | --- |
| 1 | `artifact_id` | `string` | Identificador lógico único da entrada FASTQ vinculada a `DL-002` (`L001`) ou `DL-003` (`L002`). |
| 2 | `sample_id` | `string` | Deve ser literalmente `"HG002"`. |
| 3 | `sample_accession` | `string` | Deve ser literalmente `"NA24385"`. |
| 4 | `collection_id` | `string` | Deve ser literalmente `"AJtrio_Illumina_2x250bps_06012016_updated"`. |
| 5 | `lane_id` | `string` | Enum estrito: `"L001"` ou `"L002"`. |
| 6 | `chunk_id` | `string` | Sequência formatada de 3 dígitos de `"001"` até `"017"` (`001..017`). |
| 7 | `read_end` | `string` | Enum estrito: `"R1"` ou `"R2"` (`PAIRED_END`). |
| 8 | `pair_id` | `string` | Chave determinística de pareamento (ex.: `HG002_L001_001`) garantindo exatamente 1 `R1` e 1 `R2` por par. |
| 9 | `filename` | `string` | Nome canônico do arquivo FASTQ conforme listado no índice `DL-001`. |
| 10 | `source_uri` | `string` | URI canônica de origem registrada no índice `DL-001` (sem redirecionamento silencioso). |
| 11 | `upstream_md5_declared` | `string` | Valor MD5 declarado pelo índice upstream ou `"NOT_COMPUTED"` antes da aquisição; nunca substitui SHA-256 (`QGEN-DL-I01`). |
| 12 | `local_sha256` | `string` | Digest SHA-256 computado localmente após aquisição; obrigatório `"NOT_COMPUTED"` enquanto `FASTQ_SHA256=NOT_COMPUTED`. |
| 13 | `byte_size` | `integer \| string` | Tamanho exato em bytes verificado localmente; `"NOT_COMPUTED"` enquanto `FASTQ_ACQUISITION=NOT_PERFORMED`. |
| 14 | `acquisition_status` | `string` | Estado epistêmico da entrada (`"NOT_PERFORMED"` neste rascunho; só evolui mediante auditoria). |

---

## 6. Template Ilustrativo do Manifesto `qgen_hg002_dataset_lock.json`

O bloco JSON abaixo define o formato canônico ilustrativo de `qgen_hg002_dataset_lock.json`. Todos os campos de integridade, aquisição, fixação OCI e homologação permanecem estritamente em estado pendente, com **zero hashes fabricados**:

```json
{
  "manifest_name": "qgen_hg002_dataset_lock.json",
  "contract_id": "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1",
  "srq_id": "QGEN-SRQ-001",
  "epistemic_locks": {
    "ESTADO": "DATASET_LOCK_SPECIFIED_DRAFT",
    "INTEGRIDADE_CRIPTOGRAFICA": "SHA256_PENDING_ACQUISITION",
    "COMPATIBILIDADE_ASSEMBLY": "REQUIRES_LOCAL_VALIDATION",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DOWNLOAD": "NOT_PERFORMED",
    "EXECUTION": "NOT_PERFORMED",
    "TESTS": "NOT_RUN",
    "FREEZE": "NOT_AUTHORIZED",
    "READ_INDEX": "IDENTIFIED",
    "READ_INDEX_SHA256": "NOT_COMPUTED",
    "FASTQ_ACQUISITION": "NOT_PERFORMED",
    "FASTQ_SHA256": "NOT_COMPUTED",
    "REFERENCE_SHA256": "NOT_COMPUTED",
    "TRUTH_VCF_SHA256": "NOT_COMPUTED",
    "TRUTH_TBI_SHA256": "NOT_COMPUTED",
    "TRUTH_BED_SHA256": "NOT_COMPUTED",
    "OCI_DIGESTS": "NOT_PINNED",
    "MODEL_SHA256": "NOT_COMPUTED",
    "SBOM": "NOT_GENERATED",
    "DATASET_ACQUISITION": "NOT_PERFORMED",
    "DATASET_INTEGRITY": "NOT_VERIFIED",
    "ASSEMBLY_COMPATIBILITY": "NOT_VERIFIED",
    "DATASET_LOCK": "NOT_ESTABLISHED",
    "SCIENTIFIC_RESULTS": "NONE",
    "HOMOLOGATION": "NOT_ESTABLISHED"
  },
  "scope": {
    "sample": "HG002",
    "sample_accession": "NA24385",
    "sequencing": "ILLUMINA_WGS",
    "read_layout": "PAIRED_END",
    "read_length": "2X250_BP",
    "collection_id": "AJtrio_Illumina_2x250bps_06012016_updated",
    "lanes": ["L001", "L002"],
    "chunks": "001..017",
    "expected_read_pairs": 34,
    "expected_fastq_files": 68,
    "assembly": "GRCh38",
    "reference_accession": "GCA_000001405.15",
    "reference_profile": "NO_ALT_ANALYSIS_SET",
    "truth_benchmark": "GIAB_V4.2.1",
    "truth_benchmark_track": "LEGACY_COMPATIBILITY_TRACK",
    "truth_benchmark_status": "DEPRECATED_FOR_HG002",
    "isolated_alternate_track": {
      "truth_benchmark": "GIAB_V5.0Q",
      "assembly": "T2T_HG002_V1.1",
      "cross_track_mixing_allowed": false
    }
  },
  "candidate_tools": [
    {
      "name": "BWA-MEM2",
      "version": "2.3",
      "oci_digest": "NOT_PINNED",
      "status": "CANDIDATE_ONLY"
    },
    {
      "name": "DeepVariant",
      "version": "1.10.0",
      "profile": "WGS",
      "oci_digest": "NOT_PINNED",
      "model_sha256": "NOT_COMPUTED",
      "status": "CANDIDATE_ONLY"
    },
    {
      "name": "GATK",
      "version": "4.7.0.0",
      "oci_digest": "NOT_PINNED",
      "status": "CANDIDATE_ONLY"
    },
    {
      "name": "SAMtools/BCFtools/HTSlib",
      "version": "1.25",
      "oci_digest": "NOT_PINNED",
      "status": "CANDIDATE_ONLY"
    },
    {
      "name": "hap.py",
      "version": "0.3.15",
      "som_py": "OUT_OF_SCOPE",
      "oci_digest": "NOT_PINNED",
      "status": "CANDIDATE_ONLY"
    }
  ],
  "artifacts": {
    "DL-001": { "role": "read_index", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-002": { "role": "fastq_L001_001_to_017", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-003": { "role": "fastq_L002_001_to_017", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-004": { "role": "reference_grch38_no_alt_fasta", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-005": { "role": "reference_fai", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-006": { "role": "reference_dict", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-007": { "role": "bwa_mem2_indexes", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-008": { "role": "truth_vcf_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-009": { "role": "truth_tbi_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-010": { "role": "truth_bed_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-011": { "role": "candidate_tool_oci_images", "oci_digest": "NOT_PINNED", "status": "NOT_PERFORMED" },
    "DL-012": { "role": "deepvariant_wgs_model_weights", "sha256": "NOT_COMPUTED", "status": "NOT_PERFORMED" },
    "DL-013": { "role": "sbom_and_dataset_lock_manifest", "sbom_status": "NOT_GENERATED", "lock_status": "NOT_ESTABLISHED" }
  },
  "fastq_entry_schema_fields": [
    "artifact_id",
    "sample_id",
    "sample_accession",
    "collection_id",
    "lane_id",
    "chunk_id",
    "read_end",
    "pair_id",
    "filename",
    "source_uri",
    "upstream_md5_declared",
    "local_sha256",
    "byte_size",
    "acquisition_status"
  ],
  "fastq_entries_example": [
    {
      "artifact_id": "DL-002",
      "sample_id": "HG002",
      "sample_accession": "NA24385",
      "collection_id": "AJtrio_Illumina_2x250bps_06012016_updated",
      "lane_id": "L001",
      "chunk_id": "001",
      "read_end": "R1",
      "pair_id": "HG002_L001_001",
      "filename": "PENDING_FROM_READ_INDEX",
      "source_uri": "PENDING_FROM_READ_INDEX",
      "upstream_md5_declared": "NOT_COMPUTED",
      "local_sha256": "NOT_COMPUTED",
      "byte_size": "NOT_COMPUTED",
      "acquisition_status": "NOT_PERFORMED"
    }
  ],
  "promotion_stage": "DATASET_LOCK_CANDIDATE",
  "sbom": "NOT_GENERATED"
}
```

---

## 7. Estágios de Promoção (5 Estágios *Fail-Closed*)

A transição do rascunho normativo até um lock de dataset válido ocorre exclusivamente por meio dos **5 estágios sequenciais** abaixo. É proibido saltar estágios; qualquer falha em critério de saída mantém o sistema no estágio anterior ou aciona rejeição *fail-closed*.

| Estágio | Identificador | Critérios de Entrada (*Entry Criteria*) | Critérios de Saída (*Exit Criteria Fail-Closed*) |
| --- | --- | --- | --- |
| 1 | `DATASET_LOCK_CANDIDATE` | Contrato `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1` aprovado em revisão e decisão formal de governança sobre `GIAB_V4.2.1` vs `GIAB_V5.0Q` (`DL-B01`) registrada. | Todas as 25 travas epistêmicas consistentes, zero hashes fabricados e autorização explícita de aquisição emitida por governança. |
| 2 | `DATASET_ACQUIRED_UNVERIFIED` | Autorização formal de download ativa e ambiente de armazenamento isolado provisionado. | Índice `DL-001`, 68 arquivos FASTQ (`DL-002`/`DL-003`), referência `DL-004` e verdade-base `DL-008..DL-010` transferidos integralmente sem arquivos truncados ou pares incompletos (`34` pares / `68` FASTQs). |
| 3 | `DATASET_INTEGRITY_VERIFIED` | Conclusão do Estágio 2 com inventário completo de 68 FASTQs e artefatos de referência/verdade-base em disco local. | Todos os digests `SHA-256` computados localmente (`READ_INDEX_SHA256`, `FASTQ_SHA256`, `REFERENCE_SHA256`, `TRUTH_VCF_SHA256`, `TRUTH_TBI_SHA256`, `TRUTH_BED_SHA256`), reconciliados com `QGEN-DL-I01` (`MD5 ≠ SHA-256`) e zero divergências em `QGEN-DL-I09`. |
| 4 | `DATASET_ASSEMBLY_AND_TOOLCHAIN_VERIFIED` | Conclusão do Estágio 3 com `DATASET_INTEGRITY` verificada localmente. | Índices `.fai` (`DL-005`), `.dict` (`DL-006`) e `BWA-MEM2` (`DL-007`) gerados sobre `GRCh38` (`GCA_000001405.15`, `NO_ALT_ANALYSIS_SET`); cabeçalhos VCF/BED validados sem mistura `v4.2.1`/`v5.0q`; digests OCI (`DL-011`) fixados, `MODEL_SHA256` (`DL-012`) computado e `SBOM` (`DL-013`) gerado. |
| 5 | `DATASET_LOCKED` | Conclusão do Estágio 4 com todos os testes `QGEN-DL-AT-001..020` executados e aprovados e todos os bloqueadores `DL-B01..DL-B16` encerrados. | Manifesto `qgen_hg002_dataset_lock.json` selado com hash imutável, assinatura de governança e autorização formal de congelamento antes de qualquer benchmark `QGEN-SRQ-001`. |

---

## 8. Matriz de Testes de Aceitação (`QGEN-DL-AT-001..020`)

Todos os **20 testes de aceitação** abaixo estão formalmente especificados e obrigatoriamente marcados como **`NOT_RUN`** (`TESTS=NOT_RUN`):

| ID | Critério de Verificação | Invariante(s) | Estado |
| --- | --- | --- | --- |
| `QGEN-DL-AT-001` | Verificar presença e integridade das 25 travas epistêmicas e de não-autorização no contrato e no manifesto. | `QGEN-DL-I03`, `QGEN-DL-I10` | `NOT_RUN` |
| `QGEN-DL-AT-002` | Confirmar ausência absoluta de hashes SHA-256 ou digests OCI fabricados na fase `DATASET_LOCK_SPECIFIED_DRAFT`. | `QGEN-DL-I01`, `QGEN-DL-I03` | `NOT_RUN` |
| `QGEN-DL-AT-003` | Validar download íntegro e cálculo local de SHA-256 do índice de reads `DL-001`. | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-004` | Validar contagem exata de `EXPECTED_READ_PAIRS=34` e `EXPECTED_FASTQ_FILES=68` na coleção `AJtrio_Illumina_2x250bps_06012016_updated`. | `QGEN-DL-I05` | `NOT_RUN` |
| `QGEN-DL-AT-005` | Validar cobertura completa das lanes `L001` e `L002` e de todos os `chunks 001..017` com pareamento `R1`/`R2`. | `QGEN-DL-I05` | `NOT_RUN` |
| `QGEN-DL-AT-006` | Validar conformidade de todas as 68 entradas FASTQ com os 14 campos obrigatórios do schema. | `QGEN-DL-I05`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-007` | Validar recusa *fail-closed* quando apenas MD5 upstream é fornecido sem SHA-256 local (`MD5 ≠ SHA-256`). | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-008` | Validar integridade BGZF/gzip e SHA-256 local de todos os 68 arquivos FASTQ (`DL-002`, `DL-003`). | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-009` | Validar perfil `NO_ALT_ANALYSIS_SET` e acesso `GCA_000001405.15` da referência `GRCh38` (`DL-004`). | `QGEN-DL-I02`, `QGEN-DL-I06` | `NOT_RUN` |
| `QGEN-DL-AT-010` | Validar consistência entre `DL-004`, `.fai` (`DL-005`), `.dict` (`DL-006`) e índices `BWA-MEM2 2.3` (`DL-007`). | `QGEN-DL-I06` | `NOT_RUN` |
| `QGEN-DL-AT-011` | Validar SHA-256 local e integridade BGZF/Tabix do Truth VCF (`DL-008`) e `.tbi` (`DL-009`) de `GIAB_V4.2.1`. | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-012` | Validar SHA-256 local e correspondência de contigs do BED de alta confiança (`DL-010`) contra `GRCh38`. | `QGEN-DL-I06`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-013` | Validar rejeição *fail-closed* ao tentar combinar artefatos de `GIAB_V4.2.1` (`GRCh38`) com `GIAB_V5.0Q` (`T2T_HG002_V1.1`). | `QGEN-DL-I04` | `NOT_RUN` |
| `QGEN-DL-AT-014` | Validar fixação imutável de digests OCI (`DL-011`) para `BWA-MEM2 2.3`, `DeepVariant 1.10.0`, `GATK 4.7.0.0`, `SAMtools/BCFtools/HTSlib 1.25` e `hap.py 0.3.15`. | `QGEN-DL-I02`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-015` | Validar exclusão explícita de `som.py` (`SOM_PY=OUT_OF_SCOPE`) na configuração de avaliação `hap.py 0.3.15`. | `QGEN-DL-I02`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-016` | Validar SHA-256 local e compatibilidade dos pesos do modelo `DeepVariant 1.10.0` (`WGS`) (`DL-012`). | `QGEN-DL-I02`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-017` | Validar geração e verificação do SBOM (`DL-013`) cobrindo todas as ferramentas candidatas e dependências de runtime. | `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-018` | Validar detecção *fail-closed* de substituição silenciosa em qualquer artefato `DL-001..DL-013`. | `QGEN-DL-I02`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-019` | Validar bloqueio de execução de benchmark enquanto `DATASET_LOCK=NOT_ESTABLISHED` ou qualquer estágio anterior não estiver concluído. | `QGEN-DL-I07`, `QGEN-DL-I10` | `NOT_RUN` |
| `QGEN-DL-AT-020` | Validar selagem final determinística de `qgen_hg002_dataset_lock.json` na transição para `DATASET_LOCKED`. | `QGEN-DL-I07`, `QGEN-DL-I10` | `NOT_RUN` |

---

## 9. Bloqueadores Formais (`DL-B01..B16`)

Enquanto qualquer um dos **16 bloqueadores formais** abaixo permanecer aberto, é proibido promover o dataset para `DATASET_LOCKED`, autorizar execução (`EXECUTION=NOT_PERFORMED`) ou declarar homologação (`HOMOLOGATION=NOT_ESTABLISHED`):

| ID | Bloqueador Formal | Condição de Desbloqueio | Estado |
| --- | --- | --- | --- |
| `DL-B01` | **Decisão formal de governança sobre trilha legada `GIAB_V4.2.1` vs `GIAB_V5.0Q`:** confirmar formalmente a justificativa científica e o escopo de manutenção da trilha `GIAB_V4.2.1` (`LEGACY_COMPATIBILITY_TRACK` / `DEPRECATED_FOR_HG002` em `GRCh38`) versus migração ou trilha paralela isolada em `GIAB_V5.0Q` (`T2T_HG002_V1.1`). | Ata/ADR de governança `ARKHE-QGEN` assinada definindo explicitamente o escopo da trilha legada `v4.2.1` e o cronograma da trilha isolada `v5.0q`. | `OPEN` |
| `DL-B02` | Ausência de autorização formal de implementação e aquisição de dados (`IMPLEMENTATION=NOT_AUTHORIZED`, `DOWNLOAD=NOT_PERFORMED`). | Emissão de autorização formal de aquisição para o Estágio 2. | `OPEN` |
| `DL-B03` | SHA-256 local do índice de reads `DL-001` não computado (`READ_INDEX_SHA256=NOT_COMPUTED`). | Aquisição do índice e registro auditável do SHA-256 local. | `OPEN` |
| `DL-B04` | Aquisição pendente dos 68 arquivos FASTQ (`DL-002`/`DL-003`) da coleção `AJtrio_Illumina_2x250bps_06012016_updated` (`FASTQ_ACQUISITION=NOT_PERFORMED`). | Transferência integral dos `34` pares (`L001`/`L002`, `001..017`). | `OPEN` |
| `DL-B05` | SHA-256 local dos 68 arquivos FASTQ não computado (`FASTQ_SHA256=NOT_COMPUTED`). | Cálculo e verificação local de SHA-256 para cada uma das 68 entradas (`MD5 ≠ SHA-256`). | `OPEN` |
| `DL-B06` | Referência `GRCh38` (`GCA_000001405.15`, `NO_ALT_ANALYSIS_SET`, `DL-004`) não adquirida e sem SHA-256 local (`REFERENCE_SHA256=NOT_COMPUTED`). | Aquisição verificada da referência `NO_ALT_ANALYSIS_SET` e registro do SHA-256 local. | `OPEN` |
| `DL-B07` | Índices derivados da referência (`.fai` `DL-005`, `.dict` `DL-006`, `BWA-MEM2` `DL-007`) não gerados e não validados localmente. | Geração determinística dos índices sobre `DL-004` e validação de cabeçalhos `@SQ`. | `OPEN` |
| `DL-B08` | Truth VCF `GIAB_V4.2.1` (`DL-008`) sem aquisição nem SHA-256 local (`TRUTH_VCF_SHA256=NOT_COMPUTED`). | Aquisição do VCF `v4.2.1` em `GRCh38` e verificação de SHA-256 local. | `OPEN` |
| `DL-B09` | Índice `.tbi` (`DL-009`) sem aquisição nem SHA-256 local (`TRUTH_TBI_SHA256=NOT_COMPUTED`). | Aquisição do `.tbi` correspondente a `DL-008` e verificação de SHA-256 local. | `OPEN` |
| `DL-B10` | BED de alta confiança `GIAB_V4.2.1` (`DL-010`) sem aquisição nem SHA-256 local (`TRUTH_BED_SHA256=NOT_COMPUTED`). | Aquisição do BED `v4.2.1` em `GRCh38` e verificação de SHA-256 local. | `OPEN` |
| `DL-B11` | Validação local de compatibilidade de assembly e contigs pendente (`COMPATIBILIDADE_ASSEMBLY=REQUIRES_LOCAL_VALIDATION`, `ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`). | Execução bem-sucedida de `QGEN-DL-AT-009`, `QGEN-DL-AT-010`, `QGEN-DL-AT-012` e `QGEN-DL-AT-013`. | `OPEN` |
| `DL-B12` | Digests OCI das ferramentas candidatas (`BWA-MEM2 2.3`, `DeepVariant 1.10.0`, `GATK 4.7.0.0`, `SAMtools/BCFtools/HTSlib 1.25`, `hap.py 0.3.15`) não fixados (`OCI_DIGESTS=NOT_PINNED`). | Pinning por digest imutável de todas as imagens OCI em `DL-011`. | `OPEN` |
| `DL-B13` | Pesos do modelo `DeepVariant 1.10.0` (`WGS`, `DL-012`) sem SHA-256 local (`MODEL_SHA256=NOT_COMPUTED`). | Aquisição e verificação local do SHA-256 dos pesos `WGS`. | `OPEN` |
| `DL-B14` | SBOM da pilha de ferramentas e ambiente de execução não gerado (`SBOM=NOT_GENERATED`, `DL-013`). | Geração e verificação do SBOM completo em formato auditável. | `OPEN` |
| `DL-B15` | Suíte de testes de aceitação `QGEN-DL-AT-001..020` não executada (`TESTS=NOT_RUN`). | Execução integral em ambiente local validado com 20/20 aprovações e evidência preservada. | `OPEN` |
| `DL-B16` | Congelamento e homologação não autorizados (`FREEZE=NOT_AUTHORIZED`, `DATASET_LOCK=NOT_ESTABLISHED`, `HOMOLOGATION=NOT_ESTABLISHED`). | Encerramento formal de `DL-B01..DL-B15` e assinatura do manifesto `qgen_hg002_dataset_lock.json` no Estágio 5 (`DATASET_LOCKED`). | `OPEN` |

---

## 10. Guardrail Mecânico

- **Se `docs/contracts/ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md` for removido, movido ou adulterado (por exemplo, alteração de qualquer uma das 25 travas epistêmicas, injeção de hash SHA-256 fabricado ou mistura entre `GIAB_V4.2.1` e `GIAB_V5.0Q`), qual teste consumidor falha imediatamente?**
  - `tests/test_arkhe_qgen_giab_hg002_dataset_lock_contract.py` falha imediatamente em modo *fail-closed*.
