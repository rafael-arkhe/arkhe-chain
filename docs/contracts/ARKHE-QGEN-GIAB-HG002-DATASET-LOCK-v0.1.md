# ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1 — Contrato Normativo de Trava de Dataset GIAB HG002 (`QGEN-SRQ-001`)

- **contract_id:** `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1`
- **srq_id:** `QGEN-SRQ-001`
- **srq_ssot:** `rafael-arkhe/arkhe-os/docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`
- **programa:** `ARKHE-QGEN` — Quantum Genomics & Molecular Observatory
- **manifesto_canonico:** `qgen_hg002_dataset_lock.json`
- **teste_consumidor:** `tests/test_arkhe_qgen_giab_hg002_dataset_lock_contract.py`
- **idioma:** `pt-BR`

---

## 1. Separação Epistêmica em 4 Níveis e Travas de Estado Final

Este documento constitui **exclusivamente** uma especificação normativa em rascunho (*draft*) com autorização documental (`DOCUMENT_AUTHORIZATION=AUTHORIZED`), mas **sem** autorização de aquisição de dataset, implementação, alocação de CPU/GPU, execução de pipeline, execução de testes ou congelamento.

### 1.1 Os 4 Níveis Epistêmicos Obrigatórios

Toda afirmação sobre artefatos, containers, modelos ou integridade neste contrato deve classificar-se estritamente em um dos **4 níveis epistêmicos** abaixo, sendo proibida qualquer promoção implícita entre níveis:

| Nível | Identificação Epistêmica (pt-BR / EN) | Significado Normativo | Estado Atual neste Contrato |
| --- | --- | --- | --- |
| **Nível 1** | **Identidade selecionada** (*selected identity*) | Identificação nominal de amostra, coleção de leituras, acesso de referência, versão de truth set e ferramentas candidatas escolhidas para o escopo `QGEN-SRQ-001`. | Parcialmente fixado documentalmente |
| **Nível 2** | **Integridade publicada / evidência documental** (*published documentary evidence*) | Metadados, snapshots de índices oficiais, digests OCI de manifesto ou MD5 secundários reportados em documentação oficial, API direta de registro ou referência secundária **sem** download de dados brutos, `pull` ou recálculo local de FASTQs/containers. Não constitui validação criptográfica local. | Parcialmente disponível (contagem multi-canal dos `sequence.index` e `reads/` reproduzida em 2026-12-31; `DeepVariant 1.10.0` e `GATK 4.7.0.0` via API direta do Docker Hub e `BWA-MEM2 2.3`, `SAMtools 1.25`, `BCFtools 1.25`, `HTSlib 1.25` e `hap.py 0.3.15` via API direta do Quay promovidos para `REGISTRY_API_VERIFIED`; release `bwa-mem2/bwa-mem2` `v2.3` verificada documentalmente; Truth VCF MD5 apenas como evidência secundária) |
| **Nível 3** | **Integridade verificada localmente** (*locally verified integrity*) | Aquisição local auditada, verificação de tamanho em bytes, conferência de MD5 de origem (quando aplicável) e cálculo local independente de `SHA-256` em disco/runtime isolado. | **Não realizado** (`DATASET_INTEGRITY=NOT_VERIFIED`, `LOCAL_PULL=NOT_PERFORMED`) |
| **Nível 4** | **Lock criptográfico** (*cryptographic lock*) | Congelamento imutável e assinado de todos os artefatos (`DL-001..DL-013`), containers, pesos de modelo e SBOM no manifesto `qgen_hg002_dataset_lock.json` após aprovação dos portões `DL-G01..DL-G08`, execução de `QGEN-DL-AT-001..022` e encerramento de `DL-B01..DL-B17`. | **Não estabelecido** (`DATASET_LOCK=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`) |

### 1.2 Travas de Estado Final Obrigatórias (38 Flags Literais)

Todas as **38 flags de estado final** abaixo são normativas, imutáveis neste rascunho e verificadas literalmente em modo *fail-closed*:

- `DOCUMENT=ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1`
- `DOCUMENT_STATUS=SPECIFIED_DRAFT`
- `DOCUMENT_AUTHORIZATION=AUTHORIZED`
- `SAMPLE=HG002_NA24385`
- `READ_DATASET=ILLUMINA_WGS_2X250`
- `EXPECTED_READ_PAIRS=34`
- `EXPECTED_FASTQ_FILES=68`
- `FASTQ_INVENTORY=MULTI_CHANNEL_COUNT_REPRODUCED`
- `FASTQ_SIZES=NOT_OBSERVED`
- `FASTQ_SHA256=NOT_COMPUTED`
- `REFERENCE=GRCH38`
- `REFERENCE_ACCESSION=GCA_000001405.15`
- `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET`
- `REFERENCE_SHA256=NOT_COMPUTED`
- `TRUTH_SET=GIAB_V4.2.1`
- `TRUTH_SET_ROLE=LEGACY_COMPATIBILITY_TRACK`
- `TRUTH_VCF_SHA256=NOT_COMPUTED`
- `TRUTH_TBI_SHA256=NOT_COMPUTED`
- `TRUTH_BED_SHA256=NOT_COMPUTED`
- `DEEPVARIANT_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `GATK_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `BWA_MEM2_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `SAMTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `BCFTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `HTSLIB_OCI_DIGEST=REGISTRY_API_VERIFIED`
- `MODEL_SHA256=NOT_COMPUTED`
- `DATASET_ACQUISITION=NOT_AUTHORIZED`
- `DATASET_INTEGRITY=NOT_VERIFIED`
- `ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`
- `FORMAT_COMPATIBILITY=NOT_TESTED`
- `DATASET_LOCK=NOT_ESTABLISHED`
- `IMPLEMENTATION=NOT_AUTHORIZED`
- `EXECUTION=NOT_AUTHORIZED`
- `CPU_GPU_ALLOCATION=NONE`
- `TESTS=NOT_RUN`
- `RESULTS=NONE`
- `HOMOLOGATION=NOT_ESTABLISHED`
- `FREEZE=NOT_AUTHORIZED`

**Veredito Normativo:**
`SPECIFICATION_PARTIALLY_COMPLETE | DOCUMENTARY_IDENTITIES_PARTIALLY_FIXED | CRYPTOGRAPHIC_LOCK_NOT_ESTABLISHED | EXECUTION_NOT_AUTHORIZED`

### 1.3 Regra Absoluta de Evidência Documental vs. Verificação Local (Zero Hashes Locais Fabricados)

1. **Zero aquisições locais e zero pulls de imagem:** nenhum arquivo FASTQ, FASTA de referência, VCF/TBI/BED de verdade-base, peso de modelo ou imagem OCI foi baixado ou verificado localmente (`DATASET_ACQUISITION=NOT_AUTHORIZED`, `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`).
2. **Allowlist estrita de evidência documental/secundária:** os únicos digests externos citados neste documento pertencem estritamente ao **Nível 2 (Integridade publicada / evidência documental)** (9 SHA-256 + 1 MD5):
   - Digest OCI verificado via API direta do Docker Hub (`hub.docker.com` v2 + OCI v2) do `google/deepvariant:1.10.0` (`linux/amd64`): `sha256:962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6`;
   - Digest OCI verificado via API direta do Docker Hub (`hub.docker.com` v2 + OCI v2) do `broadinstitute/gatk:4.7.0.0` (`linux/amd64`): `sha256:7da5cf586e1c463f0c72908f9ac7dec8c29e37912c82d6e7b3c250f27fcb3891`;
   - Digest OCI verificado via API direta do registro Quay (`quay.io` v1 + OCI v2) do `quay.io/biocontainers/bwa-mem2:2.3--he70b90d_0`: `sha256:374f4b910b4b04d32772fccd4cab1cdcd0758356856a960cfa8b1edebfd38c9f`;
   - Digest OCI verificado via API direta do registro Quay (`quay.io` v1 + OCI v2) do `quay.io/biocontainers/samtools:1.25--h9dcdb79_0`: `sha256:d9652375d1cccafca56738b2c7c4fe6c5234dd798af3c3874f96f5f49f92c8a1`;
   - Digest OCI verificado via API direta do registro Quay (`quay.io` v1 + OCI v2) do `quay.io/biocontainers/bcftools:1.25--h118bc1c_1` (`linux/amd64`): `sha256:8c35865074cbcbeb59217e9cf1f7819ccc12301811bf0c086d57b364f3fa175b`;
   - Digest OCI verificado via API direta do registro Quay (`quay.io` v1 + OCI v2) do `quay.io/biocontainers/htslib:1.25--ha79157c_0`: `sha256:23684fce065fca67fbfd8bba5c0cb8a8efa21cdb2035d6d13c1097bd94be55f7`;
   - Digest OCI verificado via API direta do registro Quay (`quay.io` v1 + OCI v2) do `quay.io/biocontainers/hap.py:0.3.15--py27hcb73b3d_0`: `sha256:d63b963a6cb01b4830393b22369e7b91d298e4156dde353739e74e4cfa4f96d0`;
   - SHA-256 do snapshot byte-exato de `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated` (trio completo, `32.571` bytes, verificado em `2026-12-31`): `217cc110c3e1fe5170c8af4c69523fffc75c6745603a717776cba290fe71aee2`;
   - SHA-256 do snapshot byte-exato de `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` (sub-índice dedicado HG002, `12.643` bytes, verificado em `2026-12-31`): `347040966e16a6c29b07336a8caefd43584fe24c1cee39459bbc9302769d1585`;
   - MD5 reportado em referência secundária para o Truth VCF GIAB v4.2.1: `dc750b3807d4af1f7ffec852e9c2f771`.
3. **Zero hashes locais fabricados:** qualquer outro digest SHA-256 de 64 hexadecimais (para FASTQ, FASTA, VCF, TBI, BED, pesos de modelo ou executáveis locais) é estritamente proibido neste contrato e deve falhar imediatamente em validação *fail-closed*.

---

## 2. Evidência Documental vs. Verificação Local por Artefato (`QGEN-SRQ-001`)

### 2.1 Leituras Illumina WGS 2x250 (`READ_DATASET=ILLUMINA_WGS_2X250`)

- **Amostra:** `SAMPLE=HG002_NA24385` (filho do trio Ashkenazim, GIAB / NIST RM 8391).
- **Índice oficial de referência:** `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002`
- **Diretório oficial de leituras:** `NIST_Illumina_2x250bps/reads/`
- **Cardinalidade esperada:** `EXPECTED_READ_PAIRS=34` pares e `EXPECTED_FASTQ_FILES=68` arquivos FASTQ (lanes `L001`/`L002`, `chunks 001..017`, extremidades `R1`/`R2`).
- **Estado atual:** `FASTQ_INVENTORY=MULTI_CHANNEL_COUNT_REPRODUCED`, `FASTQ_SIZES=NOT_OBSERVED`, `FASTQ_SHA256=NOT_COMPUTED`, `DATASET_ACQUISITION=NOT_AUTHORIZED`.

#### Promoção Documental Verificada em 2026-12-31 (Nível 2 — Contagem Reproduzida Multi-Canal, Sem Download de FASTQs)

- **Listing profundo do diretório oficial `reads/`:** `https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data/AshkenazimTrio/HG002_NA24385_son/NIST_Illumina_2x250bps/reads/` contém exatamente **70 arquivos planos**: `68` arquivos `.fastq.gz` (`L001`: 34 arquivos / 17 pares `001..017` `R1`/`R2`; `L002`: 34 arquivos / 17 pares `001..017` `R1`/`R2`) mais `2` arquivos auxiliares (`004to016corrected.md5sum` e `md5_orig`).
- **Listing e snapshots byte-exatos em `data_indexes/AshkenazimTrio/`:** `https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data_indexes/AshkenazimTrio/` com verificação de tamanho e `SHA-256` documental (Nível 2) dos dois `sequence.index`:
  - `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated` (trio completo): **32.571 bytes**, `SHA-256 = 217cc110c3e1fe5170c8af4c69523fffc75c6745603a717776cba290fe71aee2`, `Last-Modified: Thu, 06 Apr 2023 19:08:29 GMT`, `87` pares (`HG002=34`, `HG003=18`, `HG004=35`).
  - `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` (sub-índice dedicado HG002): **12.643 bytes**, `SHA-256 = 347040966e16a6c29b07336a8caefd43584fe24c1cee39459bbc9302769d1585`, `Last-Modified: Thu, 06 Apr 2023 19:10:19 GMT`, `34` pares / `68` FASTQs (`68/68` MD5 hex-32 válidos publicados).
- **Reconciliação por parse duplo independente:** `csv.DictReader` e parser posicional de linhas/colunas produziram saída idêntica em ambos os índices; o subconjunto `HG002` do índice do trio equivale exatamente ao sub-índice `.HG002`; a diferença simétrica entre os `68` `.fastq.gz` listados em `reads/` e os `68` nomes em `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` é vazia (`0` divergências).
- **Limite epistêmico preservado:** nenhum arquivo FASTQ foi baixado ou teve seu tamanho local/hash verificado (`FASTQ_SIZES=NOT_OBSERVED`, `FASTQ_SHA256=NOT_COMPUTED`, `DATASET_ACQUISITION=NOT_AUTHORIZED`).

#### Schema Obrigatório por Entrada FASTQ (13 Campos Exatos)

Cada uma das `68` entradas FASTQ no manifesto `qgen_hg002_dataset_lock.json` deve declarar exatamente os **13 campos** abaixo:

| # | Campo | Tipo Esperado | Regra Normativa |
| --- | --- | --- | --- |
| 1 | `file_id` | `string` | Identificador lógico determinístico e único da entrada FASTQ (ex.: `HG002_L001_001_R1`). |
| 2 | `sample_id` | `string` | Deve ser literalmente `"HG002_NA24385"`. |
| 3 | `lane` | `string` | Enum estrito: `"L001"` ou `"L002"`. |
| 4 | `chunk` | `string` | Sequência formatada de 3 dígitos de `"001"` até `"017"`. |
| 5 | `read_direction` | `string` | Enum estrito: `"R1"` ou `"R2"` (paired-end). |
| 6 | `source_url` | `string` | URL oficial registrada no índice `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` sob `NIST_Illumina_2x250bps/reads/`. |
| 7 | `file_name` | `string` | Nome exato do arquivo FASTQ no diretório oficial. |
| 8 | `file_size_bytes` | `integer \| string` | Tamanho exato observado localmente em bytes; `"NOT_OBSERVED"` enquanto `FASTQ_SIZES=NOT_OBSERVED`. |
| 9 | `source_md5` | `string` | MD5 publicado no índice upstream (Nível 2) ou `"NOT_OBSERVED"` antes da leitura verificada do índice; nunca substitui SHA-256 (`QGEN-DL-I01`). |
| 10 | `computed_md5` | `string` | MD5 computado localmente após aquisição para conferência de transporte; `"NOT_COMPUTED"` enquanto não adquirido. |
| 11 | `computed_sha256` | `string` | SHA-256 computado localmente (Nível 3); obrigatoriamente `"NOT_COMPUTED"` enquanto `FASTQ_SHA256=NOT_COMPUTED`. |
| 12 | `acquisition_timestamp_utc` | `string` | Timestamp ISO-8601 UTC da aquisição local; `"NOT_ACQUIRED"` enquanto `DATASET_ACQUISITION=NOT_AUTHORIZED`. |
| 13 | `integrity_status` | `string` | Estado da máquina de integridade (enum estrito de 7 estados abaixo). |

#### Máquina de Estados de Integridade por Entrada FASTQ (7 Estados Exatos)

Cada entrada FASTQ transita exclusivamente pelos **7 estados** abaixo:

1. `NOT_ACQUIRED` — arquivo ainda não baixado localmente (estado obrigatório neste rascunho).
2. `ACQUIRED` — transferência concluída em área de quarentena/staging local, ainda sem verificação de soma.
3. `SOURCE_MD5_MATCH` — `computed_md5` coincide exatamente com `source_md5` do índice oficial (verificação auxiliar de transporte; não conclui integridade criptográfica).
4. `SOURCE_MD5_MISMATCH` — divergência entre `computed_md5` e `source_md5`; **dispara obrigatoriamente transição imediata para `QUARANTINED`** (`SOURCE_MD5_MISMATCH` -> `QUARANTINED`), bloqueando uso e promoção.
5. `SHA256_COMPUTED` — `computed_sha256` calculado localmente após `SOURCE_MD5_MATCH`.
6. `SHA256_VERIFIED` — `computed_sha256` auditado, consistente com o manifesto candidato e elegível para o Nível 4.
7. `QUARANTINED` — artefato isolado e rejeitado em modo *fail-closed* (acionado por `SOURCE_MD5_MISMATCH`, truncamento, falha de descompressão gzip/BGZF ou divergência de `SHA-256`).

### 2.2 Referência Genômica `GRCh38` (`REFERENCE=GRCH38`)

- **Acesso e perfil:** `REFERENCE=GRCH38`, `REFERENCE_ACCESSION=GCA_000001405.15`, `REFERENCE_PROFILE=NO_ALT_ANALYSIS_SET`.
- **Arquivo normativo:** `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz`.
- **Flags estruturais obrigatórias:**
  - `ALT_CONTIGS=EXCLUDED`
  - `HS38D1_DECOYS=EXCLUDED`
  - `HLA_DECOY_SEQUENCES=NOT_INCLUDED`
- **Proibição explícita de substituição:** `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` **NÃO** é substituível por `GRCh38_full_analysis_set_plus_decoy_hla.fa` (nem por variantes com contigs `ALT`, decoys `hs38d1` ou sequências `HLA`). Qualquer substituição viola `QGEN-DL-I02` (`no silent substitution`) e invalida o lock.
- **Integridade local:** `REFERENCE_SHA256=NOT_COMPUTED`, `ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`.

### 2.3 Conjunto de Verdade-Base `GIAB_V4.2.1` e Separação Estrita de `GIAB_V5.0Q` / `T2T_HG002_V1.1`

- **Trilha deste contrato:** `TRUTH_SET=GIAB_V4.2.1`, `TRUTH_SET_ROLE=LEGACY_COMPATIBILITY_TRACK` (`DEPRECATED_FOR_HG002` para novos benchmarks T2T, mantido exclusivamente para reprodutibilidade histórica em `GRCh38`).
- **Evidência secundária qualificada (Nível 2 apenas):**
  - `TRUTH_VCF_SOURCE_MD5_REPORTED=dc750b3807d4af1f7ffec852e9c2f771`
  - **Qualificação normativa obrigatória:** este valor MD5 constitui **exclusivamente referência secundária para conferência cruzada** (*secondary reference for cross-check*); **não** representa validação direta do NIST e **jamais** substitui o cálculo local de `SHA-256` (`TRUTH_VCF_SHA256=NOT_COMPUTED`, `TRUTH_TBI_SHA256=NOT_COMPUTED`, `TRUTH_BED_SHA256=NOT_COMPUTED`).
- **Isolamento rígido frente a `GIAB_V5.0Q` (`T2T_HG002_V1.1`):**
  1. `GIAB_V4.2.1` (`GRCh38` / `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz`) e `GIAB_V5.0Q` (`T2T_HG002_V1.1`) pertencem a **trilhas de benchmark mutuamente exclusivas**.
  2. É terminantemente proibido misturar coordenadas, FASTAs de referência, índices `.fai`/`.dict`/BWA-MEM2, VCFs, índices `.tbi`, regiões BED ou métricas entre `GIAB_V4.2.1` e `GIAB_V5.0Q` (`QGEN-DL-I04`, `QGEN-DL-AT-022`).
  3. Qualquer adoção de `GIAB_V5.0Q` (`T2T_HG002_V1.1`) exige um contrato de trava de dataset separado e independente.

### 2.4 Containers, Ferramentas Candidatas e Evidência Documental de Digests OCI

Nenhuma imagem OCI foi baixada ou verificada localmente (`LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`). O estado documental por ferramenta é estritamente separado:

| Ferramenta | Imagem / Candidata | Evidência Documental de Digest OCI (Nível 2) | Estado de Verificação Local (Nível 3) e Flag |
| --- | --- | --- | --- |
| **DeepVariant 1.10.0** (`WGS`) | `google/deepvariant:1.10.0` (`linux/amd64`) | `OCI_MANIFEST_DIGEST=sha256:962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6`, `REGISTRY_SOURCE=DOCKER_HUB`, `DIGEST_EVIDENCE=DOCKER_HUB_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_DOCKER_HUB_API` (Docker Hub v2 `GET https://hub.docker.com/v2/repositories/google/deepvariant/tags/1.10.0`, `full_size=2105718981`, `last_updated="2026-03-02T18:07:12.956633Z"`; OCI v2 `GET https://registry-1.docker.io/v2/google/deepvariant/manifests/1.10.0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 3056`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, hashes individuais de pesos do modelo não extraídos (`MODEL_SHA256=NOT_COMPUTED`), `DEEPVARIANT_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **GATK 4.7.0.0** (HTSJDK 5.0.0 / Picard 3.5.0) | `broadinstitute/gatk:4.7.0.0` (`linux/amd64`) | `OCI_DIGEST=sha256:7da5cf586e1c463f0c72908f9ac7dec8c29e37912c82d6e7b3c250f27fcb3891`, `DIGEST_EVIDENCE=DOCKER_HUB_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_DOCKER_HUB_API` (Docker Hub v2 `GET https://hub.docker.com/v2/repositories/broadinstitute/gatk/tags/4.7.0.0`, `full_size=2490266320`, `last_updated="2026-08-18T03:53:09.193585Z"`; OCI v2 `GET https://registry-1.docker.io/v2/broadinstitute/gatk/manifests/4.7.0.0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 2618`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `GATK_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **BWA-MEM2 2.3** | `quay.io/biocontainers/bwa-mem2:2.3--he70b90d_0` (release oficial `bwa-mem2/bwa-mem2` `v2.3` / `Bwa-mem2-v2.3` verificada em `2025-06-30T08:18:36Z`, `https://github.com/bwa-mem2/bwa-mem2/releases/tag/v2.3`, asset `bwa-mem2-2.3_x64-linux.tar.bz2` de `3707862` bytes) | `OCI_DIGEST=sha256:374f4b910b4b04d32772fccd4cab1cdcd0758356856a960cfa8b1edebfd38c9f`, `DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API` (Quay v1 `GET https://quay.io/api/v1/repository/biocontainers/bwa-mem2/tag/?specificTag=2.3--he70b90d_0`, `size=14778650`, `is_manifest_list=false`, `last_modified="Wed, 02 Jul 2025 22:15:36 -0000"`; OCI v2 `GET https://quay.io/v2/biocontainers/bwa-mem2/manifests/2.3--he70b90d_0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 752`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `EXECUTABLE_SHA256=NOT_COMPUTED`, `BWA_MEM2_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **SAMtools 1.25** | `CANDIDATE_IMAGE=quay.io/biocontainers/samtools:1.25--h9dcdb79_0` | `CANDIDATE_DIGEST=sha256:d9652375d1cccafca56738b2c7c4fe6c5234dd798af3c3874f96f5f49f92c8a1`, `DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API` (Quay v1 `GET https://quay.io/api/v1/repository/biocontainers/samtools/tag/?specificTag=1.25--h9dcdb79_0`, `size=50790766`, `is_manifest_list=false`, `last_modified="Tue, 27 Oct 2026 20:43:22 -0000"`; OCI v2 `GET https://quay.io/v2/biocontainers/samtools/manifests/1.25--h9dcdb79_0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 752`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `SAMTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **BCFtools 1.25** | `quay.io/biocontainers/bcftools:1.25--h118bc1c_1` (`linux/amd64`) | `OCI_DIGEST=sha256:8c35865074cbcbeb59217e9cf1f7819ccc12301811bf0c086d57b364f3fa175b`, `DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API` (Quay v1 `GET https://quay.io/api/v1/repository/biocontainers/bcftools/tag/?specificTag=1.25--h118bc1c_1`, `size=89101012`, `is_manifest_list=false`, `last_modified="Wed, 28 Oct 2026 02:03:02 -0000"`; OCI v2 `GET https://quay.io/v2/biocontainers/bcftools/manifests/1.25--h118bc1c_1`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 752`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `BCFTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **HTSlib 1.25** | `quay.io/biocontainers/htslib:1.25--ha79157c_0` | `OCI_DIGEST=sha256:23684fce065fca67fbfd8bba5c0cb8a8efa21cdb2035d6d13c1097bd94be55f7`, `DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API` (Quay v1 `GET https://quay.io/api/v1/repository/biocontainers/htslib/tag/?specificTag=1.25--ha79157c_0`, `size=50109908`, `is_manifest_list=false`, `last_modified="Tue, 27 Oct 2026 13:15:44 -0000"`; OCI v2 `GET https://quay.io/v2/biocontainers/htslib/manifests/1.25--ha79157c_0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 752`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `HTSLIB_OCI_DIGEST=REGISTRY_API_VERIFIED` |
| **hap.py 0.3.15** | `quay.io/biocontainers/hap.py:0.3.15--py27hcb73b3d_0` (avaliação germinativa contra `GIAB_V4.2.1`) | `OCI_DIGEST=sha256:d63b963a6cb01b4830393b22369e7b91d298e4156dde353739e74e4cfa4f96d0`, `DIGEST_EVIDENCE=QUAY_REGISTRY_API_DIRECT`, `DIRECT_REGISTRY_VERIFICATION=VERIFIED_VIA_QUAY_API` (Quay v1 `GET https://quay.io/api/v1/repository/biocontainers/hap.py/tag/?specificTag=0.3.15--py27hcb73b3d_0`, `size=233568516`, `is_manifest_list=false`, `last_modified="Tue, 23 May 2023 12:52:25 -0000"`; OCI v2 `GET https://quay.io/v2/biocontainers/hap.py/manifests/0.3.15--py27hcb73b3d_0`, HTTP 200, `application/vnd.docker.distribution.manifest.v2+json`, `Content-Length: 947`, `Docker-Content-Digest` idêntico a `sha256(manifest_body)`); `SOM_PY=OUT_OF_SCOPE` (avaliação somática via `som.py` estritamente fora de escopo) | `LOCAL_PULL=NOT_PERFORMED`, `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`, `FORMAT_COMPATIBILITY=NOT_TESTED` |

---

## 3. Matriz de Compatibilidade Documental e Separação de Pipelines

**Estado consolidado da matriz:** `DOCUMENTARY_COMPATIBILITY_PARTIALLY_SUPPORTED` (`ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`, `FORMAT_COMPATIBILITY=NOT_TESTED`).

Para eliminar contaminação cruzada de dependências, cabeçalhos e parâmetros de chamada de variantes, a execução futura (quando autorizada) separa explicitamente duas trilhas independentes de chamada sobre os mesmos dados congelados de `GRCh38` / `GIAB_V4.2.1`:

- **`PIPELINE_A` (DeepVariant):** Alinhamento com `BWA-MEM2 2.3` + manipulação/indexação `SAMtools 1.25` / `HTSlib 1.25` + chamada germinativa com `DeepVariant 1.10.0` (`google/deepvariant:1.10.0`, modelo `WGS`, `MODEL_SHA256=NOT_COMPUTED`) + avaliação germinativa com `hap.py 0.3.15` (`SOM_PY=OUT_OF_SCOPE`).
- **`PIPELINE_B` (GATK):** Alinhamento com `BWA-MEM2 2.3` + manipulação/indexação `SAMtools 1.25` / `BCFtools 1.25` / `HTSlib 1.25` + pré-processamento e chamada germinativa com `GATK 4.7.0.0` (`broadinstitute/gatk:4.7.0.0`, HTSJDK 5.0.0 / Picard 3.5.0) + avaliação germinativa com `hap.py 0.3.15` (`SOM_PY=OUT_OF_SCOPE`).

| Interface / Fronteira | `PIPELINE_A` (DeepVariant) | `PIPELINE_B` (GATK) | Evidência Documental | Verificação Local |
| --- | --- | --- | --- | --- |
| Reads FASTQ -> `BWA-MEM2 2.3` | 34 pares / 68 FASTQs `ILLUMINA_WGS_2X250` | 34 pares / 68 FASTQs `ILLUMINA_WGS_2X250` | Suportada documentalmente | `FORMAT_COMPATIBILITY=NOT_TESTED` |
| Referência `GRCh38` (`NO_ALT_ANALYSIS_SET`) -> Índices | `.fai` (`SAMtools 1.25`) + índice `BWA-MEM2 2.3` | `.fai` + `.dict` (`GATK 4.7.0.0` / Picard 3.5.0) + índice `BWA-MEM2 2.3` | Suportada documentalmente | `ASSEMBLY_COMPATIBILITY=NOT_VERIFIED` |
| BAM/CRAM -> Chamador de Variantes | `DeepVariant 1.10.0` (`linux/amd64`) | `GATK 4.7.0.0` (HTSJDK 5.0.0 / Picard 3.5.0) | Suportada documentalmente (Nível 2; `LOCAL_PULL=NOT_PERFORMED` e `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED`) | `EXECUTION=NOT_AUTHORIZED` |
| VCF de Saída -> `hap.py 0.3.15` (`GIAB_V4.2.1`) | Comparação germinativa em `GRCh38` (`SOM_PY=OUT_OF_SCOPE`) | Comparação germinativa em `GRCh38` (`SOM_PY=OUT_OF_SCOPE`) | Suportada documentalmente | `TESTS=NOT_RUN` |

---

## 4. Invariantes Normativos (`QGEN-DL-I01..I10`) e Matriz de Artefatos (`DL-001..DL-013`)

### 4.1 Catálogo de Invariantes (`QGEN-DL-I01` a `QGEN-DL-I10`)

| ID | Título Normativo | Regra *Fail-Closed* |
| --- | --- | --- |
| `QGEN-DL-I01` | `MD5 ≠ SHA-256` | Somas MD5 publicadas em índices upstream ou fontes secundárias (incluindo `TRUTH_VCF_SOURCE_MD5_REPORTED=dc750b3807d4af1f7ffec852e9c2f771`) servem apenas como conferência auxiliar de transporte/cross-check e **jamais** substituem o cálculo e a verificação local de `SHA-256`. |
| `QGEN-DL-I02` | `no silent substitution` | É proibida qualquer substituição silenciosa de referência FASTA (ex.: trocar `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` por `GRCh38_full_analysis_set_plus_decoy_hla.fa`), arquivos FASTQ, truth set (VCF/TBI/BED), pesos de modelo ou imagens OCI. |
| `QGEN-DL-I03` | `epistemic separation` | Separação epistêmica estrita entre os 4 níveis (Identidade selecionada, Integridade publicada / evidência documental, Integridade verificada localmente e Lock criptográfico). Evidência de Nível 2 nunca promove automaticamente artefatos para Nível 3 ou Nível 4. |
| `QGEN-DL-I04` | Isolamento Estrito `GIAB_V4.2.1` vs `GIAB_V5.0Q` | Proibição absoluta de cruzamento de coordenadas, FASTAs, VCFs ou BEDs entre `GRCh38` / `GIAB_V4.2.1` (`LEGACY_COMPATIBILITY_TRACK`) e `T2T_HG002_V1.1` / `GIAB_V5.0Q`. |
| `QGEN-DL-I05` | Completude Paired-End (`34` pares / `68` FASTQs) | O dataset `ILLUMINA_WGS_2X250` exige exatamente `EXPECTED_READ_PAIRS=34` pares e `EXPECTED_FASTQ_FILES=68` arquivos (`L001`/`L002`, `chunks 001..017`, `R1`/`R2`) sem lacunas, duplicatas ou extremidades órfãs. |
| `QGEN-DL-I06` | Compatibilidade de Assembly, Cabeçalhos e Dicionário | Contigs em `.fai`, `.dict`, `@SQ`, `##contig` e BED devem corresponder exatamente a `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` (`ALT_CONTIGS=EXCLUDED`, `HS38D1_DECOYS=EXCLUDED`, `HLA_DECOY_SEQUENCES=NOT_INCLUDED`). |
| `QGEN-DL-I07` | Separação e Pré-Condição de Lock Antes de Execução | Nenhuma execução de `PIPELINE_A` ou `PIPELINE_B` nem alocação de recursos (`CPU_GPU_ALLOCATION=NONE`) é permitida enquanto `DATASET_LOCK=NOT_ESTABLISHED` ou `EXECUTION=NOT_AUTHORIZED`. |
| `QGEN-DL-I08` | Fixação Verificada de Containers, Pesos e SBOM | Todas as imagens OCI (`DeepVariant 1.10.0`, `GATK 4.7.0.0`, `BWA-MEM2 2.3`, `SAMtools 1.25`, `BCFtools 1.25`, `HTSlib 1.25`, `hap.py 0.3.15`) devem passar por verificação direta de registro e `pull` local com conferência de digest, além de cálculo local de `MODEL_SHA256` e emissão de SBOM antes de qualquer execução. |
| `QGEN-DL-I09` | Rejeição *Fail-Closed* e Quarentena em Divergência | Qualquer `SOURCE_MD5_MISMATCH` dispara obrigatoriamente `QUARANTINED`; qualquer `SHA-256` ausente, `NOT_COMPUTED` ou divergente bloqueia imediatamente os portões `DL-G01..DL-G08`. |
| `QGEN-DL-I10` | Não-Autorização de Freeze e Homologação Prematuros | Enquanto qualquer bloqueador `DL-B01..DL-B17` permanecer aberto ou qualquer teste `QGEN-DL-AT-001..022` permanecer `NOT_RUN`, prevalecem obrigatoriamente `IMPLEMENTATION=NOT_AUTHORIZED`, `EXECUTION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` e `HOMOLOGATION=NOT_ESTABLISHED`. |

### 4.2 Matriz de Artefatos (`DL-001..DL-013`)

| ID | Artefato | Escopo / Especificação | Nível Epistêmico Atual | Estado Criptográfico Local |
| --- | --- | --- | --- | --- |
| `DL-001` | Índice de Reads Oficial | `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` (`NIST_Illumina_2x250bps/reads/`) | Nível 2 (`FASTQ_INVENTORY=MULTI_CHANNEL_COUNT_REPRODUCED`; snapshots `sequence.index` verificados em `2026-12-31`) | `DATASET_INTEGRITY=NOT_VERIFIED` |
| `DL-002` | Conjunto FASTQ `L001` (`001..017`, `R1`/`R2`) | 17 pares / 34 arquivos FASTQ (`SAMPLE=HG002_NA24385`) | Nível 1 (`FASTQ_SIZES=NOT_OBSERVED`) | `FASTQ_SHA256=NOT_COMPUTED` |
| `DL-003` | Conjunto FASTQ `L002` (`001..017`, `R1`/`R2`) | 17 pares / 34 arquivos FASTQ (total `34` pares / `68` arquivos) | Nível 1 (`FASTQ_SIZES=NOT_OBSERVED`) | `FASTQ_SHA256=NOT_COMPUTED` |
| `DL-004` | Referência FASTA `GRCh38` | `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` (`NO_ALT_ANALYSIS_SET`) | Nível 1 (`ALT_CONTIGS=EXCLUDED`, `HS38D1_DECOYS=EXCLUDED`, `HLA_DECOY_SEQUENCES=NOT_INCLUDED`) | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-005` | Índice FASTA `.fai` (`SAMtools 1.25`) | Derivado exclusivamente de `DL-004` | Nível 1 (`EXECUTION=NOT_AUTHORIZED`) | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-006` | Dicionário `.dict` (`GATK 4.7.0.0` / Picard 3.5.0) | Derivado exclusivamente de `DL-004` para `PIPELINE_B` | Nível 1 (`EXECUTION=NOT_AUTHORIZED`) | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-007` | Índices `BWA-MEM2 2.3` | Construídos deterministicamente sobre `DL-004` | Nível 1 (`EXECUTION=NOT_AUTHORIZED`) | `REFERENCE_SHA256=NOT_COMPUTED` |
| `DL-008` | Truth VCF `GIAB_V4.2.1` | `TRUTH_SET=GIAB_V4.2.1` (`LEGACY_COMPATIBILITY_TRACK`); MD5 secundário `dc750b3807d4af1f7ffec852e9c2f771` apenas para cross-check | Nível 2 (evidência secundária não-NIST) | `TRUTH_VCF_SHA256=NOT_COMPUTED` |
| `DL-009` | Índice Tabix `.tbi` (`GIAB_V4.2.1`) | Pareado exclusivamente a `DL-008` | Nível 1 (`DATASET_ACQUISITION=NOT_AUTHORIZED`) | `TRUTH_TBI_SHA256=NOT_COMPUTED` |
| `DL-010` | BED de Alta Confiança (`GIAB_V4.2.1`) | Coordenadas `GRCh38` pareadas a `DL-008` | Nível 1 (`DATASET_ACQUISITION=NOT_AUTHORIZED`) | `TRUTH_BED_SHA256=NOT_COMPUTED` |
| `DL-011` | Imagens OCI (`PIPELINE_A` & `PIPELINE_B`) | DeepVariant 1.10.0 / GATK 4.7.0.0 / BWA-MEM2 2.3 / SAMtools 1.25 / BCFtools 1.25 / HTSlib 1.25 / hap.py 0.3.15 (`REGISTRY_API_VERIFIED`, `SOM_PY=OUT_OF_SCOPE`) | Nível 2 (`LOCAL_PULL=NOT_PERFORMED`) | `LOCAL_DIGEST_VERIFICATION=NOT_PERFORMED` |
| `DL-012` | Pesos do Modelo `DeepVariant 1.10.0` (`WGS`) | Checkpoints individuais do modelo `WGS` para `PIPELINE_A` | Nível 1 (`LOCAL_PULL=NOT_PERFORMED`) | `MODEL_SHA256=NOT_COMPUTED` |
| `DL-013` | SBOM e Manifesto `qgen_hg002_dataset_lock.json` | Consolidação final do lock criptográfico (Nível 4) | Nível 1 (`FREEZE=NOT_AUTHORIZED`) | `DATASET_LOCK=NOT_ESTABLISHED` |

---

## 5. Modelo de Ameaças (*Threat Model*)

| ID | Ameaça (STRIDE) | Vetor de Ataque / Falha | Controle Normativo e Mitigação *Fail-Closed* |
| --- | --- | --- | --- |
| `DL-TM-01` | **Tampering** — Substituição silenciosa de referência `GRCh38` | Trocar `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` por `GRCh38_full_analysis_set_plus_decoy_hla.fa` ou variante com contigs `ALT`/`HLA`/`hs38d1`. | `QGEN-DL-I02`, `QGEN-DL-I06`, `ALT_CONTIGS=EXCLUDED`, `HS38D1_DECOYS=EXCLUDED`, `HLA_DECOY_SEQUENCES=NOT_INCLUDED`, `DL-G04`, `QGEN-DL-AT-009`. |
| `DL-TM-02` | **Tampering** — Corrupção ou adulteração em trânsito de FASTQs | Arquivo FASTQ truncado, alterado em mirror ou com `SOURCE_MD5_MISMATCH`. | Máquina de 7 estados exige transição imediata `SOURCE_MD5_MISMATCH` -> `QUARANTINED`, além de `QGEN-DL-I01`, `QGEN-DL-I09` e `QGEN-DL-AT-021` (`HASH_MISMATCH_REJECTION`). |
| `DL-TM-03` | **Spoofing / Repudiation** — Fabricação ou promoção indevida de hashes | Apresentar evidência documental/secundária (Nível 2) como se fosse verificação local (Nível 3), ou fabricar `SHA-256` locais sem aquisição. | Separação em 4 níveis epistêmicos (`QGEN-DL-I03`), allowlist estrita de evidência documental e suíte consumidora *fail-closed* rejeitando qualquer `SHA-256` não permitido. |
| `DL-TM-04` | **Tampering / Supply Chain** — Mutação de tags OCI não fixadas | Uso de tags mutáveis (ex.: `:4.7.0.0` ou `:1.25`) sem digest verificado diretamente no registro e após `LOCAL_PULL`. | Exigência de confirmação direta no registro, `LOCAL_DIGEST_VERIFICATION`, `QGEN-DL-I08`, `DL-G05` e `DL-B12..DL-B14`. |
| `DL-TM-05` | **Integrity / Scientific Drift** — Contaminação entre `GIAB_V4.2.1` e `GIAB_V5.0Q` | Comparar chamadas alinhadas em `GRCh38` contra VCF/BED de `GIAB_V5.0Q` (`T2T_HG002_V1.1`) ou misturar métricas entre versões de benchmark. | Isolamento rígido `QGEN-DL-I04`, `DL-G01`, `QGEN-DL-AT-022` (`BENCHMARK_VERSION_SEPARATION`) e bloqueador `DL-B01`. |
| `DL-TM-06` | **Elevation of Privilege** — Execução ou congelamento prematuro | Alocar CPU/GPU, executar `PIPELINE_A`/`PIPELINE_B` ou declarar `DATASET_LOCK` / `HOMOLOGATION` com portões `DL-G01..DL-G08` ou bloqueadores `DL-B01..DL-B17` abertos. | `QGEN-DL-I07`, `QGEN-DL-I10`, travas `IMPLEMENTATION=NOT_AUTHORIZED`, `EXECUTION=NOT_AUTHORIZED`, `CPU_GPU_ALLOCATION=NONE`, `FREEZE=NOT_AUTHORIZED`. |

---

## 6. Template Ilustrativo do Manifesto `qgen_hg002_dataset_lock.json`

O bloco JSON abaixo permanece sincronizado com todas as **38 flags de estado final**, os **4 níveis epistêmicos**, os **13 campos obrigatórios de entrada FASTQ**, os **7 estados de integridade**, a separação **`PIPELINE_A` vs `PIPELINE_B`** e a allowlist estrita de evidência documental/secundária (com zero hashes locais fabricados):

```json
{
  "manifest_name": "qgen_hg002_dataset_lock.json",
  "contract_id": "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1",
  "srq_id": "QGEN-SRQ-001",
  "veredito": "SPECIFICATION_PARTIALLY_COMPLETE | DOCUMENTARY_IDENTITIES_PARTIALLY_FIXED | CRYPTOGRAPHIC_LOCK_NOT_ESTABLISHED | EXECUTION_NOT_AUTHORIZED",
  "epistemic_levels": [
    "IDENTIDADE_SELECIONADA",
    "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
    "INTEGRIDADE_VERIFICADA_LOCALMENTE",
    "LOCK_CRIPTOGRAFICO"
  ],
  "final_state_flags": {
    "DOCUMENT": "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1",
    "DOCUMENT_STATUS": "SPECIFIED_DRAFT",
    "DOCUMENT_AUTHORIZATION": "AUTHORIZED",
    "SAMPLE": "HG002_NA24385",
    "READ_DATASET": "ILLUMINA_WGS_2X250",
    "EXPECTED_READ_PAIRS": "34",
    "EXPECTED_FASTQ_FILES": "68",
    "FASTQ_INVENTORY": "MULTI_CHANNEL_COUNT_REPRODUCED",
    "FASTQ_SIZES": "NOT_OBSERVED",
    "FASTQ_SHA256": "NOT_COMPUTED",
    "REFERENCE": "GRCH38",
    "REFERENCE_ACCESSION": "GCA_000001405.15",
    "REFERENCE_PROFILE": "NO_ALT_ANALYSIS_SET",
    "REFERENCE_SHA256": "NOT_COMPUTED",
    "TRUTH_SET": "GIAB_V4.2.1",
    "TRUTH_SET_ROLE": "LEGACY_COMPATIBILITY_TRACK",
    "TRUTH_VCF_SHA256": "NOT_COMPUTED",
    "TRUTH_TBI_SHA256": "NOT_COMPUTED",
    "TRUTH_BED_SHA256": "NOT_COMPUTED",
    "DEEPVARIANT_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "GATK_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "BWA_MEM2_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "SAMTOOLS_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "BCFTOOLS_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "HTSLIB_OCI_DIGEST": "REGISTRY_API_VERIFIED",
    "MODEL_SHA256": "NOT_COMPUTED",
    "DATASET_ACQUISITION": "NOT_AUTHORIZED",
    "DATASET_INTEGRITY": "NOT_VERIFIED",
    "ASSEMBLY_COMPATIBILITY": "NOT_VERIFIED",
    "FORMAT_COMPATIBILITY": "NOT_TESTED",
    "DATASET_LOCK": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXECUTION": "NOT_AUTHORIZED",
    "CPU_GPU_ALLOCATION": "NONE",
    "TESTS": "NOT_RUN",
    "RESULTS": "NONE",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED"
  },
  "scope": {
    "sample": "HG002_NA24385",
    "read_dataset": "ILLUMINA_WGS_2X250",
    "read_index_reference": "sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002",
    "reads_directory": "NIST_Illumina_2x250bps/reads/",
    "lanes": ["L001", "L002"],
    "chunks": "001..017",
    "expected_read_pairs": 34,
    "expected_fastq_files": 68,
    "documentary_index_verification": {
      "verification_date_utc": "2026-12-31",
      "epistemic_level": "INTEGRIDADE_PUBLICADA_EVIDENCIA_DOCUMENTAL",
      "reads_directory_url": "https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data/AshkenazimTrio/HG002_NA24385_son/NIST_Illumina_2x250bps/reads/",
      "reads_directory_flat_files": 70,
      "reads_directory_fastq_files": 68,
      "reads_directory_auxiliary_files": [
        "004to016corrected.md5sum",
        "md5_orig"
      ],
      "data_indexes_url": "https://ftp-trace.ncbi.nlm.nih.gov/ReferenceSamples/giab/data_indexes/AshkenazimTrio/",
      "trio_index": {
        "file_name": "sequence.index.AJtrio_Illumina_2x250bps_06012016_updated",
        "size_bytes": 32571,
        "sha256": "217cc110c3e1fe5170c8af4c69523fffc75c6745603a717776cba290fe71aee2",
        "last_modified_gmt": "Thu, 06 Apr 2023 19:08:29 GMT",
        "total_pairs": 87,
        "hg002_pairs": 34,
        "hg003_pairs": 18,
        "hg004_pairs": 35
      },
      "hg002_index": {
        "file_name": "sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002",
        "size_bytes": 12643,
        "sha256": "347040966e16a6c29b07336a8caefd43584fe24c1cee39459bbc9302769d1585",
        "last_modified_gmt": "Thu, 06 Apr 2023 19:10:19 GMT",
        "read_pairs": 34,
        "fastq_files": 68,
        "published_valid_md5_count": 68
      },
      "independent_dual_parse_match": true,
      "trio_hg002_subset_exact_match": true,
      "reads_vs_index_symmetric_diff_count": 0
    },
    "reference": {
      "assembly": "GRCH38",
      "accession": "GCA_000001405.15",
      "profile": "NO_ALT_ANALYSIS_SET",
      "file_name": "GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz",
      "alt_contigs": "EXCLUDED",
      "hs38d1_decoys": "EXCLUDED",
      "hla_decoy_sequences": "NOT_INCLUDED",
      "prohibited_substitutions": [
        "GRCh38_full_analysis_set_plus_decoy_hla.fa"
      ],
      "local_sha256": "NOT_COMPUTED"
    },
    "truth_set": {
      "version": "GIAB_V4.2.1",
      "role": "LEGACY_COMPATIBILITY_TRACK",
      "status": "DEPRECATED_FOR_HG002",
      "truth_vcf_source_md5_reported": "dc750b3807d4af1f7ffec852e9c2f771",
      "truth_vcf_source_md5_evidence_level": "SECONDARY_REFERENCE_CROSS_CHECK_ONLY",
      "truth_vcf_sha256": "NOT_COMPUTED",
      "truth_tbi_sha256": "NOT_COMPUTED",
      "truth_bed_sha256": "NOT_COMPUTED"
    },
    "isolated_alternate_track": {
      "truth_set": "GIAB_V5.0Q",
      "assembly": "T2T_HG002_V1.1",
      "cross_track_mixing_allowed": false
    }
  },
  "compatibility": {
    "status": "DOCUMENTARY_COMPATIBILITY_PARTIALLY_SUPPORTED",
    "pipelines": {
      "PIPELINE_A": {
        "caller": "DeepVariant 1.10.0",
        "aligner": "BWA-MEM2 2.3",
        "utilities": ["SAMtools 1.25", "HTSlib 1.25"],
        "evaluator": "hap.py 0.3.15",
        "som_py": "OUT_OF_SCOPE"
      },
      "PIPELINE_B": {
        "caller": "GATK 4.7.0.0",
        "aligner": "BWA-MEM2 2.3",
        "utilities": ["SAMtools 1.25", "BCFtools 1.25", "HTSlib 1.25"],
        "evaluator": "hap.py 0.3.15",
        "som_py": "OUT_OF_SCOPE"
      }
    }
  },
  "containers": {
    "deepvariant": {
      "version": "1.10.0",
      "image": "google/deepvariant:1.10.0",
      "platform": "linux/amd64",
      "oci_manifest_digest": "sha256:962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6",
      "registry_source": "DOCKER_HUB",
      "digest_evidence": "DOCKER_HUB_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_DOCKER_HUB_API",
      "docker_hub_api_full_size_bytes": 2105718981,
      "docker_hub_api_last_updated": "2026-03-02T18:07:12.956633Z",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 3056,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED",
      "model_sha256": "NOT_COMPUTED"
    },
    "gatk": {
      "version": "4.7.0.0",
      "image": "broadinstitute/gatk:4.7.0.0",
      "platform": "linux/amd64",
      "components": ["HTSJDK 5.0.0", "Picard 3.5.0"],
      "oci_digest": "sha256:7da5cf586e1c463f0c72908f9ac7dec8c29e37912c82d6e7b3c250f27fcb3891",
      "registry_source": "DOCKER_HUB",
      "digest_evidence": "DOCKER_HUB_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_DOCKER_HUB_API",
      "docker_hub_api_full_size_bytes": 2490266320,
      "docker_hub_api_last_updated": "2026-08-18T03:53:09.193585Z",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 2618,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED"
    },
    "bwa_mem2": {
      "version": "2.3",
      "release_tag": "v2.3",
      "release_name": "Bwa-mem2-v2.3",
      "release_published_utc": "2025-06-30T08:18:36Z",
      "release_url": "https://github.com/bwa-mem2/bwa-mem2/releases/tag/v2.3",
      "release_asset": "bwa-mem2-2.3_x64-linux.tar.bz2",
      "release_asset_size_bytes": 3707862,
      "oci_image": "quay.io/biocontainers/bwa-mem2:2.3--he70b90d_0",
      "oci_digest": "sha256:374f4b910b4b04d32772fccd4cab1cdcd0758356856a960cfa8b1edebfd38c9f",
      "registry_source": "QUAY_IO",
      "digest_evidence": "QUAY_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_QUAY_API",
      "quay_api_v1_size_bytes": 14778650,
      "quay_api_v1_is_manifest_list": false,
      "quay_api_v1_last_modified": "Wed, 02 Jul 2025 22:15:36 -0000",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 752,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED",
      "executable_sha256": "NOT_COMPUTED"
    },
    "samtools": {
      "version": "1.25",
      "candidate_image": "quay.io/biocontainers/samtools:1.25--h9dcdb79_0",
      "candidate_digest": "sha256:d9652375d1cccafca56738b2c7c4fe6c5234dd798af3c3874f96f5f49f92c8a1",
      "registry_source": "QUAY_IO",
      "digest_evidence": "QUAY_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_QUAY_API",
      "quay_api_v1_size_bytes": 50790766,
      "quay_api_v1_is_manifest_list": false,
      "quay_api_v1_last_modified": "Tue, 27 Oct 2026 20:43:22 -0000",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 752,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED"
    },
    "bcftools": {
      "version": "1.25",
      "oci_image": "quay.io/biocontainers/bcftools:1.25--h118bc1c_1",
      "oci_digest": "sha256:8c35865074cbcbeb59217e9cf1f7819ccc12301811bf0c086d57b364f3fa175b",
      "registry_source": "QUAY_IO",
      "digest_evidence": "QUAY_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_QUAY_API",
      "quay_api_v1_size_bytes": 89101012,
      "quay_api_v1_is_manifest_list": false,
      "quay_api_v1_last_modified": "Wed, 28 Oct 2026 02:03:02 -0000",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 752,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED"
    },
    "htslib": {
      "version": "1.25",
      "oci_image": "quay.io/biocontainers/htslib:1.25--ha79157c_0",
      "oci_digest": "sha256:23684fce065fca67fbfd8bba5c0cb8a8efa21cdb2035d6d13c1097bd94be55f7",
      "registry_source": "QUAY_IO",
      "digest_evidence": "QUAY_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_QUAY_API",
      "quay_api_v1_size_bytes": 50109908,
      "quay_api_v1_is_manifest_list": false,
      "quay_api_v1_last_modified": "Tue, 27 Oct 2026 13:15:44 -0000",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 752,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED"
    },
    "happy": {
      "version": "0.3.15",
      "som_py": "OUT_OF_SCOPE",
      "oci_image": "quay.io/biocontainers/hap.py:0.3.15--py27hcb73b3d_0",
      "oci_digest": "sha256:d63b963a6cb01b4830393b22369e7b91d298e4156dde353739e74e4cfa4f96d0",
      "registry_source": "QUAY_IO",
      "digest_evidence": "QUAY_REGISTRY_API_DIRECT",
      "direct_registry_verification": "VERIFIED_VIA_QUAY_API",
      "quay_api_v1_size_bytes": 233568516,
      "quay_api_v1_is_manifest_list": false,
      "quay_api_v1_last_modified": "Tue, 23 May 2023 12:52:25 -0000",
      "oci_manifest_media_type": "application/vnd.docker.distribution.manifest.v2+json",
      "oci_manifest_content_length": 947,
      "local_pull": "NOT_PERFORMED",
      "local_digest_verification": "NOT_PERFORMED"
    }
  },
  "artifacts": {
    "DL-001": { "role": "read_index", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-002": { "role": "fastq_L001_001_to_017", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-003": { "role": "fastq_L002_001_to_017", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-004": { "role": "reference_grch38_no_alt_fasta", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-005": { "role": "reference_fai", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-006": { "role": "reference_dict", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-007": { "role": "bwa_mem2_indexes", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-008": { "role": "truth_vcf_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-009": { "role": "truth_tbi_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-010": { "role": "truth_bed_giab_v4_2_1", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-011": { "role": "candidate_tool_oci_images", "local_digest_verification": "NOT_PERFORMED", "status": "NOT_ACQUIRED" },
    "DL-012": { "role": "deepvariant_wgs_model_weights", "sha256": "NOT_COMPUTED", "status": "NOT_ACQUIRED" },
    "DL-013": { "role": "sbom_and_dataset_lock_manifest", "lock_status": "NOT_ESTABLISHED" }
  },
  "fastq_entry_schema_fields": [
    "file_id",
    "sample_id",
    "lane",
    "chunk",
    "read_direction",
    "source_url",
    "file_name",
    "file_size_bytes",
    "source_md5",
    "computed_md5",
    "computed_sha256",
    "acquisition_timestamp_utc",
    "integrity_status"
  ],
  "fastq_integrity_states": [
    "NOT_ACQUIRED",
    "ACQUIRED",
    "SOURCE_MD5_MATCH",
    "SOURCE_MD5_MISMATCH",
    "SHA256_COMPUTED",
    "SHA256_VERIFIED",
    "QUARANTINED"
  ],
  "fastq_entries_example": [
    {
      "file_id": "HG002_L001_001_R1",
      "sample_id": "HG002_NA24385",
      "lane": "L001",
      "chunk": "001",
      "read_direction": "R1",
      "source_url": "PENDING_FROM_SEQUENCE_INDEX",
      "file_name": "PENDING_FROM_SEQUENCE_INDEX",
      "file_size_bytes": "NOT_OBSERVED",
      "source_md5": "NOT_OBSERVED",
      "computed_md5": "NOT_COMPUTED",
      "computed_sha256": "NOT_COMPUTED",
      "acquisition_timestamp_utc": "NOT_ACQUIRED",
      "integrity_status": "NOT_ACQUIRED"
    }
  ]
}
```

---

## 7. Portões de Promoção (`DL-G01..DL-G08`)

A progressão do Nível 1/2 (especificação documental) até o Nível 4 (lock criptográfico) é governada por **8 portões sequenciais e *fail-closed***. Nenhum portão pode ser saltado:

| Portão | Nome Normativo | Critério de Entrada | Critério de Saída *Fail-Closed* |
| --- | --- | --- | --- |
| `DL-G01` | Governança de Trilha e Escopo (`v4.2.1` vs `v5.0q`) | Contrato `ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1` revisado com as 38 flags consistentes. | Decisão formal de governança assinada (`DL-B01`) confirmando `GIAB_V4.2.1` como `LEGACY_COMPATIBILITY_TRACK` em `GRCh38` e isolamento total de `GIAB_V5.0Q` (`T2T_HG002_V1.1`). |
| `DL-G02` | Autorização de Aquisição e Inventário Completo de Reads | `DL-G01` aprovado. | Autorização formal de aquisição emitida (`DL-B02`), leitura auditada de `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002` e enumeração integral dos 68 FASTQs (`34` pares) com os 13 campos preenchidos. |
| `DL-G03` | Aquisição Local e Conferência de Integridade de Dados | `DL-G02` aprovado e armazenamento isolado provisionado. | Transferência integral dos 68 FASTQs, `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` e arquivos `GIAB_V4.2.1` (VCF/TBI/BED); zero `SOURCE_MD5_MISMATCH` (`QUARANTINED`) e `SHA-256` local computado e verificado para todos os arquivos (`SHA256_VERIFIED`). |
| `DL-G04` | Compatibilidade de Assembly, Contigs e Índices Derivados | `DL-G03` aprovado (`DATASET_INTEGRITY` verificada localmente). | Verificação local de `ALT_CONTIGS=EXCLUDED`, `HS38D1_DECOYS=EXCLUDED`, `HLA_DECOY_SEQUENCES=NOT_INCLUDED` (rejeitando `GRCh38_full_analysis_set_plus_decoy_hla.fa`), geração determinística de `.fai`, `.dict` e índices `BWA-MEM2 2.3`, e paridade de cabeçalhos com VCF/BED `GIAB_V4.2.1`. |
| `DL-G05` | Pinning Direto de Containers OCI e Verificação Local | `DL-G04` aprovado. | Preservação das verificações diretas via API de registro para `DeepVariant 1.10.0`, `GATK 4.7.0.0`, `BWA-MEM2 2.3`, `SAMtools 1.25`, `BCFtools 1.25`, `HTSlib 1.25` e `hap.py 0.3.15`; `LOCAL_PULL` e `LOCAL_DIGEST_VERIFICATION` aprovados para todas as imagens, com cálculo local de `EXECUTABLE_SHA256` quando aplicável. |
| `DL-G06` | Extração e Verificação de Pesos de Modelo e SBOM | `DL-G05` aprovado. | Cálculo local de `MODEL_SHA256` para todos os pesos do modelo `DeepVariant 1.10.0` (`WGS`) e geração de SBOM auditável para `PIPELINE_A` e `PIPELINE_B`. |
| `DL-G07` | Verificação de Compatibilidade de Formato e Aceitação Integral | `DL-G06` aprovado. | Testes de formato e aceitação `QGEN-DL-AT-001..022` integralmente executados e aprovados em ambiente controlado, validando rejeição de hash divergente (`QGEN-DL-AT-021`) e separação de versões (`QGEN-DL-AT-022`). |
| `DL-G08` | Selagem do Lock Criptográfico e Autorização de Congelamento | `DL-G07` aprovado e bloqueadores `DL-B01..DL-B16` encerrados. | Assinatura final do manifesto `qgen_hg002_dataset_lock.json`, encerramento de `DL-B17` e promoção formal ao Nível 4 (Lock criptográfico) antes de qualquer autorização de execução científica. |

---

## 8. Matriz de Testes de Aceitação (`QGEN-DL-AT-001..022`)

Todos os **22 testes de aceitação** abaixo estão formalmente especificados e obrigatoriamente marcados como **`NOT_RUN`** (`TESTS=NOT_RUN`):

| ID | Nome / Critério de Verificação | Invariante(s) | Estado |
| --- | --- | --- | --- |
| `QGEN-DL-AT-001` | Verificar presença literal e consistência das 38 flags de estado final e dos 4 níveis epistêmicos no contrato e no manifesto. | `QGEN-DL-I03`, `QGEN-DL-I10` | `NOT_RUN` |
| `QGEN-DL-AT-002` | Confirmar ausência absoluta de hashes locais fabricados fora da allowlist estrita de evidência documental/secundária. | `QGEN-DL-I01`, `QGEN-DL-I03` | `NOT_RUN` |
| `QGEN-DL-AT-003` | Validar obtenção e integridade `SHA-256` local do índice oficial `sequence.index.AJtrio_Illumina_2x250bps_06012016_updated.HG002`. | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-004` | Validar contagem exata de `EXPECTED_READ_PAIRS=34` e `EXPECTED_FASTQ_FILES=68` em `NIST_Illumina_2x250bps/reads/`. | `QGEN-DL-I05` | `NOT_RUN` |
| `QGEN-DL-AT-005` | Validar cobertura completa das lanes `L001`/`L002`, `chunks 001..017` e direções `R1`/`R2` sem arquivos órfãos. | `QGEN-DL-I05` | `NOT_RUN` |
| `QGEN-DL-AT-006` | Validar conformidade das 68 entradas FASTQ com os 13 campos obrigatórios (`file_id` até `integrity_status`). | `QGEN-DL-I05`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-007` | Validar recusa *fail-closed* quando apenas `source_md5` é fornecido sem `computed_sha256` local (`MD5 ≠ SHA-256`). | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-008` | Validar integridade gzip/BGZF, `file_size_bytes` e transição até `SHA256_VERIFIED` para os 68 FASTQs (`DL-002`, `DL-003`). | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-009` | Validar perfil `NO_ALT_ANALYSIS_SET` de `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` (`ALT_CONTIGS=EXCLUDED`, `HS38D1_DECOYS=EXCLUDED`, `HLA_DECOY_SEQUENCES=NOT_INCLUDED`) e rejeição de `GRCh38_full_analysis_set_plus_decoy_hla.fa`. | `QGEN-DL-I02`, `QGEN-DL-I06` | `NOT_RUN` |
| `QGEN-DL-AT-010` | Validar paridade de contigs entre `DL-004`, `.fai` (`DL-005`), `.dict` (`DL-006`) e índices `BWA-MEM2 2.3` (`DL-007`). | `QGEN-DL-I06` | `NOT_RUN` |
| `QGEN-DL-AT-011` | Validar `SHA-256` local e integridade BGZF/Tabix do Truth VCF (`DL-008`) e `.tbi` (`DL-009`) de `GIAB_V4.2.1`, tratando `dc750b3807d4af1f7ffec852e9c2f771` apenas como cross-check secundário. | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-012` | Validar `SHA-256` local e correspondência de contigs do BED de alta confiança (`DL-010`) contra `GRCh38`. | `QGEN-DL-I06`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-013` | Validar separação operacional e de dependências entre `PIPELINE_A` (DeepVariant) e `PIPELINE_B` (GATK). | `QGEN-DL-I07`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-014` | Validar `LOCAL_PULL` e `LOCAL_DIGEST_VERIFICATION` de `google/deepvariant:1.10.0` contra `sha256:962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6`. | `QGEN-DL-I03`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-015` | Validar confirmação direta em registro e `LOCAL_PULL` de `GATK 4.7.0.0`, `SAMtools 1.25`, `BWA-MEM2 2.3`, `BCFtools 1.25`, `HTSlib 1.25` e `hap.py 0.3.15` (`SOM_PY=OUT_OF_SCOPE`). | `QGEN-DL-I02`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-016` | Validar extração e `SHA-256` local de todos os pesos do modelo `DeepVariant 1.10.0` (`WGS`) (`DL-012`). | `QGEN-DL-I02`, `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-017` | Validar geração e verificação do SBOM (`DL-013`) cobrindo `PIPELINE_A` e `PIPELINE_B`. | `QGEN-DL-I08` | `NOT_RUN` |
| `QGEN-DL-AT-018` | Validar detecção *fail-closed* de substituição silenciosa em qualquer artefato `DL-001..DL-013`. | `QGEN-DL-I02`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-019` | Validar bloqueio de execução e alocação (`CPU_GPU_ALLOCATION=NONE`, `EXECUTION=NOT_AUTHORIZED`) enquanto `DATASET_LOCK=NOT_ESTABLISHED`. | `QGEN-DL-I07`, `QGEN-DL-I10` | `NOT_RUN` |
| `QGEN-DL-AT-020` | Validar selagem final determinística de `qgen_hg002_dataset_lock.json` na passagem do portão `DL-G08`. | `QGEN-DL-I07`, `QGEN-DL-I10` | `NOT_RUN` |
| `QGEN-DL-AT-021` | `HASH_MISMATCH_REJECTION` — Validar que qualquer `SOURCE_MD5_MISMATCH` aciona transição obrigatória para `QUARANTINED` e que qualquer divergência de `SHA-256` aborta imediatamente o pipeline em modo *fail-closed*. | `QGEN-DL-I01`, `QGEN-DL-I09` | `NOT_RUN` |
| `QGEN-DL-AT-022` | `BENCHMARK_VERSION_SEPARATION` — Validar rejeição *fail-closed* de qualquer tentativa de combinar artefatos, coordenadas ou métricas de `GIAB_V4.2.1` (`GRCh38`) com `GIAB_V5.0Q` (`T2T_HG002_V1.1`). | `QGEN-DL-I04`, `QGEN-DL-I06` | `NOT_RUN` |

---

## 9. Bloqueadores Formais (`DL-B01..DL-B17`)

Enquanto qualquer um dos **17 bloqueadores formais** abaixo permanecer aberto, é proibido estabelecer `DATASET_LOCK`, autorizar implementação/execução (`IMPLEMENTATION=NOT_AUTHORIZED`, `EXECUTION=NOT_AUTHORIZED`) ou declarar homologação (`HOMOLOGATION=NOT_ESTABLISHED`):

| ID | Bloqueador Formal | Condição de Desbloqueio | Estado |
| --- | --- | --- | --- |
| `DL-B01` | **Decisão formal de governança sobre `GIAB_V4.2.1` vs `GIAB_V5.0Q`:** confirmar o escopo da trilha `LEGACY_COMPATIBILITY_TRACK` (`GIAB_V4.2.1` / `GRCh38`) versus trilha separada `GIAB_V5.0Q` (`T2T_HG002_V1.1`). | Ata/ADR de governança `ARKHE-QGEN` assinada encerrando `DL-G01`. | `OPEN` |
| `DL-B02` | Ausência de autorização formal de aquisição, implementação e execução (`DATASET_ACQUISITION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `EXECUTION=NOT_AUTHORIZED`). | Emissão de autorização formal de aquisição para o portão `DL-G02`. | `OPEN` |
| `DL-B03` | Contagem FASTQ reproduzida multi-canal em Nível 2 (`FASTQ_INVENTORY=MULTI_CHANNEL_COUNT_REPRODUCED`), porém tamanhos locais não observados (`FASTQ_SIZES=NOT_OBSERVED`) e aquisição bloqueada (`DATASET_ACQUISITION=NOT_AUTHORIZED`). | Autorização formal de aquisição (`DL-G02`) e preenchimento auditado dos 13 campos com tamanhos locais observados para os 68 FASTQs. | `OPEN` |
| `DL-B04` | Aquisição pendente dos 68 arquivos FASTQ (`34` pares) em `NIST_Illumina_2x250bps/reads/`. | Transferência integral dos 68 FASTQs sem arquivos truncados ou em `QUARANTINED`. | `OPEN` |
| `DL-B05` | `SHA-256` local dos 68 FASTQs não computado (`FASTQ_SHA256=NOT_COMPUTED`). | Verificação `SOURCE_MD5_MATCH` e cálculo local até `SHA256_VERIFIED` para as 68 entradas. | `OPEN` |
| `DL-B06` | Referência `GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz` não adquirida e sem `SHA-256` local (`REFERENCE_SHA256=NOT_COMPUTED`). | Aquisição verificada da referência `NO_ALT_ANALYSIS_SET` com registro do `SHA-256` local. | `OPEN` |
| `DL-B07` | Índices derivados (`.fai` `DL-005`, `.dict` `DL-006`, `BWA-MEM2` `DL-007`) não gerados nem validados localmente. | Geração determinística sobre `DL-004` e conferência de cabeçalhos `@SQ`. | `OPEN` |
| `DL-B08` | Truth VCF `GIAB_V4.2.1` (`DL-008`) sem aquisição nem `SHA-256` local (`TRUTH_VCF_SHA256=NOT_COMPUTED`; MD5 secundário não substitui validação local). | Aquisição direta do VCF `GIAB_V4.2.1` e registro de `TRUTH_VCF_SHA256`. | `OPEN` |
| `DL-B09` | Índice `.tbi` (`DL-009`) sem aquisição nem `SHA-256` local (`TRUTH_TBI_SHA256=NOT_COMPUTED`). | Aquisição do `.tbi` pareado a `DL-008` e registro de `TRUTH_TBI_SHA256`. | `OPEN` |
| `DL-B10` | BED de alta confiança `GIAB_V4.2.1` (`DL-010`) sem aquisição nem `SHA-256` local (`TRUTH_BED_SHA256=NOT_COMPUTED`). | Aquisição do BED `GIAB_V4.2.1` em `GRCh38` e registro de `TRUTH_BED_SHA256`. | `OPEN` |
| `DL-B11` | Validação local de compatibilidade de assembly e formato pendente (`ASSEMBLY_COMPATIBILITY=NOT_VERIFIED`, `FORMAT_COMPATIBILITY=NOT_TESTED`). | Conclusão bem-sucedida dos portões `DL-G04` e `DL-G07`. | `OPEN` |
| `DL-B12` | `DeepVariant 1.10.0` (`DEEPVARIANT_OCI_DIGEST=REGISTRY_API_VERIFIED`) confirmado via API direta do Docker Hub, porém ainda sem `LOCAL_PULL` nem `LOCAL_DIGEST_VERIFICATION`. | Execução auditada de `LOCAL_PULL` e `LOCAL_DIGEST_VERIFICATION` confirmando o digest `sha256:962e5a83b1d76aae6990625d47102785f791603f2138aa1fa9aa4fb6a2eecbe6`. | `OPEN` |
| `DL-B13` | `GATK 4.7.0.0` (`GATK_OCI_DIGEST=REGISTRY_API_VERIFIED`) confirmado via API direta do Docker Hub e `SAMtools 1.25` (`SAMTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED`) confirmado via API direta do Quay, porém ambos ainda sem `LOCAL_PULL` nem `LOCAL_DIGEST_VERIFICATION`. | Execução auditada de `LOCAL_PULL` com `LOCAL_DIGEST_VERIFICATION` para `GATK 4.7.0.0` e `SAMtools 1.25`. | `OPEN` |
| `DL-B14` | `BWA-MEM2 2.3` (`BWA_MEM2_OCI_DIGEST=REGISTRY_API_VERIFIED`), `BCFtools 1.25` (`BCFTOOLS_OCI_DIGEST=REGISTRY_API_VERIFIED`), `HTSlib 1.25` (`HTSLIB_OCI_DIGEST=REGISTRY_API_VERIFIED`) e `hap.py 0.3.15` confirmados via API direta do Quay, porém ainda sem `LOCAL_PULL`, `LOCAL_DIGEST_VERIFICATION` nem `EXECUTABLE_SHA256` verificado localmente. | Execução auditada de `LOCAL_PULL`, `LOCAL_DIGEST_VERIFICATION` e verificação local de `EXECUTABLE_SHA256` para `BWA-MEM2 2.3`, `BCFtools 1.25`, `HTSlib 1.25` e `hap.py 0.3.15`. | `OPEN` |
| `DL-B15` | Pesos individuais do modelo `DeepVariant 1.10.0` (`WGS`) sem `SHA-256` local (`MODEL_SHA256=NOT_COMPUTED`) e SBOM pendente (`DL-013`). | Extração e verificação de `MODEL_SHA256` e emissão do SBOM (`DL-G06`). | `OPEN` |
| `DL-B16` | Suíte de testes de aceitação `QGEN-DL-AT-001..022` não executada (`TESTS=NOT_RUN`), incluindo `HASH_MISMATCH_REJECTION` e `BENCHMARK_VERSION_SEPARATION`. | Execução integral em ambiente validado com 22/22 aprovações (`DL-G07`). | `OPEN` |
| `DL-B17` | Lock criptográfico, congelamento e homologação não autorizados (`DATASET_LOCK=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`, `HOMOLOGATION=NOT_ESTABLISHED`). | Encerramento formal de `DL-B01..DL-B16` e selagem do manifesto `qgen_hg002_dataset_lock.json` em `DL-G08`. | `OPEN` |

---

## 10. Guardrail Mecânico

- **Se `docs/contracts/ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1.md` for removido, movido ou adulterado (alteração de qualquer uma das 38 flags de estado final, injeção de hash SHA-256 fora da allowlist documental, omissão de níveis epistêmicos/campos FASTQ/estados/portões/testes/bloqueadores ou mistura entre `GIAB_V4.2.1` e `GIAB_V5.0Q`), qual teste consumidor falha imediatamente?**
  - `tests/test_arkhe_qgen_giab_hg002_dataset_lock_contract.py` falha imediatamente em modo *fail-closed*.
