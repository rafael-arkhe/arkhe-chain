# ARKHE-OCIOSO-AGI-BATTERY-v2-EXPERIMENTAL-CONTRACT

**Evolução experimental da bateria de avaliação GPU — preservando integralmente a `v1` (Task `#200` / PR `#2464`)**

| Campo | Estado |
| --- | --- |
| Versão | `2.0-draft` |
| Artefato `v1` preservado | `docs/evidence/2026-12-26-ocioso-rtx3090-run-01/` (PR `#2463` / `#2464`, **inalterado**) |
| Oráculo canônico único | [`ops/gpu/copresence_oracle.py`](../../ops/gpu/copresence_oracle.py) |
| Construtor `v2` | [`ops/gpu/build_ocioso_agi_battery_v2.py`](../../ops/gpu/build_ocioso_agi_battery_v2.py) |
| Testes `v2` | [`scripts/tests/test_ocioso_agi_battery_v2.py`](../../scripts/tests/test_ocioso_agi_battery_v2.py) |
| Reprodução independente (`EST-G5` / `SCI-13`) | `PENDING` |
| Avaliação em modelo congelado não sintético | `NOT_RUN` |
| Validação com logs reais de sessão | `NOT_RUN` |
| Competência AGI estabelecida | `FALSE` |

## Resposta objetiva aos 7 achados da auditoria (`AUD-01..AUD-07`)

| ID | Achado na `v1` | Estado na `v2` | Tratamento |
| --- | --- | --- | --- |
| `AUD-01` | `T01–T10` são fixtures sintéticas | `EXPLICIT_LIMITATION` | `fixtures_source_sha256` embute o arquivo canônico `eval/fixtures/actiongate_l2_copresence_v1.json`; flag `synthetic_fixtures_only: true` explícita. |
| `AUD-02` | Lógica de co-presença duplicada entre gerador e testes | **`RESOLVED`** | Oráculo único [`ops/gpu/copresence_oracle.py`](../../ops/gpu/copresence_oracle.py) importado por `test_actiongate_l2_copresence.py` **e** embutido diretamente por leitura literal na `v2` (conferido via `oracle_source_sha256`). |
| `AUD-03` | Dataset ID/OOD inteiramente sintético | `OPEN_EXTERNAL_REQUIRED` | Mantém `synthetic_dataset_only: true`; avaliação não sintética externa permanece `NOT_RUN` até congelamento de benchmark externo (`B0-06`/`B0-07`). |
| `AUD-04` | `brier` calculado como top-label `(conf - correct)^2` | **`RESOLVED`** | Separa explicitamente **`top_label_brier`** (`mean((conf - correct)^2)`) de **`multiclass_brier`** (`mean(sum_c (p_c - y_c)^2)` sobre vetor completo vs *one-hot*). |
| `AUD-05` | Sem logs individuais por seed | **`RESOLVED`** | Emite `per_seed_records[]` com `seed`, `config`, `metrics` e `seed_sha256` individual para cada uma das 5 seeds (`42, 1337, 2026, 777, 9001`). |
| `AUD-06` | Determinismo apenas por repetição local | `PARTIAL` | Declara `determinism_scope: "LOCAL_REPETITION_ONLY_NOT_UNIVERSAL"`. |
| `AUD-07` | Manifesto sem assinatura independente | `OPEN_EXTERNAL_REQUIRED` | Declara `manifest_signed_by_third_party: false`; assinatura Ed25519/Sigstore externa permanece gate separado. |

## Contrato do Bloco `roofline` (`arkhe-gpu-roofline/v1`)

A bateria `v2` consolida a caracterização Roofline como fonte única em `ops/gpu/` (substituindo `ops/gpu/build_ocioso_agi_battery.py` v1, preservando o artefato histórico em `docs/evidence/2026-12-26-ocioso-rtx3090-run-01/`):

- **`schema_version`**: `"arkhe-gpu-roofline/v1"`.
- **`status`**: `"measured"` (quando CUDA disponível e há VRAM livre segura) ou `"skipped"` (com `skip_reason` explícito: `"torch_not_installed"`, `"cuda_unavailable"` ou `"insufficient_free_vram"`).
- **`vram_safety`** (em `"measured"`): registra `free_bytes_before`, `total_bytes`, `max_budget_fraction` (`0.5`), `warmup_iters` (`>= 3`), `measure_iters` (`>= 10`) e `skipped_sizes_gib` para tamanhos D2D que excederiam 50% da VRAM livre (`2 * size_bytes > free_bytes * 0.5`).
- **`d2d_bandwidth_gbps`**, **`peak_bandwidth_gbps`**, **`peak_compute_tflops`** e **`ridge_point_flops_per_byte`**:
  $$\text{ridge\_point\_flops\_per\_byte} = \frac{\text{peak\_compute\_tflops} \times 10^3}{\text{peak\_bandwidth\_gbps}}$$
- **`kernels.gemm`** e **`kernels.gemv`**: cada kernel emite `shape`, `dtype`, `flops`, `bytes`, `operational_intensity_flops_per_byte`, `achieved_tflops`, `achieved_bandwidth_gbps`, `attainable_tflops` e `classification` (`"compute_bound"` se $I \ge I_{\text{ridge}}$, caso contrário `"memory_bound"`).
- **Orçamento de comando**: `len(cmd) <= MAX_OCIOSO_CMD_LEN (8000)`.

## Estado final

`V2_CONTRACT_AND_BUILDER_READY | V1_HISTORY_PRESERVED | SCIENTIFIC_VALIDATION_PENDING | AGI_ESTABLISHED=FALSE`
