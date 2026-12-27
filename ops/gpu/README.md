# Kit de Validação em GPU Alugada (`ops/gpu/`)

Este diretório prepara o `rafael-arkhe/arkhe-chain` para ser testado de forma **reproduzível, isolada e *fail-closed*** em qualquer instância Linux com GPU NVIDIA alugada (RunPod, Vast.ai, Lambda Labs, Paperspace ou VM cloud com Docker + NVIDIA Container Toolkit).

> **Honestidade operacional:** executar este kit valida ambiente, VRAM, integridade de pesos por SHA-256 e benchmarks de referência. Ele **não** demonstra AGI por conta própria (`capability_demonstrated: false`, `agi_established: false`) e não substitui revisão independente sob `AACA-EST-001`.

## 1. Arquivos incluídos

| Arquivo | Finalidade |
| --- | --- |
| [`bootstrap.sh`](bootstrap.sh) | Checagem *fail-closed* de `python3`, `nvidia-smi`, disco mínimo, integridade do handoff externo e SHA-256 do modelo |
| [`Dockerfile.gpu`](Dockerfile.gpu) | Imagem CUDA 12.4.1 `devel` (`nvcc`, `cuda-nsight-compute-12-4`, `cuda-nsight-systems-12-4`) + Python 3 + usuário não-root (`arkhe`, UID `10001`), sem segredos nem pesos |
| [`docker-compose.gpu.yml`](docker-compose.gpu.yml) | Execução isolada com `read_only: true`, `no-new-privileges:true`, reserva de GPU e mounts separados para `/models` e `/output` |
| [`gpu-eval-manifest.example.json`](gpu-eval-manifest.example.json) | Manifesto declarativo de orçamento (`max_tokens`, `output_cap`, `max_wall_clock_seconds`), VRAM mínima e digest esperado dos pesos |
| [`run_gpu_validation.py`](run_gpu_validation.py) | Runner stdlib com modos `probe`, `dry-run`, `run`, `profile` (ou flag `--nsight`) e `kernel-parity` (`arkhe-gpu-kernel-parity/v1`), emitindo `environment.json`, `run-summary.json`, `kernel-parity.json`, `nsight-profile.json` (`arkhe-nsight-profile/v1`), artefatos `.ncu-rep`/`.nsys-rep` e `MANIFEST.sha256` |
| [`kernels/tiled_matmul.cu`](kernels/tiled_matmul.cu) | Kernel CUDA Stage 2 (`TILE=32`, `__shared__ float As[32][33]` / `Bs[32][33]`, leitura coalescente por *warp*, `__syncthreads()` fora de ramos divergentes e guarda `row < M && col < N`) |
| [`kernels/triton_matmul.py`](kernels/triton_matmul.py) | Kernel Triton Stage 2 com `@triton.autotune` + `@triton.jit`, mascaramento de borda e comparação de latência/paridade contra `torch.matmul` e CUDA |
| [`ocioso_runner.py`](ocioso_runner.py) | Adaptador stdlib *fail-closed* para a API do [Ocioso](https://ocioso.genesisinnovation.io/docs) (`GET /api/gpus`, `POST /api/tarefas/orcamento`, `POST /api/tarefas` com confirmação explícita de preço e log + `MANIFEST.sha256` local) |

## 1.1 Uso rápido via Ocioso (`ocioso_runner.py`)

```bash
export OCIOSO_API_KEY="oc_..."

# 1. Listar GPUs verificadas (ex.: >= 12 GB VRAM)
python3 ops/gpu/ocioso_runner.py gpus --min-vram-gb 12

# 2. Orçar sem cobrar (modo gpu com modelo e vram_gb)
python3 ops/gpu/ocioso_runner.py quote \
  --modo gpu \
  --modelo "RTX 3090" \
  --vram-gb 24 \
  --comando "nvidia-smi" \
  --limite-min 5 \
  --output-dir ./output/ocioso-quote

# 3. Enviar apenas após revisar o preço (separa teto de computação da reserva reembolsável de dados)
python3 ops/gpu/ocioso_runner.py submit \
  --modo gpu \
  --modelo "RTX 3090" \
  --vram-gb 24 \
  --comando "nvidia-smi" \
  --limite-min 5 \
  --max-tempo-cent 10 \
  --max-total-cent 100 \
  --confirm-price \
  --poll \
  --output-dir ./output/ocioso-run-01
```

> Nunca passe `OCIOSO_API_KEY` via argumento de linha de comando nem grave a chave em arquivos do repositório. Tokens `oc_...` encontrados em erros ou logs são mascarados como `oc_[REDACTED]`.

## 2. Uso rápido em GPU alugada

```bash
git clone https://github.com/rafael-arkhe/arkhe-chain.git
cd arkhe-chain

# 1. Bootstrap + checagem de hardware e handoff
ARKHE_MODELS_DIR=/workspace/models ARKHE_OUTPUT_DIR=/workspace/output \
  bash ops/gpu/bootstrap.sh

# 2. Dry-run (sem precisar baixar pesos ainda)
python3 ops/gpu/run_gpu_validation.py \
  --mode dry-run \
  --manifest ops/gpu/gpu-eval-manifest.example.json \
  --output-dir /workspace/output/dry-run

# 3. Validacao com modelo real pinado por SHA-256 (fora do Git)
python3 ops/gpu/run_gpu_validation.py \
  --mode run \
  --manifest /workspace/seu-manifesto.json \
  --model /workspace/models/seu-modelo.gguf \
  --output-dir /workspace/output/run-01

# 4. Profiling deterministico fail-closed com NVIDIA Nsight (ncu + nsys)
python3 ops/gpu/run_gpu_validation.py \
  --mode profile \
  --output-dir /workspace/output/profile-01

# 5. Suite canonica de paridade de kernels (CPU ref + CUDA + Triton)
python3 ops/gpu/run_gpu_validation.py \
  --mode kernel-parity \
  --output-dir /workspace/output/kernel-parity-01
```

## 2.1 Contratos canônicos de saída e migração *fail-closed*

- **Paridade de kernels (`arkhe-gpu-kernel-parity/v1`):** existe um único schema canônico validado por `validate_kernel_parity_record`, exigindo os campos epistêmicos obrigatórios `authority: false`, `capability_demonstrated: false` e `agi_established: false`, além das métricas de execução (`backend`, `M`, `N`, `K`, `tile_m`, `tile_n`, `tile_k`, `shared_mem_bytes`, `atol`, `rtol`, `max_abs_err`, `tflops`, `gb_s`, `verified`).
- **Profiling Nsight (`arkhe-nsight-profile/v1`):** existe um único schema Nsight canônico validado por `validate_nsight_profile` (tanto na coleta via `--mode profile` / `--nsight` quanto na validação externa via `--nsight-profile` / `ARKHE_NSIGHT_PROFILE_PATH`).
- **Migração de flags legadas (comportamento *fail-closed*):**
  - A flag legada `--kernel-parity` foi removida em favor de `--mode kernel-parity`. Qualquer invocação externa usando `--kernel-parity` falhará imediatamente com erro de argumento explícito.
  - O schema legado `arkhe-nsight-summary/v1` e a flag `--nsight-summary` (`ARKHE_NSIGHT_SUMMARY_PATH`) foram removidos em favor de `arkhe-nsight-profile/v1` e `--nsight-profile` (`ARKHE_NSIGHT_PROFILE_PATH`).

## 3. Uso via Docker + NVIDIA Container Toolkit

```bash
ARKHE_MODELS_DIR=/workspace/models ARKHE_OUTPUT_DIR=/workspace/output \
  docker compose -f ops/gpu/docker-compose.gpu.yml run --rm arkhe-gpu \
  --mode run \
  --manifest ops/gpu/gpu-eval-manifest.example.json \
  --model /models/seu-modelo.gguf \
  --output-dir /output/run-01
```

> **Compatibilidade com `read_only: true` e caches em `/tmp`:** o serviço `arkhe-gpu` executa com sistema de arquivos raiz somente leitura (`read_only: true`) sem montar `$HOME` como gravável. Todos os caches efêmeros de compilação e profiling (`TRITON_CACHE_DIR`, `CUDA_CACHE_PATH`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME` e `TMPDIR`) são redirecionados para subdiretórios sob `/tmp`, respaldados por um `tmpfs` com limite explícito (`/tmp:rw,nosuid,nodev,size=2g`, preservando `exec` para compilação e execução de kernels `nvcc`/Triton em `--mode kernel-parity` e `--mode profile`).

## 4. Saídas geradas

- `environment.json`: commit Git, SO, Python, CPUs, disco livre, GPUs (`nvidia-smi`), runtimes Python opcionais (`torch`, `jax`, `llama_cpp`, `transformers`, `vllm`, `triton`) e `toolchain` (`nvcc`, `ncu`, `nsys`, `triton`).
- `run-summary.json`: status da validação, verificação SHA-256 do modelo e hashes/contagens dos benchmarks (`allow_nan=False`).
- `nsight-profile.json` + `profile.ncu-rep` + `profile.nsys-rep` (no modo `profile` ou com `--nsight` fora de `dry-run`): relatório `arkhe-nsight-profile/v1` com métricas obrigatórias de roofline/latência (`sm_occupancy_pct`, `dram_throughput_pct`, `achieved_tflops`, `warp_stall_long_scoreboard_pct`, `kernel_launch_overhead_us`).
- `MANIFEST.sha256`: digests SHA-256 de todos os artefatos emitidos (incluindo `.ncu-rep` e `.nsys-rep`) para auditoria offline.

## 5. Encerramento seguro da GPU alugada

Antes de destruir a instância, copie apenas `/workspace/output/` (sem chaves privadas) e verifique os digests com `sha256sum -c MANIFEST.sha256`.
