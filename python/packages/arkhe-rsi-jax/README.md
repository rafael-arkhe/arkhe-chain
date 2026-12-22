# ARKHE-RSI-JAX

Scripts de recursão de interferência em JAX (`arkhe_rsi_v3_0.py`, `arkhe_rsi_v3_1.py`, `arkhe_rsi_v3_3.py`), evidência canônica step-delta com acumulador BLAKE3 (`rsi_evidence.py`) e suíte pareada de ablação (`interference_transformer.py`).

## Política de Artefatos Verificados (CI)

Checkpoints binários (`.npz`), gráficos gerados (`.png`), sidecars de metadados (`*_metadata.json`) e relatórios de benchmark (`stress_results.txt`, `order_trend.txt`) **não são versionados no Git**.

- Os diretórios `python/packages/arkhe-rsi-jax/results/` e `python/packages/arkhe-rsi-jax/results3/` e os arquivos gerados são ignorados em `.gitignore`.
- A verificação de higiene `python python/packages/arkhe-rsi-jax/check_rsi_hygiene.py` executa em todos os pull requests no job `rsi-jax-verification` do workflow `.github/workflows/python-monorepo-ci.yml` e falha caso qualquer artefato gerado seja adicionado sem isenção explícita.
- O job agendado e despachável manualmente (`schedule` semanal e `workflow_dispatch`) `rsi-jax-stress-artifacts` em `.github/workflows/python-monorepo-ci.yml` executa em CPU:
  1. Ablação pareada de 10 seeds (`python -m arkhe_rsi_jax.interference_transformer --suite all --steps 1500 --seeds 0..9`) com controles `ADD` pareados, separação explícita entre IC nominal de 95% e IC ajustado por Bonferroni por suíte (`8` regimes em `stress` e `3` regimes em `order-trend`), gerando `ablation_all.json`, `ablation_all.txt`, `stress_results.txt` e `order_trend.txt`.
  2. Validação automática fail-closed via `python -m arkhe_rsi_jax.validate_rsi_artifacts --split-ablation-reports --require-ablation --min-seeds 10` antes do upload (verificando `n_comparisons == n_tests`, metadados de IC ajustado, proveniência e manifesto de replicação).
  3. Upload via `actions/upload-artifact` com o nome `arkhe-rsi-verified-artifacts-<git-sha>` e manifesto `manifest.json` com somas SHA-256.

> **Retenção no GitHub Actions:** os artefatos publicados pelo CI ficam disponíveis por até **90 dias**. Para arquivamento de longo prazo, publique o pacote validado em GitHub Releases ou armazenamento externo de objetos.

### Como baixar os artefatos mais recentes

1. Abra a aba **Actions** do repositório e selecione o workflow **Python Monorepo CI (uv + arkhe-native)** (`.github/workflows/python-monorepo-ci.yml`).
2. Filtre por execuções agendadas (`schedule`) ou manuais (`workflow_dispatch`) em `main` (ou clique em **Run workflow** para gerar um novo pacote para o commit desejado no job `rsi-jax-stress-artifacts`).
3. Baixe o artefato `arkhe-rsi-verified-artifacts-<sha>`, que contém:
   - `ablation_all.json`, `ablation_all.txt`, `stress_results.txt` e `order_trend.txt`;
   - `replication_manifest.json` e `manifest.json`: proveniência do commit, resumo da validação e checksums SHA-256.

## Reprodução Local (CPU)

Execute os comandos abaixo a partir da raiz do repositório:

```bash
python3 -m venv .venv-rsi
source .venv-rsi/bin/activate
python -m pip install --upgrade pip
python -m pip install --no-cache-dir ./arkhe-rsi-jax
```

### 1. Gerar checkpoints (80 passos), sidecars e evidências canônicas

```bash
cd arkhe-rsi-jax
export JAX_PLATFORMS=cpu
OUT_DIR=/tmp/rsi-local-artifacts
mkdir -p "$OUT_DIR/results" "$OUT_DIR/results3" "$OUT_DIR/evidence"

python arkhe_rsi_v3_1.py --mode sharp --steps 80 --no-plot --nostr \
  --output "$OUT_DIR/results" \
  --evidence-out "$OUT_DIR/evidence/rsi_step_delta_v3_1_sharp.json"

python arkhe_rsi_v3_1.py --mode explore --steps 80 --no-plot --nostr \
  --output "$OUT_DIR/results" \
  --evidence-out "$OUT_DIR/evidence/rsi_step_delta_v3_1_explore.json"

python arkhe_rsi_v3_3.py --mode sharp --optimizer adam --steps 80 --no-plot --nostr \
  --output "$OUT_DIR/results3" \
  --evidence-out "$OUT_DIR/evidence/rsi_step_delta_v3_3_sharp_adam.json"

python arkhe_rsi_v3_3.py --mode explore --optimizer adam --steps 80 --no-plot --nostr \
  --output "$OUT_DIR/results3" \
  --evidence-out "$OUT_DIR/evidence/rsi_step_delta_v3_3_explore_adam.json"
```

### 2. Executar ablação pareada de 10 seeds (`--suite all`)

```bash
python interference_transformer.py \
  --suite all \
  --steps 1500 \
  --seeds 0..9 \
  --text-out "$OUT_DIR/ablation_all.txt" \
  --json-out "$OUT_DIR/ablation_all.json"
```

### 3. Validar todos os artefatos e gerar manifesto

```bash
COMMIT_SHA=$(git rev-parse HEAD)
python validate_rsi_artifacts.py \
  --artifact-dir "$OUT_DIR" \
  --expected-commit "$COMMIT_SHA" \
  --trusted-pubkey "$TRUSTED_NOSTR_PUBKEY" \
  --split-ablation-reports \
  --require-checkpoints \
  --require-evidence \
  --require-ablation \
  --min-seeds 10 \
  --write-manifest "$OUT_DIR/manifest.json"
```

### 4. Higiene do repositório e testes unitários

```bash
# A partir de arkhe-rsi-jax/
python check_rsi_hygiene.py
JAX_PLATFORMS=cpu pytest -v tests test_rsi_stability.py

# A partir da raiz do repositório
JAX_PLATFORMS=cpu pytest -v tests/test_arkhe_rsi_jax.py
```
