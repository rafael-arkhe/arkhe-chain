# Definições Matemáticas das Métricas (`repro-bundle`)

Todas as métricas abaixo são calculadas a partir do código exato em `ops/gpu/build_ocioso_agi_battery.py`, com serialização JSON estrita (`allow_nan=False`).

## 1. Desempenho GPU

- **MatMul throughput (`TFLOPS`):**
  $$\mathrm{TFLOPS}(N) = \frac{2 \cdot N^3 \cdot \text{iters}}{\Delta t \cdot 10^{12}}$$
  com `warmup = 3`, `iters = 15`, `N ∈ {2048, 4096}` e `dtype ∈ {fp32, fp16, bf16}`.
- **Banda de cópia VRAM D2D (`GB/s`):**
  $$\mathrm{BW}(G) = \frac{2 \cdot G \cdot 2^{30}}{\Delta t \cdot 10^{9}}$$
  para `G ∈ {1, 4, 8} GiB` (leitura + escrita em tensor `float32`).

## 2. Determinismo multi-seed

Para cada `seed ∈ {42, 1337, 2026}` com `cudnn.deterministic = True` e `cudnn.benchmark = False`:
$$d_s = \mathrm{SHA256}\big(\mathrm{bytes}(\tanh(X_s W_s))\big)$$
com `exact_match = (d_s^{(1)} == d_s^{(2)})`.

## 3. Avaliação ID/OOD e calibração (5 seeds: `42, 1337, 2026, 777, 9001`)

- **Taxa de acerto (`SR_d`):**
  $$\mathrm{SR}_d = \frac{1}{|T_d|} \sum_{i \in T_d} \mathbf{1}[\hat{y}_i = y_i]$$
- **Transfer Ratio (`TR`):**
  $$\mathrm{TR} = \frac{\mathrm{SR}_{\mathrm{OOD}}}{\max(\mathrm{SR}_{\mathrm{ID}}, 10^{-9})}$$
- **Generalization Gap (`GD`):**
  $$\mathrm{GD} = \mathrm{SR}_{\mathrm{ID}} - \mathrm{SR}_{\mathrm{OOD}}$$
- **Expected Calibration Error (`ECE`, 10 bins):**
  $$\mathrm{ECE} = \sum_{b=1}^{10} \frac{|B_b|}{n} \left|\mathrm{acc}(B_b) - \mathrm{conf}(B_b)\right|$$
- **Brier Score:**
  $$\mathrm{Brier} = \frac{1}{n} \sum_{i=1}^{n} (p_i - y_i)^2$$
- **Resumo multi-seed:** média aritmética e desvio padrão populacional (`sqrt(mean((v - m)^2))`).

## 4. Integridade do payload (`payload_sha256`)

$$\mathrm{payload\_sha256} = \mathrm{SHA256}\big(\mathrm{JSON}_{\text{sort\_keys},\text{separators}=(, :),\text{allow\_nan=False}}(\text{result} \setminus \{\text{payload\_sha256}\})\big)$$
