# Evidência de Execução GPU — Ocioso `RTX 3090` (Task `#200`)

- **Data (UTC):** `2026-12-26`
- **GPU:** `NVIDIA GeForce RTX 3090` (`24.124 MB` VRAM utilizável, `compute_capability: 8.6`, `82 SMs`, Driver `580.126.20`, CUDA `12.4`)
- **Imagem:** `pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime`
- **Execução:** `estado: concluida` · `codigo_saida: 0` · `elapsed_seconds: 5.756` · `minutos: 1` · `cobrado_cent: 2` (`R$ 0,02`)
- **Gerador:** [`ops/gpu/build_ocioso_agi_battery.py`](../../ops/gpu/build_ocioso_agi_battery.py) (PR `#2460`) + [`ops/gpu/ocioso_runner.py`](../../ops/gpu/ocioso_runner.py)
- **`payload_sha256`:** `4dc62a8c0029ddfed1fb5b514c5c85031c3d069e920addb078a080d9e5876825`

> **Fronteira epistêmica (*fail-closed*):** este pacote registra uma execução reproduzível de infraestrutura, determinismo e calibração sintética em GPU alugada. Mantém `authority: false`, `capability_demonstrated: false` e `agi_established: false`. Não fecha `M1`/`Gate 0` nem `EST-G5` (que exigem auditor e replicador externos fora de `rafael-arkhe`).

## Resultados verificados

| Bloco | Métrica | Valor |
| --- | --- | --- |
| `HCADG-H73-H80-CTX-001` (`T01–T10`) | Co-presença fail-closed | `10/10 PASS` · `0 FP` · `0 FN` |
| MatMul `2048×2048` | `FP32` / `FP16` / `BF16` | `22.67` / `59.68` / `59.71 TFLOPS` |
| MatMul `4096×4096` | `FP32` / `FP16` / `BF16` | `23.57` / `61.05` / `66.66 TFLOPS` |
| Banda VRAM D2D | `1` / `4` / `8 GiB` | `797.4` / `797.0` / `845.6 GB/s` |
| Determinismo (`42`, `1337`, `2026`) | `exact_match` | `true` (3/3) |
| Eval ID/OOD (5 seeds) | `SR_ID` / `SR_OOD` / `TR` / `GD` | `0.97051 ± 0.00434` / `0.94746 ± 0.01174` / `0.97627 ± 0.01294` / `0.02305 ± 0.01261` |
| Calibração (5 seeds) | `ECE_ID` / `Brier_ID` / `ECE_OOD` / `Brier_OOD` | `0.03103` / `0.02554` / `0.01628` / `0.03649` |

## Replicação cruzada entre máquinas (`seed=42`)

- **Task `#195`** (`RTX 3090`, Linux `5.15.0-204-generic`, Driver `580.178.04`): `f0a04f637b3a4bb2740dbd897bc7191a5f8c84996acbdce3e987ae6804818520`
- **Task `#200`** (`RTX 3090`, Linux `6.8.0-111-generic`, Driver `580.126.20`): `f0a04f637b3a4bb2740dbd897bc7191a5f8c84996acbdce3e987ae6804818520`

## Verificação offline

```bash
cd docs/evidence/2026-12-26-ocioso-rtx3090-run-01
sha256sum -c MANIFEST.sha256
```
