# Bancada HIL NVIDIA Jetson Orin — Provisionamento e Governança (`PC-5`)

Este guia descreve o provisionamento do runner self-hosted **NVIDIA Jetson Orin** para
validação hardware-in-the-loop (`HIL`) da invariante **`PC-5`** (orçamento de latência
`p95 <= 35 ms`, faixa nominal `14–25 ms` no SoC cognitivo Orin) com **TensorRT YOLOv8** e
disparidade estéreo em GPU sobre quadros calibrados `640x480`.

## 1. Etiquetas obrigatórias do runner GitHub Actions

O job `jetson-orin-hil-vision` em `.github/workflows/humanoid-conformance-gate.yml` exige um
runner registrado no repositório com as seguintes etiquetas exatas:

```text
self-hosted, linux, arm64, jetson-orin, hil
```

O job HIL executa **apenas** em pushes para `main`, tags `hardware-*`, releases e
`workflow_dispatch` — pull requests comuns permanecem desbloqueados em `ubuntu-latest`.

## 2. Ambiente de software na bancada Orin

- **JetPack / L4T** com CUDA, cuDNN e TensorRT (`tensorrt`, `pycuda`, OpenCV CUDA ou CuPy).
- **Rust toolchain `1.100.1`** (`aarch64-unknown-linux-gnu`) e Python `3.12` com `cryptography` e `numpy`.
- **Engine TensorRT YOLOv8 FP16** pré-compilado para o SoC alvo em:
  `/opt/arkhe/models/yolov8n_640x480_fp16.engine`
- **Dataset estéreo calibrado `640x480`** (pares PGM P5 ou luma bruto + `dataset_manifest.json`) em:
  `/opt/arkhe/datasets/stereo_640x480_calibrated`

## 3. Isolamento do loop proprioceptivo de 1 kHz (`PC-3`, `PC-4`)

`TensorRtYoloV8GpuStereoBackend` (`cognition/arkhe-perception/src/vision.rs`) executa a
inferência TensorRT YOLOv8 e o cálculo de disparidade estéreo GPU no processo worker isolado
`scripts/orin_trt_vision_worker.py`. Transferências de memória GPU (`memcpy_htod_async` /
`memcpy_dtoh_async`) e sincronizações de stream CUDA jamais entram na thread proprioceptiva
de 1 kHz, que consome apenas snapshots publicados via `AtomicSnapshotBus` lock-free.

## 4. Chaves de assinatura Ed25519

- **Chaves privadas** ficam exclusivamente em segredos isolados de CI / KMS / OIDC
  (`HUMANOID_CONFORMANCE_SIGNING_KEY_PEM`), nunca em arquivos do repositório.
- **Chaves públicas** correspondentes são registradas em `audits/humanoid/trusted_keys.json`
  com restrição explícita de repositório e componente.
- Qualquer indisponibilidade da bancada HIL, falha no engine TensorRT, adulteração de campo,
  expiração de TTL ou divergência de `commit_sha` mantém o veredito consolidado em `BLOCKED`.
