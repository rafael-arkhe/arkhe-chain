# Relatório de Discrepâncias e Limitações (`repro-bundle`)

Este relatório preserva explicitamente todas as divergências reais e lacunas conhecidas da execução `#200`, sem suavização nem inferência indevida.

| ID | Tipo | Descrição objetiva | Impacto / Tratamento |
| --- | --- | --- | --- |
| `DISC-01` | Captura de logs | A bateria `v1` executou as 5 seeds (`42, 1337, 2026, 777, 9001`) em uma única execução (`task #200`) e gravou apenas métricas agregadas (`mean`/`std`) em `metrics.json` — **não** há 5 arquivos de log separados por seed. | Registrado honestamente em `runs/index.json` como `NOT_CAPTURED_SEPARATELY_IN_V1` (logs não foram fabricados). Evolução futura `v2` deve emitir JSONL por seed. |
| `DISC-02` | Reporte de VRAM | `nvidia-smi` reportou `24576 MiB`, enquanto `torch.cuda.get_device_properties(0).total_memory` reportou `24124 MB`. | Diferença esperada (~452 MB) causada por reserva do driver/ECC/runtime CUDA. |
| `DISC-03` | Divergência de kernel/driver entre `#195` e `#200` | `#195` rodou em `Linux 5.15.0-204-generic` / Driver `580.178.04`; `#200` rodou em `Linux 6.8.0-111-generic` / Driver `580.126.20`. | Apesar da diferença, o digest determinístico de `seed=42` coincidiu bit a bit (`f0a04f63...818520`). |
| `DISC-04` | Variação de throughput MatMul | `BF16 4096×4096` mediu `64.77 TFLOPS` na `#195` vs `66.66 TFLOPS` na `#200` (~2,9%). | Variação esperada de clock/boost térmico e limite de potência entre placas físicas distintas. |
| `DISC-05` | Escopo sintético da avaliação | A calibração ID/OOD em 5 seeds usa dataset sintético gerado por semente, não um modelo de linguagem real com pesos congelados (`B0-03`). | Mantém `capability_demonstrated: false` e `agi_established: false`. |
| `DISC-06` | Falta de revisão independente | Tanto `#195` quanto `#200` foram disparadas pela mesma conta (`rafael-arkhe`). | `independent_evaluation.status` permanece `PENDING` (`EST-G5` / `SCI-13` abertos). |
| `DISC-07` | CI remoto no GitHub | GitHub Actions segue bloqueado por cobrança/limite (*Billing & plans*) na conta. | Verificação realizada offline por `verify_bundle.py` e `unittest`. |
