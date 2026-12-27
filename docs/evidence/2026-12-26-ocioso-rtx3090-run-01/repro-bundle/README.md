# Pacote Reproduzível de Evidências — Ocioso `RTX 3090` (Task `#200`)

Transforma o payload original da Task `#200` em um pacote **reproduzível e auditável offline**, preservando o JSON original **byte a byte** sem alterar nenhum resultado.

- **`payload_sha256` original:** `4dc62a8c0029ddfed1fb5b514c5c85031c3d069e920addb078a080d9e5876825`
- **Verificador offline:** `python docs/evidence/2026-12-26-ocioso-rtx3090-run-01/repro-bundle/verify_bundle.py`
- **Testes negativos:** `python -m unittest scripts.tests.test_ocioso_repro_bundle`

## Inventário dos 9 componentes

1. **JSON original preservado:** [`original/metrics.json`](original/metrics.json), [`original/quote.json`](original/quote.json), [`original/task.json`](original/task.json), [`original/task.log`](original/task.log)
2. **Manifesto de tarefas e versões:** [`task-and-versions-manifest.json`](task-and-versions-manifest.json)
3. **Definições matemáticas das métricas:** [`METRICS-DEFINITIONS.md`](METRICS-DEFINITIONS.md)
4. **Logs das cinco execuções:** [`runs/index.json`](runs/index.json) + [`runs/task-200-combined.log`](runs/task-200-combined.log)
5. **Configuração CUDA/PyTorch e parâmetros:** [`benchmark-config.json`](benchmark-config.json)
6. **Código e commit exatos:** [`code-ref.json`](code-ref.json)
7. **Hashes dos artefatos:** [`MANIFEST.sha256`](MANIFEST.sha256)
8. **Testes negativos e verificação offline:** [`verify_bundle.py`](verify_bundle.py) + `scripts/tests/test_ocioso_repro_bundle.py` (`independent_evaluation: PENDING`)
9. **Relatório de discrepâncias:** [`DISCREPANCIES-REPORT.md`](DISCREPANCIES-REPORT.md)
