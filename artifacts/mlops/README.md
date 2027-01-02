# Artefatos MLOps do Pipeline DVC (`artifacts/mlops/`)

Diretório canônico referenciado pelo estágio `record_mlops_eval` em [`dvc.yaml`](../../dvc.yaml):

- `eval_receipt.json`: recibo determinístico assinado (`arkhe.eval.receipt.v1`) emitido pelo avaliador.
- `drift_envelope.json`: envelope fail-closed de limites de latência `p99`, drift `PSI`, recusa e fidelidade RAG.
- `experiment_ledger.jsonl`: ledger local append-only produzido por `MlflowOrLocalTracker`.
- `drift_verdict.json`: veredito determinístico de regressão e drift emitido por `scripts/record_mlops_eval.py`.

> **Transparência epistêmica:** estes artefatos constituem baseline determinístico de verificação de pipeline DVC (`authority: false`), sem substituir evidência externa de produção.
