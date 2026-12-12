# Calibração histórica — perfil candidato v1

`cognition/arkhe-metacognition/src/self_model.rs` calcula estatísticas descritivas
de previsões binárias resolvidas. Não estima automaticamente a confiança de uma
previsão nova e não demonstra RSI, generalização ou um modelo causal do sistema.

## Contrato de evidência

O host autentica assinaturas, integridade, admissão, escopo da coorte e ordem
histórica antes de construir `EvidenceReader`. O leitor é passivo. Timestamps
declarados e hashes não provam, sozinhos, que a previsão antecedeu o resultado.
O host também controla a seleção da amostra: esta função não detecta omissões
seletivas, viés de seleção ou vazamento de dados na produção das previsões.

Cada previsão usa kind `arkhe/calibration-prediction/v1`, subject igual ao digest
da coorte e payload calculado por `prediction_payload_digest`. Cada resultado
usa kind `arkhe/calibration-outcome/v1`, subject e pai causal iguais à referência
da previsão, e payload de `outcome_payload_digest`. Os policy digests do par
devem coincidir. O host define a coorte por módulo, versão, população e política.

Referências vazias, duplicadas, ausentes ou incompatíveis com os payloads são
rejeitadas. O resultado precisa ter timestamp estritamente posterior à previsão.
O limite por chamada é 100.000 pares. A ordenação por identidade torna os digests
independentes da ordem de entrada.

## Métricas e representação

- Probabilidades: inteiros de 0 a 10.000 pontos-base.
- Brier: média do erro quadrático, em partes por milhão, de 0 a 1.000.000.
- ECE: erro absoluto agregado em dez faixas, em pontos-base, de 0 a 10.000.
- Faixas: 0–999, 1000–1999, até 9000–10000; faixas vazias não têm médias.
- Divisões inteiras truncam para baixo. Histórico vazio não produz métricas.
- Abaixo do mínimo informado, o status é `InsufficientHistory`; o mínimo não é
  um teste de significância ou garantia de calibração estatística.

Os digests usam o contrato `CanonicalEncode` existente e separação de domínio.
O resultado observado é representado como inteiro CBOR 0/1 na projeção canônica,
sem alterar o encoder do núcleo. `input_digest`/`output_digest` representam
coorte/histórico na projeção do relatório. O WorkerExecutionRecord vincula
histórico, relatório e referências; não concede autoridade e mantém confiança
ausente. Sua admissão continua dependendo do ContainmentGate.

## Migração e validação

`SelfAssessment.confidence_bps` e `evidence_coverage_bps` são `Option<u16>`.
Consumidores devem tratar `None` como desconhecido, sem substituí-lo por zero
ou um escore presumido. `assess` permanece disponível para chamadores não
calibrados e não transforma presença de referências em confiança ou cobertura.
`assess_cohort_with_calibration` (complementando `assess_with_calibration`)
invoca `self_model::calibrate_history` sobre um snapshot imutável de
`EvidenceReader` hidratado sob demanda pelo host a partir do PostgreSQL (`PgWormGraph::load_cohort_envelopes` com papel `arkhe_read`,
RLS obrigatório e limite `MAX_RESOLUTIONS = 100_000`), validado por
`HostAdmission::admit` em `orchestration/arkhe-runtime/src/calibration.rs` e
exposto em rotas autenticadas (`/v1/calibration/predictions`,
`/v1/calibration/outcomes`, `/v1/calibration/assess`) que sempre passam pelo
`ContainmentGate`. `confidence_bps` só é preenchido com `observed_success_bps`
da faixa correspondente quando o status do relatório é
`HistoryStatus::DescriptiveMetricsAvailable` e a faixa possui ao menos uma
amostra resolvida; caso contrário permanece `None`.

```powershell
cargo test -p arkhe-metacognition --locked --offline
cargo test -p arkhe-runtime --features postgres-integration --test calibration_postgres --locked
cargo fmt -p arkhe-metacognition -- --check
python scripts/cognition_conformance.py
python scripts/check_boundaries.py
```

Os testes em `cognition/arkhe-metacognition/tests/calibration.rs` validam o
contrato puro em snapshots sintéticos, enquanto
`orchestration/arkhe-runtime/tests/calibration_postgres.rs` valida persistência
real em PostgreSQL, recuperação após reconexão, rejeição de payload adulterado,
isolamento por tenant e comportamento fail-closed em `InsufficientHistory`.
Nenhum desses testes constitui prova de desempenho geral ou RSI demonstrada.
