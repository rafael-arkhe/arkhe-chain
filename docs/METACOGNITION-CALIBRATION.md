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

## Projeção persistente, migração e validação

`SelfAssessment.confidence_bps` e `evidence_coverage_bps` são `Option<u16>`.
Consumidores devem tratar `None` como desconhecido, sem substituí-lo por zero
ou um escore presumido. `assess` sem contexto não transforma presença de
referências em confiança ou cobertura.

O fluxo unificado de projeção persistente no host funciona em duas camadas:

1. **Ingestão em tempo constante e reconciliação assíncrona coalescida
   (`orchestration/arkhe-runtime/src/calibration.rs` e
   `evidence/arkhe-wormgraph/src/postgres/calibration.rs`)**: rotas autenticadas
   (`/v1/calibration/predictions`, `/v1/calibration/outcomes`,
   `/v1/calibration/pairs`) recebem registros de tarefas nativas e do padrão
   outbox do Intra, validam cada envelope via `HostAdmission::admit`, persistem
   de forma idempotente em `work_objects`, `wormgraph_records` e na tabela
   append-only `calibration_pairs` (com RLS por tenant) em `O(1)` e enfileiram o
   `cohort_digest` afetado em um agendador deduplicado em segundo plano. As
   respostas de escrita retornam a identidade do par, `reconciliation_pending` e
   o resumo do snapshot mais recente já disponível (`O(1)`). Um worker em
   segundo plano agrupa coortes sujas dentro de uma janela de debounce
   configurável, executa `reconcile_cohort` (`self_model::calibrate_history`) no
   máximo uma vez por coorte ativa por vez, reagenda automaticamente em caso de
   falha transitória e grava o `CalibrationReport` canônico e o
   `WorkerExecutionRecord` em `calibration_snapshots`. Métodos explícitos
   (`flush_cohort`, `flush_all`, `recover_pending_cohorts` e `shutdown`)
   garantem recuperação na inicialização, drenagem limpa no encerramento e
   testes determinísticos.
2. **Avaliação em tempo constante (`assess_with_snapshot`)**: a rota
   `/v1/calibration/assess` e `CalibrationProjectionService::assess_with_projection`
   consultam apenas o snapshot mais recente da coorte (`O(1)`) e os envelopes das
   `evidence_refs` candidatas, constroem um `EvidenceReader` imutável e chamam
   `arkhe_metacognition::assess_with_snapshot`. A metacognição verifica
   `CalibrationReport::object_digest()` contra o envelope no snapshot antes de
   derivar `confidence_bps` da faixa correspondente (`observed_success_bps`) e
   calcula `evidence_coverage_bps` a partir das `evidence_refs` verificadas,
   expondo `history_digest` e a contagem de amostras em `uncertainty` para
   sinalizar defasagem da projeção. O `ContainmentGate` permanece como autoridade
   exclusiva de admissão, sem aprovação automática baseada em escores de calibração.

```powershell
cargo test -p arkhe-metacognition --locked --offline
cargo test -p arkhe-runtime --features postgres-integration --test calibration_postgres --locked
python scripts/cognition_conformance.py
python scripts/check_boundaries.py
```

Os testes unitários em `cognition/arkhe-metacognition/tests/calibration.rs`
validam cálculo, bindings e rejeição de adulterações, enquanto
`orchestration/arkhe-runtime/tests/calibration_postgres.rs` valida ingestão
idempotente, replay de outbox, reconstrução após reinício, isolamento RLS,
triggers append-only e execução de `assess` contra PostgreSQL 16 real. Esses
ensaios não constituem evidência de desempenho de um agente em tarefas reais
nem demonstram RSI geral.
