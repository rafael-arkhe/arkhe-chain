# Runbook Canônico de Alertas SLO (`ops/prometheus/slo-rules.yml`)

Este runbook versionado documenta os procedimentos operacionais de resposta para todos os alertas de produção definidos em `ops/prometheus/slo-rules.yml`. A paridade entre cada regra `alert:` e sua seção correspondente neste documento é verificada offline em modo *fail-closed* por `scripts/verify_release_evidence.py`.

---

## ArkheServiceAvailabilityFastBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Taxa de erros HTTP `5xx` queimando o orçamento de erro de disponibilidade `99.9%` acima de `14.4x` simultaneamente nas janelas de `5m` e `1h` (`for: 2m`).
- **Diagnóstico:**
  1. Identifique o serviço afetado no rótulo `service_name` e inspecione exemplares de trace em `http_server_request_duration_seconds_bucket`.
  2. Verifique logs estruturados recentes, saturação de conexões PostgreSQL/Redis e eventos de deploy/rollout na última hora.
- **Mitigação:**
  1. Se correlacionado a um deploy recente, acione rollback imediato para o último digest imutável validado.
  2. Caso a causa seja dependência externa ou exaustão de pool, ative degradação segura (*fail-closed*) e escale réplicas saudáveis.
- **Escalonamento:** Equipe `oncall-sre` imediata; abrir incidente P1 se não estabilizar em 10 minutos.

---

## ArkheServiceAvailabilityMediumBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Taxa de erros HTTP `5xx` queimando o orçamento de erro de disponibilidade `99.9%` acima de `6x` nas janelas de `30m` e `6h` (`for: 5m`).
- **Diagnóstico:**
  1. Compare a distribuição de códigos `5xx` por rota e instância do serviço `service_name`.
  2. Verifique erros intermitentes de upstream, expiração de certificados mTLS ou falhas de renovação de segredos.
- **Mitigação:**
  1. Isole instâncias degradadas do balanceador e verifique integridade das sondas de prontidão (`/readyz`).
  2. Aplique correção direcionada ou rollback controlado antes de consumir 5% do orçamento mensal.
- **Escalonamento:** Equipe `oncall-sre` e liderança de engenharia do serviço afetado.

---

## ArkheServiceAvailabilitySlowBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** Taxa de erros HTTP `5xx` queimando o orçamento de erro de disponibilidade `99.9%` acima de `3x` nas janelas de `2h` e `1d` (`for: 15m`).
- **Diagnóstico:**
  1. Analise tendências de erro de longa duração em `arkhe:http_request_error_ratio:rate2h` e `rate1d`.
  2. Procure vazamentos graduais de memória, filas acumuladas ou regressões de baixa frequência em endpoints específicos.
- **Mitigação:**
  1. Registre ticket prioritário com evidências de trace/métricas e planeje correção dentro do ciclo de plantão.
  2. Se a taxa acelerar para `>= 6x`, promova o incidente para o fluxo de `ArkheServiceAvailabilityMediumBurn`.
- **Escalonamento:** Plantonista `oncall-sre` no horário comercial ou próximo turno.

---

## ArkheServiceLatencyFastBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Proporção de requisições acima de `250ms` queimando o orçamento de latência `p99` acima de `14.4x` nas janelas de `5m` e `1h` (`for: 2m`).
- **Diagnóstico:**
  1. Siga os exemplares OpenMetrics até os traces OTLP lentos no Tempo/Grafana para identificar o span gargalo.
  2. Verifique contenção de CPU, locks no banco de dados, garbage collection ou latência de rede em chamadas RPC.
- **Mitigação:**
  1. Reduza contenção escalando horizontalmente, ajustando *backpressure* ou revertendo consultas/mudanças recentes que aumentaram latência.
  2. Confirme recuperação observando queda de `arkhe:http_request_slow_ratio_250ms:rate5m`.
- **Escalonamento:** Equipe `oncall-sre` imediata; acionar engenharia de performance se persistir >15 minutos.

---

## ArkheServiceLatencyMediumBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** Proporção de requisições acima de `250ms` queimando o orçamento de latência `p99` acima de `6x` nas janelas de `30m` e `6h` (`for: 5m`).
- **Diagnóstico:**
  1. Compare `arkhe:http_request_slow_ratio_250ms:rate30m` e `rate6h` por serviço e perfil de tráfego.
  2. Inspecione planos de execução de consultas, saturação de disco/I/O e taxa de acerto de cache.
- **Mitigação:**
  1. Otimize consultas ou ajuste limites de concorrência e pools de conexão.
  2. Monitore evolução para garantir que não escale para `ArkheServiceLatencyFastBurn`.
- **Escalonamento:** Equipe `oncall-sre` e proprietário do serviço.

---

## ArkheTcpRpcAvailabilityFastBurn

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Taxa de erro em RPCs TCP / mTLS / Unix-socket queimando o orçamento de disponibilidade `99.9%` acima de `14.4x` nas janelas de `5m` e `1h` (`for: 2m`).
- **Diagnóstico:**
  1. Inspecione `rpc_server_duration_seconds_count{rpc_status="error"}` por `service_name` e verifique erros de handshake mTLS ou timeouts de socket.
  2. Valide conectividade entre runtime, `arkhe-evidence-service` e daemons auxiliares.
- **Mitigação:**
  1. Renove certificados mTLS expirados ou restaure processos RPC indisponíveis mantendo política *fail-closed*.
  2. Caso ocorra após atualização de protocolo/contrato, execute rollback coordenado de cliente e servidor.
- **Escalonamento:** Equipe `oncall-sre` imediata.

---

## ArkheRuntimeSloEnvelopeBreach

- **Grupo:** `arkhe_slo_burn_rate_alerts`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** Aumento `>= 1` em `sum by (kind, action) (increase(arkhe_slo_envelope_breach_total[5m]))` sustentado por `1m`, indicando violação do orçamento de latência (`latency_budget_exceeded`) ou de taxa de erro (`error_rate_budget_exceeded`) no middleware do envelope de SLO do `arkhe-runtime` com ação operacional `degraded` ou `hold`.
- **Diagnóstico:**
  1. Consulte os logs estruturados com `event="slo_envelope_breach"` (target `arkhe_runtime::slo_envelope`), correlacionando `kind`, `action`, `observed`, `budget`, `monotonic_ms` e o `workload_id` em execução.
  2. Verifique o cabeçalho HTTP `x-arkhe-slo-state` retornado pelo runtime e consulte `arkhe:runtime_slo_envelope_breach:increase5m` junto aos traces OTLP para identificar o gargalo ou dependência degradada.
  3. Inspecione `GET /v1/acal/snapshot` e `/readyz` para confirmar se a violação do envelope de SLO está acompanhada de contenção epistêmica ou degradação de armazenamento (`wormgraph.db` / PostgreSQL).
- **Mitigação:**
  1. Preserve a política *fail-closed* enquanto `action="hold"` ou `action="degraded"` estiver ativo; nunca desabilite o middleware de envelope de SLO para silenciar o alerta.
  2. Reduza contenção (ajuste de *backpressure*, escala horizontal ou rollback de deploy recente associado ao `workload_id` afetado) e confirme estabilização de `arkhe_slo_envelope_breach_total` sem novos incrementos por pelo menos `5m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia do `arkhe-runtime`; promover para incidente P1 se `action="hold"` persistir por mais de 10 minutos.

---

## ArkheAcalAblationModuleInactive

- **Grupo:** `arkhe_acal_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Série `arkhe_acal_ablation_module_active == 0` sustentada por mais de `1m` em produção para qualquer módulo ACAL (`metacognition`, `broadcast`, `attention_schema`, `process_self_model`).
- **Diagnóstico:**
  1. Identifique `module` e `service` nos rótulos do alerta e inspecione logs de inicialização e flags de lesão/ablação.
  2. Confirme se houve injeção indevida de configuração de teste/ablação em ambiente de produção.
- **Mitigação:**
  1. Bloqueie promoções/decisões com rótulo `CONFIRMADO` (degradação honesta *fail-closed* para `HOLD`/`DERIVADO` conforme política epistêmica).
  2. Remova flags de lesão indevidas ou reinicie/reimplemente o serviço com a configuração canônica de produção.
- **Escalonamento:** Equipe `oncall-sre` e responsáveis de segurança/governança ACAL imediatamente.

---

## ArkheAcalSchemaRejectionSpike

- **Grupo:** `arkhe_acal_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** Aumento `>= 5` rejeições *fail-closed* `ACAL_SCHEMA_INVALID` em `5m` (`for: 1m`).
- **Diagnóstico:**
  1. Quebre `arkhe_acal_schema_rejections_total` pelo rótulo `reason` para identificar incompatibilidade de versão de schema ou payloads malformados/forjados.
  2. Correlacione com mudanças recentes de clientes, SDKs ou produtores de telemetria ACAL.
- **Mitigação:**
  1. Nunca relaxe a validação *fail-closed*; corrija ou isole o produtor que emite payloads fora do contrato `acal-bench/v1`.
  2. Caso suspeite de tentativa de injeção/forjamento de telemetria, acione triagem de segurança.
- **Escalonamento:** Equipe `oncall-sre` e mantenedores do contrato ACAL.

---

## ArkheAcalCalibrationErrorHigh

- **Grupo:** `arkhe_acal_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `arkhe_acal_calibration_error > 0.25` sustentado por mais de `5m`.
- **Diagnóstico:**
  1. Inspecione `arkhe:acal_calibration_error:max5m` e verifique mudança de regime operacional (*OOD drift*) ou degradação do modelo/entradas.
  2. Revise os últimos relatórios de ablação e verificação cruzada de calibração.
- **Mitigação:**
  1. Mantenha rebaixamento epistêmico conservador (`HOLD`) fora do envelope calibrado.
  2. Investigue fonte de desvio de entrada e execute recalibração verificada antes de retomar operação nominal.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de cognição/calibração ACAL.

---

## ArkheAcalMetacognitiveNoiseHigh

- **Grupo:** `arkhe_acal_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `arkhe_acal_metacognitive_noise > 0.70` sustentado por mais de `5m`.
- **Diagnóstico:**
  1. Correlacione o pico de ruído metacognitivo com latência, erros de upstream ou entradas anômalas em `service`.
  2. Verifique se o `MetacognitiveGate` está aplicando contenção adequada sem falso positivo de aprovação.
- **Mitigação:**
  1. Confirme que ações de alto impacto permanecem bloqueadas em modo *fail-closed* enquanto o ruído estiver acima do limite.
  2. Isole a fonte de perturbação (carga anômala, drift de entrada ou regressão de versão) e valide retorno abaixo de `0.70`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de cognição/ACAL.

---

## ArkheAcalOodHoldTriggered

- **Grupo:** `arkhe_acal_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Aumento `>= 1` em `increase(arkhe_acal_ood_hold_total[5m])` (`for: 1m`), indicando transição *fail-closed* para o estado `HOLD` (`RegimeShiftState::HoldOod`) por desvio fora de distribuição (*OOD drift*) ou entrada não finita (`NaN`/`Inf`).
- **Contrato de inicialização de métricas (`τ`):** Na inicialização do `arkhe-runtime`, o gauge `arkhe_acal_ood_distance{service="arkhe-runtime"}` é pré-registrado em estado neutro (`NaN` / não avaliado) até a primeira execução real de `AcalMonitorService::evaluate_ood_regime`, sem jamais fingir uma distância validada `0.0`; o contador `arkhe_acal_ood_hold_total{service="arkhe-runtime"}` inicia em `0`. **Advertência epistêmica (`τ`):** enquanto `arkhe_acal_ood_distance` permanecer `NaN`, nenhuma avaliação OOD em runtime foi executada e o pré-registro isolado não ativa a proteção *fail-closed* de OOD `HOLD` em `POST /v1/work` até o wiring completo de `evaluate_ood_regime`.
- **Diagnóstico:**
  1. Consulte `GET /v1/acal/snapshot` no serviço `service` afetado para inspecionar `regime_shift` (`distribution_distance`, `threshold`, `state`, `hold_triggered_at_ms`) e confirmar o rótulo epistêmico corrente (`HOLD`).
  2. Inspecione `arkhe_acal_ood_distance` (`arkhe:acal_ood_distance:max5m`) e os logs estruturados `event="acal_ood_regime_shift"` e `event="slo_envelope_breach"`, correlacionando `invalid_input`, `monotonic_ms` e o `workload_id` ativo.
  3. Verifique se houve mudança recente de distribuição de tráfego, regressão de pré-processamento ou corrupção de entradas no pipeline que alimenta o monitor ACAL.
- **Mitigação:**
  1. Mantenha o rebaixamento epistêmico *fail-closed* em `HOLD` bloqueando promoções ou decisões `CONFIRMADO` enquanto `arkhe_acal_ood_distance` permanecer acima da banda de histerese configurada.
  2. Isole ou corrija a fonte de entrada fora de distribuição/não finita (ou reverta o `workload_id` / versão recém-promovida) e aguarde o evento auditável `acal_ood_regime_recovered` confirmando retorno seguro ao regime nominal (`DERIVADO`).
- **Escalonamento:** Equipe `oncall-sre` e responsáveis de segurança/governança ACAL imediatamente.

---

## ArkheAskChunksPartitionThresholdExceeded

- **Grupo:** `arkhe_ask_storage_capacity_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `max(arkhe_ask_chunks_table_rows) > 5000000` sustentado por mais de `15m`, indicando que a tabela `chunks` do `arkhe-ask` ultrapassou o gatilho objetivo de `5.000.000` linhas ativas estimadas para particionamento por `HASH(tenant_id)`.
- **Diagnóstico:**
  1. Consulte `pg_stat_user_tables` (`n_live_tup`, `n_dead_tup`, `last_autovacuum`) e o tamanho do índice HNSW `chunks_embedding_idx` via `pg_size_pretty(pg_relation_size('chunks_embedding_idx'))`.
  2. Verifique a distribuição de linhas por `tenant_id` e a latência `p95`/`p99` das consultas vetoriais com o valor atual de `ARKHE_ASK_PGVECTOR_EF_SEARCH` (`hnsw.ef_search`).
- **Mitigação:**
  1. Como ajuste imediato sem backfill, calibre `ARKHE_ASK_PGVECTOR_EF_SEARCH` dentro dos limites `[1, 1000]` balanceando *recall* e latência enquanto o índice global ainda comporta o volume.
  2. Agende a fase de particionamento declarativo `PARTITION BY HASH (tenant_id)` com backfill online e validação de *recall* HNSW por tenant antes da virada de tráfego.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de armazenamento/`arkhe-ask` em horário comercial (abrir plano de migração de particionamento).

---

## ArkheAskSagaCompensationBacklog

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`> 0` por `10m`) / `critical` (`> 10` por `5m`) (`pager: oncall-sre`)
- **Condição:** `max(arkhe_ask_saga_compensation_pending) > 0` sustentado por `10m` (`warning`) ou `> 10` sustentado por `5m` (`critical`), indicando acúmulo de linhas em `saga_state = 'compensation_required'` aguardando reconciliação no outbox do `arkhe-ask`.
- **Diagnóstico:**
  1. Consulte `arkhe_ask_saga_compensation_retries_total` quebrado por `outcome` (`succeeded`, `failed`, `local_abort`, `lease_expired`) e verifique logs estruturados do worker `saga_compensation_reconciler`.
  2. Verifique saúde, latência e conectividade entre `arkhe-ask` e `arkhe-custody` (`custody.compensate`), bem como expiração de leases ou contenção de locks em `ask_verified_outbox`.
- **Mitigação:**
  1. Restaure a disponibilidade do `arkhe-custody` ou corrija credenciais/timeouts de rede; o reconciliador re-executa `custody.compensate` de forma idempotente usando o mesmo `saga_id`.
  2. Confirme a drenagem observando `arkhe_ask_saga_compensation_pending` retornar a `0` e valide que linhas em `compensation_required` não são reivindicadas pelo relay Kafka.
- **Escalonamento:** Equipe `oncall-sre` e engenharia do `arkhe-ask`/`arkhe-custody`; imediato em severidade `critical`.

---

## ArkheAskSagaPersistenceErrors

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_ask_saga_persistence_errors_total[5m]) > 0`, indicando falha ao persistir transição da máquina de estados Saga (`pending_custody`, `custody_committed`, `compensation_required`, `compensated`) em `ask_verified_outbox`.
- **Diagnóstico:**
  1. Inspecione os rótulos `stage` e `target_state` em `arkhe_ask_saga_persistence_errors_total` e correlacione com logs de erro do `PgProofJournal` e saturação de `arkhe_db_pool_connections`.
  2. Verifique saúde do PostgreSQL, deadlocks, timeouts de transação, espaço em disco e permissões do papel de banco usado pelo `arkhe-ask`.
- **Mitigação:**
  1. Restaure a saúde do PostgreSQL ou alivie a contenção do pool de conexões mantendo a política *fail-closed* (nunca liberar publicação no Kafka sem `saga_state = 'custody_committed'`).
  2. Após estabilização, acompanhe `arkhe_ask_saga_compensation_pending` para confirmar que quaisquer transações parciais foram reconciliadas pelo worker Saga.
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de banco de dados/`arkhe-ask`.

---

## ArkheAskStreamTtftSlow

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `histogram_quantile(0.95, sum by (le, provider) (rate(arkhe_ask_stream_ttft_ms_bucket[5m]))) > 2000` sustentado por `10m`, indicando que o percentil `p95` do tempo até o primeiro frame SSE (*Time to First Token*) em `POST /v1/ask/stream` ultrapassou `2000ms` para o `provider` indicado.
- **Diagnóstico:**
  1. Identifique o `provider` afetado e compare `arkhe_ask_stream_ttft_ms_bucket` com traces OTLP de `POST /v1/ask/stream` para separar latência de recuperação vetorial (`pgvector`/HNSW), geração do modelo (vLLM/Ollama) e portão de verificação de citações.
  2. Verifique saturação de fila/GPU no provedor de inferência, latência de consultas SQL e aumento de tamanho de contexto recuperado.
- **Mitigação:**
  1. Escale réplicas do provedor de inferência, ajuste limites de concorrência/batching ou reduza pressão sobre o índice HNSW (`ARKHE_ASK_PGVECTOR_EF_SEARCH`) preservando o modo `verified-only`.
  2. Valide normalização observando o `p95` de `arkhe_ask_stream_ttft_ms_bucket` retornar abaixo de `2000ms` por pelo menos `10m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de serving/`arkhe-ask` em horário comercial ou próximo turno se persistir.

---

## ArkheAskKafkaQuarantineBacklog

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`> 0` por `15m`) / `critical` (`> 50` por `5m`) (`pager: oncall-sre`)
- **Condição:** `max(arkhe_kafka_quarantine_rows) > 0` sustentado por `15m` (`warning`) ou `> 50` sustentado por `5m` (`critical`), indicando acúmulo de mensagens isoladas na tabela de quarentena Kafka do `arkhe-ask`.
- **Diagnóstico:**
  1. Consulte `arkhe_kafka_poison_pills_total` por `reason`, `arkhe_kafka_dlq_published_total` e `arkhe_kafka_consumer_halted` para distinguir *poison pills* isolados de quebra sistemática de contrato/schema.
  2. Inspecione as linhas recentes na tabela de quarentena do PostgreSQL e os logs estruturados do consumidor Kafka de `arkhe-ask` para identificar produtor, tópico, partição e motivo de rejeição.
- **Mitigação:**
  1. Preserve o isolamento *fail-closed* das mensagens corrompidas/inválidas sem desabilitar a validação de entrada; corrija ou pause o produtor responsável pelo formato inválido.
  2. Após corrigir a causa raiz, reprocessar ou descartar formalmente as linhas em quarentena conforme política de auditoria e confirme `arkhe_kafka_quarantine_rows` retornar a `0`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de dados/`arkhe-ask`; imediato em severidade `critical`.

---

## ArkheAskOutboxBacklogHigh

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`> 100` por `10m`) / `critical` (`> 1000` por `5m`) (`pager: oncall-sre`)
- **Condição:** `max(arkhe_outbox_pending_rows) > 100` sustentado por `10m` (`warning`) ou `> 1000` sustentado por `5m` (`critical`), indicando acúmulo de linhas não retransmitidas em `ask_verified_outbox` aguardando publicação no Kafka pelo relay do `arkhe-ask`.
- **Diagnóstico:**
  1. Compare `arkhe_outbox_pending_rows` com `arkhe_outbox_worker_retries_total` (quebrado por `stage`) e `arkhe_db_pool_connections` para diferenciar saturação do PostgreSQL de indisponibilidade/throttling do broker Kafka.
  2. Verifique logs estruturados do worker de outbox (`events_outbox`) procurando erros de publicação Kafka, expiração de leases ou contenção de locks em `ask_verified_outbox`, além de conferir `arkhe_ask_saga_compensation_pending`.
- **Mitigação:**
  1. Restabeleça conectividade, autenticação ou capacidade do cluster Kafka e alivie contenção do pool PostgreSQL mantendo a semântica *fail-closed* do outbox (sem descartar linhas pendentes nem pular validação Saga).
  2. Acompanhe a drenagem do backlog observando `arkhe_outbox_pending_rows` retornar abaixo de `100` de forma estável por pelo menos `10m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de mensageria/`arkhe-ask`; imediato em severidade `critical`.

---

## ArkheAskKafkaConsumerLagHigh

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `max(arkhe_kafka_consumer_offset_lag) > 500` sustentado por `10m`, indicando atraso agregado sustentado do consumidor Kafka do `arkhe-ask` entre o *high watermark* das partições e o cursor durável persistido.
- **Diagnóstico:**
  1. Quebre o atraso por partição em `arkhe_kafka_consumer_partition_offset_lag` e verifique `arkhe_outbox_lag_sample_retries_total` e `arkhe_kafka_consumer_halted` para identificar partições travadas ou consumidor interrompido (*halted*).
  2. Correlacione com latência de escrita no PostgreSQL, saturação de CPU/memória do `arkhe-ask`, rebalanceamentos frequentes do grupo de consumidores e eventual aumento em `arkhe_kafka_poison_pills_total` ou `arkhe_kafka_dlq_published_total`.
- **Mitigação:**
  1. Caso o consumidor esteja travado por erro permanente ou gargalo de banco, trate a causa raiz (escalando réplicas compatíveis com o número de partições, ajustando limites de pool ou resolvendo contenção no PostgreSQL) preservando a integridade do cursor durável.
  2. Confirme normalização observando `arkhe_kafka_consumer_offset_lag` cair consistentemente abaixo de `500` offsets por pelo menos `10m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de dados/`arkhe-ask`; promover para incidente prioritário se o lag continuar crescendo monotonicamente ou impactar SLA de indexação/provas.

---

## ArkheAskKafkaDlqSpike

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `sum by (reason) (increase(arkhe_kafka_dlq_published_total[15m])) >= 5` sustentado por `5m`, indicando pico de mensagens encaminhadas à fila de mensagens mortas (*Dead-Letter Queue* / DLQ) pelo consumidor Kafka do `arkhe-ask` para o motivo `reason`.
- **Diagnóstico:**
  1. Inspecione o rótulo `reason` no alerta e correlacione `arkhe_kafka_dlq_published_total` com `arkhe_kafka_poison_pills_total` (por `reason`), `arkhe_kafka_quarantine_rows` e `arkhe_kafka_consumer_halted`.
  2. Verifique logs estruturados do consumidor Kafka e inspecione amostras recentes no tópico DLQ / tabela `ask_kafka_quarantine` para distinguir regressão de schema/contrato em um produtor de dados corrompidos isolados.
- **Mitigação:**
  1. Mantenha o isolamento *fail-closed* de *poison pills* (nunca desabilite validação de assinatura/schema para absorver mensagens inválidas) e corrija ou pause o produtor responsável pelos payloads rejeitados.
  2. Após corrigir o produtor ou contrato, audite as mensagens na DLQ e reprocessar apenas registros válidos de forma idempotente, confirmando ausência de novos incrementos em `arkhe_kafka_dlq_published_total` por pelo menos `15m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de dados/`arkhe-ask`; acionar também o time proprietário do produtor de eventos se houver quebra de schema.

---

## ArkheAskStreamQueueSaturated

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_ask_stream_rejected_total{reason="queue_saturated"}[5m]) > 0` sustentado por `2m`, indicando que o semáforo de concorrência do endpoint SSE `POST /v1/ask/stream` atingiu o limite e excedeu `stream_queue_timeout`, rejeitando requisições com HTTP `503` (`stream_queue_saturated`).
- **Diagnóstico:**
  1. Correlacione `arkhe_ask_stream_rejected_total{reason="queue_saturated"}` com `arkhe_ask_stream_ttft_ms_bucket`, taxa de requisições simultâneas em `POST /v1/ask/stream` e saturação dos provedores de inferência (`vLLM`/`Ollama`).
  2. Verifique se há conexões SSE lentas ou retidas por alto tempo de resposta do provedor upstream, ou rajada de tráfego acima do limite de concorrência configurado por réplica do `arkhe-ask`.
- **Mitigação:**
  1. Preserve o *backpressure* *fail-closed* (HTTP `503` imediato evita exaustão de memória/sockets); escale horizontalmente réplicas do `arkhe-ask` ou do provedor de inferência conforme o gargalo identificado.
  2. Ajuste limites de concorrência de streaming apenas após validar capacidade de GPU/PostgreSQL, confirmando ausência de novos incrementos em `arkhe_ask_stream_rejected_total{reason="queue_saturated"}` por pelo menos `5m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia do `arkhe-ask`; promover para incidente prioritário se a rejeição `503` impactar o orçamento de disponibilidade (`ArkheServiceAvailabilityFastBurn`).

---

## ArkheAskOutboxWorkerRetriesHigh

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_outbox_worker_retries_total[5m]) >= 10` sustentado por `5m`, indicando retentativas recorrentes no worker de relay do outbox PostgreSQL (`ask_verified_outbox`) para o Kafka no estágio `stage`.
- **Diagnóstico:**
  1. Inspecione o rótulo `stage` em `arkhe_outbox_worker_retries_total` e correlacione com `arkhe_outbox_pending_rows`, `arkhe_db_pool_connections` e logs estruturados do worker de outbox (`events_outbox`).
  2. Verifique conectividade, autenticação/TLS e latência do broker Kafka, bem como contenção de locks, timeouts ou falhas transitórias no PostgreSQL.
- **Mitigação:**
  1. Restaure a saúde do cluster Kafka ou alivie saturação do PostgreSQL mantendo a entrega at-least-once e a política *fail-closed* do outbox (sem pular transições Saga nem descartar linhas pendentes).
  2. Confirme normalização observando queda nas retentativas (`increase(arkhe_outbox_worker_retries_total[5m]) < 10`) e drenagem estável de `arkhe_outbox_pending_rows`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de mensageria/`arkhe-ask`; escalar imediatamente se evoluir para `ArkheAskOutboxBacklogHigh` em severidade `critical`.

---

## ArkheAskKafkaConsumerHalted

- **Grupo:** `arkhe_ask_runtime_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `max(arkhe_kafka_consumer_halted) == 1` sustentado por `1m`, indicando que o worker de outbox/consumidor Kafka do `arkhe-ask` (`apps/arkhe-ask/src/events_outbox.rs`) detectou um *poison pill* permanente e travou (*halted*) em modo *fail-closed* aguardando intervenção operacional.
- **Diagnóstico:**
  1. Inspecione a métrica de parada e os motivos de *poison pill* diretamente no endpoint `/metrics` e nos logs estruturados do `arkhe-ask`:
     ```bash
     curl -fsS http://arkhe-ask:3000/metrics | grep -E 'arkhe_kafka_(consumer_halted|poison_pills_total|quarantine_rows|dlq_published_total)'
     kubectl logs deploy/arkhe-ask --tail=200 | grep -E 'permanent Kafka poison-pill|proof_outbox|halted'
     ```
  2. Verifique as linhas recentes em quarentena e o cursor durável no PostgreSQL para identificar o tópico, partição, offset e `reason` da mensagem que causou o travamento:
     ```bash
     psql "$DATABASE_URL" -c "SELECT id, topic, partition_id, offset_id, reason, created_at FROM ask_kafka_quarantine ORDER BY created_at DESC LIMIT 20;"
     ```
- **Mitigação:**
  1. Preserve o bloqueio *fail-closed* (nunca desabilite validação de schema/assinatura nem pule offsets sem auditoria). Corrija ou pause o produtor que emitiu o payload inválido.
  2. Após isolar/quarentenar ou corrigir o registro problemático e confirmar que a causa raiz foi tratada, execute reinício controlado do worker `arkhe-ask` para destravar o latch de *halted*:
     ```bash
     kubectl rollout restart deploy/arkhe-ask
     kubectl rollout status deploy/arkhe-ask --timeout=120s
     ```
  3. Confirme a recuperação validando `arkhe_kafka_consumer_halted == 0` e drenagem estável de `arkhe_kafka_consumer_offset_lag` e `arkhe_outbox_pending_rows`.
- **Rollback:**
  1. Se o erro de *poison pill* iniciou após deploy recente do `arkhe-ask` ou mudança de contrato/schema de eventos, execute rollback coordenado para o último digest imutável validado (`kubectl rollout undo deploy/arkhe-ask`) antes de retomar o consumo.
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de dados/`arkhe-ask`; abrir incidente P1 se o consumo permanecer interrompido por mais de 10 minutos.

---

## ArkheServingGatewayAvailabilityFastBurn

- **Grupo:** `arkhe_serving_gateway_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** Taxa de erros HTTP `5xx`/`503` em `arkhe_serving_requests_total{status_code=~"5.."}` queimando o orçamento de disponibilidade `99.9%` acima de `14.4x` simultaneamente nas janelas de `5m` (`arkhe:serving_gateway_error_ratio:rate5m`) e `1h` (`arkhe:serving_gateway_error_ratio:rate1h`) por `2m`.
- **Diagnóstico:**
  1. Quebre `arkhe_serving_requests_total{status_code=~"5.."}` por `method`, `route` e `status_code` (especialmente `502`/`503`/`504`) e correlacione com `arkhe_serving_upstream_errors_total`.
  2. Verifique logs JSON estruturados de `arkhe_serving_gateway` (correlacionados por `trace_id`/`traceparent`), saúde dos backends upstream (vLLM, Ollama, `arkhe-ask`, Redis) e status das sondas `/readyz`.
- **Mitigação:**
  1. Se correlacionado a deploy ou alteração de roteamento recente, acione rollback imediato para a última revisão validada.
  2. Caso a causa seja saturação ou indisponibilidade de um backend upstream, isole o backend degradado, escale réplicas saudáveis ou ative degradação controlada preservando resposta `503` honesta (*fail-closed*).
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de serving; abrir incidente P1 se não estabilizar em 10 minutos.

---

## ArkheServingGatewayLatencyHigh

- **Grupo:** `arkhe_serving_gateway_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `histogram_quantile(0.95, sum by (le, route) (rate(arkhe_serving_request_duration_seconds_bucket[5m]))) > 2.5` sustentado por `5m`, indicando que a latência `p95` do `arkhe-serving-gateway` excedeu `2.5s` na rota reportada.
- **Diagnóstico:**
  1. Identifique a `route` afetada no alerta e compare `arkhe_serving_request_duration_seconds_bucket` com traces W3C (`traceparent`) encaminhados aos backends upstream (`vLLM`, `Ollama`, `arkhe-ask`).
  2. Verifique enfileiramento em `arkhe_serving_queue_enqueued_total`, pressão de GPU/CPU nos modelos servidos e eventuais retries em cascata.
- **Mitigação:**
  1. Ajuste limites de concorrência, *backpressure* ou escale horizontalmente os workers de inferência para aliviar filas sem comprometer a integridade das respostas.
  2. Confirme recuperação observando o `p95` de `arkhe_serving_request_duration_seconds_bucket` retornar abaixo de `2.5s` por pelo menos `5m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de serving em horário comercial ou próximo turno se persistir.

---

## ArkheServingGatewayUpstreamErrorsSpike

- **Grupo:** `arkhe_serving_gateway_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `sum by (backend, error_code) (increase(arkhe_serving_upstream_errors_total[5m])) >= 5` sustentado por `1m`, indicando pico de falhas ao acionar backends upstream ou enfileirar jobs no `arkhe-serving-gateway`.
- **Diagnóstico:**
  1. Inspecione os rótulos `backend` (`vllm`, `ollama`, `arkhe-ask`, `redis`, etc.) e `error_code` no alerta e correlacione com logs estruturados por `trace_id`.
  2. Verifique conectividade de rede, timeouts, certificados TLS/mTLS, limites de taxa e disponibilidade do backend ou fila Redis indicada.
- **Mitigação:**
  1. Restaure a saúde do backend/fila afetada ou redirecione tráfego para réplicas saudáveis mantendo política *fail-closed* (sem omitir erros upstream).
  2. Monitore `arkhe_serving_upstream_errors_total` e `ArkheServingGatewayAvailabilityFastBurn` para garantir que o pico não evolua para queima de orçamento de disponibilidade.
- **Escalonamento:** Equipe `oncall-sre` e proprietário do backend upstream afetado.

---

## ArkheProvenanceMeterPublishErrors

- **Grupo:** `arkhe_provenance_mcp_durability_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_meter_publish_errors_total[5m]) > 0` sustentado por `1m`, indicando que o `arkhe-provenance-mcp` falhou ao publicar eventos duráveis de metering no broker e passou a bloquear verificações com HTTP `503` (`BILLING_BROKER_UNAVAILABLE`) em modo *fail-closed*.
- **Diagnóstico:**
  1. Inspecione logs estruturados do `arkhe-provenance-mcp` procurando `"durable meter event publish failed; failing closed to prevent unbilled verification"` e correlacione por `trace_id`/`traceparent`.
  2. Verifique conectividade, autenticação/TLS, espaço em disco e saturação do broker de eventos de metering, além da saturação do buffer local de spill (`arkhe_meter_events_spilled_total`).
- **Mitigação:**
  1. Preserve o comportamento *fail-closed* (nunca desabilite o publisher de metering para mascarar falhas de faturamento); restaure a saúde do broker de eventos ou libere capacidade/conectividade do cluster.
  2. Confirme a recuperação validando que `arkhe_meter_publish_errors_total` estabilizou sem novos incrementos por pelo menos `5m` e que `arkhe_meter_events_published_total` voltou a crescer.
- **Rollback:**
  1. Caso o erro tenha iniciado imediatamente após deploy do `arkhe-provenance-mcp` ou alteração de configuração do broker/cliente, execute rollback para o último digest de imagem validado e configuração de broker anterior.
  2. Valide `/readyz` e `/metrics` após o rollback para confirmar drenagem dos eventos pendentes e ausência de retornos `503`.
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de plataforma/billing; abrir incidente P1 se o bloqueio `503` persistir por mais de 10 minutos.

---

## ArkheProvenanceMeterSpillActive

- **Grupo:** `arkhe_provenance_mcp_durability_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_meter_events_spilled_total[5m]) > 0` sustentado por `5m`, indicando indisponibilidade ou degradação sustentada do broker de eventos com desvio contínuo de eventos de metering para o buffer local limitado (*spill*).
- **Diagnóstico:**
  1. Consulte logs estruturados do `arkhe-provenance-mcp` com `"event broker unreachable; spilled meter event to bounded local buffer"` e observe o crescimento de `pending_count` em relação ao limite do buffer local.
  2. Compare `arkhe_meter_events_spilled_total`, `arkhe_meter_events_published_total` e `arkhe_meter_publish_errors_total` para avaliar o risco iminente de esgotamento do buffer e transição para `ArkheProvenanceMeterPublishErrors` (HTTP `503`).
- **Mitigação:**
  1. Restabeleça a conectividade ou disponibilidade do broker de eventos antes que o buffer local limitado atinja a capacidade máxima.
  2. Acompanhe a drenagem automática dos eventos em spill verificando o retorno do incremento em `arkhe_meter_events_published_total` e `arkhe_meter_events_consumed_total`, sem novos incrementos em `arkhe_meter_events_spilled_total`.
- **Rollback:**
  1. Se o spill sustentado foi disparado por atualização recente de credenciais, endpoints, política de rede ou versão do broker/serviço, reverta a mudança para o estado estável anterior preservando o arquivo/buffer local de spill para reenvio sem perda de eventos.
  2. Não reinicie pods destruindo volumes efêmeros de spill antes de confirmar que o buffer foi drenado ou preservado.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de plataforma/mensageria; escalar imediatamente se `pending_count` aproximar-se do limite ou se `ArkheProvenanceMeterPublishErrors` disparar.

---

## ArkheProvenanceBillingSyncFailed

- **Grupo:** `arkhe_provenance_mcp_durability_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_billing_meter_sync_total{status="failed"}[15m]) >= 3` sustentado por `5m`, indicando falhas recorrentes no worker em segundo plano que sincroniza eventos de uso com o faturamento Stripe.
- **Diagnóstico:**
  1. Compare `arkhe_billing_meter_sync_total` nos três estados (`flushed`, `failed`, `retries`) e inspecione os logs estruturados do `meter_worker` no `arkhe-provenance-mcp` para identificar o código de erro (HTTP 4xx/5xx da API Stripe, timeout, credencial expirada ou erro de consulta ao banco).
  2. Verifique a validade da chave de API Stripe, limites de taxa (*rate limits*), status operacional externo da Stripe e saúde do PostgreSQL onde os eventos de metering são lidos/atualizados sob RLS.
- **Mitigação:**
  1. Corrija credenciais expiradas, conectividade de saída (egress/TLS) ou saturação de banco; o worker preserva chaves de idempotência para reprocessar com segurança os lotes pendentes sem duplicar cobrança.
  2. Confirme normalização observando aumento em `arkhe_billing_meter_sync_total{status="flushed"}` e estabilização de `status="failed"` por pelo menos `15m`.
- **Rollback:**
  1. Caso as falhas tenham começado após alteração de versão do `arkhe-provenance-mcp`, mudança de payload/versão da API Stripe ou rotação defeituosa de segredo, execute rollback para a versão/segredo anterior validado.
  2. Valide nos logs do `meter_worker` que os ciclos subsequentes voltam a drenar a fila pendente sem erros de assinatura ou contrato.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de billing/pagamentos; abrir incidente prioritário se a defasagem de faturamento persistir por mais de 1 hora.

---

## ArkheProvenancePostgresObservationsUnavailable

- **Grupo:** `arkhe_provenance_mcp_durability_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_postgres_observations_total{status="unavailable"}[5m]) >= 3` sustentado por `2m`, indicando indisponibilidade recorrente na escrita durável de observações de verificação no PostgreSQL pelo `arkhe-provenance-mcp`.
- **Diagnóstico:**
  1. Compare `arkhe_postgres_observations_total{status="unavailable"}` com `status="recorded"` e verifique logs de erro SQL/pool do `arkhe-provenance-mcp`.
  2. Inspecione saúde do cluster PostgreSQL (primário/réplicas, *failover*, espaço em disco, locks, saturação de conexões e políticas RLS/permissões do papel de banco usado pelo serviço).
- **Mitigação:**
  1. Restaure a disponibilidade do PostgreSQL, alivie exaustão do pool de conexões ou conclua o *failover* controlado do primário mantendo integridade transacional e políticas RLS ativas.
  2. Confirme recuperação validando o retorno do crescimento em `arkhe_postgres_observations_total{status="recorded"}` e ausência de novos incrementos em `status="unavailable"` por pelo menos `5m`.
- **Rollback:**
  1. Se a indisponibilidade tiver sido causada por migração SQL incompatível, alteração de string de conexão/pool ou deploy recente do `arkhe-provenance-mcp`, execute rollback da aplicação para o último digest validado e reverta parâmetros de pool/configuração de banco para o baseline estável.
  2. Em caso de falha de migração de schema, siga o procedimento *zero-downtime* de restauração/reversão do PostgreSQL antes de liberar novo tráfego.
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de banco de dados/`arkhe-provenance-mcp`; abrir incidente P1 se não estabilizar em 10 minutos.

---

## ArkheProvenanceQuotaAlertDeliveryFailed

- **Grupo:** `arkhe_provenance_mcp_durability_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_billing_quota_alerts_failed_total[15m]) >= 3` sustentado por `5m`, indicando falhas recorrentes na entrega de notificações de alerta de cota de uso para tenants pelo worker de metering do `arkhe-provenance-mcp`.
- **Diagnóstico:**
  1. Compare `arkhe_billing_quota_alerts_failed_total` com `arkhe_billing_quota_alerts_triggered_total` e inspecione os logs estruturados do `meter_worker` procurando `"failed to deliver quota alert notification"`, correlacionando `idempotency_key`, `tenant_id`, `channel` e `error`.
  2. Verifique disponibilidade, credenciais, limites de taxa (*rate limits*) e conectividade de saída (TLS/egress) do canal de notificação configurado (webhook/e-mail) bem como possíveis destinos malformados ou expirados nas regras de alerta do tenant.
- **Mitigação:**
  1. Restaure conectividade ou credenciais do provedor de notificação e corrija eventuais configurações inválidas de destino sem desabilitar a avaliação de cotas ou a chave de idempotência das notificações.
  2. Confirme normalização observando estabilização de `arkhe_billing_quota_alerts_failed_total` sem novos incrementos por pelo menos `15m` e retomada de entregas em `arkhe_billing_quota_alerts_triggered_total`.
- **Rollback:**
  1. Caso as falhas tenham iniciado após deploy recente do `arkhe-provenance-mcp`, alteração no contrato do notificador ou rotação defeituosa de segredos de webhook/SMTP, execute rollback para o último digest validado e segredo anterior.
  2. Valide nos logs do `meter_worker` que os ciclos subsequentes voltam a entregar alertas de cota sem erros de transporte ou autenticação.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de billing/plataforma; abrir incidente prioritário se clientes ficarem sem notificação de cota por mais de 1 hora.

---

## ArkheSafetyGatewayEstopIpcErrors

- **Grupo:** `arkhe_safety_gateway_reliability_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_safety_gateway_relayer_estop_ipc_errors_total[5m]) > 0` sustentado por `1m`, indicando que o relayer embutido no `arkhe-safety-gateway` falhou ao despachar `trigger_e_stop` via IPC para o `arkhe-safety-daemon` (`kind="transport_error"` ou `kind="daemon_rejected"`), degradando automaticamente a sonda de prontidão (`/readyz`) em modo *fail-closed*.
- **Diagnóstico:**
  1. Inspecione o rótulo `kind` em `arkhe_safety_gateway_relayer_estop_ipc_errors_total` (`transport_error` para timeout/erro de socket Unix; `daemon_rejected` para rejeição explícita do daemon) e correlacione com `arkhe_safety_gateway_relayer_ticks_total{outcome="e_stop_failed"}`.
  2. Verifique os logs estruturados do `arkhe-safety-gateway` procurando `"FAIL_CLOSED: falha de IPC ao acionar trigger_e_stop no arkhe-safety-daemon"` para inspecionar `daemon_socket`, `reason` e `ipc_error`, além de confirmar o status do processo `arkhe-safety-daemon`, permissões do socket Unix e credenciais `SO_PEERCRED` (`allowed-admin-uid`).
  3. Valide `/healthz` e `/readyz` em loopback (`127.0.0.1:9102` / `--admin-listen`) e confirme se o supervisor on-chain (`xclock-heartbeat-supervisor` / `SafetyPlane.sol`) emitiu expiração de TTL ou veto que disparou o E-stop.
- **Mitigação:**
  1. Preserve estritamente o comportamento *fail-closed* (nunca force prontidão nem contorne o E-stop). Caso o `arkhe-safety-daemon` esteja indisponível ou travado, isole imediatamente os agentes/workloads governados pelo host e restaure o daemon verificando integridade do socket Unix e permissões de UID.
  2. Se `kind="daemon_rejected"`, verifique o código de resposta do `arkhe-safety-daemon`, corrija eventual incompatibilidade de protocolo/assinatura ou política de autorização e revalide o acionamento de E-stop.
  3. Confirme a recuperação validando que `arkhe_safety_gateway_relayer_estop_ipc_errors_total` parou de crescer por pelo menos `5m`, que `arkhe_safety_gateway_relayer_ticks_total{outcome="synced"}` voltou a avançar (quando aplicável) e que `/readyz` retornou ao estado saudável após verificação explícita.
- **Rollback:**
  1. Se as falhas de IPC começaram após atualização recente do `arkhe-safety-gateway`, `arkhe-safety-daemon` ou alteração de caminho/permissões do socket Unix, execute rollback coordenado para o último par de digests validado mantendo confinamento *fail-closed* durante a troca.
- **Escalonamento:** Equipe `oncall-sre` e segurança/contenção (`safety-engineering`) imediatamente; abrir incidente P1 no ato em qualquer falha de entrega de E-stop.

---

## ArkheSafetyGatewayQuarantinePropagationErrors

- **Grupo:** `arkhe_safety_gateway_reliability_rules`
- **Severidade:** `critical` (`kind="propagation_failed"`) / `warning` (`kind="partial_peer_failure"`) (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_safety_gateway_relayer_quarantine_errors_total[5m]) > 0` sustentado por `1m`, indicando falha ao propagar `NetworkQuarantineOrder` pela malha federada L10 (`kind="propagation_failed"` quando todos os hubs pares falham e a prontidão é degradada em modo *fail-closed*; `kind="partial_peer_failure"` quando parte dos hubs pares falha mas ao menos um confirma com `QuarantineAck` válido).
- **Diagnóstico:**
  1. Identifique o rótulo `kind` (`propagation_failed` vs. `partial_peer_failure`) em `arkhe_safety_gateway_relayer_quarantine_errors_total` e consulte os logs estruturados do `arkhe-safety-gateway` procurando `"falha ao propagar NetworkQuarantineOrder para todos os hubs pares"` ou `"propagação parcial de NetworkQuarantineOrder"` para listar `failed_peers`, `acks` e `errors`.
  2. Verifique conectividade de rede gRPC mTLS entre hubs L10 (`ARKHE_QUARANTINE_MESH_PEERS`), validade/cadeia dos certificados mTLS (`ARKHE_QUARANTINE_MTLS_CA_CERT`, `ARKHE_QUARANTINE_MTLS_CERT`, `ARKHE_QUARANTINE_MTLS_KEY`), chaves públicas Ed25519 configuradas para validação de `QuarantineAck` e timeouts RPC (`ARKHE_QUARANTINE_RPC_TIMEOUT_MS`).
  3. Inspecione o estado dos hubs pares afetados para distinguir indisponibilidade transitória de um peer isolado de partição de rede ou expiração global de certificados mTLS.
- **Mitigação:**
  1. Em severidade `critical` (`kind="propagation_failed"`), mantenha o gateway em modo *fail-closed* (`/readyz` degradado), acione contenção local/manual nos hubs pares inalcançáveis e restabeleça a conectividade mTLS ou renove certificados expirados antes de liberar operação normal.
  2. Em severidade `warning` (`kind="partial_peer_failure"`), identifique os peers específicos em falha nos logs, valide que os hubs alcançáveis aplicaram a quarentena com `QuarantineAck` verificado e restaure os peers degradados para reestabelecer cobertura total da malha L10.
  3. Confirme a recuperação observando ausência de novos incrementos em `arkhe_safety_gateway_relayer_quarantine_errors_total` por pelo menos `5m` e validando handshake mTLS saudável com todos os peers configurados.
- **Rollback:**
  1. Caso a falha de propagação tenha surgido após rotação de certificados mTLS, atualização de lista `ARKHE_QUARANTINE_MESH_PEERS`, mudança de chaves Ed25519 ou deploy do `arkhe-safety-gateway`, reverta para a configuração/digest anterior validado e confirme a verificação de assinatura de `QuarantineAck` em todos os hubs pares.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de federação/governança L10; imediato (P1) em severidade `critical` (`propagation_failed`), ou no plantão corrente em severidade `warning` (`partial_peer_failure`).

---

## ArkheSupervisorUncleanDrain

- **Grupo:** `arkhe_runtime_saturation_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_supervisor_drains_total{clean="false"}[15m]) > 0`, indicando que durante um ciclo de encerramento gracioso (*graceful shutdown*) do `arkhe-supervisor`, um ou mais workers excederam `drain_timeout` e precisaram ser abortados à força.
- **Diagnóstico:**
  1. Consulte os logs estruturados do serviço afetado procurando `"worker exceeded drain timeout; aborting"`, identificando o nome do `worker` e o valor de `timeout_ms`.
  2. Verifique se o worker abortado ficou bloqueado aguardando I/O externo (PostgreSQL, Kafka, RPC) sem respeitar o token de cancelamento, ou se o `terminationGracePeriodSeconds` do pod/serviço está menor que o necessário para drenagem limpa.
- **Mitigação:**
  1. Confirme a integridade de estado pós-reinício (leases expirados, cursores Kafka, transações de outbox e reconciliador Saga) para garantir que o aborto não deixou trabalho órfão ou corrompido.
  2. Corrija o tratamento de cancelamento cooperativo no worker identificado ou calibre `drain_timeout` e `terminationGracePeriodSeconds`, validando em seguida encerramentos limpos (`arkhe_supervisor_drains_total{clean="true"}`).
- **Escalonamento:** Equipe `oncall-sre` e engenharia do serviço afetado; investigar prioritariamente se ocorrer de forma recorrente durante rollouts.

---

## ArkheFederationCognitionHedgeSpike

- **Grupo:** `arkhe_runtime_saturation_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `sum by (primary_hub) (increase(arkhe_federation_cognition_hedges_total[10m])) >= 5` sustentado por `5m`, indicando que o `arkhe-runtime` precisou disparar requisições especulativas (*hedged requests*) repetidamente para hubs regionais de backup devido à lentidão do hub primário `primary_hub`.
- **Diagnóstico:**
  1. Identifique o `primary_hub` no alerta e quebre `arkhe_federation_cognition_hedges_total` por `hedge_hub` para verificar qual hub de reserva está absorvendo a carga.
  2. Inspecione os logs estruturados com `"hedging slow Layer 2 cognition RPC to backup regional hub"` (`hedge_delay_ms`), além de saúde de rede, handshakes mTLS, saturação de CPU/GPU e latência local no `primary_hub`.
- **Mitigação:**
  1. Investigue e alivie a degradação no `primary_hub` (escala horizontal, drenagem controlada ou remoção temporária do hub degradado do ranking saudável) para evitar amplificação de carga nos hubs de backup.
  2. Confirme normalização observando `arkhe_federation_cognition_hedges_total` estabilizar sem novos picos por pelo menos `10m` e `arkhe_federation_work_total{hedged="true"}` retornar ao patamar nominal.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de federação/`arkhe-runtime`; escalar prioritariamente se acompanhado de `ArkheFederationLatencyHigh` ou indisponibilidade regional.

---

## ArkheFederationLatencyHigh

- **Grupo:** `arkhe_runtime_saturation_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `histogram_quantile(0.95, sum by (le) (rate(arkhe_federation_work_latency_ms_bucket[5m]))) > 2000` sustentado por `5m`, indicando que a latência `p95` da execução de trabalho federado no `arkhe-runtime` ultrapassou `2000ms`.
- **Diagnóstico:**
  1. Correlacione `arkhe_federation_work_latency_ms_bucket` com `arkhe_federation_cognition_hedges_total`, `arkhe_federation_work_total` e os logs estruturados `"federated work executed across warm mTLS channels"` (`cognition_hub`, `verification_quorum_hubs`, `anchor_quorum_hubs`, `mtls_handshakes`).
  2. Verifique se o aumento de latência decorre de degradação de um hub de cognição, atraso na formação de quórum de verificação/ancoragem, renegociação excessiva de canais mTLS ou congestionamento inter-regional.
- **Mitigação:**
  1. Isole ou drene hubs regionais degradados que estejam atrasando o quórum, restaure a conectividade mTLS aquecida (*warm channels*) e ajuste capacidade dos hubs sob saturação mantendo os requisitos de quórum *fail-closed*.
  2. Confirme recuperação observando o `p95` de `arkhe_federation_work_latency_ms_bucket` retornar abaixo de `2000ms` por pelo menos `5m`.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de federação/`arkhe-runtime`; promover para incidente P1 se a latência evoluir para violação de envelope SLO (`ArkheRuntimeSloEnvelopeBreach`) ou indisponibilidade.

---

## ArkheFederationCascadeRevocationSlaBreach

- **Grupo:** `arkhe_runtime_saturation_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `histogram_quantile(0.95, sum by (le) (rate(arkhe_federation_cascade_revocation_latency_ms_bucket[5m]))) > 500` sustentado por `2m`, indicando que a latência `p95` da revogação em cascata de tokens de autoridade *Seam S7* no `arkhe-runtime` (`orchestration/arkhe-runtime/src/federation.rs`) violou o SLA canônico (`DEFAULT_CASCADE_REVOCATION_SLA_MS = 500` ms).
- **Diagnóstico:**
  1. Consulte os buckets do histograma de revogação em cascata e os logs correlacionados de auditoria *Seam S7* (`seam_s7_cascade_revocation` / `SeamS7RevocationSlaExceeded`):
     ```bash
     curl -fsS http://runtime:8080/metrics | grep -E 'arkhe_federation_cascade_revocation_latency_ms|arkhe_federation_work_latency_ms'
     kubectl logs deploy/arkhe-runtime --tail=200 | grep -E 'seam_s7_cascade_revocation|SeamS7RevocationSlaExceeded|revoke_authority_token'
     ```
  2. Verifique a latência do publisher de revogação on-chain/federado, contenção de I/O no WAL do `seam_s7_authority_store` e quantidade de tokens ativos simultâneos durante a cascata.
- **Mitigação:**
  1. Preserve estritamente a semântica *fail-closed* do *Seam S7* (nunca aumente arbitrariamente o orçamento de SLA ou ignore erros de revogação para mascarar o alerta).
  2. Alivie o gargalo no publisher de revogação (conectividade RPC/mTLS, filas de assinatura, saturação de nó validador ou locks de disco no WAL do `arkhe-runtime`) e valide que todos os tokens afetados foram registrados como revogados no WAL e no publisher.
  3. Confirme normalização observando o `p95` de `arkhe_federation_cascade_revocation_latency_ms_bucket` retornar abaixo de `500` ms por pelo menos `5m`.
- **Rollback:**
  1. Caso a degradação tenha surgido após deploy recente do `arkhe-runtime` ou alteração de endpoints/parâmetros do publisher de revogação S7, execute rollback para a revisão anterior validada e reteste a revogação em cascata.
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de federação/governança ASI (`Seam S7`); abrir incidente P1 no ato em violações sustentadas do SLA de revogação.

---

## ArkheJulesDaemonUnhealthy

- **Grupo:** `arkhe_jules_daemon_slo_rules`
- **Severidade:** `critical` (`pager: oncall-sre`)
- **Condição:** `min(arkhe_jules_daemon_health_ready) == 0` sustentado por `1m`, indicando que o `arkhe-jules-daemon` (raspado em loopback `127.0.0.1:9100/metrics`) perdeu prontidão operacional e está bloqueando novos despachos em modo *fail-closed*.
- **Diagnóstico:**
  1. Consulte as métricas locais em loopback (`127.0.0.1:9100/metrics`) e o status do serviço/processo `arkhe-jules-daemon`:
     ```bash
     curl -fsS http://127.0.0.1:9100/metrics | grep -E 'arkhe_jules_daemon_(health_ready|l10_quarantine_active|active_requests|safety_plane_evaluations_total)'
     systemctl status arkhe-jules-daemon --no-pager || journalctl -u arkhe-jules-daemon -n 100 --no-pager
     ```
  2. Correlacione `arkhe_jules_daemon_health_ready == 0` com `arkhe_jules_daemon_l10_quarantine_active`, falhas de IPC com o plano de segurança (`arkhe-jules-safety-sidecar` em `127.0.0.1:9101`) e integridade do socket Unix de controle.
- **Mitigação:**
  1. Preserve o estado *fail-closed* enquanto a causa raiz estiver ativa (nunca force `health_ready = 1` se houver quarentena L10 ativa ou falha no plano de segurança).
  2. Restaure o `arkhe-jules-safety-sidecar` ou dependências de IPC/armazenamento degradadas e, somente após validar integridade da contenção e ausência de ordem de quarentena L10 pendente, reinicie o daemon:
     ```bash
     systemctl restart arkhe-jules-daemon
     curl -fsS http://127.0.0.1:9100/metrics | grep '^arkhe_jules_daemon_health_ready '
     ```
  3. Confirme recuperação observando `arkhe_jules_daemon_health_ready == 1` de forma estável por pelo menos `5m`.
- **Rollback:**
  1. Se a perda de prontidão iniciou imediatamente após atualização do binário ou configuração do `arkhe-jules-daemon`, execute rollback para o último artefato assinado validado mantendo o confinamento em loopback (`cg-7-loopback`).
- **Escalonamento:** Equipe `oncall-sre` imediata e engenharia de contenção/agentes (`arkhe-jules`); abrir incidente P1 se não estabilizar em 10 minutos.

---

## ArkheJulesDaemonSafetyPlaneErrors

- **Grupo:** `arkhe_jules_daemon_slo_rules`
- **Severidade:** `warning` (`pager: oncall-sre`)
- **Condição:** `increase(arkhe_jules_daemon_safety_plane_evaluations_total{outcome="error"}[5m]) >= 3` sustentado por `2m`, indicando erros recorrentes nas chamadas IPC do `arkhe-jules-daemon` ao plano de segurança (`arkhe-jules-safety-sidecar` / `SafetyPlane`).
- **Diagnóstico:**
  1. Inspecione os contadores por `outcome` (`cleared`, `rejected`, `error`) e o histograma de latência IPC no endpoint `/metrics` em loopback:
     ```bash
     curl -fsS http://127.0.0.1:9100/metrics | grep -E 'arkhe_jules_daemon_safety_plane_(evaluations_total|evaluation_duration_seconds)'
     curl -fsS http://127.0.0.1:9101/metrics | head -n 40
     ```
  2. Verifique os logs do `arkhe-jules-daemon` e do `arkhe-jules-safety-sidecar` procurando timeouts IPC, permissões/credenciais `SO_PEERCRED` de socket Unix, rejeições de protocolo ou sobrecarga do avaliador:
     ```bash
     journalctl -u arkhe-jules-daemon -u arkhe-jules-safety-sidecar --since "15 minutes ago" --no-pager
     ```
- **Mitigação:**
  1. Mantenha estritamente o comportamento *fail-closed* (qualquer erro na avaliação do plano de segurança deve negar/bloquear a ação, nunca aprovar por fallback).
  2. Restaure a saúde do `arkhe-jules-safety-sidecar`, corrija permissões do socket IPC ou alivie contenção de CPU/latência nas avaliações de segurança.
  3. Confirme normalização observando ausência de novos incrementos em `arkhe_jules_daemon_safety_plane_evaluations_total{outcome="error"}` por pelo menos `5m` e estabilidade de `arkhe_jules_daemon_health_ready == 1`.
- **Rollback:**
  1. Caso os erros IPC tenham começado após atualização de contrato/binário do `arkhe-jules-daemon` ou `arkhe-jules-safety-sidecar`, execute rollback coordenado do par para a última versão compatível validada.
- **Escalonamento:** Equipe `oncall-sre` e engenharia de segurança/contenção (`arkhe-jules`); escalar imediatamente para P1 se evoluir para `ArkheJulesDaemonUnhealthy`.




