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

