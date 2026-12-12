---
version: "1.0.0"
date: "2026-12-12"
status: "normative"
supersedes: "none"
sources:
  - "kernel/arkhe-kernel/src/authorized_action_executor.rs"
  - "kernel/arkhe-kernel/src/broker.rs"
  - "kernel/arkhe-kernel/src/broker_sqlite.rs"
  - "kernel/arkhe-kernel/src/kill_switch_model.rs"
---

# Especificação Arquitetural v1 — `AuthorizedActionExecutor` Híbrido para Atuadores Humanoides

## 1. Escopo e Objetivo

Esta especificação define o contrato normativo do componente **`AuthorizedActionExecutor`**, projetado para autorizar, limitar e despachar comandos de atuadores em laços de controle de tempo real com garantias determinísticas de segurança física, integridade criptográfica de estado, proteção anti-replay concorrente e durável entre reinicializações, e política estrita *fail-closed*.

Esta especificação complementa o [`CapabilityBroker`](../ACTION-BROKER.md) sem alterar sua semântica de idempotência (`Reservation::Replay`) para fluxos de pagamento AP2 e governança de texto.

### Não-objetivos desta versão (v1)

- Isolamento de processos POSIX com escalonador `SCHED_FIFO`.
- Drivers específicos de barramento de hardware (CAN-FD, EtherCAT ou SPI).

---

## 2. Pipeline Obrigatório de Execução

Todo comando submetido ao `AuthorizedActionExecutor` deve atravessar estritamente a ordem normativa:

```text
[Gate Fail-Closed: Kill Switch + Watchdog]
        │
        ▼
  1. safety     (SafetyLayer pré-token: limite rígido de torque <= 50%)
        │
        ▼
  2. token      (Validação criptográfica e vínculo com state_hash)
        │
        ▼
  3. nonce      (Consumo atômico em memória + persistência WAL exclusiva)
        │
        ▼
  4. dispatch   (Envio do comando limitado ao ActuatorDispatcher)
```

**Regra normativa de ordenação (`safety -> token -> nonce -> dispatch`):**

1. **Gate Fail-Closed (Kill Switch e Watchdog de Saúde)**: Antes de qualquer aprovação, o executor verifica o estado atômico do kill switch global (`broker_global_kill_switch`, inicializado em `InitialKillSwitchMode::Halted`) e a saúde do `nonce_db` e do `authorization_store`. Qualquer falha, corrupção ou engajamento bloqueia imediatamente com `BLOCKED_KILL_SWITCH` ou `BLOCKED_DEPENDENCY_UNAVAILABLE`.
2. **`safety` (`SafetyLayer` pré-token)**: Executa **antes** da validação de token. Rejeita valores inválidos (`NaN`, infinito ou torque negativo) com `BLOCKED_SAFETY_VIOLATION` e aplica o limite rígido de torque máximo de **50%** (`0.50`), mesmo quando o token criptográfico é válido e solicita 100% (`1.0`).
3. **`token` (Vínculo Criptográfico de Estado)**: Verifica o token criptográfico emitido sobre a tupla canônica `(proposal_hash, state_hash, nonce, context_id)` usando o `authorization_store` com separação de domínio BLAKE3 (`AKG:AAE:BINDING:v1\0` e `AKG:AAE:TOKEN-MAC:v1\0`). Qualquer divergência entre o `state_hash` vinculado no token e o `state_hash` observado pelos sensores (mesmo 1 byte) retorna `BLOCKED_STATE_MUTATED` **antes** do consumo do nonce.
4. **`nonce` (Consumo Atômico e WAL Rápido)**: Consome o `nonce` atomicamente em tabela concorrente em memória particionada (64 shards) hidratada a partir de `nonce_db_path` na inicialização. Se o `nonce` já tiver sido consumido (na sessão atual ou em execução anterior), retorna explicitamente `BLOCKED_REPLAY_NONCE` (nunca `Reservation::Replay`). O registro é enfileirado de forma não bloqueante para a thread dedicada de WAL SQLite.
5. **`dispatch`**: Despacha o `SafeActuatorCommand` (já com o torque limitado pela `SafetyLayer`) para o `ActuatorDispatcher` configurado e retorna `APPROVED` com `ExecutionReceipt`. Em caso de falha do atuador, retorna `BLOCKED_DISPATCH_FAILED`.

---

## 3. Catálogo Normativo de Códigos `BLOCKED_*`

O `AuthorizedActionExecutor` retorna `ExecutionDecision::Approved(ExecutionReceipt)` ou `ExecutionDecision::Blocked { code, reason }`. Nenhum caminho de erro pode retornar `APPROVED`.

| Código | Condição de Disparo | Efeito no Nonce | Efeito no Atuador |
|---|---|---|---|
| `BLOCKED_SAFETY_VIOLATION` | Parâmetros físicos inválidos (`NaN`, infinito, torque negativo ou identificação vazia de atuador) na `SafetyLayer` | Não consumido | Não despachado |
| `BLOCKED_INVALID_TOKEN` | Assinatura/MAC criptográfico inválido, expirado, ou divergência em `proposal_hash`, `nonce` ou `context_id` | Não consumido | Não despachado |
| `BLOCKED_STATE_MUTATED` | Alteração de 1 ou mais bytes entre `token.state_hash` e o `state_hash` medido pelos sensores | Não consumido | Não despachado |
| `BLOCKED_REPLAY_NONCE` | Reutilização de `nonce` já consumido (contenção concorrente ou replay após reinicialização) | Já consumido | Não despachado |
| `BLOCKED_KILL_SWITCH` | Kill switch global persistido engajado (`engaged = 1`, incluindo modo inicial `InitialKillSwitchMode::Halted`) | Não consumido | Não despachado |
| `BLOCKED_DEPENDENCY_UNAVAILABLE` | Falha de abertura, corrupção de WAL/banco, ausência da linha singleton de kill switch, queda do handle de `nonce_db` ou indisponibilidade de `authorization_store` | Não consumido | Não despachado |
| `BLOCKED_DISPATCH_FAILED` | Falha reportada pelo `ActuatorDispatcher` durante o despacho físico/lógico | Consumido (sem reenvio automático) | Falha reportada |

---

## 4. Invariantes Normativas (AAE-1 a AAE-6)

| ID | Nome | Requisito Verificável | Critério de Conformidade |
|---|---|---|---|
| **AAE-1** | Vínculo Criptográfico de Estado | O token vincula `(proposal_hash, state_hash, nonce, context_id)`. | Alterar 1 byte em `state_hash` após a emissão do token retorna `BLOCKED_STATE_MUTATED`, não consome o nonce e impede o despacho. |
| **AAE-2** | Atomicidade sob Concorrência | Consumo linearizável do nonce na tabela concorrente em memória. | 16 threads concorrentes submetendo o mesmo nonce produzem exatamente 1 `APPROVED` (1 efeito aplicado) e 15 `BLOCKED_REPLAY_NONCE`. |
| **AAE-3** | Anti-Replay entre Reinicializações | Hidratação da tabela de nonces a partir de `nonce_db_path` na inicialização e rejeição explícita sem `Reservation::Replay`. | Após encerramento e reinício do `AuthorizedActionExecutor` no mesmo `nonce_db_path`, o reenvio do nonce retorna `BLOCKED_REPLAY_NONCE`. |
| **AAE-4** | `SafetyLayer` Pré-Token | Limite rígido de torque de 50% (`0.50`) executado antes da validação criptográfica do token. | Comando com token válido solicitando 100% (`1.0`) de torque é limitado a 50% (`0.50`) antes da validação de token; comando com falha de segurança e token inválido falha com `BLOCKED_SAFETY_VIOLATION`. |
| **AAE-5** | Política *Fail-Closed* e Kill Switch | Kill switch global (`InitialKillSwitchMode::Halted`) e watchdog de saúde de `nonce_db` e `authorization_store`. | Kill switch engajado, remoção/corrupção de `nonce_db`, ausência da linha singleton ou falha de `authorization_store` retornam `BLOCKED_KILL_SWITCH` ou `BLOCKED_DEPENDENCY_UNAVAILABLE`, sem nenhum `APPROVED`. |
| **AAE-6** | Orçamento de Latência em Tempo Real | Caminho crítico `safety -> token -> nonce` sem `fsync` bloqueante por operação. | Latência p99 <= 100 µs em modo `--release` sob concorrência de 16 threads. |

---

## 5. Arquitetura Híbrida de Nonces e Política Explícita de Durabilidade

Para atender simultaneamente às invariantes **AAE-2**, **AAE-3**, **AAE-5** e **AAE-6**:

1. **Tabela Concorrente em Memória**: 64 shards independentes (`Mutex<HashSet<Digest32>>`), indexados pelo primeiro byte do `nonce` (`nonce.0[0] & 63`). A inserção é O(1) e atômica, eliminando contenção global no caminho crítico.
2. **Hidratação na Inicialização**: Ao abrir `nonce_db_path`, o executor executa `PRAGMA quick_check`, valida a tabela singleton `broker_global_kill_switch` sem reinserção silenciosa caso a linha tenha sido removida, e carrega todos os nonces de `aae_consumed_nonces` para a tabela em memória.
3. **Persistência WAL em Modo Exclusivo**: Uma thread dedicada mantém a conexão SQLite configurada com:
   - `PRAGMA locking_mode = EXCLUSIVE;`
   - `PRAGMA journal_mode = WAL;`
   - `PRAGMA synchronous = NORMAL;`
   - Agrupamento em lote (*batching*) de comandos pendentes na fila em uma única transação `BEGIN IMMEDIATE ... COMMIT`.
4. **Checkpoint Assíncrono Controlado e Encerramento**:
   - A cada `checkpoint_interval` registros persistidos (padrão: 1024), a thread de WAL executa `PRAGMA wal_checkpoint(PASSIVE)`.
   - No encerramento controlado (`shutdown()` ou `Drop`), todos os nonces pendentes são drenados e persistidos, seguidos de `PRAGMA wal_checkpoint(TRUNCATE)` para consolidar e sincronizar o WAL em disco.
5. **Semântica Explícita de Durabilidade**: O caminho rápido sem `fsync` por operação garante proteção contra replay entre reinicializações de processo via cache de páginas do sistema operacional e WAL, assumindo checkpoint periódico e `fsync` no encerramento controlado. Falhas de I/O na thread de WAL imediatamente comutam o watchdog para estado não saudável (`BLOCKED_DEPENDENCY_UNAVAILABLE`).

---

## 6. Compatibilidade com `CapabilityBroker`

- O `CapabilityBroker` existente (pagamentos AP2 e governança de texto) permanece inalterado e mantém sua semântica de idempotência (`Reservation::Replay`).
- O `AuthorizedActionExecutor` substitui a semântica de `Reservation::Replay` por rejeição explícita `BLOCKED_REPLAY_NONCE`, pois atuadores físicos não devem receber confirmação sintética de replay em laço de controle.
