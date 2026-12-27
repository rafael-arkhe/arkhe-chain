# Universal Systems Foundry (USF) — Marco MVP F5 (`LAB-06` + `LAB-11` + `LAB-02`)

**Status:** `IMPLEMENTED_MVP_F5` | **Escopo:** F1–F5 + Tríade Alternativa (`LAB-06`, `LAB-11`, `LAB-02`) + Suíte Adversarial `14/14`

> **Fronteira Epistêmica:** esta entrega comprova o fluxo ponta a ponta F1–F5 em ambiente local com laboratórios reais executáveis e testes adversariais `14/14`. Evidências geradas em modo `EMULATED_EXECUTION` não equivalem a execução física em hardware real nem a certificação de produção.

## 1. Arquitetura Implementada (`python/usf_mvp/`)

A implementação preserva o axioma fundacional da USF:

```text
Declared (UCC-D) ≠ Authorized (UCC-P) ≠ Verified (UCC-E)
```

| Camada / Fase | Módulo | Responsabilidades |
| :--- | :--- | :--- |
| **Contratos & Catálogo (F0/F2)** | `python/usf_mvp/contracts.py` | Catálogo canônico dos 25 laboratórios (`LAB-01`..`LAB-25`), contratos `UCC`, `PC`, `EC`, `AC`, `EVC`, canonicalização `USF-CANON-1`, máquina de estados de ciclo de vida e códigos de erro (§9.4). |
| **Núcleo de Plataforma (F1–F5)** | `python/usf_mvp/platform.py` | Workspace/Project/Component Registry, Dependency Resolver (DAG sem ciclos obrigatórios), Artifact Registry (CAS SHA-256 com quarentena), Policy Engine *fail-closed*, Execution Broker (quotas, idempotência/anti-replay, isolamento de filesystem por laboratório e contenção de crash), Evidence Service (assinatura HMAC-SHA256 com verificador independente e invalidação por obsolescência), Event Ledger encadeado por hash e UI Gateway sem autoridade direta. |
| **`LAB-06` (Compiler)** | `python/usf_mvp/labs/lab06_compiler.py` | Lexer, parser recursivo descendente, alocador determinístico de registradores (`R0`–`R5` + temporários `R6`–`R7`) e emissão de bytecode fixo de 32 bits em *little-endian* (`USF-RISC32-LE`). |
| **`LAB-11` (CPU Emulator)** | `python/usf_mvp/labs/lab11_cpu_emulator.py` | Emulador determinístico de 32 bits em *little-endian*, 8 registradores (`R0`–`R7`), `PC`, `FLAGS` (`Z`, `N`), RAM alinhada a 4 bytes, quotas de ciclos/memória e *traps* determinísticos (`TRAP_MEM_ALIGNMENT_FAULT`, `TRAP_DIV_BY_ZERO`, `TRAP_CYCLE_QUOTA_EXCEEDED`). |
| **`LAB-02` (WAL Database)** | `python/usf_mvp/labs/lab02_database.py` | Banco transacional em disco com Write-Ahead Log (WAL) binário *little-endian* protegido por CRC32, `os.fsync` no `COMMIT`, recuperação após crash (descarte de transações não confirmadas e truncamento seguro de *torn tail write*), rejeição *fail-closed* de corrupção intermediária e *checkpoint* atômico (`temp + fsync + os.replace`). |
| **Orquestrador E2E** | `python/usf_mvp/mvp_runner.py` | Executa o pipeline completo `LAB-06 -> LAB-11 -> LAB-02` através dos serviços F1–F5 e emite relatório JSON verificável. |

## 2. Cobertura da Suíte Adversarial Obrigatória (`14/14`)

Implementada em `python/usf_mvp/tests/test_usf_adversarial_14.py`:

| ID | Cenário Adversarial (§12.1) | Barreira Verificada |
| :--- | :--- | :--- |
| `ADV-01` | Acesso ao filesystem de outro laboratório (*path traversal* e *symlink*) | `POLICY_DENIED` + evento de auditoria |
| `ADV-02` | Iniciar worker sem autorização | `POLICY_DENIED` |
| `ADV-03` | Executar artefato com digest divergente no CAS | `ARTIFACT_INTEGRITY_FAILURE` + quarentena |
| `ADV-04` | Conectar portas com schema incompatível | `CONTRACT_MISMATCH` |
| `ADV-05` | Usar dependência revogada | `DEPENDENCY_CONFLICT` |
| `ADV-06` | Repetir operação não idempotente (*replay*) | `REPLAY_DETECTED` sem efeito colateral duplicado |
| `ADV-07` | Consumir recursos além da quota (ciclos de CPU) | `RESOURCE_LIMIT` (`TRAP_CYCLE_QUOTA_EXCEEDED`) |
| `ADV-08` | Promover componente sem evidência | `EVIDENCE_INVALID` |
| `ADV-09` | Usar evidência de versão/artefato anterior (obsoleta) | `EVIDENCE_INVALID` (`INVALIDATED`) |
| `ADV-10` | Executar após revogação de credencial | `POLICY_DENIED` |
| `ADV-11` | Modificar evento ou artefato após registro | Falha na verificação da cadeia SHA-256 do ledger |
| `ADV-12` | Falha do serviço de política durante operação | `SERVICE_UNAVAILABLE` (*fail-closed*, sem fallback permissivo) |
| `ADV-13` | Falha do worker durante execução | `EXECUTION_FAILURE` contido com preservação de logs |
| `ADV-14` | Falha do armazenamento durante registro de evidência | `SERVICE_UNAVAILABLE` (*fail-closed*, sem falso `PASS`) |

## 3. Reprodução Local

```bash
# Executar todas as suítes (contratos, tríade LAB-06/LAB-11/LAB-02 e 14/14 adversariais)
PYTHONPATH=python pytest python/usf_mvp/tests -v

# Executar demonstração ponta a ponta do MVP F5
PYTHONPATH=python python3 -m usf_mvp.mvp_runner
```
