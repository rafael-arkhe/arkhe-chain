# Relatório Consolidado de Conformidade — Arquitetura Humanóide Arkhe

- **Veredito consolidado**: `BLOCKED`
- **Especificação canônica**: `docs/humanoid/architecture-spec-v1.md`
- **Esquema**: `humanoid-consolidated-conformance-report/v1`
- **Conformidade completa**: `14/26` invariantes `PASS`
- **Bloqueadores de release (Onda 1)**: `5/5` `PASS` (`MG-6, PC-3, PC-6, CG-3, CG-7`)
- **Invariantes restantes (Onda 2)**: `12`
- **Erros de validação/esquema**: `0`

## Commits auditados

| Repositório | Commit SHA |
|---|---|
| `rafael-arkhe/arkhe` | `3d8a7b7f377eb91195695670039670f553c93db9` |
| `rafael-arkhe/arkhe-chain` | `4a7e5bdcef287cf9e02ca73bbeab1c009cbbe99a` |

## Resumo por subsistema

| Subsistema | Relatório | PASS | FAIL | NOT_VERIFIED | Status |
|---|---|---:|---:|---:|---|
| `AuthorizedActionExecutor` | `aae_conformance_report.json` | 0 | 6 | 0 | `FAIL` |
| `MetacognitiveGate` | `mgate_conformance_report.json` | 1 | 6 | 0 | `FAIL` |
| `PerceptionCore` | `perception_conformance_report.json` | 6 | 0 | 0 | `PASS` |
| `ContainmentGate` | `containment_conformance_report.json` | 7 | 0 | 0 | `PASS` |

## Matriz consolidada das 26 invariantes

| ID | Subsistema | Onda | Bloqueador | Status | Título |
|---|---|---|---|---|---|
| `AAE-1` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Autorização assinada Ed25519 pré-atuação |
| `AAE-2` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Consumo transacional imediato de nonce |
| `AAE-3` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Replay idempotente e preservação de UNCERTAIN |
| `AAE-4` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Vinculação criptográfica intenção-política-parâmetros |
| `AAE-5` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Isolamento concorrente at-most-once |
| `AAE-6` | `AuthorizedActionExecutor` | Onda 2 | Não | `FAIL` | Orçamento de latência <= 100 us p99 |
| `MG-1` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Recálculo independente de delta_norm a partir dos pesos reais |
| `MG-2` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Rejeição de NaN, +-inf e valores negativos nos 3 limites |
| `MG-3` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Orçamento cumulativo de delta_norm por janela |
| `MG-4` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Vinculação de model_hash_before ao predecessor ativo |
| `MG-5` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Prevenção de replay de aprovação para o mesmo predecessor |
| `MG-6` | `MetacognitiveGate` | Onda 1 | Sim | `PASS` | Imutabilidade do gate contra propostas de automodificação |
| `MG-7` | `MetacognitiveGate` | Onda 2 | Não | `FAIL` | Geração de proof_hash SHA-256 canônico e determinístico |
| `PC-1` | `PerceptionCore` | Onda 2 | Não | `PASS` | Base temporal comum e rejeição de skew |
| `PC-2` | `PerceptionCore` | Onda 2 | Não | `PASS` | Timestamp no ponto de captura |
| `PC-3` | `PerceptionCore` | Onda 1 | Sim | `PASS` | Isolamento do loop EKF sob atraso de câmera de 500 ms |
| `PC-4` | `PerceptionCore` | Onda 2 | Não | `PASS` | Orçamento de latência do tier proprioceptivo (IMU + EKF + fusão) |
| `PC-5` | `PerceptionCore` | Onda 2 | Não | `PASS` | Orçamento de latência do tier de detecção (estéreo + YOLOv8 + mapa de obstáculos) |
| `PC-6` | `PerceptionCore` | Onda 1 | Sim | `PASS` | Continuidade do MCU e degradação graciosa com câmera offline |
| `CG-1` | `ContainmentGate` | Onda 2 | Não | `PASS` | Contenção fail-closed em duas fases |
| `CG-2` | `ContainmentGate` | Onda 2 | Não | `PASS` | Clamps físicos determinísticos pré-PWM |
| `CG-3` | `ContainmentGate` | Onda 1 | Sim | `PASS` | Safety plane não desabilitável |
| `CG-4` | `ContainmentGate` | Onda 2 | Não | `PASS` | Watchdog hierárquico ativo |
| `CG-5` | `ContainmentGate` | Onda 2 | Não | `PASS` | Precedência irrevogável da safety plane e E-stop |
| `CG-6` | `ContainmentGate` | Onda 2 | Não | `PASS` | Trilha de auditoria imutável de contenção |
| `CG-7` | `ContainmentGate` | Onda 1 | Sim | `PASS` | Isolamento de processo/MCU da safety plane |
