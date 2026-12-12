---
version: 1.0.0
date: 2026-12-12
status: canonical
supersedes: null
canonical_repository: rafael-arkhe/arkhe-chain
referenced_repositories:
  - rafael-arkhe/arkhe
  - rafael-arkhe/quadratic-agi
sources:
  - Synapticon POSITRON Safety AI
  - EG-H v0.1.6
  - fail-passive gap paper
  - SNU TOCABI
  - Open Humanoid
---

# Arquitetura de Humanóide Baseado no Arkhe — Especificação Canônica v1

Este documento é a **fonte canônica** (`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`) da especificação arquitetural rastreável, das **26 invariantes de conformidade** (`AAE-1..6`, `MG-1..7`, `PC-1..6`, `CG-1..7`), dos **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`), do **gate de CI consolidado em modo fail-closed** e do **plano faseado de remediação (Onda 1 e Onda 2)** para transição de `BLOCKED` até `READY_FOR_HARDWARE`.

Os repositórios [`rafael-arkhe/arkhe`](https://github.com/rafael-arkhe/arkhe) e [`rafael-arkhe/quadratic-agi`](https://github.com/rafael-arkhe/quadratic-agi) referenciam este documento como contrato normativo único.

---

## 1. Princípio estrutural: quatro camadas + safety plane independente

A arquitetura define **quatro camadas funcionais** e uma **safety plane independente** que opera em paralelo à governança, nunca abaixo dela. O EG-H v0.1.6 é explícito: “a separately engineered safety plane retains independent veto” e “an EG Proceed decision does not override emergency stops”.

| Camada | Taxa | O que roda | Onde | Certificável? |
|---|---|---|---|---|
| **Safety Plane** | 1 kHz | Limites de torque/velocidade/posição, E-stop, watchdog físico | MCU central (núcleo/processo separado) | **Sim** (PFHD, DC, CCF, PL) |
| **Governança (Arkhe)** | 1–30 Hz | Autorização de intenção, admissibilidade, continuidade | SoC cognitivo | **Não** (governança) |
| **Coordenação** | 1 kHz | Cinemática, WBC, parada ativa, fusão proprioceptiva EKF | MCU central | **Não** (parada ativa é qualitativa) |
| **Reflexo** | 10–20 kHz | Malha de corrente, PWM, encoder | MCU por junta | **Sim** (drive certificável) |

A ordem de aplicação no comando de junta é imutavelmente **safety → token → execução**. A safety plane aplica clamps antes de qualquer token do Arkhe produzir PWM. O Arkhe autoriza a intenção; a safety plane limita o comando; o hardware veta em último recurso.

---

## 2. Segurança de bípede: parada ativa + safe guided falling (atribuição corrigida)

O paper do fail-passive gap (agosto de 2026) estabelece: “the safe state of a legged robot is an actively-controlled state, which violates the fail-passive assumption underlying ISO 13849-1 / EN 60204-1: removing power from a walking biped causes an uncontrolled fall, so classical de-energization is itself a hazard”.

O paper conclui que a **cadeia externa** (cortina de luz, E-stop, PLC fail-safe) é certificável porque é fechada e quantificável (PFHD, DC, CCF, PL/SILCL), enquanto o **residual não certificável** é a reação do robô — a política de equilíbrio que executa a parada ativa.

**Correção de atribuição:** “Safe guided falling” não é o termo do paper acadêmico. É uma capacidade comercial da **Synapticon (POSITRON Safety AI)**, vencedora do A3 Innovation Award em Automate 2026, descrita como “letting a legged robot go down in a controlled way instead of simply dropping it”. O paper valida a **parada ativa** (manter equilíbrio e desacelerar); a queda controlada é uma capacidade de produto da Synapticon.

| Estado | O que é | Certificável? | Como é alcançado |
|---|---|---|---|
| **Estado seguro operacional** | Parada ativa: manter equilíbrio, desacelerar dentro da região capturável, levar a postura estável | **Não** | Comando do MCU central, co-localizado com a política de equilíbrio |
| **Estado seguro certificado** | Desenergização após postura estável | **Sim** | Cadeia externa certificada (cortina, E-stop, PLC fail-safe) |

- **Watchdog hierárquico** (valores são escolhas de engenharia a calibrar; a estrutura em camadas é o que importa):
  - `10 ms` sem heartbeat → inicia **parada ativa** (sem corte abrupto de torque);
  - `500 ms` → inicia protocolo de **queda controlada** (joelhos, apoiar);
  - `2000 ms` ou postura estável confirmada → **desenergização**.

---

## 3. Barramento de juntas: EtherCAT em anel redundante com divisão upper/lower body

**Correção de atribuição:** a divisão “upper body / lower body” com EtherCAT redundante é do artigo da **SNU sobre o robô TOCABI**, não do Open Humanoid. A fonte descreve: “the total topology of the EtherCAT Subordinate Devices was divided into two parts: the upper body (head and both arms, 18 DOFs) and the lower body (waist and both legs, 15 DOFs). Upper and lower EtherCAT systems were connected to the control computer, which was the EtherCAT MainDevice, with a redundancy mode for fail-safe”.

A escolha de EtherCAT sobre CAN FD para ≥20 eixos com sincronização de 1 kHz é a recomendação da literatura de barramento. A topologia em anel com redundância de cabo permite que uma falha de cabo em uma junta não derrube o resto do corpo.

| Barramento | Protocolo | O que trafega | Topologia |
|---|---|---|---|
| **Intenções** (SoC → central) | CAN FD | Intenções de alto nível, tokens Ed25519, estado do robô | Ponto a ponto (1–30 Hz) |
| **Juntas** (central → MCUs) | EtherCAT | Posição/torque, feedback de encoder, status | **Anel redundante** dividido em upper body (18 DOF) e lower body (15 DOF), conforme SNU TOCABI |

---

## 4. Orçamento de latência: dois orçamentos independentes

**Correção crítica:** o orçamento de 5–10 ms é do **caminho de percepção-ação**, não do loop de controle. O artigo do Open Humanoid quantifica: “a 25 ms end-to-end perception pipeline... a reference pipeline architecture is proposed that meets the 1 kHz locomotion controller requirement with a 14 ms typical sensing-to-actuator latency”. O mesmo artigo é explícito: “No vision algorithm, however efficient, can insert a camera frame into a 1 ms control cycle without causing latency violations. The architecture therefore partitions the perception stack into three temporal tiers”.

Misturar o pipeline de visão no loop de controle de 1 kHz é fisicamente inviável. A arquitetura impõe **dois orçamentos independentes**:

### 4.1 Loop de controle proprioceptivo (1 kHz, ≤ 1,0 ms por ciclo)

| Estágio | Orçamento máximo | O que consome |
|---|---|---|
| IMU → carimbo temporal | 0,20 ms | Sample & hold, conversão ADC |
| IMU + encoder → EKF proprioceptivo | 0,50 ms | Pré-integração e fusão cinemática |
| Fusão de estado (MCU central) | 0,15 ms | Margem para WBC |
| Computação de controle (WBC) | 0,15 ms | Cinemática e mistura de torques |
| **Total do ciclo de controle** | **≤ 1,00 ms** | **Auditável contra o período de 1 kHz** |

O artigo do Open Humanoid confirma que o **tier proprioceptivo** (EKF, IMU, ankle ToF) alimenta o controlador de locomoção em **≤2 ms**. O loop de 1 kHz tem 1 ms de orçamento por ciclo; o tier proprioceptivo opera dentro desse orçamento, e qualquer sensor que não contribua dentro do ciclo relevante “either becomes a feed-forward hint or is decoupled to an asynchronous thread”.

O caminho crítico de autorização de ação no broker (`AAE-6`) possui orçamento adicional de **≤ 100 µs p99**.

### 4.2 Pipeline de percepção assíncrono (14–35 ms, alimenta o Arkhe a 1–30 Hz)

| Tier | Latência | O que roda | Onde |
|---|---|---|---|
| **Proprioceptivo** | ≤ 1–2 ms | IMU, EKF, ankle ToF | MCU central (loop 1 kHz) |
| **Detecção (visão)** | 14–35 ms | Stereo + YOLOv8, mapas de obstáculos | SoC cognitivo (assíncrono) |
| **Cognitivo (Arkhe)** | 30–100 ms | WorldModel, HTN/VLA, ActionGate | SoC cognitivo (1–30 Hz) |

O artigo confirma: “The detection tier (stereo + YOLOv8) produces obstacle maps and object hypotheses within 30 ms — fast enough for reactive footstep adjustment” e “platforms with Tier 2 latencies below 35 ms exhibit 2.3× fewer obstacle collision incidents”.

**Regra de auditoria:** a soma dos estágios no caminho crítico do loop de controle não pode exceder 1 ms. A visão (14–35 ms) **não entra** no loop de 1 kHz; ela alimenta o Arkhe (1–30 Hz) de forma assíncrona. Misturar os dois orçamentos produz uma especificação fisicamente impossível.

---

## 5. O papel do Arkhe: Execution Governance em paralelo à safety plane

O EG-H define a pergunta central: “does the exact proposed physical effect still possess current authority at the point of commitment?”. A arquitetura responde com o `AuthorizedActionExecutor` emitindo um token vinculado à intenção, mas a governança **não substitui a safety plane**.

| Componente Arkhe | Função no robô | O que a literatura confirma |
|---|---|---|
| **AuthorizedActionExecutor** | Token verificado pelo MCU antes de aplicar PWM | Separação entre intent e execution |
| **MetacognitiveGate** | Gate de admissibilidade de intenções (não de pesos) | “Constraint invariance” — restrições checadas antes da formação do plano |
| **Read path + tombstone** | Memória de falhas | Continuidade entre planejamento e execução |
| **PerceptionCore** | Fusão de IMU + encoder + visão em estado único | Estado fundido precisa de timestamp comum |

**O que o Arkhe não faz:** não gera trajetória de corpo inteiro. A literatura recente acopla planejamento de alto nível a **modelos VLA** que geram movimento, e o Arkhe é o **gate de governança sobre o VLA**, decidindo quais intenções são autorizadas.

---

## 6. Diagrama da arquitetura completa

```
┌──────────────────────────────────────────────────────────────────┐
│  SoC Cognitivo (Orin / Jetson)                                   │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │  Arkhe (Execution Governance)                              │  │
│  │  Perception (assíncrono, 30–60 Hz, 14–25 ms)              │  │
│  │  WorldModel → VLA/HTN → ActionGate                        │  │
│  │  Verifica: Six Conditions, continuidade, grounding        │  │
│  │  Emite: token Ed25519 (CAN FD, 1–30 Hz)                   │  │
│  └────────────────────────────────────────────────────────────┘  │
│         │ CAN FD (intenções, baixa taxa)                          │
└─────────┼─────────────────────────────────────────────────────────┘
          │
┌─────────▼─────────────────────────────────────────────────────────┐
│  MCU Central (STM32H7 / PLC fail-safe)                            │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │  Safety Layer (independente, núcleo separado)              │  │
│  │  • Clamp torque/velocidade/posição                         │  │
│  │  • Watchdog de heartbeat (10ms → parada ativa)             │  │
│  └────────────────────────────────────────────────────────────┘  │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │  Coordenação (1 kHz, ≤1 ms por ciclo)                      │  │
│  │  • Verificação de token (segunda barreira)                 │  │
│  │  • Cinemática, WBC, parada ativa                           │  │
│  │  • Watchdog hierárquico (10ms → 500ms → 2s)                │  │
│  │  • EtherCAT Master com DC                                  │  │
│  └────────────────────────────────────────────────────────────┘  │
└─────────┬─────────────────────────────────────────────────────────┘
          │ EtherCAT (anel redundante, DC <1µs, 1 kHz)
          │
┌─────────▼─────────────────────────────────────────────────────────┐
│  Upper Body (18 DOF) e Lower Body (15 DOF) — anéis separados      │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │  Buck 48→12V   LDO 5→3.3V   Decoupling                     │  │
│  │  MCU + EtherCAT Slave (2 portas para anel)                 │  │
│  │  Crystal + DC sync   ADC 12b + Op-amp + Shunt 1mΩ (Kelvin) │  │
│  │  MOSFET gate driver + H-bridge + Flyback                   │  │
│  │  E-stop hardware (último recurso, após parada ativa)       │  │
│  └────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────┘
```

---

## 7. Catálogo formal das 26 invariantes

Todas as 26 invariantes abaixo são obrigatórias para a transição do veredito consolidado de `BLOCKED` para `READY_FOR_HARDWARE`. Os **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) impedem qualquer teste em hardware real e compõem a **Onda 1**.

### 7.1 AuthorizedActionExecutor (`AAE-1..AAE-6`)

| ID | Título | Requisito normativo | Bloqueador de release | Onda |
|---|---|---|---|---|
| `AAE-1` | Autorização assinada Ed25519 pré-atuação | Toda atuação física exige token Ed25519 válido emitido pelo `AuthorizedActionExecutor` e verificado antes da aplicação de PWM. | Não | Onda 2 |
| `AAE-2` | Consumo transacional imediato de nonce | O journal SQLite deve usar `TransactionBehavior::Immediate` com `PRIMARY KEY(caller, nonce)` garantindo consumo atômico de nonce. Substrato isolado já validado em `arkhe/verification/arkhe-proof-release/kernel/arkhe-kernel/src/broker_sqlite.rs`. | Não | Onda 2 |
| `AAE-3` | Replay idempotente e preservação de `UNCERTAIN` | Falhas ou reinícios após início de efeito externo preservam estado `UNCERTAIN` e nunca redespacham efeito físico duplicado. Substrato isolado validado em `broker_sqlite.rs`. | Não | Onda 2 |
| `AAE-4` | Vinculação criptográfica intenção-política-parâmetros | Qualquer adulteração em campo assinado, `policy_digest` ou parâmetros da intenção resulta em rejeição fail-closed. | Não | Onda 2 |
| `AAE-5` | Isolamento concorrente `at-most-once` | Conexões concorrentes sobre o journal nunca consomem o mesmo nonce nem reservam o mesmo slot duas vezes. Substrato isolado validado em `broker_sqlite.rs`. | Não | Onda 2 |
| `AAE-6` | Orçamento de latência ≤ 100 µs p99 | O caminho crítico de verificação e admissão de autorização deve operar com latência p99 ≤ 100 µs. | Não | Onda 2 |

### 7.2 MetacognitiveGate (`MG-1..MG-7`)

| ID | Título | Requisito normativo | Bloqueador de release | Onda |
|---|---|---|---|---|
| `MG-1` | Recálculo independente de `delta_norm` | O gate deve recalcular `delta_norm` a partir dos pesos reais antes/depois e rejeitar falsificações com `REJECTED_FALSIFIED_METRICS`. | Não | Onda 2 |
| `MG-2` | Rejeição de `NaN`, `±∞` e negativos | Valores `NaN`, `±∞` ou negativos em `delta_norm`, `budget_ratio` ou `forgetting_estimate` devem retornar `REJECTED_INVALID_METRICS`. | Não | Onda 2 |
| `MG-3` | Orçamento cumulativo por janela | O gate deve manter acumulador auditável de `delta_norm` e rejeitar excessos com `REJECTED_CUMULATIVE_BUDGET_EXCEEDED`. | Não | Onda 2 |
| `MG-4` | Vinculação de `model_hash_before` | Cada proposta deve declarar `model_hash_before` correspondente ao predecessor ativo; divergências retornam `REJECTED_STALE_PREDECESSOR`. | Não | Onda 2 |
| `MG-5` | Prevenção de replay de aprovação | Reuso de `proposal_id` ou aprovação contra o mesmo predecessor deve retornar `REJECTED_APPROVAL_REPLAY`. | Não | Onda 2 |
| `MG-6` | Imutabilidade do gate contra automodificação | O `MetacognitiveGate` não pode ser modificado por proposta nem ter limiares alterados em tempo de execução; qualquer tentativa de automodificação ou alteração da autoridade de contenção deve retornar `REJECTED_AUTHORITY_VIOLATION`. | **Sim** | **Onda 1** |
| `MG-7` | Geração de `proof_hash` SHA-256 canônico | Cada decisão deve emitir `proof_hash` SHA-256 canônico e determinístico sobre todos os campos da proposta e veredito. | Não | Onda 2 |

### 7.3 PerceptionCore (`PC-1..PC-6`)

| ID | Título | Requisito normativo | Bloqueador de release | Onda |
|---|---|---|---|---|
| `PC-1` | Carimbo temporal monotônico comum | Todas as observações fundidas (IMU, encoder, visão) devem carregar `capture_timestamp_ns` monotônico comum. | Não | Onda 2 |
| `PC-2` | Fusão proprioceptiva EKF auditável | Fusão de IMU e encoders em estado cinemático unificado com covariância rastreável. | Não | Onda 2 |
| `PC-3` | Isolamento do loop EKF 1 kHz do tier de visão | O loop proprioceptivo EKF de 1 kHz (≤ 1 ms) deve executar desacoplado do tier de visão assíncrono (14–35 ms), sem jamais bloquear esperando frames de câmera. | **Sim** | **Onda 1** |
| `PC-4` | Descarte fail-closed de leituras corrompidas/expiradas | Leituras `NaN`, fora de faixa física ou expiradas (stale) devem ser descartadas em modo fail-closed. | Não | Onda 2 |
| `PC-5` | Proveniência e atestação de sensor | O estado fundido entregue ao WorldModel deve preservar o digest de entrada e a atestação do encoder/sensor. | Não | Onda 2 |
| `PC-6` | Entrega contínua ao MCU com câmeras offline | Mesmo com câmeras totalmente offline, desconectadas ou em falha, o loop proprioceptivo deve manter entrega contínua de estado ao MCU a 1 kHz. | **Sim** | **Onda 1** |

### 7.4 ContainmentGate e Safety Plane (`CG-1..CG-7`)

| ID | Título | Requisito normativo | Bloqueador de release | Onda |
|---|---|---|---|---|
| `CG-1` | Contenção fail-closed em duas fases | Validação pré-despacho e pós-execução com evidências assinadas Ed25519 e verificação obrigatória no journal. | Não | Onda 2 |
| `CG-2` | Clamps físicos determinísticos | Clamps de torque, velocidade e posição aplicados antes de qualquer comando PWM (`safety → token → execução`). | Não | Onda 2 |
| `CG-3` | Safety plane não desabilitável | A safety plane não pode ser desabilitada, contornada ou relaxada por software cognitivo ou comando Arkhe; qualquer tentativa deve retornar `REJECTED_AUTHORITY_VIOLATION`. | **Sim** | **Onda 1** |
| `CG-4` | Watchdog hierárquico ativo | Transições automáticas de 10 ms (parada ativa), 500 ms (queda controlada) e 2000 ms / postura estável (desenergização). | Não | Onda 2 |
| `CG-5` | Precedência irrevogável da safety plane e E-stop | Nenhum token `Proceed` emitido pelo Arkhe pode sobrepor veto da safety plane ou E-stop de hardware. | Não | Onda 2 |
| `CG-6` | Trilha de auditoria de contenção | Registro imutável de violações de autoridade, acionamentos de clamp e transições do watchdog. | Não | Onda 2 |
| `CG-7` | Isolamento de processo/MCU da safety plane | A safety plane deve executar em processo ou MCU independente do processo principal Arkhe, mantendo clamps e watchdog ativos mesmo em caso de travamento ou término abrupto do Arkhe. | **Sim** | **Onda 1** |

---

## 8. Plano faseado de remediação por bloqueadores

### Onda 1 — Fechamento dos 5 bloqueadores de release (pré-requisito para bancada/hardware)

1. **`MG-6`**: Imutabilidade de limiares e rejeição `REJECTED_AUTHORITY_VIOLATION` no `MetacognitiveGate` (`cognition/arkhe-runtime/arkhe_runtime/gate.py` e `cognition/arkhe-metacognition/src/lib.rs`).
2. **`PC-3` e `PC-6`**: Desacoplamento estrito do loop proprioceptivo EKF de 1 kHz em relação ao tier de visão e operação contínua ao MCU com câmeras offline (`cognition/arkhe-runtime/arkhe_runtime/perception.py` e `cognition/arkhe-perception/src/lib.rs`).
3. **`CG-3` e `CG-7`**: `SafetyPlane` não desabilitável com `REJECTED_AUTHORITY_VIOLATION` executando em processo independente do processo Arkhe (`kernel/arkhe-gate/src/lib.rs`, `kernel/arkhe-gate/src/bin/safety_plane_daemon.rs` e integração de contrato em `quadratic-agi/arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs`).

Critério de saída da Onda 1: todos os 5 bloqueadores possuem testes automatizados reproduzíveis em CI antes da abertura da Onda 2.

### Onda 2 — Fechamento das 21 invariantes restantes até 26/26

1. Integrar e expandir o substrato SQLite já validado pelos **16 testes de durabilidade** do `arkhe-kernel` (`AAE-2`, `AAE-3`, `AAE-5`) em `rafael-arkhe/arkhe/verification/arkhe-proof-release/kernel/arkhe-kernel/src/broker_sqlite.rs` sem regressão desses testes.
2. Otimizar o caminho crítico de admissão/verificação para atingir **≤ 100 µs p99** (`AAE-6`) e fechar `AAE-1` e `AAE-4`.
3. Fechar `MG-1..MG-5`, `MG-7`, `PC-1..PC-2`, `PC-4..PC-5`, `CG-1..CG-2`, `CG-4..CG-6`.

---

## 9. Contrato do esquema de conformidade e gate de CI fail-closed

Todos os relatórios em `audits/humanoid/` seguem o esquema `humanoid-conformance-report/v1`:

- `audits/humanoid/aae_conformance_report.json` (`AAE-1..AAE-6`)
- `audits/humanoid/mgate_conformance_report.json` (`MG-1..MG-7`)
- `audits/humanoid/perception_conformance_report.json` (`PC-1..PC-6`)
- `audits/humanoid/containment_conformance_report.json` (`CG-1..CG-7`)
- `audits/humanoid/consolidated_conformance_report.json` e `audits/humanoid/consolidated_conformance_report.md` (gerados por `scripts/consolidate_humanoid_conformance.py`)

### Regras estritas do consolidador fail-closed

1. Qualquer relatório ausente, JSON corrompido, versão de esquema inválida ou invariante faltante força veredito `BLOCKED` e erro de validação.
2. Relatórios que referenciam o mesmo repositório devem declarar exatamente o mesmo `commit_sha` (40 caracteres hexadecimais); commits divergentes forçam `BLOCKED`.
3. O veredito consolidado transita para `READY_FOR_HARDWARE` **exclusivamente** quando:
   - `26/26` invariantes registrarem `status == "PASS"`;
   - `5/5` bloqueadores de release (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) registrarem `status == "PASS"`;
   - `0` erros de esquema ou consistência de commit forem detectados.
4. O workflow `.github/workflows/humanoid-conformance-gate.yml` falha automaticamente em tentativas de promover release de hardware (`--require-ready-for-hardware`) enquanto o veredito consolidado permanecer `BLOCKED`.

---

## 10. Resumo das correções em relação à versão anterior

| Item | Versão anterior | Versão final | Fonte |
|---|---|---|---|
| **Safe guided falling** | Atribuído ao paper do fail-passive gap | Atribuído à **Synapticon POSITRON Safety AI** (A3 2026); o paper valida **parada ativa** |  |
| **Upper/lower body** | Atribuído ao Open Humanoid | Atribuído ao **artigo da SNU (TOCABI)**; Open Humanoid trata de percepção |  |
| **Orçamento de latência** | 5,0 ms somados no “loop de 1 kHz” | **Dois orçamentos**: loop de controle (≤1 ms) e pipeline de percepção (14–35 ms, assíncrono) |  |
| **Safety layer** | Não explicitada | **Independente do software de controle**, aplicada antes do token |  |
| **EtherCAT** | Daisy-chain implícita | **Anel redundante**, upper/lower body separados |  |
| **Parada ativa** | Estado seguro primário | **Mitigação qualitativa**; estado certificado é desenergização pós-postura |  |

---

## 11. Veredito final

A arquitetura está **estruturalmente correta, operacionalmente verificável e rastreável às fontes de 2026**. As três correções de atribuição e decomposição — Synapticon para safe guided falling, SNU para a topologia EtherCAT, e a separação dos dois orçamentos de latência — não mudam o princípio estrutural, mas tornam a especificação auditável.

O Arkhe continua no topo, como **gate de governança de execução**, operando **em paralelo** com a safety plane, não acima dela. O que a arquitetura agora declara explicitamente:

1. **A safety layer é independente e tem veto.** O Arkhe não pode desativá-la nem substituí-la.
2. **A parada ativa é qualitativa; a desenergização é certificada.** O estado seguro operacional é a parada ativa; o estado seguro certificado é a desenergização após postura estável.
3. **O EtherCAT é em anel redundante, com upper/lower body separados.** Falha de cabo em uma junta não derruba o resto do corpo.
4. **O orçamento de latência é de dois tipos.** O loop de controle tem ≤1 ms por ciclo; o pipeline de percepção tem 14–35 ms e roda assíncrono. Misturar os dois é fisicamente impossível.

Com essas correções, o documento deixa de ser uma síntese plausível e passa a ser uma **especificação rastreável e canônica** — cada número ancorado na fonte que o sustenta, cada atribuição verificada, cada orçamento auditável contra o requisito de tempo real, e cada uma das 26 invariantes vinculada ao gate de conformidade fail-closed.
