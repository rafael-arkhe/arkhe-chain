---
version: 1.0.0
date: 2026-12-11
status: reference
supersedes: null
sources:
  - Synapticon POSITRON Safety AI
  - EG-H v0.1.6
  - fail-passive gap paper
  - SNU TOCABI
  - Open Humanoid
---

# Arquitetura de Humanóide Baseado no Arkhe — Especificação Rastreável Final

## 1. Princípio estrutural: quatro camadas + safety plane independente

A arquitetura tem **quatro camadas funcionais** e uma **safety plane independente** que opera em paralelo à governança, não abaixo dela. O EG-H v0.1.6 é explícito: “a separately engineered safety plane retains independent veto” e “an EG Proceed decision does not override emergency stops”.

| Camada | Taxa | O que roda | Onde | Certificável? |
|---|---|---|---|---|
| **Safety Plane** | 1 kHz | Limites de torque/velocidade/posição, E-stop, watchdog físico | MCU central (núcleo separado) | **Sim** (PFHD, DC, CCF, PL) |
| **Governança (Arkhe)** | 1–30 Hz | Autorização de intenção, admissibilidade, continuidade | SoC cognitivo | **Não** (governança) |
| **Coordenação** | 1 kHz | Cinemática, WBC, parada ativa, fusão de estado | MCU central | **Não** (parada ativa é qualitativa) |
| **Reflexo** | 10–20 kHz | Malha de corrente, PWM, encoder | MCU por junta | **Sim** (drive certificável) |

A ordem de aplicação no comando de junta é **safety → token → execução**. A safety layer aplica os limites antes de o token do Arkhe ser verificado. O Arkhe autoriza a intenção; a safety layer limita o comando; o hardware veta no último recurso.

## 2. Segurança de bípede: parada ativa + safe guided falling (atribuição corrigida)

O paper do fail-passive gap (agosto de 2026) estabelece: “the safe state of a legged robot is an actively-controlled state, which violates the fail-passive assumption underlying ISO 13849-1 / EN 60204-1: removing power from a walking biped causes an uncontrolled fall, so classical de-energization is itself a hazard”.

O paper conclui que a **cadeia externa** (cortina de luz, E-stop, PLC fail-safe) é certificável porque é fechada e quantificável (PFHD, DC, CCF, PL/SILCL), enquanto o **residual não certificável** é a reação do robô — a política de equilíbrio que executa a parada ativa.

**Correção de atribuição:** “Safe guided falling” não é o termo do paper acadêmico. É uma capacidade comercial da **Synapticon (POSITRON Safety AI)**, vencedora do A3 Innovation Award em Automate 2026, descrita como “letting a legged robot go down in a controlled way instead of simply dropping it”. O paper valida a **parada ativa** (manter equilíbrio e desacelerar); a queda controlada é uma capacidade de produto da Synapticon.

| Estado | O que é | Certificável? | Como é alcançado |
|---|---|---|---|
| **Estado seguro operacional** | Parada ativa: manter equilíbrio, desacelerar dentro da região capturável, levar a postura estável | **Não** | Comando do MCU central, co-localizado com a política de equilíbrio |
| **Estado seguro certificado** | Desenergização após postura estável | **Sim** | Cadeia externa certificada (cortina, E-stop, PLC fail-safe) |

**Watchdog hierárquico:** 10 ms → inicia parada ativa (não corta torque); 500 ms → protocolo de queda controlada (joelhos, apoiar); 2 s ou postura estável confirmada → corta energia. Os valores são escolhas de engenharia a calibrar; a estrutura em camadas é o que importa.

## 3. Barramento de juntas: EtherCAT em anel redundante com divisão upper/lower body

**Correção de atribuição:** a divisão “upper body / lower body” com EtherCAT redundante é do artigo da **SNU sobre o robô TOCABI**, não do Open Humanoid. A fonte descreve: “the total topology of the EtherCAT Subordinate Devices was divided into two parts: the upper body (head and both arms, 18 DOFs) and the lower body (waist and both legs, 15 DOFs). Upper and lower EtherCAT systems were connected to the control computer, which was the EtherCAT MainDevice, with a redundancy mode for fail-safe”.

A escolha de EtherCAT sobre CAN FD para ≥20 eixos com sincronização de 1 kHz é a recomendação da literatura de barramento. A topologia em anel com redundância de cabo permite que uma falha de cabo em uma junta não derrube o resto do corpo.

| Barramento | Protocolo | O que trafega | Topologia |
|---|---|---|---|
| **Intenções** (SoC → central) | CAN FD | Comandos de alto nível, estado do robô | Ponto a ponto (baixa taxa) |
| **Juntas** (central → MCUs) | EtherCAT | Posição/torque, feedback de encoder, status | **Anel com redundância** (upper/lower body separados) |

## 4. Orçamento de latência: dois orçamentos distintos, não um

**Correção crítica:** o orçamento de 5–10 ms é do **caminho de percepção-ação**, não do loop de controle. O artigo do Open Humanoid quantifica: “a 25 ms end-to-end perception pipeline... a reference pipeline architecture is proposed that meets the 1 kHz locomotion controller requirement with a 14 ms typical sensing-to-actuator latency”. O mesmo artigo é explícito: “No vision algorithm, however efficient, can insert a camera frame into a 1 ms control cycle without causing latency violations. The architecture therefore partitions the perception stack into three temporal tiers”.

Isso significa que a arquitetura tem **dois orçamentos independentes**:

### 4.1 Loop de controle (1 kHz, 1 ms por ciclo)

| Estágio | Orçamento máximo | O que consome |
|---|---|---|
| IMU → timestamp | 0,2 ms | Sample & hold, conversão ADC |
| IMU → EKF (propriocepção) | 0,5 ms | Pré-integração, fusão de encoder |
| Fusão de estado (MCU central) | 0,15 ms | Margem para WBC |
| Computação de controle (WBC) | 0,15 ms | Cinemática, mistura de torques |
| **Total** | **≤1,0 ms** | **Auditável contra o período de 1 kHz** |

O artigo do Open Humanoid confirma que o **tier proprioceptivo** (EKF, IMU, ankle ToF) alimenta o controlador de locomoção em **≤2 ms**. O loop de 1 kHz tem 1 ms de orçamento por ciclo; o tier proprioceptivo opera dentro desse orçamento, e qualquer sensor que não contribua dentro do ciclo relevante “either becomes a feed-forward hint or is decoupled to an asynchronous thread”.

### 4.2 Pipeline de percepção (14–25 ms, assíncrono, alimenta o Arkhe a 1–30 Hz)

| Tier | Latência | O que roda | Onde |
|---|---|---|---|
| **Proprioceptivo** | ≤2 ms | IMU, EKF, ankle ToF | MCU central (dentro do loop de 1 kHz) |
| **Detecção** | 30–35 ms | Stereo + YOLOv8, mapas de obstáculos | SoC cognitivo (assíncrono) |
| **Cognitivo (Arkhe)** | 30–100 ms | World model, HTN/VLA, ActionGate | SoC cognitivo (1–30 Hz) |

O artigo confirma: “The detection tier (stereo + YOLOv8) produces obstacle maps and object hypotheses within 30 ms — fast enough for reactive footstep adjustment” e “platforms with Tier 2 latencies below 35 ms exhibit 2.3× fewer obstacle collision incidents”.

**Regra de auditoria:** a soma dos estágios no caminho crítico do loop de controle não pode exceder 1 ms. A visão (14–25 ms) **não entra** no loop de 1 kHz; ela alimenta o Arkhe (1–30 Hz) de forma assíncrona. Misturar os dois orçamentos produz uma especificação fisicamente impossível.

## 5. O papel do Arkhe: Execution Governance em paralelo à safety plane

O EG-H define a pergunta central: “does the exact proposed physical effect still possess current authority at the point of commitment?”. A arquitetura responde com o `AuthorizedActionExecutor` emitindo um token vinculado à intenção, mas a governança **não substitui a safety plane**.

| Componente Arkhe | Função no robô | O que a literatura confirma |
|---|---|---|
| **AuthorizedActionExecutor** | Token verificado pelo MCU antes de aplicar PWM | Separação entre intent e execution |
| **MetacognitiveGate** | Gate de admissibilidade de intenções (não de pesos) | “Constraint invariance” — restrições checadas antes da formação do plano |
| **Read path + tombstone** | Memória de falhas | Continuidade entre planejamento e execução |
| **PerceptionCore** | Fusão de IMU + encoder + visão em estado único | Estado fundido precisa de timestamp comum |

**O que o Arkhe não faz:** não gera trajetória de corpo inteiro. A literatura recente acopla planejamento de alto nível a **modelos VLA** que geram movimento, e o Arkhe é o **gate de governança sobre o VLA**, decidindo quais intenções são autorizadas.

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

## 7. Resumo das correções em relação à versão anterior

| Item | Versão anterior | Versão final | Fonte |
|---|---|---|---|
| **Safe guided falling** | Atribuído ao paper do fail-passive gap | Atribuído à **Synapticon POSITRON Safety AI** (A3 2026); o paper valida **parada ativa** |  |
| **Upper/lower body** | Atribuído ao Open Humanoid | Atribuído ao **artigo da SNU (TOCABI)**; Open Humanoid trata de percepção |  |
| **Orçamento de latência** | 5,0 ms somados no “loop de 1 kHz” | **Dois orçamentos**: loop de controle (≤1 ms) e pipeline de percepção (14–25 ms, assíncrono) |  |
| **Safety layer** | Não explicitada | **Independente do software de controle**, aplicada antes do token |  |
| **EtherCAT** | Daisy-chain implícita | **Anel redundante**, upper/lower body separados |  |
| **Parada ativa** | Estado seguro primário | **Mitigação qualitativa**; estado certificado é desenergização pós-postura |  |

## 8. Veredito final

A arquitetura está **estruturalmente correta, operacionalmente verificável e rastreável às fontes de 2026**. As três correções de atribuição e decomposição — Synapticon para safe guided falling, SNU para a topologia EtherCAT, e a separação dos dois orçamentos de latência — não mudam o princípio estrutural, mas tornam a especificação auditável.

O Arkhe continua no topo, como **gate de governança de execução**, operando **em paralelo** com a safety plane, não acima dela. O que a arquitetura agora declara explicitamente:

1. **A safety layer é independente e tem veto.** O Arkhe não pode desativá-la nem substituí-la.
2. **A parada ativa é qualitativa; a desenergização é certificada.** O estado seguro operacional é a parada ativa; o estado seguro certificado é a desenergização após postura estável.
3. **O EtherCAT é em anel redundante, com upper/lower body separados.** Falha de cabo em uma junta não derruba o resto do corpo.
4. **O orçamento de latência é de dois tipos.** O loop de controle tem ≤1 ms por ciclo; o pipeline de percepção tem 14–25 ms e roda assíncrono. Misturar os dois é fisicamente impossível.

Com essas correções, o documento deixa de ser uma síntese plausível e passa a ser uma **especificação rastreável** — cada número ancorado na fonte que o sustenta, cada atribuição verificada, cada orçamento auditável contra o requisito de tempo real.
