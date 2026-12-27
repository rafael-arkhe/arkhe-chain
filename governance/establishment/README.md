# Estabelecimento — Alinhamento AACA-EST-001

> Versão em inglês disponível em [README.en.md](README.en.md).

Este diretório ancora a camada de aceitação do **AACA-AGI-ASI-ESTABLISHMENT-PROTOCOL**
(`AACA-EST-001 v1.1-draft`, fail-closed) dentro do `arkhe-chain`,
alinhada ao repositório completo do Arkhe (painel fullstack v12.1.0 + suítes do kernel).

## Conteúdo deste diretório

| Arquivo | Papel |
|:---|:---|
| `AACA-EST-001-claim-contract.json` | Contrato de Reivindicação EV-01 v1.0.0 — definição versionada da reivindicação, escopo, condições e critérios (Bloco 0) |
| `block0-assessments.json` | Retrato de avaliação do Bloco 0: 19/20 PASS com evidências, verificação `B0-20` (revisão independente) **NOT_RUN** — G0 permanece INCOMPLETE por projeto |
| `sweep-evidence.json` | Evidência candidata EV-14: varredura semente×defeito, 24/24 células em conformidade (`ADV-14`: Guarda anti-pickle contra gadgets de desserialização disfarçados) |

## Regra de promoção (fail-closed)

`ESTABLISHED(C,S,E) iff D ∧ V ∧ R ∧ I ∧ G ∧ X ∧ A ∧ P ∧ Q` — avaliada pelos
portões sequenciais G0–G6. Uma única falha crítica bloqueia a promoção; sem
veredito manual; sem atalho AGI→ASI (EST-I09). Veredito atual:
**AGI NOT_ESTABLISHED · ASI NOT_ESTABLISHED**.

## Alinhamento com este repositório

- **G0** ↔ ativação da política G0 do `arkhe-gate` + este contrato de reivindicação
- **G1** ↔ limiares do `arkhe-gate` X=0.10 delta_R=0.05 tau=0.01 + registro de benchmarks
- **G2** ↔ capacidades tau da v12 + cobertura da bateria de testes
- **G3** ↔ autonomia do pipeline v12 + ciclo de vida P6
- **G4** ↔ adjudicação de revisão v12 + verificabilidade P4-P7
- **G5** ↔ replicação da varredura + verificador independente (suítes do kernel)
- **G6** ↔ diário de governança (registro imutável MMR) + atestação assinada

## Painel ao vivo

- Painel: <https://arkhe-governance-ncgq.zai-ai.site/#agi>
- API: `GET /api/v12/establishment` (estado do protocolo e avaliações fixadas por digest)
