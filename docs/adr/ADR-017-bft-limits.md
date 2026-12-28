# ADR-017 — Limites de Escala do Consenso BFT em Governança Multiagente

Status: Aceito
Data: 2026-11-01
Escopo: GLOBAL (P2P)
Reversibilidade: 1-way

Origem legada: `p2p/docs/adr/ADR-004-bft-limits.md`.

## Contexto

O consenso BFT (`OpenCLAW-P2P`) oferece finalidade forte e tolerância a falhas bizantinas em enxames locais de tamanho controlado (por exemplo, 20 nós finalizam em ~60s suportando até 20% de nós bizantinos). Contudo, a complexidade de comunicação do BFT degrada quadraticamente ($O(n^2)$) com o número de participantes, tornando inviável utilizá-lo para tráfego global de alta taxa de transferência e liquidação contínua de inferências.

## Decisão

Separar estritamente o plano deliberativo de governança do plano de liquidação de inferência:

- Restringir o consenso **BFT (`OpenCLAW-P2P`)** a propostas críticas e comitês/grupos locais de governança com cardinalidade limitada.
- Utilizar o **DAG Mysticeti do Hyperspace** para tráfego de alta taxa de transferência, ordenação assíncrona e liquidação contínua de inferência.
- Rejeitar (*fail-closed*) qualquer configuração que tente escalar o comitê BFT acima dos limites validados de quórum sem revisão formal de latência e segurança.

## Alternativas Rejeitadas

- **Usar BFT global único para governança e liquidação de inferência:** rejeitada porque a sobrecarga quadrática $O(n^2)$ satura largura de banda e latência assim que o conjunto de validadores cresce além de dezenas de nós.
- **Usar exclusivamente DAG sem camada BFT dedicada para governança crítica:** rejeitada porque decisões deliberativas de alto impacto (como atualização de parâmetros constitucionais ou quarentena de agentes) exigem finalidade determinística e quórum explícito auditável.

## Premissas & Incertezas

- **Premissas verificadas:** protocolos BFT clássicos escalam em $O(n^2)$ de mensagens por rodada; em grupos de ~20 nós o envelope de 60s com até 20% de falhas bizantinas é empiricamente atingível.
- **Incertezas declaradas:** o ponto exato de saturação da rede sob partições adversariais ou latências intercontinentais heterogêneas depende de benchmarks contínuos da camada `arkhe-agi-p2p` / Hyperspace.

## Tensões / Paradoxos Aceitos

- **Simplicidade de protocolo único vs. especialização por plano (BFT + DAG):** manter dois mecanismos de consenso aumenta a complexidade operacional e a superfície de acoplamento entre planos, mas é necessário para conciliar finalidade deliberativa forte com alta vazão de inferência.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** latência de finalidade BFT em comitês locais exceder 60s em regime nominal, ou o DAG Mysticeti apresentar divergência de segurança sob testes de partição e equivocação.
- **Gatilho de revisão:** necessidade de comitês de governança >50 nós, falha nos testes de contenção BFT (`contain-bft-openclaw-quorum`), ou revisão anual em `2027-11-01`.

## Responsável pela Revisão

- **Equipe responsável:** Consenso P2P & Governança Multiagente (`p2p` / `arkhe-agi-p2p`), com revisão anual.

## Consequências

- **Positivas:** separação arquitetural clara entre liquidação de inferência de alta vazão (DAG) e decisões deliberativas críticas de governança (BFT); previne colapso de latência por explosão quadrática.
- **Negativas / Riscos:** exige contratos explícitos de ponte entre decisões finalizadas em BFT e sua aplicação no plano DAG, além de monitoramento independente dos dois mecanismos.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** nenhum protocolo de consenso simultaneamente maximiza descentralização irrestrita, finalidade imediata e vazão global sem particionar responsabilidades.
- **Steelman da melhor alternativa rejeitada:** adotar um único consenso baseado em DAG certificado (como Mysticeti para tudo) simplificaria o código e reduziria a base confiável, mas obscureceria o quórum explícito de governança em comitês pequenos.
- **Pre-mortem:** (1) dessincronização de época entre decisões BFT e estado do DAG permitir execução com política obsoleta (35%); (2) conluio acima de 20% em comitê local pequeno comprometer proposta crítica (30%); (3) regressão de latência sob partição de rede travar governança (20%).
- **Efeitos de segunda ordem:** incentiva o dimensionamento explícito de comitês e a automação de testes de partição/equivocação em CI.
- **Gatilho objetivo de revisão:** violação do SLO de finalidade de 60s em comitê local ou ampliação do limite de participantes do quórum BFT.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Enxames locais de governança e nós validadores distribuídos entre jurisdições distintas sujeitos a ordens de desligamento ou censura de rede. | Bloqueio simultâneo de operadores em uma jurisdição reduzindo o quórum abaixo do limiar de vivacidade. | Tolerância bizantina local (até 20% de nós bizantinos) e desacoplamento da liquidação contínua em DAG (Hyperspace/Mysticeti). |
| **Adversários Estatais e Captura Institucional** | Coerção coordenada de operadores, ataques Sybil financiados por atores estatais/corporativos ou conluio de validadores em comitês BFT pequenos. | Captura de quórum deliberativo para aprovar propostas maliciosas ou paralisar decisões críticas de governança. | Restrição do BFT exclusivamente a propostas críticas e grupos locais auditáveis; exige controles anti-Sybil e rotação de quórum na camada de governança. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Concentração de nós do quórum BFT em poucos provedores de nuvem (AWS/GCP/Azure) ou ASNs sujeitos a sanções e bloqueios administrativos. | Corte abrupto de conectividade ou encerramento de contas de nuvem causando perda coordenada de quórum. | Topologia P2P (OpenCLAW-P2P) sem coordenador central obrigatório e separação do plano de dados de alta taxa de transferência (DAG). |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Tendência histórica à oligarquização de comitês deliberativos pequenos versus degradação quadrática de consenso BFT em escala global. | Cristalização de elites validadoras concentrando poder decisório sobre participantes periféricos da rede. | Separação estrutural de poderes entre deliberação restrita (BFT) e liquidação escalável (DAG), mantendo limites de escala explícitos e auditáveis. |

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
