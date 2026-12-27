# ADR-017: Limites de Escala do Consenso BFT em Governança Multi-Agente

Origem legada: `p2p/docs/adr/ADR-004-bft-limits.md`.

## Contexto
O algoritmo BFT (OpenCLAW-P2P) é excelente para quórum em enxames locais (ex: 20 nós finalizam em 60s com até 20% de nós bizantinos), mas degrada quadraticamente em escala global.

## Decisão
Restringir o BFT a propostas críticas e grupos locais de governança. Para tráfego de alta taxa de transferência e liquidação contínua, utilizar o DAG Mysticeti do Hyperspace.

## Consequências
- Separação clara entre liquidação de inferência (DAG) e decisões deliberativas de governança (BFT).

## Contexto Geopolítico, Histórico e de Sistemas de Poder

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Enxames locais de governança e nós validadores distribuídos entre jurisdições distintas sujeitos a ordens de desligamento ou censura de rede. | Bloqueio simultâneo de operadores em uma jurisdição reduzindo o quórum abaixo do limiar de vivacidade. | Tolerância bizantina local (até 20% de nós bizantinos) e desacoplamento da liquidação contínua em DAG (Hyperspace/Mysticeti). |
| **Adversários Estatais e Captura Institucional** | Coerção coordenada de operadores, ataques Sybil financiados por atores estatais/corporativos ou conluio de validadores em comitês BFT pequenos. | Captura de quórum deliberativo para aprovar propostas maliciosas ou paralisar decisões críticas de governança. | Restrição do BFT exclusivamente a propostas críticas e grupos locais auditáveis; exige controles anti-Sybil e rotação de quórum na camada de governança. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Concentração de nós do quórum BFT em poucos provedores de nuvem (AWS/GCP/Azure) ou ASNs sujeitos a sanções e bloqueios administrativos. | Corte abrupto de conectividade ou encerramento de contas de nuvem causando perda coordenada de quórum. | Topologia P2P (OpenCLAW-P2P) sem coordenador central obrigatório e separação do plano de dados de alta taxa de transferência (DAG). |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Tendência histórica à oligarquização de comitês deliberativos pequenos versus degradação quadrática de consenso BFT em escala global. | Cristalização de elites validadoras concentrando poder decisório sobre participantes periféricos da rede. | Separação estrutural de poderes entre deliberação restrita (BFT) e liquidação escalável (DAG), mantendo limites de escala explícitos e auditáveis. |
