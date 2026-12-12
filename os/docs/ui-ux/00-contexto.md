# 00 — Contexto do Sistema

## O que o Arkhe OS é
O **Arkhe OS** é um sistema operacional de verificação universal de artefatos. Ele valida e integra módulos SquashFS, artefatos de IA (`safetensors`, `GGUF`, `ONNX`), pacotes e identidades. Toda integração exige uma cadeia de proveniência auditável e resistente a adversários com controle de rede e armazenamento.

## Camadas Expostas na UI
1. **Verificação (4 gates):** Sanitização, Hash, Assinatura e Inclusão.
2. **WormGraph:** Ledger append-only de eventos criptográficos encadeados.
3. **Orquestração de Inferência:** Contexto, roteamento e núcleo do modelo de IA.
4. **Cognição:** Avaliação de regras de política e regras de sistema.
5. **Execução:** Escopos isolados de processamento.
6. **Governança:** Quórum 4/7 para decisões do sistema.

## Estados Honestos (Enum Canônico)
Os únicos seis estados válidos em toda a interface são:
- `Verified`: Artefato totalmente validado.
- `Partial`: Verificação parcial ou dados incompletos.
- `Failed`: Falha explícita na verificação.
- `Nonexistent`: Verificação não executada ou recurso ausente.
- `Pending`: Operação em andamento.
- `Blocked`: Acesso ou execução bloqueados por política ou ausência de trust anchor.

Traduções ou sinônimos ("OK", "Good", "Error") são proibidos para preservar a auditabilidade.

## Invariantes Visíveis
- `INV-AI-08`: Sem trust anchor configurada, a inferência é bloqueada imediatamente.
- `INV-AI-09`: Custo superior ao orçamento bloqueia a operação antes do processamento.
- `INV-AI-10`: Modelo não verificado não recebe tráfego de inferência.
- `INV-REPLAY-04`: Entradas expiradas na cache de replay são rejeitadas na consulta.
- `INV-EXEC-04`: Falha na criação do escopo isolado resulta em encerramento seguro (fail-closed).
- `INV-META-01`: Todo artefato com nome indicando verificação deve ter capacidade real de falhar.

## Perfis de Usuário
1. **Operador (80%):** Monitora o estado contínuo, verifica artefatos e responde a alertas de integridade. Utiliza Web Dashboard e Mobile Monitor.
2. **Auditor (15%):** Investiga incidentes, valida provas criptográficas e inspeciona o WormGraph em profundidade. Utiliza Web Dashboard em modo forense.
3. **Desenvolvedor (5%):** Integra módulos, desenvolve extensões e automatiza rotinas de verificação. Utiliza CLI e MCP Server.
