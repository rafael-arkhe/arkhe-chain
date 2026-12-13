# Rastreabilidade de Origem

Este ambiente deriva do rascunho Arkhe fornecido e da linha de base revisada
do Arkhe Work Environment.

Compromissos arquiteturais derivados da fonte:
- a cognição é substituível e não autoritativa;
- `WorkerExecutionRecord` é a fronteira entre cognição e kernel;
- a contenção é fail-closed;
- a cognição nunca escreve diretamente no WormGraph;
- a cognição nunca detém autoridade de assinatura;
- a memória preserva a trajetória;
- propostas de aprendizado exigem evidência e rollback;
- a empresa é prevista como cliente zero;
- Work Environment é o termo de produto defensável; AGI permanece uma alegação empírica.

Este repositório materializa esses contratos como ambiente de referência. Ele não
eleva silenciosamente alegações de projeto à condição de prova empírica.
