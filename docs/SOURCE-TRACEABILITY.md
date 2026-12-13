# Rastreabilidade de Origem

Este ambiente deriva do rascunho fornecido do Arkhe e da linha de base revisada do
Arkhe Work Environment.

Compromissos arquiteturais derivados da origem:
- a cognição é substituível e não tem autoridade;
- `WorkerExecutionRecord` é a fronteira entre cognição e kernel;
- a contenção é fail-closed;
- a cognição nunca escreve diretamente no WormGraph;
- a cognição nunca detém autoridade de assinatura;
- a memória preserva a trajetória;
- propostas de aprendizado exigem evidência e rollback;
- a empresa é prevista como cliente zero;
- Work Environment é o termo defensável de produto; AGI permanece uma alegação empírica.

Este repositório materializa esses contratos como um ambiente de referência. Ele não
promove silenciosamente alegações de design a prova empírica.
