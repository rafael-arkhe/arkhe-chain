# Adaptador Local Tucano QVAC (`integrations/tucano-qvac`)

Adaptador local de inferência assistiva GGUF/QVAC governado por resumo criptográfico fixado em [`config.json`](config.json). Em conformidade com `ADR-001`, toda saída gerada pelo modelo é tratada estritamente como **proposta não assinada** (`authority: false`), sem acesso a chaves de governança nem escrita direta no `WormGraph`.

## Estrutura

- `config.json`: pinos locais de porta, modelo e digest `qvacBlake3`.
- `src/adapter.mjs`: validador de configuração e construtor de envelope de proposta sem autoridade.
- `scripts/bootstrap-local.mjs`: inicializador portátil do diretório `local/real-smoke/state` (ignorado pelo Git).
- `tests/adapter.test.mjs`: testes de validação de digest e bloqueio fail-closed.
