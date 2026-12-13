# Ativos embutidos e compilação obsoleta

Trate um binário que embute ativos obsoletos como uma classe de bugs de correção. Um build
bem-sucedido não estabelece qual revisão de migração/esquema/vetor ele contém.

- Macros literais Rust `include!`, `include_str!` e `include_bytes!` são rastreadas pelo `rustc`.
  Fixtures existentes de vetores golden usam esse mecanismo; um `build.rs` extra não é
  necessário apenas porque o arquivo é um vetor canônico ou esquema JSON.
- Descoberta por proc-macro de um diretório, como `sqlx::migrate!`, deve fazer `build.rs`
  emitir `cargo:rerun-if-changed` para o diretório (ou um diretório pai).
  Observar apenas os arquivos existentes perde arquivos de migração recém-adicionados/removidos.
- Scripts de build e geradores externos que leem esquemas/vetores devem declarar
  suas entradas, gerador/configuração e variáveis de ambiente relevantes usando
  diretivas de dependência Cargo, ou executar o gerador explicitamente antes dos builds.
  Essas dependências precisam de revisão quando o gerador mudar.
- Novos caminhos de macro não literais exigem estender explicitamente a auditoria de dependências;
  eles não devem escapar silenciosamente da verificação. Ativos existentes devem ser regenerados
  e verificados independentemente contra seus bytes registrados após alterações.

`scripts/check_embedded_assets.py` varre crates ativos do workspace em busca de macros literais de inclusão
e macros de migração. Ele verifica existência, reconhece rastreamento do compilador,
exige observação de diretório para migrações e rejeita caminhos não literais não suportados.
`scripts/check_architecture.py` inclui esse portão, de modo que o fluxo local existente
o executa. Trata-se de uma auditoria delimitada de código-fonte, não de um parser Rust nem de prova de comportamento
arbitrário de proc-macro/gerador de terceiros.

Testes de regressão cobrem observações ausentes, observações de diretório com arquivos recém-adicionados,
observações insuficientes por arquivo, fixtures de inclusão ausentes e caminhos dinâmicos não suportados.
O portão independente de regeneração de vetores golden permanece uma verificação separada.
