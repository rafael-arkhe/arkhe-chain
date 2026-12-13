# Ativos embarcados e compilação obsoleta

Trate um binário que embarca ativos obsoletos como uma classe de bugs de corretude. Um build
bem-sucedido não estabelece qual revisão de migração/schema/vetor ele contém.

- Macros literais Rust `include!`, `include_str!` e `include_bytes!` são rastreadas pelo `rustc`.
  Fixtures existentes de vetores golden usam esse mecanismo; um `build.rs` extra não é
  necessário apenas porque o arquivo é um vetor canônico ou schema JSON.
- Descoberta por proc-macro de um diretório, como `sqlx::migrate!`, deve ter `build.rs`
  emitindo `cargo:rerun-if-changed` para o diretório (ou um diretório envolvente).
  Monitorar apenas os arquivos existentes deixa de detectar arquivos de migração recém-adicionados
  ou removidos.
- Scripts de build e geradores externos que leem schemas/vetores devem declarar suas entradas,
  gerador/configuração e variáveis de ambiente relevantes usando diretivas de dependência Cargo,
  ou executar o gerador explicitamente antes dos builds. Essas dependências exigem revisão quando
  o gerador muda.
- Novos caminhos de macro não literais exigem estender explicitamente a auditoria de dependências;
  eles não podem escapar silenciosamente da verificação. Ativos existentes devem ser regenerados
  e verificados independentemente contra seus bytes registrados após alterações.

`scripts/check_embedded_assets.py` varre crates ativos do workspace em busca de macros literais
de inclusão e macros de migração. Ele verifica existência, reconhece rastreamento do compilador,
exige monitoramento de diretório para migrações e rejeita caminhos não literais não suportados.
`scripts/check_architecture.py` inclui este portão, portanto o workflow local existente o executa.
Trata-se de uma auditoria limitada de código-fonte, não de um parser Rust nem de uma prova de
comportamento arbitrário de proc-macros/geradores de terceiros.

Testes de regressão cobrem monitoramentos ausentes, monitoramentos de diretório com arquivos
recém-adicionados, monitoramentos insuficientes por arquivo, fixtures de inclusão ausentes e
caminhos dinâmicos não suportados. O portão independente de regeneração de vetores golden
permanece uma verificação separada.
