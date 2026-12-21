# Template Mínimo de Serviço Rust (`templates/rust-service`)

Este diretório fornece o caminho canônico (*golden path*) para criar novos crates/serviços Rust no workspace unificado de `rafael-arkhe/arkhe-chain` (ou em repositórios consumidores como `rafael-arkhe/quadratic-agi`).

## Conteúdo

- `Cargo.toml`: manifesto mínimo herdando `version`, `edition` e `license` via `workspace = true` (sem declarar `[workspace]` próprio).
- `src/lib.rs`: contrato inicial *fail-closed* com testes unitários.
- `tests/contract.rs`: teste de integração consumidor que falha se a invariante do contrato for removida.
- `architecture-registry.entry.toml`: modelo de registro em `architecture-registry.toml`.

## Como instanciar

1. Copie `templates/rust-service/` para a camada apropriada (por exemplo, `orchestration/arkhe-meu-servico/`).
2. Substitua os marcadores `{{service_name}}`, `{{service_crate}}`, `{{service_description}}`, `{{canonical_path}}`, `{{min_rev}}` e `{{layer}}`.
3. Adicione o caminho do novo crate em `[workspace].members` no `Cargo.toml` raiz e atualize o `Cargo.lock`.
4. Adicione a entrada correspondente em `architecture-registry.toml` usando `architecture-registry.entry.toml` como referência.
5. Acione o workflow reutilizável `.github/workflows/reusable-rust-service-ci.yml` fixado por SHA de commit de 40 caracteres:

```yaml
jobs:
  meu-servico-ci:
    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-rust-service-ci.yml@<SHA-40-CARACTERES>
    with:
      package: arkhe-meu-servico
      features: ""
      working_directory: "."
```
