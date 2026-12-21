# {{project-name}}

{{description}}

## Conteúdo do Template Canônico (`templates/rust-crate`)

- `Cargo.toml`: manifesto mínimo herdando `version`, `edition` e `license` do workspace raiz (sem `[workspace]` próprio) e declarando metadados `[package.metadata.arkhe]` (`owner_repo`, `layer`, `registry_section`).
- `src/lib.rs`: verificação básica (`healthcheck`) e contrato inicial *fail-closed* com testes unitários.
- `tests/contract.rs`: teste de integração consumidor que falha se a invariante *fail-closed* do contrato for removida.
- `hooks/post-gen.rhai`: registra automaticamente o crate em `Cargo.toml` e `architecture-registry.toml` via `scripts/scaffold_register.py`.

## Desenvolvimento Local

Este crate pertence ao workspace Cargo unificado na raiz de `rafael-arkhe/arkhe-chain` e foi gerado via `cargo-generate` (`python3 scripts/scaffold.py rust`, sobre `templates/rust-crate`).

```bash
cargo test -p {{project-name}} --locked
cargo clippy -p {{project-name}} --all-targets --locked -- -D warnings
```

Para CI reutilizável, acione `.github/workflows/reusable-rust-service-ci.yml` fixado por SHA de commit de 40 caracteres:

```yaml
jobs:
  meu-servico-ci:
    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-rust-service-ci.yml@<SHA-40-CARACTERES>
    with:
      package: {{project-name}}
      features: ""
      working_directory: "."
```
