# {{project-name}}

{{description}}

## Conteúdo do Template Canônico (`templates/rust-crate`)

- `Cargo.toml.liquid` (renderizado para `Cargo.toml` pelo `cargo-generate`): manifesto mínimo herdando `version`, `edition` e `license` do workspace raiz (sem `[workspace]` próprio), declarando metadados `[package.metadata.arkhe]` (`owner_repo`, `layer`, `registry_section`) e `proptest.workspace = true` em `[dev-dependencies]`, mantendo `cargo-fuzz` opcional (`enable_fuzz` em `cargo-generate.toml`).
- `src/lib.rs`: verificação básica (`healthcheck`), diretrizes de API Rust (`#![deny(missing_docs, missing_debug_implementations)]`, `#[non_exhaustive]` em `ServiceError`, `ServiceRequest` e `ServiceResponse`) e contrato inicial *fail-closed* com testes unitários.
- `tests/contract.rs`: teste de integração consumidor com `proptest!` que falha se a invariante *fail-closed* do contrato for removida ou enfraquecida.
- `hooks/post-gen.rhai`: registra automaticamente o crate em `Cargo.toml` e `architecture-registry.toml` via `scripts/scaffold_register.py`.

## Desenvolvimento Local

Este crate pertence ao workspace Cargo unificado na raiz de `rafael-arkhe/arkhe-chain` e foi gerado via `cargo-generate` (`python3 scripts/scaffold.py rust`, sobre `templates/rust-crate`).

```bash
cargo test -p {{project-name}} --locked
cargo clippy -p {{project-name}} --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked -p {{project-name}}
```

## Fuzzing (`cargo-fuzz`)

Para parsers binários, decodificadores ou fronteiras de entrada não confiáveis, registre um novo alvo em `fuzz/Cargo.toml` (pacote `arkhe-chain-fuzz` com `cargo-fuzz = true`):

1. Adicione `{{project-name}}.workspace = true` (ou `path = "..."`) em `[dependencies]` de `fuzz/Cargo.toml`.
2. Declare um novo bloco `[[bin]]` em `fuzz/Cargo.toml`:

```toml
[[bin]]
name = "{{crate_name}}_parser"
path = "fuzz_targets/{{crate_name}}_parser.rs"
test = false
doc = false
bench = false
```

3. Crie `fuzz/fuzz_targets/{{crate_name}}_parser.rs` seguindo o padrão dual (`#[cfg(feature = "libfuzzer")]` com `libfuzzer_sys::fuzz_target!` e `#[cfg(not(feature = "libfuzzer"))]` para *smoke-test* determinístico).
4. Valide localmente o *smoke-test* em Rust estável e, quando necessário, execute o fuzzer com `cargo-fuzz`:

```bash
cargo build --locked -p arkhe-chain-fuzz --bin {{crate_name}}_parser
cargo run --locked -p arkhe-chain-fuzz --bin {{crate_name}}_parser
cargo +nightly fuzz run {{crate_name}}_parser --features libfuzzer
```

Para CI reutilizável, acione `.github/workflows/reusable-rust-service-ci.yml` fixado por SHA de commit de 40 caracteres (informando `fuzz_target` opcionalmente quando houver alvo registrado em `fuzz/Cargo.toml`):

```yaml
jobs:
  meu-servico-ci:
    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-rust-service-ci.yml@<SHA-40-CARACTERES>
    with:
      package: {{project-name}}
      features: ""
      working_directory: "."
      fuzz_target: ""
```
