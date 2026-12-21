# {{project-name}}

{{description}}

## Desenvolvimento Local

Este crate pertence ao workspace Cargo unificado na raiz de `rafael-arkhe/arkhe-chain` e foi gerado via `cargo-generate` (`templates/rust-crate`).

```bash
cargo test -p {{project-name}} --locked
cargo clippy -p {{project-name}} --all-targets --locked -- -D warnings
```
