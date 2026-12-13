# Arkhe Stylus MetacognitiveGate (Ed25519 + Ponto Fixo)

Crate Rust independente para **Arbitrum Stylus** (isolado do workspace raiz de `arkhe-chain` e sem qualquer dependência de `arkhe-core`) que consolida em um único contrato WASM:

1. **Verificação criptográfica Ed25519 estrita** (`ed25519-compact`, `no_std`, `opt_size`) antes de qualquer mutação de estado ou chamada externa a `ModelRegistry.sol`;
2. **Invariantes MG-1 a MG-7 do `MetacognitiveGate`** em aritmética inteira determinística de ponto fixo (`FIXED_SCALE = 1_000_000`, zero `f64`);
3. **Ledger append-only on-chain** com `proof_hash` determinístico de 32 bytes (SHA-512 truncado a 256 bits, compartilhando o núcleo SHA-512 do Ed25519);
4. **Registro append-only de versões** em `ModelRegistry.sol` via `registerVersion(bytes32,address)`.

## Compilação, otimização e verificação

```bash
# Testes unitários nativos (Ed25519, MG-1..MG-7, orçamento cumulativo e payload externo)
cargo test

# Lint e formatação
cargo clippy --all-targets -- -D warnings
cargo fmt --check

# Exportação da interface Solidity (ABI)
cargo stylus export-abi

# Build WASM release + otimização wasm-opt (< 24 KiB comprimido)
cargo build --lib --release --target wasm32-unknown-unknown
wasm-opt -Oz --converge --strip-debug --strip-producers \
  --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int \
  target/wasm32-unknown-unknown/release/arkhe_stylus_metacognitive_gate.wasm \
  -o target/wasm32-unknown-unknown/release/arkhe_stylus_metacognitive_gate.opt.wasm

# Verificação de tamanho e compatibilidade Stylus
cargo stylus check --wasm-file target/wasm32-unknown-unknown/release/arkhe_stylus_metacognitive_gate.opt.wasm -e <RPC_URL>
```

## Validação cruzada com Python / JAX

Para validar um JSON de proposta exportado por `LifelongProjector` ou `arkhe-rsi-jax/arkhe_chain_bridge.py` diretamente no motor de ponto fixo Rust:

```bash
ARKHE_STYLUS_PROPOSAL_JSON=/caminho/para/proposta.json cargo test validates_external_python_or_jax_proposal_json_if_provided -- --nocapture
```
