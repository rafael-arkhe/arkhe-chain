# SADI-ABIN v5 — Relatório Consolidado de Benchmarks e Validação

**Data:** `2026-12-20`  
**Versão:** `5.0.0-draft`  
**Classificação τ:** `TLC_VERIFIED_SAFETY_AND_LIVENESS_3REQS / REFERENCE_PROTOTYPE_VERIFIED / NOT_HOMOLOGATED_FOR_PRODUCTION`

## Sumário Executivo

O **SADI-ABIN v5** consolida arquitetura, verificação formal TLA+ (`TLC_VERIFIED` para 1, 2 e **3 requisições concorrentes com *safety* + *liveness* sem simetria**), JSON Schema Draft 2020-12 e **7/7 fases** do roadmap criptográfico implementadas, testadas (`42/42 PASS`) e medidas em `--release` no crate [`crates/sadi-abin-afir-verifier`](file:///d:/arkhe/crates/sadi-abin-afir-verifier/README.md).

## 1. Especificação e Schema
- **Especificação:** [SADI-ABIN-v5-draft.md](file:///d:/arkhe/docs/specs/SADI-ABIN-v5-draft.md) (22 seções, `I-ABIN-01..33`; `07` `[REFUTADO]`, `09`/`26` `RESERVED`).
- **Schema JSON:** [sadi-abin-afir-v5.schema.json](file:///d:/arkhe/schemas/sadi-abin-afir-v5.schema.json) (Draft 2020-12, `30` propriedades, `18` obrigatórias, zero *drift*).
- **Roadmap:** [crypto-implementation.md](file:///d:/arkhe/docs/roadmap/crypto-implementation.md).

## 2. Verificação Formal (TLA+ / TLC2)

Ferramenta: `TLC2 Version 2026.12.16.022133` (`Eclipse Adoptium JDK 21.0.11`).

| Modelo | Estados gerados | Estados distintos | Profundidade | Tempo | Erros | Propriedades |
|---|---:|---:|---:|---:|---:|---|
| [SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla) (1 req) | `1.047` | `622` | `9` | `1s` | `0` | `Safety`, `EventuallyTerminal` |
| [SadiAbinConcurrent.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent.tla) (2 reqs, `MaxConcurrentHitl=1`) | `24.669` | `9.556` | `16` | `2s` | `0` | `Safety`, `NoInterference`, `ConsistentGrant`, `IsolatedHitl`, `HitlBounded`, `AuditMonotonicity`, `MmrLengthMatchesLogged`, `EventuallyAllTerminal`, `AuditCatchesUp` |
| [SadiAbinConcurrent3.cfg](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent3.cfg) (3 reqs, `SYMMETRY Permutations(ReqIds)`, `MaxConcurrentHitl=1`) | `495.241` | `138.521` | `23` | `2s` | `0` | 7/7 invariantes de segurança (`Safety`, `NoInterference`, `ConsistentGrant`, `IsolatedHitl`, `HitlBounded`, `AuditMonotonicity`, `MmrLengthMatchesLogged`) |
| [SadiAbinConcurrent3Liveness.cfg](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent3Liveness.cfg) (3 reqs, **sem simetria**, `V01`, `MaxConcurrentHitl=1`) | `2.896.925` | `813.790` | `23` | `1m20s` | `0` | **9/9:** 7/7 *safety* + `EventuallyAllTerminal` + `AuditCatchesUp` |

*(Nota: o run `V01` de 3 reqs **não** usa `SYMMETRY`, garantindo verificação temporal/liveness matematicamente sã no TLC; `1.627.580` estados distintos no espaço produto verificados em `28s`, probabilidade estimada de colisão `9.2E-8` otimista / `6.3E-9` fingerprints reais.)*

*(Nota: na 1ª execução do modelo de 1 req, o TLC detectou deadlock nos estados terminais, corrigido com a ação `Terminal` + `WF_vars(Next)`.)*

## 3. Ambiente de Benchmark
- **CPU:** `Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz`
- **RAM:** `31.8 GB`
- **SO:** `Windows 11`
- **Compilador:** `rustc 1.96.0 (ac68faa20 2026-05-25)`
- **Perfil:** `--release`

## 4. Resultados Medidos

### 4.1 Baseline Estrutural e Monitor ([bench_afir.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/examples/bench_afir.rs))
- `verify_afir` (estrutural, pré-ML-DSA-65): **`16.86 µs/op`** (`59.300 ops/s`)
- `compute_autonomy_state` (`B02`): **`0.018 µs/op`** (`55.205.918 ops/s`)
- `topology_monitor_2req`: **`3.63 µs/op`** (`275.128 ops/s`)

### 4.2 F1 — ML-DSA-65 (`FIPS 204`, [crypto.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/crypto.rs))
- Crate: `ml-dsa = "0.1.3"` (Rust puro, sem FFI)
- Tamanhos reais: assinatura `3.309 B`, chave pública `1.952 B`
- `ml_dsa_65_sign`: **`1.096 ms/op`** (`912.5 ops/s`)
- `ml_dsa_65_verify`: **`0.258 ms/op`** (`3.873 ops/s`)
- Testes: `3/3 PASS` (verificação real, *byte-flip*, chave errada)

### 4.3 F2 — COSE_Sign1 + CBOR (`RFC 9052 / 9942`, [cose.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/cose.rs))
- Crates: `coset = "0.4.2"`, `ciborium = "0.2.2"` (`alg = -49`, `content_type = "application/afir+cbor"`)
- Tamanho do envelope: `15.465 B` → **`4.939 B`** (**-68,1%** após deduplicação de assinatura)
- `cose_wrap_afir`: **`1.550 ms/op`** (`645.0 ops/s`)
- `cose_unwrap_afir`: **`0.258 ms/op`** (`3.878 ops/s`)
- Testes: `4/4 PASS` (round-trip compacto `< 6 KB`, chave errada, payload adulterado, headers)

### 4.4 F3 — ECVRF (`RFC 9381`, suite `0x03`, [ecvrf.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/ecvrf.rs))
- Crates: `curve25519-dalek = "4"`, `sha2` (SHA-512, TAI, nonce determinístico RFC 8032, prova `80 B`)
- `ecvrf_prove`: **`0.137 ms/op`** (`7.277 ops/s`)
- `ecvrf_verify`: **`0.174 ms/op`** (`5.732 ops/s`)
- `spot_check_10/1k`: **`6.524 µs/op`** (`153.272 ops/s`)
- Testes: `5/5 PASS` (prove/verify + round-trip 80 B, alpha errado, chave errada, determinismo, range)

### 4.5 F4 (PoC) — ZKP Pedersen + Σ (`I-ABIN-06a` / `I-ABIN-16`, [zkp.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/zkp.rs))
- Implementação: compromissos de Pedersen + Fiat-Shamir em Rust puro (sem *trusted setup*)
- `zkp_06a_prove`: **`0.285 ms/op`** (`3.513 ops/s`) · `zkp_06a_verify`: **`0.157 ms/op`** (`6.376 ops/s`)
- `zkp_16_prove`: **`2.143 ms/op`** (`467 ops/s`) · `zkp_16_verify`: **`1.754 ms/op`** (`570 ops/s`)
- Testes: `4/4 PASS` (`06a` válido/adulterado, `16` dentro do limite, acima do limite, adulterado)

### 4.6 F5 (local) — KeyStore + *Crypto-Shredding* ([keystore.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/keystore.rs))
- Crates: `aes-gcm = "0.10"`, `zeroize = "1"`, `getrandom = "0.4"`, `chrono`, `uuid`
- `generate_dek`: **`1.248 µs/op`** (`801.211 ops/s`)
- `enc_dec_roundtrip`: **`3.340 µs/op`** (`299.376 ops/s`)
- `gen_plus_shred`: **`1.606 µs/op`** (`622.789 ops/s`)
- Testes: `3/3 PASS` (round-trip, pós-shred irrecuperável + *double-shred* bloqueado, integração `AfirWithEncryption`)

### 4.7 F6 (local) — TEE + SLSA/in-toto ([attestation.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/attestation.rs), [provenance.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/provenance.rs))
- `attest (local)`: **`0.900 µs/op`** (`1.111.600 ops/s`)
- `verify_attestation`: **`2.230 µs/op`** (`448.349 ops/s`)
- Testes: `5/5 PASS` (round-trip, digest errado, relatório adulterado, vínculo `AfirWithAttestation`, mismatch de proveniência)

## 5. Suíte de Testes
- **`cargo test -p sadi-abin-afir-verifier`:** **`42 passed; 0 failed`**
  - **Unitários (`35/35` em `0.21s`):** `verifier`: 11 · `crypto`: 3 · `cose`: 4 · `ecvrf`: 5 · `zkp`: 4 · `keystore`: 3 · `attestation`: 3 · `provenance`: 2
  - **Fuzzing / *Property Tests* determinísticos ([fuzz_parsers.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/tests/fuzz_parsers.rs), `7/7` em `7.27s`, zero *panics*):**
    - `fuzz_cose_parser_arbitrary_and_tampered_bytes` (1.000 bytes aleatórios + 300 truncamentos/corrupções de envelope válido)
    - `fuzz_cbor_afir_round_trip_1000` (1.000 `AFiR`s aleatórios *lossless*)
    - `fuzz_ecvrf_malformed_and_non_canonical_proofs` (tamanhos inválidos, escalar não-canônico `>= L`, chave de ordem pequena, 500 *bit-flips*)
    - `fuzz_ml_dsa_65_boundary_sizes_and_corrupted_hex` (`384`, `1951`, `1953`, `3308`, `3310`, hex ímpar/inválido, 500 strings aleatórias)
    - `fuzz_zkp_tampered_proofs` (`06a` e `16` adulterados)
    - `fuzz_autonomy_state_fail_closed_on_invalid_floats` (`NaN`, `±Inf`, fora de `[0,1]`, 1.000 testes *fail-closed*)
    - `fuzz_topology_monitor_random_sequences_preserve_invariants` (500 sequências × 40 ações = 20.000 transições)

## 6. Limitações Honestas
1. **Escala TLA+:** *safety* + *liveness* verificados até 3 requisições concorrentes sem simetria (`V01`, `813.790` estados distintos); `N >= 4` e federação SISBIN não modelados.
2. **Adaptadores locais:** `LocalKeyStore`, `LocalAttestor` e `LocalProvenanceVerifier` não substituem HSM, TEE hardware nem assinatura Sigstore/`in-toto` real.
3. **ZKP parcial:** `2/6` invariantes ZK-provable implementados (`I-ABIN-06a`, `I-ABIN-16`); restam `I-ABIN-20/22/23/27`.
4. **Validação externa:** fuzzing determinístico de parsers adicionado em [fuzz_parsers.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/tests/fuzz_parsers.rs); ainda sem pentest externo, *coverage-guided fuzzing* (`cargo-fuzz`/libFuzzer) ou análise de *side-channels*.
5. **Dependências legislativas:** `PL 6423/2025` e `PL 2338/2023` em tramitação.
6. **Gate do monorepo:** `python scripts/check_architecture.py` acusa drifts pré-existentes alheios a este crate (`arkhe-policy-v0`, `arkhe-roleplay`, `WorkIntent`, `Allow`, workspace Node).

## 7. Comandos de Reprodução
```powershell
cargo test -p sadi-abin-afir-verifier
cargo run --release -p sadi-abin-afir-verifier --example bench_afir
cargo run --release -p sadi-abin-afir-verifier --example bench_crypto
cargo run --release -p sadi-abin-afir-verifier --example bench_cose
cargo run --release -p sadi-abin-afir-verifier --example bench_ecvrf
cargo run --release -p sadi-abin-afir-verifier --example bench_zkp
cargo run --release -p sadi-abin-afir-verifier --example bench_keystore
cargo run --release -p sadi-abin-afir-verifier --example bench_attestation
```
