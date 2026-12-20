# `sadi-abin-afir-verifier`

Validador *fail-closed* do `AFiR v5`, avaliador determinístico do estado de autonomia (`B02`), monitor topológico espelhando TLA+ e primitivas criptográficas do **SADI-ABIN v5**.

## Status

- **42/42 testes passando** (`35` unitários em `0.21s` + `7` suítes determinísticas de *fuzzing* em `7.27s`)
- **7/7 fases do roadmap criptográfico** com código funcional e benchmark `--release`
- **TLA+ verificado formalmente** (1, 2 e **3 requisições concorrentes com *safety* + *liveness* sem simetria**: `2.896.925` estados gerados, `813.790` distintos, `0` erros, `1m20s`)
- **Classificação τ:** `TLC_VERIFIED_SAFETY_AND_LIVENESS_3REQS / REFERENCE_PROTOTYPE_VERIFIED / NOT_HOMOLOGATED_FOR_PRODUCTION`

## Componentes

| Módulo | Funcionalidade | Status |
|---|---|---|
| [`crypto.rs`](src/crypto.rs) | `ML-DSA-65` (`FIPS 204`, `ml-dsa 0.1.3` puro Rust) | Implementado e testado |
| [`cose.rs`](src/cose.rs) | `COSE_Sign1` + CBOR nativo (`RFC 9052 / 9942`, dedup `4.939 B`) | Implementado e testado |
| [`ecvrf.rs`](src/ecvrf.rs) | `ECVRF-EDWARDS25519-SHA512-TAI` (`RFC 9381`, suite `0x03`) | Implementado e testado |
| [`zkp.rs`](src/zkp.rs) | Provas Σ / compromissos de Pedersen (sem *trusted setup*) | PoC (`2/6` invariantes: `I-ABIN-06a`, `I-ABIN-16`) |
| [`keystore.rs`](src/keystore.rs) | `KeyStore` + `LocalKeyStore` (`AES-256-GCM` + `zeroize`) | Adaptador local (HSM real em produção) |
| [`attestation.rs`](src/attestation.rs) | `RuntimeAttestor` + `LocalAttestor` (`TEE`) | Adaptador local (TEE real em produção) |
| [`provenance.rs`](src/provenance.rs) | `BuildProvenance` + `LocalProvenanceVerifier` (`SLSA/in-toto`) | Adaptador local (Sigstore em produção) |
| [`lib.rs`](src/lib.rs) | `AfirVerifier`, `compute_autonomy_state`, `TopologyMonitor` | Implementado e testado |

## Benchmarks (`--release`)

| Operação | Latência | Throughput |
|---|---|---|
| `verify_afir` (estrutural, pré-ML-DSA) | `16.86 µs` | `59.300 ops/s` |
| `compute_autonomy_state` (`B02`) | `0.018 µs` | `55.205.918 ops/s` |
| `topology_monitor_2req` | `3.63 µs` | `275.128 ops/s` |
| `ML-DSA-65` sign / verify | `1.096 ms` / `0.258 ms` | `912.5` / `3.873 ops/s` |
| `COSE_Sign1` wrap / unwrap (`4.939 B`) | `1.550 ms` / `0.258 ms` | `645.0` / `3.878 ops/s` |
| `ECVRF` prove / verify | `0.137 ms` / `0.174 ms` | `7.277` / `5.732 ops/s` |
| `spot_check_10/1k` | `6.524 µs` | `153.272 ops/s` |
| `ZKP I-ABIN-06a` prove / verify | `0.285 ms` / `0.157 ms` | `3.513` / `6.376 ops/s` |
| `ZKP I-ABIN-16` prove / verify | `2.143 ms` / `1.754 ms` | `467` / `570 ops/s` |
| `KeyStore` `generate_dek` / `enc+dec` / `gen+shred` | `1.248 µs` / `3.340 µs` / `1.606 µs` | `801k` / `299k` / `623k ops/s` |
| `Attestation` `attest` / `verify` (local) | `0.900 µs` / `2.230 µs` | `1.11M` / `448k ops/s` |

## Limitações

- **TLA+:** *safety* + *liveness* verificados para `1`, `2` e `3` requisições concorrentes (sem simetria, [`SadiAbinConcurrent3Liveness.cfg`](../../formal/sadi-abin/SadiAbinConcurrent3Liveness.cfg)); `N >= 4` e federação SISBIN permanecem fora do escopo modelado.
- **Adaptadores locais:** `LocalKeyStore`, `LocalAttestor` e `LocalProvenanceVerifier` validam contratos; produção exige HSM/TEE hardware e verificação `in-toto`/Sigstore.
- **ZKP parcial:** `2/6` invariantes ZK-provable implementados (`I-ABIN-06a`, `I-ABIN-16`).
- **Segurança externa:** *fuzzing* determinístico de parsers adicionado em [`tests/fuzz_parsers.rs`](tests/fuzz_parsers.rs); ainda sem pentest, análise de *side-channels* ou *coverage-guided fuzzing* (`cargo-fuzz`).

## Reprodução

```powershell
# Testes
cargo test -p sadi-abin-afir-verifier

# Benchmarks (--release)
cargo run --release -p sadi-abin-afir-verifier --example bench_afir
cargo run --release -p sadi-abin-afir-verifier --example bench_crypto
cargo run --release -p sadi-abin-afir-verifier --example bench_cose
cargo run --release -p sadi-abin-afir-verifier --example bench_ecvrf
cargo run --release -p sadi-abin-afir-verifier --example bench_zkp
cargo run --release -p sadi-abin-afir-verifier --example bench_keystore
cargo run --release -p sadi-abin-afir-verifier --example bench_attestation
```

Relatório completo: [`docs/reports/SADI-ABIN-v5-BENCHMARK-REPORT.md`](../../docs/reports/SADI-ABIN-v5-BENCHMARK-REPORT.md).
