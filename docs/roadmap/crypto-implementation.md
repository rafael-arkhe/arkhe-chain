# Roadmap de Implementação Criptográfica e Hardware — SADI-ABIN v5

**Status:** `7/7 FASES COM IMPLEMENTAÇÃO E BENCHMARK --RELEASE` *(F4 = PoC Σ/Pedersen; HSM/TEE = adaptadores locais; circuitos ZK gerais em produção pendentes)*  
**Atualizado em:** `2026-12-20`  
**Referências:** [SADI-ABIN-v5-draft.md](file:///d:/arkhe/docs/specs/SADI-ABIN-v5-draft.md) · [sadi-abin-afir-v5.schema.json](file:///d:/arkhe/schemas/sadi-abin-afir-v5.schema.json) · [lib.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/lib.rs)

---

## 1. Fases Concluídas (Evidência Medida em `--release`)

| Fase | Componente | Implementação | Latência | Throughput | Testes |
|---|---|---|---|---|---|
| **F1** | **ML-DSA-65** (`FIPS 204`) | [crypto.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/crypto.rs) (`ml-dsa 0.1.3` puro Rust) | `1.096 ms` sign / `0.258 ms` verify | `912.5` / `3.873 ops/s` | PASS |
| **F2** | **COSE_Sign1 + CBOR nativo** (`RFC 9052 / 9942`) | [cose.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/cose.rs) (`coset 0.4.2` + `ciborium 0.2.2`, `alg = -49`, **`4.939 B`**) | `1.550 ms` wrap / `0.258 ms` unwrap | `645.0` / `3.878 ops/s` | PASS |
| **F3** | **ECVRF** (`RFC 9381`, suite `0x03`) | [ecvrf.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/ecvrf.rs) (`curve25519-dalek 4` + `sha2`) | `0.137 ms` prove / `0.174 ms` verify / `6.524 µs` *spot check* | `7.277` / `5.732 ops/s` | PASS |
| **F5** | **KeyStore + *crypto-shredding*** (`I-ABIN-32`, adaptador local) | [keystore.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/keystore.rs) (`aes-gcm 0.10` + `zeroize`) | `1.248 µs` gen / `3.340 µs` enc+dec / `1.606 µs` gen+shred | `801k` / `299k` / `623k ops/s` | PASS |
| **F6** | **TEE + SLSA/in-toto** (`I-ABIN-31`, adaptador local) | [attestation.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/attestation.rs) + [provenance.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/provenance.rs) | `0.900 µs` attest / `2.230 µs` verify | `1.11M` / `448k ops/s` | PASS |
| **F4** | **ZKP PoC** (`I-ABIN-06a` + `I-ABIN-16`, Pedersen + Σ-protocolos) | [zkp.rs](file:///d:/arkhe/crates/sadi-abin-afir-verifier/src/zkp.rs) (`curve25519-dalek` + `sha2`, sem *trusted setup*) | `0.285 ms`/`0.157 ms` (`06a`); `2.143 ms`/`1.754 ms` (`16`) | `3.5k`/`6.4k`; `467`/`570 ops/s` | PASS |

*(Suíte total: `cargo test -p sadi-abin-afir-verifier` — **35/35 PASS**.)*

---

## 2. Próximas Fases (Ordem Opção A: Infra antes de ZKP)

| Fase | Componente | Crates / Tecnologia | Critério de aceitação |
|---|---|---|---|
| **F4 (extensão)** | Circuitos ZK adicionais (`I-ABIN-20`, `22`, `23`, `27`) | `halo2_proofs` / `arkworks` / `plonky3` | Provas sucintas sobre lote completo de `AFiR`s |
| **F5 (produção)** | Adaptador HSM real | PKCS#11 (`cryptoki`) / CloudHSM | Atestação hardware de destruição de `dek_ref` |
| **F6 (produção)** | Adaptador TEE real + Sigstore | AMD SEV-SNP / Intel TDX / AWS Nitro | Cadeia de certificados hardware verificada antes de *key-release* |

---

## 3. Dependências Externas (Fora de Controle Técnico)
- **PL 6423/2025** (Marco Legal da Inteligência — ANCAI, financiamento *ring-fenced*).
- **PL 2338/2023** (Marco Legal de IA — SIA / papel coordenador da ANPD).
- Curadoria externa da spec TLA+ e contratação de `>= 2` loggers independentes em jurisdições distintas.
