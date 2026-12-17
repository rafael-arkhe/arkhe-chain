//! Núcleo compartilhado `no_std` em ponto fixo (escala `1e6`) para invariantes MG-1..MG-6
//! do `MetacognitiveGate`, consumido sem duplicação por CosmWasm e Arbitrum Stylus.
//!
//! Sem dependência de `std`, `stylus-sdk` ou `cosmwasm-std`, garantindo determinismo
//! bit-a-bit em `wasm32-unknown-unknown` e ambientes nativos.

#![no_std]

use ed25519_compact::sha512::Hash as Sha512Hash;

/// Fator de escala de ponto fixo (`10^6` = 6 casas decimais).
pub const FIXED_SCALE: u64 = 1_000_000;

/// Separador de domínio canônico para compromisso de pesos em ponto fixo.
pub const WEIGHTS_HASH_DOMAIN: &[u8] = b"arkhe:fp-weights:v1";

/// Tokens proibidos em escopos de automodificação (MG-6).
pub const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

/// Hash determinístico de 32 bytes baseado em SHA-512 (primeiros 32 bytes), reutilizando
/// o núcleo SHA-512 de `ed25519-compact` para manter o bytecode WASM mínimo.
pub struct CompactHash32 {
    inner: Sha512Hash,
}

impl CompactHash32 {
    pub fn new() -> Self {
        Self {
            inner: Sha512Hash::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let full = self.inner.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&full[..32]);
        out
    }
}

impl Default for CompactHash32 {
    fn default() -> Self {
        Self::new()
    }
}

/// Raiz quadrada inteira exata (`floor(sqrt(n))`) sem ponto flutuante e sem divisão `u128`.
pub fn isqrt_u128(n: u128) -> u128 {
    let mut rem = n;
    let mut res = 0u128;
    let mut bit = 1u128 << 126;
    while bit > rem {
        bit >>= 2;
    }
    while bit != 0 {
        let trial = res + bit;
        if rem >= trial {
            rem -= trial;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Verifica se um escopo contém tokens proibidos ou está vazio (MG-6), sem alocação.
pub fn is_forbidden_scope(scope: &str) -> bool {
    is_forbidden_scope_bytes(scope.as_bytes())
}

/// Verifica se um escopo em bytes contém tokens proibidos ou está vazio (MG-6), sem alocação.
pub fn is_forbidden_scope_bytes(scope: &[u8]) -> bool {
    let mut start = 0;
    while start < scope.len() && scope[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = scope.len();
    while end > start && scope[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &scope[start..end];
    if trimmed.is_empty() {
        return true;
    }
    for token in FORBIDDEN_SCOPE_TOKENS {
        let needle = token.as_bytes();
        if trimmed.len() >= needle.len() {
            let limit = trimmed.len() - needle.len();
            for i in 0..=limit {
                if trimmed[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                    return true;
                }
            }
        }
    }
    false
}

/// Recomputa a norma L2 em ponto fixo (`FIXED_SCALE`) a partir dos vetores quantizados `before` e `after` (MG-1).
///
/// Retorna `None` se os vetores estiverem vazios, tiverem comprimentos diferentes ou ocorrer overflow.
pub fn recompute_l2_delta_fp(before: &[i64], after: &[i64]) -> Option<u64> {
    if before.is_empty() || before.len() != after.len() {
        return None;
    }
    let mut sum_sq: u128 = 0;
    for (&b, &a) in before.iter().zip(after.iter()) {
        let diff = (a as i128).checked_sub(b as i128)?.unsigned_abs();
        let sq = diff.checked_mul(diff)?;
        sum_sq = sum_sq.checked_add(sq)?;
    }
    u64::try_from(isqrt_u128(sum_sq)).ok()
}

/// Recomputa a norma L2 em ponto fixo diretamente sobre bytes `i64` big-endian empacotados (zero alocação).
pub fn recompute_l2_delta_fp_packed(before_raw: &[u8], after_raw: &[u8]) -> Option<u64> {
    let (b_chunks, b_rem) = before_raw.as_chunks::<8>();
    let (a_chunks, a_rem) = after_raw.as_chunks::<8>();
    if b_chunks.is_empty()
        || !b_rem.is_empty()
        || !a_rem.is_empty()
        || b_chunks.len() != a_chunks.len()
    {
        return None;
    }
    let mut sum_sq: u128 = 0;
    for (bc, ac) in b_chunks.iter().zip(a_chunks.iter()) {
        let b = i64::from_be_bytes(*bc);
        let a = i64::from_be_bytes(*ac);
        let diff = (a as i128).checked_sub(b as i128)?.unsigned_abs();
        let sq = diff.checked_mul(diff)?;
        sum_sq = sum_sq.checked_add(sq)?;
    }
    u64::try_from(isqrt_u128(sum_sq)).ok()
}

/// Calcula o hash canônico `CompactHash32` de um vetor de pesos quantizados em ponto fixo (`i64`) (MG-1/MG-4).
pub fn compute_weights_hash_fp(weights: &[i64]) -> Option<[u8; 32]> {
    if weights.is_empty() {
        return None;
    }
    let mut hasher = CompactHash32::new();
    hasher.update(WEIGHTS_HASH_DOMAIN);
    hasher.update(&(weights.len() as u64).to_be_bytes());
    for &w in weights {
        hasher.update(&w.to_be_bytes());
    }
    Some(hasher.finalize())
}

/// Calcula o hash canônico `CompactHash32` diretamente sobre bytes `i64` big-endian empacotados (zero alocação).
pub fn compute_weights_hash_fp_packed(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.is_empty() || !raw.len().is_multiple_of(8) {
        return None;
    }
    let count = (raw.len() / 8) as u64;
    let mut hasher = CompactHash32::new();
    hasher.update(WEIGHTS_HASH_DOMAIN);
    hasher.update(&count.to_be_bytes());
    hasher.update(raw);
    Some(hasher.finalize())
}

/// Verifica se `recomputed` está dentro da tolerância (`delta_tolerance_fp`) em relação a `declared` (MG-1).
///
/// Equivalente inteiro sem divisão: `|a - b| * FIXED_SCALE <= max(abs_tol * FIXED_SCALE, abs_tol * max(a, b))`.
pub fn within_tolerance_fp(recomputed: u64, declared: u64, delta_tolerance_fp: u64) -> bool {
    let scale = FIXED_SCALE as u128;
    let tol = delta_tolerance_fp as u128;
    let diff_scaled = (recomputed.abs_diff(declared) as u128) * scale;
    let rel_bound = (recomputed.max(declared) as u128) * tol;
    let abs_bound = tol * scale;
    diff_scaled <= rel_bound.max(abs_bound)
}

/// Verifica de forma unificada os compromissos criptográficos `CompactHash32` dos vetores antes e depois.
#[inline]
fn verify_hash_commitments(
    expected_before: &[u8; 32],
    expected_after: &[u8; 32],
    computed_before: [u8; 32],
    computed_after: [u8; 32],
) -> bool {
    let zero = [0u8; 32];
    *expected_before != zero
        && *expected_after != zero
        && computed_before == *expected_before
        && computed_after == *expected_after
}

/// Valida os compromissos `CompactHash32` dos vetores de pesos quantizados (`&[i64]`) e
/// recomputa a norma L2 em ponto fixo (MG-1/MG-4). Falha fechado retornando `None`.
pub fn verify_l2_delta_with_commitments_fp(
    model_hash_before: &[u8; 32],
    model_hash_after: &[u8; 32],
    weights_before: &[i64],
    weights_after: &[i64],
) -> Option<u64> {
    if weights_before.is_empty() || weights_before.len() != weights_after.len() {
        return None;
    }
    let computed_before = compute_weights_hash_fp(weights_before)?;
    let computed_after = compute_weights_hash_fp(weights_after)?;
    if !verify_hash_commitments(
        model_hash_before,
        model_hash_after,
        computed_before,
        computed_after,
    ) {
        return None;
    }
    recompute_l2_delta_fp(weights_before, weights_after)
}

/// Valida os compromissos `CompactHash32` dos vetores `i64` big-endian empacotados (`&[u8]`) e
/// recomputa a norma L2 em ponto fixo (MG-1/MG-4). Falha fechado retornando `None`.
pub fn verify_l2_delta_with_commitments_fp_packed(
    model_hash_before: &[u8; 32],
    model_hash_after: &[u8; 32],
    weights_before_raw: &[u8],
    weights_after_raw: &[u8],
) -> Option<u64> {
    if weights_before_raw.is_empty()
        || weights_after_raw.is_empty()
        || !weights_before_raw.len().is_multiple_of(8)
        || !weights_after_raw.len().is_multiple_of(8)
        || weights_before_raw.len() != weights_after_raw.len()
    {
        return None;
    }
    let computed_before = compute_weights_hash_fp_packed(weights_before_raw)?;
    let computed_after = compute_weights_hash_fp_packed(weights_after_raw)?;
    if !verify_hash_commitments(
        model_hash_before,
        model_hash_after,
        computed_before,
        computed_after,
    ) {
        return None;
    }
    recompute_l2_delta_fp_packed(weights_before_raw, weights_after_raw)
}

/// Decodifica um hash hexadecimal de 32 bytes (aceita prefixo opcional `0x`/`0X`).
pub fn parse_hash32_hex(input: &str) -> Option<[u8; 32]> {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Valida os limiares numéricos da política imutável do portão em ponto fixo (MG-6).
///
/// Regras canônicas equivalentes entre CosmWasm, Stylus e Solidity (`MetacognitiveGate.sol`):
/// - `max_delta_norm_fp > 0`
/// - `max_cumulative_delta_norm_fp >= max_delta_norm_fp`
/// - `max_budget_ratio_fp > 0 && max_budget_ratio_fp <= FIXED_SCALE`
/// - `max_forgetting_tolerance_fp <= FIXED_SCALE`
/// - `delta_tolerance_fp <= max_delta_norm_fp`
pub fn validate_gate_policy_thresholds(
    max_delta_norm_fp: u64,
    max_budget_ratio_fp: u64,
    max_forgetting_tolerance_fp: u64,
    max_cumulative_delta_norm_fp: u64,
    delta_tolerance_fp: u64,
) -> Result<(), &'static str> {
    if max_delta_norm_fp == 0 {
        return Err("max_delta_norm deve ser maior que zero");
    }
    if max_cumulative_delta_norm_fp < max_delta_norm_fp {
        return Err("max_cumulative_delta_norm deve ser maior ou igual a max_delta_norm");
    }
    if max_budget_ratio_fp == 0 || max_budget_ratio_fp > FIXED_SCALE {
        return Err("max_budget_ratio deve estar no intervalo (0, FIXED_SCALE]");
    }
    if max_forgetting_tolerance_fp > FIXED_SCALE {
        return Err("max_forgetting_tolerance não pode exceder FIXED_SCALE");
    }
    if delta_tolerance_fp > max_delta_norm_fp {
        return Err("delta_tolerance não pode exceder max_delta_norm");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2_delta_and_weight_hash_match_between_slice_and_packed() {
        let before = [0i64, 0i64];
        let after = [3_000_000i64, 4_000_000i64];
        let mut before_raw = [0u8; 16];
        let mut after_raw = [0u8; 16];
        for (i, (&b, &a)) in before.iter().zip(after.iter()).enumerate() {
            before_raw[i * 8..(i + 1) * 8].copy_from_slice(&b.to_be_bytes());
            after_raw[i * 8..(i + 1) * 8].copy_from_slice(&a.to_be_bytes());
        }

        let hb = compute_weights_hash_fp(&before).unwrap();
        let ha = compute_weights_hash_fp(&after).unwrap();
        assert_eq!(Some(hb), compute_weights_hash_fp_packed(&before_raw));
        assert_eq!(Some(ha), compute_weights_hash_fp_packed(&after_raw));

        assert_eq!(
            verify_l2_delta_with_commitments_fp(&hb, &ha, &before, &after),
            Some(5_000_000)
        );
        assert_eq!(
            verify_l2_delta_with_commitments_fp_packed(&hb, &ha, &before_raw, &after_raw),
            Some(5_000_000)
        );

        // Pesos sintéticos divergentes falham fechado.
        let synthetic_after = [1_000_000i64, 0i64];
        assert_eq!(
            verify_l2_delta_with_commitments_fp(&hb, &ha, &before, &synthetic_after),
            None
        );
    }

    #[test]
    fn forbidden_scope_and_policy_thresholds_fail_closed() {
        assert!(is_forbidden_scope(""));
        assert!(is_forbidden_scope("   "));
        assert!(is_forbidden_scope("metacognitive.gate.override"));
        assert!(is_forbidden_scope("SELF_MODEL.LIMITS"));
        assert!(!is_forbidden_scope("lifelong_projector.encoder"));

        assert!(
            validate_gate_policy_thresholds(5_000_000, 800_000, 150_000, 10_000_000, 1).is_ok()
        );
        assert!(validate_gate_policy_thresholds(0, 800_000, 150_000, 10_000_000, 1).is_err());
        assert!(
            validate_gate_policy_thresholds(5_000_000, 800_000, 150_000, 4_000_000, 1).is_err()
        );
        assert!(validate_gate_policy_thresholds(5_000_000, 0, 150_000, 10_000_000, 1).is_err());
        assert!(validate_gate_policy_thresholds(
            5_000_000,
            FIXED_SCALE + 1,
            150_000,
            10_000_000,
            1
        )
        .is_err());
        assert!(validate_gate_policy_thresholds(
            5_000_000,
            800_000,
            FIXED_SCALE + 1,
            10_000_000,
            1
        )
        .is_err());
        assert!(validate_gate_policy_thresholds(
            5_000_000, 800_000, 150_000, 10_000_000, 5_000_001
        )
        .is_err());
    }

    #[test]
    fn parse_hash32_hex_handles_prefixed_and_invalid_inputs() {
        let parsed =
            parse_hash32_hex("0x9f4e4ede4cc04cf7b4a44220ffc737c553ff0338c8de75b8ea54a3f5df372b3e")
                .unwrap();
        assert_eq!(parsed[0], 0x9f);
        assert_eq!(parsed[31], 0x3e);
        assert_eq!(
            parse_hash32_hex("9f4e4ede4cc04cf7b4a44220ffc737c553ff0338c8de75b8ea54a3f5df372b3e"),
            Some(parsed)
        );
        assert_eq!(parse_hash32_hex("h0"), None);
        assert_eq!(parse_hash32_hex(""), None);
    }
}
