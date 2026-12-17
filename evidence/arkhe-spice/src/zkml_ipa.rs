//! Backend ZKML transparente Halo2-IPA sobre curvas Pasta (`Vesta` / `Fp`),
//! sem cerimônia de setup confiável (*trusted setup*) ou *trapdoor*, com circuito
//! aritmético verificável para inferência de MLP quantizado em 2 camadas.

use std::sync::OnceLock;

use arkhe_core::Digest32;
use halo2_proofs::arithmetic::Field;
use halo2_proofs::circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::plonk::{
    create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column, ConstraintSystem,
    Error as PlonkError, Expression, Fixed, Instance, ProvingKey, Selector, SingleVerifier,
};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::poly::Rotation;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use pasta_curves::group::ff::PrimeField;
use pasta_curves::{EqAffine, Fp};
use rand::rngs::StdRng;
use rand::SeedableRng;

use super::{
    ZkmlBackend, ZkmlError, ZkmlProof, HALO2_IPA_PROOF_SYSTEM, LEGACY_HALO2_KZG_PROOF_SYSTEM,
};

/// Dimensão de entrada do circuito MLP quantizado padrão (`Mlp4x4x2`).
pub const QUANTIZED_MLP_INPUT_DIM: usize = 4;
/// Dimensão da camada oculta (com ativação ReLU) do circuito MLP quantizado padrão.
pub const QUANTIZED_MLP_HIDDEN_DIM: usize = 4;
/// Dimensão de saída (logits quantizados) do circuito MLP quantizado padrão.
pub const QUANTIZED_MLP_OUTPUT_DIM: usize = 2;

const RELU_RANGE_BITS: usize = 24;
const POSEIDON_WIDTH: usize = 3;
const POSEIDON_FULL_ROUNDS: usize = 8;
const POSEIDON_PARTIAL_ROUNDS: usize = 56;
const POSEIDON_TOTAL_ROUNDS: usize = POSEIDON_FULL_ROUNDS + POSEIDON_PARTIAL_ROUNDS;

const HALO2_IPA_MAGIC: &[u8; 18] = b"ARKHE-HALO2-IPA-v1";
const LEGACY_HALO2_KZG_MAGIC: &[u8; 18] = b"ARKHE-HALO2-KZG-v2";
// [magic: 18][arch_id: 2][vk_digest: 32][ipa_proof_len: 4]
const HALO2_IPA_HEADER_LEN: usize = 18 + 2 + 32 + 4;

/// Arquitetura de modelo quantizado suportada pelo circuito Halo2-IPA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum QuantizedModelArchitecture {
    /// MLP quantizado de 2 camadas: `4 -> 4 (ReLU) -> 2` (int8 pesos/entradas, int16 vieses).
    Mlp4x4x2 = 1,
}

impl QuantizedModelArchitecture {
    pub const fn arch_id(self) -> u16 {
        self as u16
    }

    pub const fn from_arch_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::Mlp4x4x2),
            _ => None,
        }
    }

    /// Parâmetro de tamanho de domínio transparente `k` (`2^k` linhas).
    pub const fn k(self) -> u32 {
        match self {
            Self::Mlp4x4x2 => 11,
        }
    }
}

/// Pesos e vieses quantizados para a arquitetura [`QuantizedModelArchitecture::Mlp4x4x2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantizedMlpWeights {
    /// Pesos da camada 1 (`4 x 4`), faixa válida `i8` (`-128..=127`).
    pub w1: [[i32; QUANTIZED_MLP_INPUT_DIM]; QUANTIZED_MLP_HIDDEN_DIM],
    /// Vieses da camada 1 (`4`), faixa válida `i16` (`-32768..=32767`).
    pub b1: [i32; QUANTIZED_MLP_HIDDEN_DIM],
    /// Pesos da camada 2 (`2 x 4`), faixa válida `i8` (`-128..=127`).
    pub w2: [[i32; QUANTIZED_MLP_HIDDEN_DIM]; QUANTIZED_MLP_OUTPUT_DIM],
    /// Vieses da camada 2 (`2`), faixa válida `i16` (`-32768..=32767`).
    pub b2: [i32; QUANTIZED_MLP_OUTPUT_DIM],
}

impl QuantizedMlpWeights {
    /// Valida os limites de quantização (`i8` para pesos, `i16` para vieses) para garantir
    /// ausência de *overflow* modular no campo Pasta `Fp` e na decomposição ReLU de 24 bits.
    pub fn validate(&self) -> Result<(), ZkmlError> {
        for row in &self.w1 {
            for &w in row {
                if !(-128..=127).contains(&w) {
                    return Err(ZkmlError::VerificationFailed {
                        reason: format!("peso w1 fora da faixa quantizada i8 (-128..=127): {w}"),
                    });
                }
            }
        }
        for &b in &self.b1 {
            if !(-32768..=32767).contains(&b) {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!("viés b1 fora da faixa quantizada i16 (-32768..=32767): {b}"),
                });
            }
        }
        for row in &self.w2 {
            for &w in row {
                if !(-128..=127).contains(&w) {
                    return Err(ZkmlError::VerificationFailed {
                        reason: format!("peso w2 fora da faixa quantizada i8 (-128..=127): {w}"),
                    });
                }
            }
        }
        for &b in &self.b2 {
            if !(-32768..=32767).contains(&b) {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!("viés b2 fora da faixa quantizada i16 (-32768..=32767): {b}"),
                });
            }
        }
        Ok(())
    }

    /// Serializa todos os 30 parâmetros do modelo em ordem canônica de campo `Fp`.
    fn flatten_to_fp(&self) -> Vec<Fp> {
        let mut out = Vec::with_capacity(
            QUANTIZED_MLP_HIDDEN_DIM * QUANTIZED_MLP_INPUT_DIM
                + QUANTIZED_MLP_HIDDEN_DIM
                + QUANTIZED_MLP_OUTPUT_DIM * QUANTIZED_MLP_HIDDEN_DIM
                + QUANTIZED_MLP_OUTPUT_DIM,
        );
        for row in &self.w1 {
            for &w in row {
                out.push(i32_to_fp(w));
            }
        }
        for &b in &self.b1 {
            out.push(i32_to_fp(b));
        }
        for row in &self.w2 {
            for &w in row {
                out.push(i32_to_fp(w));
            }
        }
        for &b in &self.b2 {
            out.push(i32_to_fp(b));
        }
        out
    }
}

fn validate_quantized_input(input: &[i32; QUANTIZED_MLP_INPUT_DIM]) -> Result<(), ZkmlError> {
    for &x in input {
        if !(-128..=127).contains(&x) {
            return Err(ZkmlError::VerificationFailed {
                reason: format!("entrada fora da faixa quantizada i8 (-128..=127): {x}"),
            });
        }
    }
    Ok(())
}

#[inline]
fn i32_to_fp(v: i32) -> Fp {
    if v >= 0 {
        Fp::from(v as u64)
    } else {
        -Fp::from(v.unsigned_abs() as u64)
    }
}

#[inline]
fn fp_to_digest32(v: Fp) -> Digest32 {
    Digest32(v.to_repr())
}

fn digest32_to_fp(digest: &Digest32) -> Result<Fp, ZkmlError> {
    Option::from(Fp::from_repr(*digest.as_bytes())).ok_or_else(|| ZkmlError::VerificationFailed {
        reason: "digest público não representa elemento canônico do campo Pasta Fp".to_string(),
    })
}

/// Parâmetros transparentes da esponja Poseidon (`t = 3`, `r = 2`, `c = 1`, `alpha = 5`)
/// sobre o campo Pasta `Fp`.
struct PoseidonParams {
    round_constants: [[Fp; POSEIDON_WIDTH]; POSEIDON_TOTAL_ROUNDS],
    mds: [[Fp; POSEIDON_WIDTH]; POSEIDON_WIDTH],
    domain_model: Fp,
    domain_input: Fp,
    domain_output: Fp,
}

fn blake3_to_fp(label: &[u8]) -> Fp {
    let mut counter: u32 = 0;
    loop {
        let mut hasher = blake3::Hasher::new();
        hasher.update(label);
        hasher.update(&counter.to_le_bytes());
        let mut bytes = *hasher.finalize().as_bytes();
        // Zera os 2 bits mais significativos para garantir representação < Fp::MODULUS (~2^254).
        bytes[31] &= 0x3F;
        if let Some(fp) = Option::<Fp>::from(Fp::from_repr(bytes)) {
            return fp;
        }
        counter = counter.wrapping_add(1);
    }
}

fn poseidon_params() -> &'static PoseidonParams {
    static PARAMS: OnceLock<PoseidonParams> = OnceLock::new();
    PARAMS.get_or_init(|| {
        let mut round_constants = [[Fp::ZERO; POSEIDON_WIDTH]; POSEIDON_TOTAL_ROUNDS];
        for (round, row) in round_constants.iter_mut().enumerate() {
            for (lane, rc) in row.iter_mut().enumerate() {
                let label = format!("ARKHE:POSEIDON:PASTA:FP:RC:v1:{round}:{lane}");
                *rc = blake3_to_fp(label.as_bytes());
            }
        }

        // Matriz Cauchy 3x3: M[i][j] = 1 / (x_i + y_j), x = [0, 1, 2], y = [3, 4, 5].
        // Matriz Cauchy sobre corpo primo com x_i + y_j != 0 é garantidamente MDS e invertível.
        let xs = [Fp::from(0u64), Fp::from(1u64), Fp::from(2u64)];
        let ys = [Fp::from(3u64), Fp::from(4u64), Fp::from(5u64)];
        let mut mds = [[Fp::ZERO; POSEIDON_WIDTH]; POSEIDON_WIDTH];
        for i in 0..POSEIDON_WIDTH {
            for j in 0..POSEIDON_WIDTH {
                mds[i][j] = (xs[i] + ys[j])
                    .invert()
                    .expect("elemento da matriz Cauchy MDS deve ser invertível");
            }
        }

        PoseidonParams {
            round_constants,
            mds,
            domain_model: blake3_to_fp(b"ARKHE:ZKML:POSEIDON:MODEL:MLP4x4x2:v1"),
            domain_input: blake3_to_fp(b"ARKHE:ZKML:POSEIDON:INPUT:MLP4x4x2:v1"),
            domain_output: blake3_to_fp(b"ARKHE:ZKML:POSEIDON:OUTPUT:MLP4x4x2:v1"),
        }
    })
}

#[inline]
fn sbox_fp(x: Fp) -> Fp {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x
}

fn poseidon_permute(state: &mut [Fp; POSEIDON_WIDTH]) {
    let params = poseidon_params();
    let half_full = POSEIDON_FULL_ROUNDS / 2;

    for (round, rc) in params.round_constants.iter().enumerate() {
        let is_full = round < half_full || round >= half_full + POSEIDON_PARTIAL_ROUNDS;
        let s = if is_full {
            [sbox_fp(state[0]), sbox_fp(state[1]), sbox_fp(state[2])]
        } else {
            [sbox_fp(state[0]), state[1], state[2]]
        };

        let mut next = [Fp::ZERO; POSEIDON_WIDTH];
        for i in 0..POSEIDON_WIDTH {
            next[i] =
                params.mds[i][0] * s[0] + params.mds[i][1] * s[1] + params.mds[i][2] * s[2] + rc[i];
        }
        *state = next;
    }
}

/// Esponja Poseidon (`r = 2`, `c = 1`) com separação de domínio na capacidade inicial.
fn poseidon_hash_native(domain: Fp, elements: &[Fp]) -> Fp {
    let mut state = [Fp::ZERO, Fp::ZERO, domain];
    for chunk in elements.chunks(2) {
        state[0] += chunk[0];
        if chunk.len() == 2 {
            state[1] += chunk[1];
        }
        poseidon_permute(&mut state);
    }
    state[0]
}

/// Calcula o compromisso criptográfico circuit-friendly (Poseidon sobre Pasta `Fp`)
/// dos pesos e vieses quantizados do modelo.
pub fn commit_quantized_model(weights: &QuantizedMlpWeights) -> Digest32 {
    let params = poseidon_params();
    let elems = weights.flatten_to_fp();
    fp_to_digest32(poseidon_hash_native(params.domain_model, &elems))
}

/// Calcula o digest circuit-friendly (Poseidon sobre Pasta `Fp`) do tensor de entrada quantizado.
pub fn commit_quantized_input(input: &[i32; QUANTIZED_MLP_INPUT_DIM]) -> Digest32 {
    let params = poseidon_params();
    let elems: Vec<Fp> = input.iter().map(|&v| i32_to_fp(v)).collect();
    fp_to_digest32(poseidon_hash_native(params.domain_input, &elems))
}

/// Calcula o digest circuit-friendly (Poseidon sobre Pasta `Fp`) do tensor de saída quantizado.
pub fn commit_quantized_output(output: &[i32; QUANTIZED_MLP_OUTPUT_DIM]) -> Digest32 {
    let params = poseidon_params();
    let elems: Vec<Fp> = output.iter().map(|&v| i32_to_fp(v)).collect();
    fp_to_digest32(poseidon_hash_native(params.domain_output, &elems))
}

/// Executa a inferência determinística do MLP quantizado de 2 camadas (`4 -> 4 (ReLU) -> 2`).
pub fn evaluate_quantized_mlp(
    weights: &QuantizedMlpWeights,
    input: &[i32; QUANTIZED_MLP_INPUT_DIM],
) -> [i32; QUANTIZED_MLP_OUTPUT_DIM] {
    let mut hidden = [0i32; QUANTIZED_MLP_HIDDEN_DIM];
    for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
        let mut acc = weights.b1[j];
        for i in 0..QUANTIZED_MLP_INPUT_DIM {
            acc += weights.w1[j][i] * input[i];
        }
        hidden[j] = acc.max(0);
    }

    let mut output = [0i32; QUANTIZED_MLP_OUTPUT_DIM];
    for k in 0..QUANTIZED_MLP_OUTPUT_DIM {
        let mut acc = weights.b2[k];
        for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
            acc += weights.w2[k][j] * hidden[j];
        }
        output[k] = acc;
    }
    output
}

#[derive(Clone, Debug)]
struct QuantizedMlpConfig {
    /// Colunas de estado Poseidon / operandos de inferência (`s0..s2`).
    s: [Column<Advice>; POSEIDON_WIDTH],
    /// Colunas auxiliares de absorção Poseidon / multiplicador / acumulador.
    aux: [Column<Advice>; 2],
    /// Constantes de rodada Poseidon (`rc0..rc2`).
    rc: [Column<Fixed>; POSEIDON_WIDTH],
    /// Seletores de portas algébricas.
    s_poseidon_full: Selector,
    s_poseidon_partial: Selector,
    s_poseidon_absorb: Selector,
    s_mac: Selector,
    s_relu: Selector,
    s_bit_decomp: Selector,
    /// Instâncias públicas: `[model_commitment, input_digest, output_digest]`.
    instance: Column<Instance>,
}

/// Circuito PLONK transparente (Halo2-IPA sobre Pasta `Fp`) que prova:
/// 1. Conhecimento de pesos quantizados privados cujo hash Poseidon iguala `model_commitment`.
/// 2. Conhecimento do tensor de entrada privado cujo hash Poseidon iguala `input_digest`.
/// 3. Execução correta das camadas lineares e ativação ReLU (com verificação de faixa de 24 bits).
/// 4. Igualdade do hash Poseidon da saída calculada com `output_digest`.
#[derive(Clone)]
struct QuantizedMlpCircuit {
    w1: [[Value<Fp>; QUANTIZED_MLP_INPUT_DIM]; QUANTIZED_MLP_HIDDEN_DIM],
    b1: [Value<Fp>; QUANTIZED_MLP_HIDDEN_DIM],
    w2: [[Value<Fp>; QUANTIZED_MLP_HIDDEN_DIM]; QUANTIZED_MLP_OUTPUT_DIM],
    b2: [Value<Fp>; QUANTIZED_MLP_OUTPUT_DIM],
    input: [Value<Fp>; QUANTIZED_MLP_INPUT_DIM],
    /// Decomposições ReLU pré-computadas como testemunhas privadas: `(pos_u32, neg_u32)`.
    relu_decomp: [Value<(u32, u32)>; QUANTIZED_MLP_HIDDEN_DIM],
}

impl Default for QuantizedMlpCircuit {
    fn default() -> Self {
        Self {
            w1: [[Value::unknown(); QUANTIZED_MLP_INPUT_DIM]; QUANTIZED_MLP_HIDDEN_DIM],
            b1: [Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM],
            w2: [[Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM]; QUANTIZED_MLP_OUTPUT_DIM],
            b2: [Value::unknown(); QUANTIZED_MLP_OUTPUT_DIM],
            input: [Value::unknown(); QUANTIZED_MLP_INPUT_DIM],
            relu_decomp: [Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM],
        }
    }
}

impl QuantizedMlpCircuit {
    fn new(weights: &QuantizedMlpWeights, input: &[i32; QUANTIZED_MLP_INPUT_DIM]) -> Self {
        let mut w1 = [[Value::unknown(); QUANTIZED_MLP_INPUT_DIM]; QUANTIZED_MLP_HIDDEN_DIM];
        let mut b1 = [Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM];
        let mut w2 = [[Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM]; QUANTIZED_MLP_OUTPUT_DIM];
        let mut b2 = [Value::unknown(); QUANTIZED_MLP_OUTPUT_DIM];
        let mut inp = [Value::unknown(); QUANTIZED_MLP_INPUT_DIM];
        let mut relu_decomp = [Value::unknown(); QUANTIZED_MLP_HIDDEN_DIM];

        for i in 0..QUANTIZED_MLP_INPUT_DIM {
            inp[i] = Value::known(i32_to_fp(input[i]));
        }
        for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
            let mut z = weights.b1[j];
            b1[j] = Value::known(i32_to_fp(weights.b1[j]));
            for i in 0..QUANTIZED_MLP_INPUT_DIM {
                w1[j][i] = Value::known(i32_to_fp(weights.w1[j][i]));
                z += weights.w1[j][i] * input[i];
            }
            let (pos, neg) = if z >= 0 {
                (z as u32, 0u32)
            } else {
                (0u32, (-z) as u32)
            };
            relu_decomp[j] = Value::known((pos, neg));
        }
        for k in 0..QUANTIZED_MLP_OUTPUT_DIM {
            b2[k] = Value::known(i32_to_fp(weights.b2[k]));
            for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
                w2[k][j] = Value::known(i32_to_fp(weights.w2[k][j]));
            }
        }

        Self {
            w1,
            b1,
            w2,
            b2,
            input: inp,
            relu_decomp,
        }
    }
}

fn sbox_expr(x: Expression<Fp>) -> Expression<Fp> {
    let x2 = x.clone() * x.clone();
    let x4 = x2.clone() * x2;
    x4 * x
}

impl QuantizedMlpConfig {
    /// Executa o gadget Poseidon em-circuito sobre `elements`, restringindo a absorção
    /// e todas as 64 rodadas da permutação, retornando a célula do digest resultante.
    fn assign_poseidon_hash(
        &self,
        layouter: &mut impl Layouter<Fp>,
        name: &'static str,
        domain: Fp,
        elements: &[AssignedCell<Fp, Fp>],
    ) -> Result<AssignedCell<Fp, Fp>, PlonkError> {
        let params = poseidon_params();
        let half_full = POSEIDON_FULL_ROUNDS / 2;

        layouter.assign_region(
            || name,
            |mut region| {
                let mut row = 0usize;

                // Estado inicial: [0, 0, domain]
                let mut state = [
                    region.assign_advice_from_constant(
                        || "poseidon_init_s0",
                        self.s[0],
                        row,
                        Fp::ZERO,
                    )?,
                    region.assign_advice_from_constant(
                        || "poseidon_init_s1",
                        self.s[1],
                        row,
                        Fp::ZERO,
                    )?,
                    region.assign_advice_from_constant(
                        || "poseidon_init_domain",
                        self.s[2],
                        row,
                        domain,
                    )?,
                ];

                for chunk in elements.chunks(2) {
                    // Passo de absorção (taxa r = 2)
                    self.s_poseidon_absorb.enable(&mut region, row)?;
                    let a0 = chunk[0].copy_advice(|| "absorb_0", &mut region, self.aux[0], row)?;
                    let a1 = if chunk.len() == 2 {
                        chunk[1].copy_advice(|| "absorb_1", &mut region, self.aux[1], row)?
                    } else {
                        region.assign_advice_from_constant(
                            || "absorb_pad_zero",
                            self.aux[1],
                            row,
                            Fp::ZERO,
                        )?
                    };

                    row += 1;
                    let next_s0 = state[0].value().copied() + a0.value().copied();
                    let next_s1 = state[1].value().copied() + a1.value().copied();
                    let next_s2 = state[2].value().copied();
                    state = [
                        region.assign_advice(|| "absorbed_s0", self.s[0], row, || next_s0)?,
                        region.assign_advice(|| "absorbed_s1", self.s[1], row, || next_s1)?,
                        region.assign_advice(|| "absorbed_s2", self.s[2], row, || next_s2)?,
                    ];

                    // 64 rodadas Poseidon (4 completas + 56 parciais + 4 completas)
                    for (round, rc) in params.round_constants.iter().enumerate() {
                        let is_full =
                            round < half_full || round >= half_full + POSEIDON_PARTIAL_ROUNDS;
                        if is_full {
                            self.s_poseidon_full.enable(&mut region, row)?;
                        } else {
                            self.s_poseidon_partial.enable(&mut region, row)?;
                        }
                        for lane in 0..POSEIDON_WIDTH {
                            region.assign_fixed(
                                || "poseidon_rc",
                                self.rc[lane],
                                row,
                                || Value::known(rc[lane]),
                            )?;
                        }

                        let cur_vals = [
                            state[0].value().copied(),
                            state[1].value().copied(),
                            state[2].value().copied(),
                        ];
                        let sbox_vals = if is_full {
                            [
                                cur_vals[0].map(sbox_fp),
                                cur_vals[1].map(sbox_fp),
                                cur_vals[2].map(sbox_fp),
                            ]
                        } else {
                            [cur_vals[0].map(sbox_fp), cur_vals[1], cur_vals[2]]
                        };

                        row += 1;
                        let mut next_state = Vec::with_capacity(POSEIDON_WIDTH);
                        for i in 0..POSEIDON_WIDTH {
                            let val = sbox_vals[0].zip(sbox_vals[1]).zip(sbox_vals[2]).map(
                                |((v0, v1), v2)| {
                                    params.mds[i][0] * v0
                                        + params.mds[i][1] * v1
                                        + params.mds[i][2] * v2
                                        + rc[i]
                                },
                            );
                            next_state.push(region.assign_advice(
                                || "poseidon_next",
                                self.s[i],
                                row,
                                || val,
                            )?);
                        }
                        state = [
                            next_state[0].clone(),
                            next_state[1].clone(),
                            next_state[2].clone(),
                        ];
                    }
                }

                Ok(state[0].clone())
            },
        )
    }

    /// Restringe que `val` pertence a `[0, 2^RELU_RANGE_BITS)` via decomposição binária MSB-first.
    fn assign_range_check_24bit(
        &self,
        layouter: &mut impl Layouter<Fp>,
        name: &'static str,
        val: &AssignedCell<Fp, Fp>,
        raw_u32: Value<u32>,
    ) -> Result<(), PlonkError> {
        layouter.assign_region(
            || name,
            |mut region| {
                let mut acc = region.assign_advice_from_constant(
                    || "range_acc_init",
                    self.s[0],
                    0,
                    Fp::ZERO,
                )?;
                let mut acc_val = Value::known(Fp::ZERO);

                for bit_idx in (0..RELU_RANGE_BITS).rev() {
                    let row = (RELU_RANGE_BITS - 1) - bit_idx;
                    self.s_bit_decomp.enable(&mut region, row)?;
                    let bit_val = raw_u32.map(|v| Fp::from(((v >> bit_idx) & 1) as u64));
                    let _bit_cell =
                        region.assign_advice(|| "range_bit", self.s[1], row, || bit_val)?;
                    acc_val = acc_val.zip(bit_val).map(|(a, b)| a + a + b);
                    acc = region.assign_advice(
                        || "range_acc_next",
                        self.s[0],
                        row + 1,
                        || acc_val,
                    )?;
                }

                region.constrain_equal(acc.cell(), val.cell())?;
                Ok(())
            },
        )
    }
}

impl Circuit<Fp> for QuantizedMlpCircuit {
    type Config = QuantizedMlpConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let s = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];
        let aux = [meta.advice_column(), meta.advice_column()];
        let rc = [
            meta.fixed_column(),
            meta.fixed_column(),
            meta.fixed_column(),
        ];
        let fixed_const = meta.fixed_column();
        let instance = meta.instance_column();

        for col in s.iter().chain(aux.iter()) {
            meta.enable_equality(*col);
        }
        meta.enable_constant(fixed_const);
        meta.enable_equality(instance);

        let s_poseidon_full = meta.selector();
        let s_poseidon_partial = meta.selector();
        let s_poseidon_absorb = meta.selector();
        let s_mac = meta.selector();
        let s_relu = meta.selector();
        let s_bit_decomp = meta.selector();

        let params = poseidon_params();

        // Porta de rodada completa Poseidon: next[i] = sum_j M[i][j] * s[j]^5 + rc[i]
        meta.create_gate("poseidon_full_round", |meta| {
            let sel = meta.query_selector(s_poseidon_full);
            let s0 = sbox_expr(meta.query_advice(s[0], Rotation::cur()));
            let s1 = sbox_expr(meta.query_advice(s[1], Rotation::cur()));
            let s2 = sbox_expr(meta.query_advice(s[2], Rotation::cur()));

            let mut constraints = Vec::with_capacity(POSEIDON_WIDTH);
            for i in 0..POSEIDON_WIDTH {
                let next_i = meta.query_advice(s[i], Rotation::next());
                let rc_i = meta.query_fixed(rc[i]);
                let expected = Expression::Constant(params.mds[i][0]) * s0.clone()
                    + Expression::Constant(params.mds[i][1]) * s1.clone()
                    + Expression::Constant(params.mds[i][2]) * s2.clone()
                    + rc_i;
                constraints.push(sel.clone() * (next_i - expected));
            }
            constraints
        });

        // Porta de rodada parcial Poseidon: S-box aplicada apenas à faixa s[0]
        meta.create_gate("poseidon_partial_round", |meta| {
            let sel = meta.query_selector(s_poseidon_partial);
            let s0 = sbox_expr(meta.query_advice(s[0], Rotation::cur()));
            let s1 = meta.query_advice(s[1], Rotation::cur());
            let s2 = meta.query_advice(s[2], Rotation::cur());

            let mut constraints = Vec::with_capacity(POSEIDON_WIDTH);
            for i in 0..POSEIDON_WIDTH {
                let next_i = meta.query_advice(s[i], Rotation::next());
                let rc_i = meta.query_fixed(rc[i]);
                let expected = Expression::Constant(params.mds[i][0]) * s0.clone()
                    + Expression::Constant(params.mds[i][1]) * s1.clone()
                    + Expression::Constant(params.mds[i][2]) * s2.clone()
                    + rc_i;
                constraints.push(sel.clone() * (next_i - expected));
            }
            constraints
        });

        // Porta de absorção Poseidon (r = 2, c = 1):
        // s0_next = s0 + aux0, s1_next = s1 + aux1, s2_next = s2
        meta.create_gate("poseidon_absorb", |meta| {
            let sel = meta.query_selector(s_poseidon_absorb);
            let s0 = meta.query_advice(s[0], Rotation::cur());
            let s1 = meta.query_advice(s[1], Rotation::cur());
            let s2 = meta.query_advice(s[2], Rotation::cur());
            let a0 = meta.query_advice(aux[0], Rotation::cur());
            let a1 = meta.query_advice(aux[1], Rotation::cur());
            let n0 = meta.query_advice(s[0], Rotation::next());
            let n1 = meta.query_advice(s[1], Rotation::next());
            let n2 = meta.query_advice(s[2], Rotation::next());
            vec![
                sel.clone() * (n0 - (s0 + a0)),
                sel.clone() * (n1 - (s1 + a1)),
                sel * (n2 - s2),
            ]
        });

        // Porta MAC (Multiply-Accumulate): acc_out = acc_in + weight * activation
        // Layout: s[0] = acc_in, s[1] = weight, s[2] = activation, aux[0] = acc_out
        meta.create_gate("mlp_mac", |meta| {
            let sel = meta.query_selector(s_mac);
            let acc_in = meta.query_advice(s[0], Rotation::cur());
            let w = meta.query_advice(s[1], Rotation::cur());
            let x = meta.query_advice(s[2], Rotation::cur());
            let acc_out = meta.query_advice(aux[0], Rotation::cur());
            vec![sel * (acc_in + w * x - acc_out)]
        });

        // Porta ReLU: z = pos - neg AND pos * neg = 0
        // Layout: s[0] = z, s[1] = pos, s[2] = neg
        meta.create_gate("mlp_relu", |meta| {
            let sel = meta.query_selector(s_relu);
            let z = meta.query_advice(s[0], Rotation::cur());
            let pos = meta.query_advice(s[1], Rotation::cur());
            let neg = meta.query_advice(s[2], Rotation::cur());
            vec![
                sel.clone() * (pos.clone() - neg.clone() - z),
                sel * (pos * neg),
            ]
        });

        // Porta de decomposição binária (24 bits):
        // bit * (1 - bit) = 0 AND acc_next = 2 * acc_cur + bit
        // Layout: s[0] = acc_cur, s[1] = bit, s[0]@next = acc_next
        meta.create_gate("relu_bit_decomp", |meta| {
            let sel = meta.query_selector(s_bit_decomp);
            let acc_cur = meta.query_advice(s[0], Rotation::cur());
            let bit = meta.query_advice(s[1], Rotation::cur());
            let acc_next = meta.query_advice(s[0], Rotation::next());
            let one = Expression::Constant(Fp::ONE);
            vec![
                sel.clone() * bit.clone() * (one - bit.clone()),
                sel * (acc_next - (acc_cur.clone() + acc_cur + bit)),
            ]
        });

        QuantizedMlpConfig {
            s,
            aux,
            rc,
            s_poseidon_full,
            s_poseidon_partial,
            s_poseidon_absorb,
            s_mac,
            s_relu,
            s_bit_decomp,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), PlonkError> {
        let params = poseidon_params();

        // 1. Atribuir todas as testemunhas privadas (pesos, vieses e entrada) uma única vez.
        //    As mesmas células serão vinculadas por restrição de cópia tanto ao hash Poseidon
        //    quanto às camadas de inferência.
        let (w1_cells, b1_cells, w2_cells, b2_cells, input_cells, all_weight_cells) = layouter
            .assign_region(
                || "load_private_weights_and_input",
                |mut region| {
                    let mut row = 0usize;
                    let mut all_weights = Vec::with_capacity(30);

                    let mut w1_assigned = Vec::with_capacity(QUANTIZED_MLP_HIDDEN_DIM);
                    for w1_row in &self.w1 {
                        let mut r = Vec::with_capacity(QUANTIZED_MLP_INPUT_DIM);
                        for &w1_val in w1_row {
                            let c = region.assign_advice(|| "w1", config.s[0], row, || w1_val)?;
                            all_weights.push(c.clone());
                            r.push(c);
                            row += 1;
                        }
                        w1_assigned.push(r);
                    }

                    let mut b1_assigned = Vec::with_capacity(QUANTIZED_MLP_HIDDEN_DIM);
                    for &b1_val in &self.b1 {
                        let c = region.assign_advice(|| "b1", config.s[0], row, || b1_val)?;
                        all_weights.push(c.clone());
                        b1_assigned.push(c);
                        row += 1;
                    }

                    let mut w2_assigned = Vec::with_capacity(QUANTIZED_MLP_OUTPUT_DIM);
                    for w2_row in &self.w2 {
                        let mut r = Vec::with_capacity(QUANTIZED_MLP_HIDDEN_DIM);
                        for &w2_val in w2_row {
                            let c = region.assign_advice(|| "w2", config.s[0], row, || w2_val)?;
                            all_weights.push(c.clone());
                            r.push(c);
                            row += 1;
                        }
                        w2_assigned.push(r);
                    }

                    let mut b2_assigned = Vec::with_capacity(QUANTIZED_MLP_OUTPUT_DIM);
                    for &b2_val in &self.b2 {
                        let c = region.assign_advice(|| "b2", config.s[0], row, || b2_val)?;
                        all_weights.push(c.clone());
                        b2_assigned.push(c);
                        row += 1;
                    }

                    let mut inp_assigned = Vec::with_capacity(QUANTIZED_MLP_INPUT_DIM);
                    for (i, &inp_val) in self.input.iter().enumerate() {
                        let c = region.assign_advice(|| "input", config.s[1], i, || inp_val)?;
                        inp_assigned.push(c);
                    }

                    Ok((
                        w1_assigned,
                        b1_assigned,
                        w2_assigned,
                        b2_assigned,
                        inp_assigned,
                        all_weights,
                    ))
                },
            )?;

        // 2. Camada 1 (afim): z1[j] = b1[j] + sum_i w1[j][i] * input[i]
        let z1_cells = layouter.assign_region(
            || "layer1_affine",
            |mut region| {
                let mut row = 0usize;
                let mut z1 = Vec::with_capacity(QUANTIZED_MLP_HIDDEN_DIM);
                for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
                    let mut acc = b1_cells[j].clone();
                    for i in 0..QUANTIZED_MLP_INPUT_DIM {
                        config.s_mac.enable(&mut region, row)?;
                        let acc_in =
                            acc.copy_advice(|| "l1_acc_in", &mut region, config.s[0], row)?;
                        let w =
                            w1_cells[j][i].copy_advice(|| "l1_w", &mut region, config.s[1], row)?;
                        let x =
                            input_cells[i].copy_advice(|| "l1_x", &mut region, config.s[2], row)?;
                        let next_val = acc_in
                            .value()
                            .copied()
                            .zip(w.value().copied())
                            .zip(x.value().copied())
                            .map(|((a, wv), xv)| a + wv * xv);
                        acc = region.assign_advice(
                            || "l1_acc_out",
                            config.aux[0],
                            row,
                            || next_val,
                        )?;
                        row += 1;
                    }
                    z1.push(acc);
                }
                Ok(z1)
            },
        )?;

        // 3. Ativação ReLU com verificação de faixa de 24 bits para pos e neg
        let mut hidden_cells = Vec::with_capacity(QUANTIZED_MLP_HIDDEN_DIM);
        for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
            let (pos_cell, neg_cell) = layouter.assign_region(
                || "layer1_relu",
                |mut region| {
                    config.s_relu.enable(&mut region, 0)?;
                    let _z = z1_cells[j].copy_advice(|| "relu_z", &mut region, config.s[0], 0)?;
                    let pos_val = self.relu_decomp[j].map(|(p, _)| Fp::from(p as u64));
                    let neg_val = self.relu_decomp[j].map(|(_, n)| Fp::from(n as u64));
                    let pos = region.assign_advice(|| "relu_pos", config.s[1], 0, || pos_val)?;
                    let neg = region.assign_advice(|| "relu_neg", config.s[2], 0, || neg_val)?;
                    Ok((pos, neg))
                },
            )?;

            config.assign_range_check_24bit(
                &mut layouter,
                "relu_pos_range_24bit",
                &pos_cell,
                self.relu_decomp[j].map(|(p, _)| p),
            )?;
            config.assign_range_check_24bit(
                &mut layouter,
                "relu_neg_range_24bit",
                &neg_cell,
                self.relu_decomp[j].map(|(_, n)| n),
            )?;

            hidden_cells.push(pos_cell);
        }

        // 4. Camada 2 (afim): y[k] = b2[k] + sum_j w2[k][j] * hidden[j]
        let output_cells = layouter.assign_region(
            || "layer2_affine",
            |mut region| {
                let mut row = 0usize;
                let mut outputs = Vec::with_capacity(QUANTIZED_MLP_OUTPUT_DIM);
                for k in 0..QUANTIZED_MLP_OUTPUT_DIM {
                    let mut acc = b2_cells[k].clone();
                    for j in 0..QUANTIZED_MLP_HIDDEN_DIM {
                        config.s_mac.enable(&mut region, row)?;
                        let acc_in =
                            acc.copy_advice(|| "l2_acc_in", &mut region, config.s[0], row)?;
                        let w =
                            w2_cells[k][j].copy_advice(|| "l2_w", &mut region, config.s[1], row)?;
                        let h = hidden_cells[j].copy_advice(
                            || "l2_h",
                            &mut region,
                            config.s[2],
                            row,
                        )?;
                        let next_val = acc_in
                            .value()
                            .copied()
                            .zip(w.value().copied())
                            .zip(h.value().copied())
                            .map(|((a, wv), hv)| a + wv * hv);
                        acc = region.assign_advice(
                            || "l2_acc_out",
                            config.aux[0],
                            row,
                            || next_val,
                        )?;
                        row += 1;
                    }
                    outputs.push(acc);
                }
                Ok(outputs)
            },
        )?;

        // 5. Compromissos Poseidon em-circuito vinculados às instâncias públicas
        let model_commit_cell = config.assign_poseidon_hash(
            &mut layouter,
            "poseidon_model_commitment",
            params.domain_model,
            &all_weight_cells,
        )?;
        let input_digest_cell = config.assign_poseidon_hash(
            &mut layouter,
            "poseidon_input_digest",
            params.domain_input,
            &input_cells,
        )?;
        let output_digest_cell = config.assign_poseidon_hash(
            &mut layouter,
            "poseidon_output_digest",
            params.domain_output,
            &output_cells,
        )?;

        layouter.constrain_instance(model_commit_cell.cell(), config.instance, 0)?;
        layouter.constrain_instance(input_digest_cell.cell(), config.instance, 1)?;
        layouter.constrain_instance(output_digest_cell.cell(), config.instance, 2)?;

        Ok(())
    }
}

/// Parâmetros transparentes Halo2-IPA derivados deterministicamente sem *trapdoor*
/// (`Params::<EqAffine>::new(k)` via *hash-to-curve*).
struct TransparentIpaArtifacts {
    params: Params<EqAffine>,
    pk: ProvingKey<EqAffine>,
    vk_digest: Digest32,
}

fn transparent_ipa_artifacts(arch: QuantizedModelArchitecture) -> &'static TransparentIpaArtifacts {
    match arch {
        QuantizedModelArchitecture::Mlp4x4x2 => {
            static MLP_4X4X2: OnceLock<TransparentIpaArtifacts> = OnceLock::new();
            MLP_4X4X2.get_or_init(|| {
                let params = Params::<EqAffine>::new(arch.k());
                let empty_circuit = QuantizedMlpCircuit::default();
                let vk = keygen_vk(&params, &empty_circuit)
                    .expect("falha ao derivar VerifyingKey transparente Halo2-IPA");
                let pinned_vk = format!("{:?}", vk.pinned());
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"ARKHE:ZKML:HALO2-IPA:VK:v1:");
                hasher.update(&arch.arch_id().to_be_bytes());
                hasher.update(&(pinned_vk.len() as u64).to_le_bytes());
                hasher.update(pinned_vk.as_bytes());
                let vk_digest = Digest32(*hasher.finalize().as_bytes());
                let pk = keygen_pk(&params, vk, &empty_circuit)
                    .expect("falha ao derivar ProvingKey transparente Halo2-IPA");
                TransparentIpaArtifacts {
                    params,
                    pk,
                    vk_digest,
                }
            })
        }
    }
}

/// Saída completa de uma prova transparente Halo2-IPA para inferência quantizada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedQuantizedInferenceProof {
    pub proof: ZkmlProof,
    pub model_commitment: Digest32,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub output: [i32; QUANTIZED_MLP_OUTPUT_DIM],
    pub vk_digest: Digest32,
}

/// Provador transparente Halo2-IPA sobre curvas Pasta (`EqAffine` / `Fp`) para
/// inferência verificável de MLP quantizado.
pub struct Halo2IpaZkmlProver;

impl Halo2IpaZkmlProver {
    /// Retorna o digest canônico BLAKE3 da `VerifyingKey` vinculada à arquitetura informada.
    pub fn verifying_key_digest(arch: QuantizedModelArchitecture) -> Digest32 {
        transparent_ipa_artifacts(arch).vk_digest
    }

    /// Gera uma prova transparente Halo2-IPA executando o modelo quantizado com pesos privados
    /// e tensor de entrada privado, vinculando `(model_commitment, input_digest, output_digest)`
    /// via compromissos Poseidon em-circuito.
    pub fn prove_quantized_mlp(
        weights: &QuantizedMlpWeights,
        input: &[i32; QUANTIZED_MLP_INPUT_DIM],
    ) -> Result<VerifiedQuantizedInferenceProof, ZkmlError> {
        weights.validate()?;
        validate_quantized_input(input)?;

        let arch = QuantizedModelArchitecture::Mlp4x4x2;
        let artifacts = transparent_ipa_artifacts(arch);

        let output = evaluate_quantized_mlp(weights, input);
        let model_commitment = commit_quantized_model(weights);
        let input_digest = commit_quantized_input(input);
        let output_digest = commit_quantized_output(&output);

        let instances = [
            digest32_to_fp(&model_commitment)?,
            digest32_to_fp(&input_digest)?,
            digest32_to_fp(&output_digest)?,
        ];
        let instance_slices: &[&[Fp]] = &[&instances];

        let circuit = QuantizedMlpCircuit::new(weights, input);

        // Aleatoriedade apenas para cegamento (*blinding*) da prova zero-knowledge do provador.
        let mut blind_hasher = blake3::Hasher::new();
        blind_hasher.update(b"ARKHE:ZKML:HALO2-IPA:BLIND:v1:");
        blind_hasher.update(model_commitment.as_bytes());
        blind_hasher.update(input_digest.as_bytes());
        blind_hasher.update(output_digest.as_bytes());
        let rng = StdRng::from_seed(*blind_hasher.finalize().as_bytes());

        let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<_>>::init(Vec::new());
        create_proof(
            &artifacts.params,
            &artifacts.pk,
            &[circuit],
            &[instance_slices],
            rng,
            &mut transcript,
        )
        .map_err(|e| ZkmlError::VerificationFailed {
            reason: format!("falha ao gerar prova transparente Halo2-IPA: {e}"),
        })?;

        let ipa_bytes = transcript.finalize();
        let ipa_len =
            u32::try_from(ipa_bytes.len()).map_err(|_| ZkmlError::VerificationFailed {
                reason: "tamanho da prova Halo2-IPA excede u32".to_string(),
            })?;

        let mut proof_bytes = Vec::with_capacity(HALO2_IPA_HEADER_LEN + ipa_bytes.len());
        proof_bytes.extend_from_slice(HALO2_IPA_MAGIC);
        proof_bytes.extend_from_slice(&arch.arch_id().to_be_bytes());
        proof_bytes.extend_from_slice(artifacts.vk_digest.as_bytes());
        proof_bytes.extend_from_slice(&ipa_len.to_be_bytes());
        proof_bytes.extend_from_slice(&ipa_bytes);

        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        };

        Ok(VerifiedQuantizedInferenceProof {
            proof,
            model_commitment,
            input_digest,
            output_digest,
            output,
            vk_digest: artifacts.vk_digest,
        })
    }
}

/// Backend criptográfico transparente para verificação de provas Halo2-IPA sobre curvas Pasta,
/// habilitado via feature `zkml-halo2-ipa`.
///
/// Exige uma lista de permissões não vazia de digests de `VerifyingKey` vinculados às
/// arquiteturas de circuito suportadas, falhando de forma fechada quando vazia, não
/// autorizada ou ao receber envelopes legados `Halo2-KZG`.
#[derive(Clone, Debug)]
pub struct Halo2IpaZkmlBackend {
    /// Lista obrigatória de digests de `VerifyingKey` permitidos.
    /// Uma lista vazia sempre falha de forma fechada.
    pub allowed_vk_digests: Vec<Digest32>,
}

impl Halo2IpaZkmlBackend {
    pub fn new(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self { allowed_vk_digests }
    }

    pub fn with_allowed_vk_digests(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self::new(allowed_vk_digests)
    }
}

impl ZkmlBackend for Halo2IpaZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        // Rejeição explícita de envelopes legados Halo2-KZG (mesmo se mascarados no campo proof_system).
        if proof.proof_system == LEGACY_HALO2_KZG_PROOF_SYSTEM
            || proof.proof_bytes.starts_with(LEGACY_HALO2_KZG_MAGIC)
        {
            return Err(ZkmlError::UnimplementedProofSystem {
                proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.to_string(),
            });
        }
        if proof.proof_system != HALO2_IPA_PROOF_SYSTEM {
            return Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            });
        }
        if self.allowed_vk_digests.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "lista de permissões de VerifyingKey Halo2-IPA está vazia; falhando de forma fechada"
                    .to_string(),
            });
        }
        if proof.proof_bytes.len() < HALO2_IPA_HEADER_LEN {
            return Err(ZkmlError::VerificationFailed {
                reason: "envelope de prova Halo2-IPA truncado".to_string(),
            });
        }
        if &proof.proof_bytes[..18] != HALO2_IPA_MAGIC {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho de prova Halo2-IPA inválido".to_string(),
            });
        }

        let arch_id = u16::from_be_bytes([proof.proof_bytes[18], proof.proof_bytes[19]]);
        let arch = QuantizedModelArchitecture::from_arch_id(arch_id).ok_or_else(|| {
            ZkmlError::VerificationFailed {
                reason: format!("arquitetura de circuito Halo2-IPA não suportada: {arch_id}"),
            }
        })?;

        let mut vk_arr = [0u8; 32];
        vk_arr.copy_from_slice(&proof.proof_bytes[20..52]);
        let vk_digest = Digest32(vk_arr);

        if !self.allowed_vk_digests.contains(&vk_digest) {
            return Err(ZkmlError::VerificationFailed {
                reason: "chave de verificação Halo2-IPA não autorizada na lista de permissões"
                    .to_string(),
            });
        }

        let artifacts = transparent_ipa_artifacts(arch);
        if vk_digest != artifacts.vk_digest {
            return Err(ZkmlError::VerificationFailed {
                reason:
                    "digest da VerifyingKey Halo2-IPA não corresponde à arquitetura de circuito declarada"
                        .to_string(),
            });
        }

        let mut len_arr = [0u8; 4];
        len_arr.copy_from_slice(&proof.proof_bytes[52..56]);
        let ipa_len = u32::from_be_bytes(len_arr) as usize;
        let ipa_bytes = &proof.proof_bytes[HALO2_IPA_HEADER_LEN..];
        if ipa_bytes.len() != ipa_len || ipa_bytes.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "comprimento do payload Halo2-IPA inválido".to_string(),
            });
        }

        let instances = [
            digest32_to_fp(&proof.model_commitment)?,
            digest32_to_fp(input_digest)?,
            digest32_to_fp(output_digest)?,
        ];
        let instance_slices: &[&[Fp]] = &[&instances];
        let strategy = SingleVerifier::new(&artifacts.params);
        let mut transcript = Blake2bRead::<_, EqAffine, Challenge255<_>>::init(ipa_bytes);

        verify_proof(
            &artifacts.params,
            artifacts.pk.get_vk(),
            strategy,
            &[instance_slices],
            &mut transcript,
        )
        .map_err(|e| ZkmlError::VerificationFailed {
            reason: format!("verificação criptográfica Halo2-IPA Pasta falhou: {e}"),
        })?;

        Ok(())
    }
}
