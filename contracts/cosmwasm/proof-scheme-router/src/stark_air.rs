use winter_air::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};
use winter_math::{fields::f128::BaseElement, FieldElement, ToElements};
use winter_utils::{ByteWriter, Serializable};

/// Entradas públicas canônicas da AIR pós-quântica `ArkheStarkAir`.
/// Vincula `image_id` fixado por governança, estado inicial (`public_inputs[0]`),
/// coeficiente de ação (`public_inputs[1]`) e estado final computado no trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArkheStarkPublicInputs {
    pub image_id: [u8; 32],
    pub initial_state: BaseElement,
    pub step_coeff: BaseElement,
    pub final_state: BaseElement,
}

impl ArkheStarkPublicInputs {
    /// Deriva a constante de rodada em F_{2^128 - 45*2^40 + 1} a partir dos 32 bytes de `image_id`.
    pub fn image_constant(&self) -> BaseElement {
        let lo = u128::from_be_bytes(self.image_id[0..16].try_into().unwrap());
        let hi = u128::from_be_bytes(self.image_id[16..32].try_into().unwrap());
        BaseElement::new(lo) + BaseElement::new(hi)
    }

    /// Converte um vetor de 32 bytes big-endian em elemento do corpo F_p (f128) via redução canônica.
    pub fn bytes32_to_field(bytes: &[u8; 32]) -> BaseElement {
        let hi = u128::from_be_bytes(bytes[0..16].try_into().unwrap());
        let lo = u128::from_be_bytes(bytes[16..32].try_into().unwrap());
        // Combina hi e lo de forma determinística no corpo f128.
        let shift = BaseElement::new(1u128 << 64) * BaseElement::new(1u128 << 64);
        BaseElement::new(hi) * shift + BaseElement::new(lo)
    }

    /// Computa deterministicamente o estado final esperado após `trace_length - 1` passos
    /// da transição algébrica `s_{i+1} = s_i^3 + step_coeff * s_i + image_constant`.
    pub fn compute_expected_final_state(
        image_id: &[u8; 32],
        initial_state: BaseElement,
        step_coeff: BaseElement,
        trace_length: usize,
    ) -> BaseElement {
        let tmp = Self {
            image_id: *image_id,
            initial_state,
            step_coeff,
            final_state: BaseElement::ZERO,
        };
        let k = tmp.image_constant();
        let mut s = initial_state;
        for _ in 1..trace_length {
            s = s * s * s + step_coeff * s + k;
        }
        s
    }
}

impl Serializable for ArkheStarkPublicInputs {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_bytes(&self.image_id);
        target.write(self.initial_state);
        target.write(self.step_coeff);
        target.write(self.final_state);
    }
}

impl ToElements<BaseElement> for ArkheStarkPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let lo = BaseElement::new(u128::from_be_bytes(
            self.image_id[0..16].try_into().unwrap(),
        ));
        let hi = BaseElement::new(u128::from_be_bytes(
            self.image_id[16..32].try_into().unwrap(),
        ));
        vec![
            lo,
            hi,
            self.initial_state,
            self.step_coeff,
            self.final_state,
        ]
    }
}

/// Representação Intermediária Algébrica (AIR) determinística para liquidação de ações Arkhe.
///
/// Restrição de transição (grau 3):
///   `s_{i+1} - (s_i^3 + step_coeff * s_i + image_constant) = 0`
/// Restrições de fronteira:
///   `s_0 = initial_state`
///   `s_{N-1} = final_state`
pub struct ArkheStarkAir {
    context: AirContext<BaseElement>,
    pub_inputs: ArkheStarkPublicInputs,
    image_const: BaseElement,
}

impl Air for ArkheStarkAir {
    type BaseField = BaseElement;
    type PublicInputs = ArkheStarkPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        let degrees = vec![TransitionConstraintDegree::new(3)];
        let image_const = pub_inputs.image_constant();
        let context = AirContext::new(trace_info, degrees, 2, options);
        Self {
            context,
            pub_inputs,
            image_const,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let current = frame.current()[0];
        let next = frame.next()[0];
        let step_coeff = E::from(self.pub_inputs.step_coeff);
        let image_const = E::from(self.image_const);
        let expected_next = current * current * current + step_coeff * current + image_const;
        result[0] = next - expected_next;
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last_step = self.trace_length() - 1;
        vec![
            Assertion::single(0, 0, self.pub_inputs.initial_state),
            Assertion::single(0, last_step, self.pub_inputs.final_state),
        ]
    }
}
