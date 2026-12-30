"""Contrato e schema canônico `InferenceEnvelope` para validação G4 de inferência BitLLM.

Este módulo define exclusivamente a interface, os tipos imutáveis, os protocolos e as
funções puras de especificação criptográfica (digests e contabilização de tokens)
consumidos pela integração BitLLM Gateway -> `ActionGate` G4 (`executeActionWithBitLlmReceipt`
/ `IBitLlmReceiptValidator`), em paridade com `contracts/agievm/src/BitLlmReceiptValidator.sol`.

Nenhuma lógica de execução de runtime, transporte de rede ou assinatura ativa deve ser
adicionada aqui.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256, keccak256_hex
from arkhe_runtime.f01_jcs_core import is_strict_hex, is_strict_sha256_hex

# Marcador explícito obrigatório para execução local sem atestação de hardware TEE (SGX/TDX/WAVS).
UNATTESTED_LOCAL_HARDWARE_QUOTE = "UNATTESTED_LOCAL"

# Prefixos aceitos para cotações TEE estruturadas (SGX, TDX, WAVS).
TEE_HARDWARE_QUOTE_PREFIXES: tuple[str, ...] = ("SGX:", "TDX:", "WAVS:")

# Separação de domínio canônica — paridade exata com `BitLlmReceiptValidator.sol`.
BITLLM_RECEIPT_DOMAIN = keccak256_hex(b"ARKHE_BITLLM_INFERENCE_RECEIPT_V0")
INFERENCE_ENVELOPE_DOMAIN = keccak256_hex(b"ARKHE_BITLLM_INFERENCE_ENVELOPE_V1")

# Códigos de decisão canônicos — paridade exata com `ReasonCodes.sol`.
REASON_APPROVED_HEX = keccak256_hex(b"APPROVED")
REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX = keccak256_hex(b"REJECTED_INVALID_INFERENCE_RECEIPT")
REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX = keccak256_hex(b"REJECTED_MODEL_WEIGHTS_MISMATCH")
REASON_REJECTED_INDETERMINATE_HEX = keccak256_hex(b"REJECTED_INDETERMINATE")
REASON_AGENCY_THRESHOLD_DENIED_HEX = keccak256_hex(b"REASON_AGENCY_THRESHOLD_DENIED")


class AgencyTier(str, Enum):
    """Classificação de agência entre chamadas epistêmicas consultivas e ações infraestruturais."""

    EPISTEMIC_ADVISORY = "EPISTEMIC_ADVISORY"
    INFRASTRUCTURAL_EXECUTABLE = "INFRASTRUCTURAL_EXECUTABLE"


def classify_agency_tier(action_type: int | str | AgencyTier) -> AgencyTier:
    """Classifica `ActionType` / `AgencyTier` em modo fail-closed.

    Apenas `ActionType.CHAT` (`0` / `"CHAT"` / `AgencyTier.EPISTEMIC_ADVISORY`) é tratado
    como `EPISTEMIC_ADVISORY`; qualquer outro valor é classificado como
    `INFRASTRUCTURAL_EXECUTABLE`.
    """
    if isinstance(action_type, AgencyTier):
        return action_type
    if isinstance(action_type, int) and not isinstance(action_type, bool):
        return (
            AgencyTier.EPISTEMIC_ADVISORY
            if action_type == 0
            else AgencyTier.INFRASTRUCTURAL_EXECUTABLE
        )
    normalized = str(action_type).strip().upper()
    if normalized in ("0", "CHAT", "ACTIONTYPE.CHAT", AgencyTier.EPISTEMIC_ADVISORY.value):
        return AgencyTier.EPISTEMIC_ADVISORY
    return AgencyTier.INFRASTRUCTURAL_EXECUTABLE


# Constantes da curva secp256k1 para checagem explícita de low-s (EIP-2).
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0

ZERO_ADDRESS_HEX = "0x" + ("00" * 20)

# Limite superior de inteiro sem sinal de 256 bits (`uint256` EVM).
UINT256_MAX = (1 << 256) - 1


def is_strict_uint256(value: Any) -> bool:
    """Retorna `True` apenas para `int` estrito (não booleano) no intervalo `[0, 2**256 - 1]`."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= UINT256_MAX


def _has_control_or_edge_whitespace(value: str) -> bool:
    """Retorna `True` se `value` contiver whitespace de borda ou caractere de controle."""
    if value != value.strip():
        return True
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            return True
    return False


def _abi_bytes32(hex_value: str) -> bytes:
    cleaned = hex_value[2:] if hex_value.startswith(("0x", "0X")) else hex_value
    if not is_strict_hex(cleaned, length=64, lowercase_only=False):
        raise ValueError(
            f"bytes32 inválido: esperado 64 dígitos hexadecimais estritos, obtido {hex_value!r}"
        )
    return bytes.fromhex(cleaned)


def _abi_uint256(value: int) -> bytes:
    if not is_strict_uint256(value):
        raise ValueError(
            f"inteiro uint256 estrito inválido (esperado int não booleano em [0, 2^256 - 1]): {value!r}"
        )
    return value.to_bytes(32, "big")


def _abi_address(address_hex: str) -> bytes:
    cleaned = address_hex[2:] if address_hex.startswith(("0x", "0X")) else address_hex
    if not is_strict_hex(cleaned, length=40, lowercase_only=False):
        raise ValueError(
            f"endereço EVM inválido: esperado 40 dígitos hexadecimais estritos, obtido {address_hex!r}"
        )
    return (b"\x00" * 12) + bytes.fromhex(cleaned)


def normalize_bytes32_strict(value: str | None) -> str | None:
    """Valida e normaliza uma string `bytes32` estrita (`0x` + 64 hex) ou retorna `None`."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not is_strict_sha256_hex(cleaned, allow_zero=True, lowercase_only=True):
        return None
    return "0x" + cleaned


def normalize_evm_address_strict(value: str | None) -> str | None:
    """Valida e normaliza um endereço EVM não nulo (`0x` + 40 hex) ou retorna `None`."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not is_strict_hex(cleaned, length=40, lowercase_only=True):
        return None
    addr = "0x" + cleaned
    return None if addr == ZERO_ADDRESS_HEX else addr


def compute_sha256_hex(data: bytes) -> str:
    """Calcula `SHA-256(data)` em formato hexadecimal `0x` + 64 caracteres."""
    return "0x" + hashlib.sha256(data).hexdigest()


def compute_accounted_tokens(prompt_tokens: int, completion_tokens: int) -> int:
    """Calcula a fórmula canônica BitLLM: `prompt_tokens // 4 + completion_tokens`."""
    if not is_strict_uint256(prompt_tokens) or not is_strict_uint256(completion_tokens):
        raise ValueError(
            "Contagem de tokens deve ser inteiro uint256 estrito (não booleano, em [0, 2^256 - 1])"
        )
    accounted = (prompt_tokens // 4) + completion_tokens
    if accounted > UINT256_MAX:
        raise ValueError("accounted_tokens excede o limite máximo de uint256")
    return accounted


def compute_bitllm_receipt_digest(
    *,
    proposal_hash: str,
    model_id: str,
    weights_sha256: str,
    response_sha256: str,
    prompt_tokens: int,
    completion_tokens: int,
    accounted_tokens: int,
    client_signer: str,
    server_signer: str,
) -> str:
    """Calcula o digest canônico do recibo BitLLM em paridade exata com `BitLlmReceiptValidator.sol`."""
    encoded = (
        _abi_bytes32(BITLLM_RECEIPT_DOMAIN)
        + _abi_bytes32(proposal_hash)
        + _abi_bytes32(model_id)
        + _abi_bytes32(weights_sha256)
        + _abi_bytes32(response_sha256)
        + _abi_uint256(prompt_tokens)
        + _abi_uint256(completion_tokens)
        + _abi_uint256(accounted_tokens)
        + _abi_address(client_signer)
        + _abi_address(server_signer)
    )
    return keccak256_hex(encoded)


def compute_inference_envelope_digest(
    *,
    proposal_hash: str,
    model_id: str,
    weights_sha256: str,
    seed: str,
    quantization_profile: str,
    workload_id: str,
    hardware_quote: str,
    receipt_digest: str,
) -> str:
    """Calcula o digest canônico do `InferenceEnvelope` vinculando metadados e recibo G4."""
    encoded = (
        _abi_bytes32(INFERENCE_ENVELOPE_DOMAIN)
        + _abi_bytes32(proposal_hash)
        + _abi_bytes32(model_id)
        + _abi_bytes32(weights_sha256)
        + _abi_bytes32(seed)
        + keccak256(quantization_profile.encode("utf-8"))
        + keccak256(workload_id.encode("utf-8"))
        + keccak256(hardware_quote.encode("utf-8"))
        + _abi_bytes32(receipt_digest)
    )
    return keccak256_hex(encoded)


def is_valid_hardware_quote(
    hardware_quote: str | None,
    *,
    require_tee: bool = True,
    agency_tier: AgencyTier = AgencyTier.INFRASTRUCTURAL_EXECUTABLE,
) -> bool:
    """Valida o formato da cotação de hardware em modo fail-closed.

    - `UNATTESTED_LOCAL` é aceito EXCLUSIVAMENTE quando `agency_tier == AgencyTier.EPISTEMIC_ADVISORY`
      e `require_tee=False`.
    - Para qualquer ação infraestrutural (`AgencyTier.INFRASTRUCTURAL_EXECUTABLE`) ou quando
      `require_tee=True`, rejeita `UNATTESTED_LOCAL` e exige cotação TEE estruturada
      (`SGX:`, `TDX:`, `WAVS:` ou hex `0x` >= 32 bytes).
    """
    if not isinstance(hardware_quote, str):
        return False
    if not hardware_quote or _has_control_or_edge_whitespace(hardware_quote):
        return False
    resolved_tier = classify_agency_tier(agency_tier)
    if hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE:
        return (not require_tee) and (resolved_tier == AgencyTier.EPISTEMIC_ADVISORY)
    for prefix in TEE_HARDWARE_QUOTE_PREFIXES:
        if hardware_quote.startswith(prefix):
            payload = hardware_quote[len(prefix) :]
            if len(payload) < 8 or any(ch.isspace() for ch in payload):
                return False
            return True
    if (
        hardware_quote.startswith(("0x", "0X"))
        and len(hardware_quote) >= 66
        and len(hardware_quote) % 2 == 0
    ):
        hex_body = hardware_quote[2:]
        return is_strict_hex(hex_body, length=len(hex_body), lowercase_only=False)
    return False


@dataclass(frozen=True)
class BitLlmInferenceReceiptPayload:
    """Espelho imutável da struct `IBitLlmReceiptValidator.BitLlmInferenceReceipt`."""

    weights: str
    response_bytes: bytes
    response_sha256: str
    prompt_tokens: int
    completion_tokens: int
    accounted_tokens: int
    client_signer: str
    server_signer: str
    client_sig: bytes
    server_sig: bytes

    def __post_init__(self) -> None:
        for field_name, value in (
            ("prompt_tokens", self.prompt_tokens),
            ("completion_tokens", self.completion_tokens),
            ("accounted_tokens", self.accounted_tokens),
        ):
            if not is_strict_uint256(value):
                raise ValueError(
                    f"{field_name} deve ser inteiro uint256 estrito "
                    f"(não booleano, em [0, 2^256 - 1]), obtido {value!r}"
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "weights": self.weights,
            "response_hex": "0x" + self.response_bytes.hex(),
            "response_sha256": self.response_sha256,
            "prompt_tokens": int(self.prompt_tokens),
            "completion_tokens": int(self.completion_tokens),
            "accounted_tokens": int(self.accounted_tokens),
            "client_signer": self.client_signer,
            "server_signer": self.server_signer,
            "client_sig_hex": "0x" + self.client_sig.hex(),
            "server_sig_hex": "0x" + self.server_sig.hex(),
        }


@dataclass(frozen=True)
class InferenceEnvelope:
    """Contrato canônico assinado de inferência BitLLM para a camada G4 do `ActionGate`.

    Contém todos os campos obrigatórios de proveniência (`model_id`, `weights_sha256`,
    `seed`, `quantization_profile`, `workload_id`, `hardware_quote`) bem como o recibo
    `BitLlmInferenceReceiptPayload` e os digests/assinaturas exigidos para verificação G4.
    """

    proposal_hash: str
    model_id: str
    weights_sha256: str
    seed: str
    quantization_profile: str
    workload_id: str
    hardware_quote: str
    receipt: BitLlmInferenceReceiptPayload
    receipt_digest: str
    envelope_digest: str
    envelope_sig: bytes
    envelope_signer: str
    schema_version: str = "arkhe-bitllm-inference-envelope-v1"

    def __post_init__(self) -> None:
        if not isinstance(self.hardware_quote, str) or _has_control_or_edge_whitespace(
            self.hardware_quote
        ):
            raise ValueError(
                "hardware_quote deve ser string sem caracteres de controle ou whitespace de borda"
            )

    @property
    def is_unattested_local(self) -> bool:
        return self.hardware_quote == UNATTESTED_LOCAL_HARDWARE_QUOTE

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "proposal_hash": self.proposal_hash,
            "model_id": self.model_id,
            "weights_sha256": self.weights_sha256,
            "seed": self.seed,
            "quantization_profile": self.quantization_profile,
            "workload_id": self.workload_id,
            "hardware_quote": self.hardware_quote,
            "is_unattested_local": self.is_unattested_local,
            "receipt": self.receipt.to_dict(),
            "receipt_digest": self.receipt_digest,
            "envelope_digest": self.envelope_digest,
            "envelope_sig_hex": "0x" + self.envelope_sig.hex(),
            "envelope_signer": self.envelope_signer,
        }


@dataclass(frozen=True)
class BitLlmInferenceOutput:
    """Resultado bruto emitido por um backend BitLLM antes do empacotamento em `InferenceEnvelope`."""

    response_bytes: bytes
    prompt_tokens: int
    completion_tokens: int
    weights_sha256: str
    quantization_profile: str
    workload_id: str
    hardware_quote: str = UNATTESTED_LOCAL_HARDWARE_QUOTE


@dataclass(frozen=True)
class EnvelopeValidationResult:
    """Veredito fail-closed da validação G4 de um `InferenceEnvelope`."""

    valid: bool
    reason_code: str
    receipt_digest: str = ZERO_BYTES32_HEX
    envelope_digest: str = ZERO_BYTES32_HEX
    detail: str = ""


class BitLlmInferenceTimeoutError(TimeoutError):
    """Erro tipado indicando timeout de inferência BitLLM (mapeado fail-closed para `REJECTED_INDETERMINATE`)."""


class BitLlmGatewayError(RuntimeError):
    """Erro tipado de falha operacional do gateway BitLLM (mapeado fail-closed para `REJECTED_INDETERMINATE`)."""


@runtime_checkable
class ModelWeightsRegistryProtocol(Protocol):
    """Interface somente leitura compatível com `ModelRegistry.modelWeightsHash(bytes32)`."""

    def model_weights_hash(self, model_id: str) -> str | None: ...


@runtime_checkable
class BitLlmInferenceBackendProtocol(Protocol):
    """Interface de backend de inferência determinística BitLLM."""

    def infer(
        self,
        *,
        prompt: bytes,
        model_id: str,
        seed: str,
        quantization_profile: str,
        timeout_secs: float,
    ) -> BitLlmInferenceOutput: ...


@runtime_checkable
class BitLlmGatewayProtocol(Protocol):
    """Interface do gateway BitLLM que emite envelopes assinados para o `ActionGate` G4."""

    def infer_and_sign(
        self,
        *,
        proposal_hash: str,
        model_id: str,
        prompt: bytes,
        seed: str,
        quantization_profile: str | None = None,
        timeout_secs: float | None = None,
    ) -> InferenceEnvelope: ...

    def replay(
        self,
        *,
        proposal_hash: str,
        model_id: str,
        prompt: bytes,
        seed: str,
        quantization_profile: str | None = None,
        timeout_secs: float | None = None,
    ) -> InferenceEnvelope: ...


__all__ = [
    "AgencyTier",
    "BITLLM_RECEIPT_DOMAIN",
    "BitLlmGatewayError",
    "BitLlmGatewayProtocol",
    "BitLlmInferenceBackendProtocol",
    "BitLlmInferenceOutput",
    "BitLlmInferenceReceiptPayload",
    "BitLlmInferenceTimeoutError",
    "EnvelopeValidationResult",
    "INFERENCE_ENVELOPE_DOMAIN",
    "InferenceEnvelope",
    "ModelWeightsRegistryProtocol",
    "REASON_AGENCY_THRESHOLD_DENIED_HEX",
    "REASON_APPROVED_HEX",
    "REASON_REJECTED_INDETERMINATE_HEX",
    "REASON_REJECTED_INVALID_INFERENCE_RECEIPT_HEX",
    "REASON_REJECTED_MODEL_WEIGHTS_MISMATCH_HEX",
    "SECP256K1_HALF_N",
    "SECP256K1_N",
    "TEE_HARDWARE_QUOTE_PREFIXES",
    "UINT256_MAX",
    "UNATTESTED_LOCAL_HARDWARE_QUOTE",
    "ZERO_ADDRESS_HEX",
    "classify_agency_tier",
    "compute_accounted_tokens",
    "compute_bitllm_receipt_digest",
    "compute_inference_envelope_digest",
    "compute_sha256_hex",
    "is_strict_uint256",
    "is_valid_hardware_quote",
    "normalize_bytes32_strict",
    "normalize_evm_address_strict",
]
