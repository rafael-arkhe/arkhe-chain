"""Recibos criptográficos canônicos de avaliação independente (`ARKHE:EVAL:RECEIPT:v1`).

Fornece geração, serialização canônica sem ponto flutuante (escala fixa `_e6`),
assinatura Ed25519 restrita ao avaliador isolado, verificação fail-closed e registro
dinâmico de chaves com suporte a rotação e revogação sem recompilação dos portões.
"""

from __future__ import annotations

import hmac
import math
import struct
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    _CRYPTOGRAPHY_AVAILABLE = True
    _CRYPTOGRAPHY_IMPORT_ERROR: ImportError | None = None
except ImportError as _crypto_import_exc:
    InvalidSignature = None  # type: ignore[assignment,misc]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    Encoding = None  # type: ignore[assignment,misc]
    NoEncryption = None  # type: ignore[assignment,misc]
    PrivateFormat = None  # type: ignore[assignment,misc]
    PublicFormat = None  # type: ignore[assignment,misc]
    _CRYPTOGRAPHY_AVAILABLE = False
    _CRYPTOGRAPHY_IMPORT_ERROR = _crypto_import_exc

from arkhe_runtime.f01_jcs_core import is_strict_hex

RECEIPT_SCHEMA_VERSION = "arkhe.eval.receipt.v1"
RECEIPT_SIGNATURE_DOMAIN = b"ARKHE:EVAL:RECEIPT:v1\x00"
METRIC_SCALE_E6 = 1_000_000
VALID_OUTCOMES = frozenset({"pass", "fail", "inconclusive"})
EVALUATOR_KEY_FILE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"trusted_pubkeys", "revoked_pubkeys", "schema_version"}
)
EVALUATOR_KEY_FILE_ALLOWED_KEYS: frozenset[str] = EVALUATOR_KEY_FILE_ALLOWED_FIELDS

REASON_EXACT_DIGEST_MISMATCH = "exact_digest_mismatch"
REASON_INVALID_EXACT_DIGEST = "invalid_exact_digest"
REASON_NUMERIC_NON_FINITE = "numeric_non_finite_value"
REASON_NUMERIC_TOLERANCE_EXCEEDED = "numeric_tolerance_exceeded"
REASON_INVALID_NUMERIC_TOLERANCE_POLICY = "invalid_numeric_tolerance_policy"
REASON_VERIFICATION_MODE_MISMATCH = "verification_mode_mismatch"


class VerificationMode(str, Enum):
    """Separação explícita entre digest/fingerprint exato e tolerância numérica cross-CPU."""

    EXACT_DIGEST = "exact_digest"
    NUMERIC_TOLERANCE = "numeric_tolerance"


class EvaluationReceiptError(ValueError):
    """Erro fail-closed na validação ou assinatura de um recibo de avaliação."""

    def __init__(self, message: str, *, reason: str = "invalid_receipt") -> None:
        super().__init__(message)
        self.reason = reason


class CryptographyUnavailableError(RuntimeError):
    """Erro fail-closed quando o pacote `cryptography` (Ed25519) não está disponível."""

    def __init__(
        self,
        message: str = (
            "FAIL_CLOSED: dependência criptográfica `cryptography` ausente; "
            "operações Ed25519 não podem ser executadas sem backend criptográfico real."
        ),
        *,
        reason: str = "cryptography_unavailable",
    ) -> None:
        super().__init__(message)
        self.reason = reason


def _require_cryptography(operation: str) -> None:
    """Garante fail-closed que o backend Ed25519 (`cryptography`) está instalado."""
    if (
        not _CRYPTOGRAPHY_AVAILABLE
        or InvalidSignature is None
        or Ed25519PrivateKey is None
        or Ed25519PublicKey is None
        or Encoding is None
        or NoEncryption is None
        or PrivateFormat is None
        or PublicFormat is None
    ):
        raise CryptographyUnavailableError(
            f"FAIL_CLOSED: operação Ed25519 '{operation}' exige o pacote `cryptography` instalado.",
            reason="cryptography_unavailable",
        ) from _CRYPTOGRAPHY_IMPORT_ERROR


@dataclass(frozen=True)
class NumericTolerancePolicy:
    """Política explícita e determinística de tolerância numérica cross-CPU (IEEE-754).

    Nunca se aplica a fingerprints/digests estruturais ou assinaturas criptográficas,
    que permanecem estritamente exatos sob `VerificationMode.EXACT_DIGEST`.
    """

    rtol: float
    atol: float
    max_ulp: int
    policy_id: str
    mode: VerificationMode = VerificationMode.NUMERIC_TOLERANCE
    normalize_negative_zero: bool = True

    def __post_init__(self) -> None:
        if self.mode is not VerificationMode.NUMERIC_TOLERANCE:
            raise EvaluationReceiptError(
                "NumericTolerancePolicy exige mode=VerificationMode.NUMERIC_TOLERANCE.",
                reason=REASON_VERIFICATION_MODE_MISMATCH,
            )
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise EvaluationReceiptError(
                "NumericTolerancePolicy exige policy_id não vazio.",
                reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
            )
        if not isinstance(self.normalize_negative_zero, bool):
            raise EvaluationReceiptError(
                "normalize_negative_zero deve ser booleano explícito.",
                reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
            )
        for field_name in ("rtol", "atol"):
            raw = getattr(self, field_name)
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise EvaluationReceiptError(
                    f"NumericTolerancePolicy.{field_name} deve ser numérico: {raw!r}.",
                    reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
                )
            fval = float(raw)
            if not math.isfinite(fval) or fval < 0.0:
                raise EvaluationReceiptError(
                    f"NumericTolerancePolicy.{field_name} deve ser finito e >= 0.0: {raw!r}.",
                    reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
                )
            object.__setattr__(self, field_name, 0.0 if fval == 0.0 else fval)
        if isinstance(self.max_ulp, bool) or not isinstance(self.max_ulp, int) or self.max_ulp < 0:
            raise EvaluationReceiptError(
                f"NumericTolerancePolicy.max_ulp deve ser inteiro >= 0: {self.max_ulp!r}.",
                reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a política de tolerância em dicionário canônico determinístico."""
        return {
            "atol": self.atol,
            "max_ulp": self.max_ulp,
            "mode": self.mode.value,
            "normalize_negative_zero": self.normalize_negative_zero,
            "policy_id": self.policy_id.strip(),
            "rtol": self.rtol,
        }


@dataclass(frozen=True)
class NumericComparisonResult:
    """Resultado auditável de comparação numérica controlada (`VerificationMode.NUMERIC_TOLERANCE`)."""

    passed: bool
    mode: VerificationMode
    policy_id: str
    expected: float
    observed: float
    abs_diff: float
    rel_diff: float
    ulp_diff: int
    reason: str


@dataclass(frozen=True)
class ExactDigestVerificationResult:
    """Resultado auditável de verificação estritamente exata (`VerificationMode.EXACT_DIGEST`)."""

    passed: bool
    mode: VerificationMode
    field_name: str
    expected_digest: str
    observed_digest: str
    reason: str


@runtime_checkable
class NumericToleranceVerifier(Protocol):
    """Protocolo de verificação de ponto flutuante sob política explícita de tolerância."""

    def __call__(
        self,
        expected: float,
        observed: float,
        *,
        policy: NumericTolerancePolicy,
    ) -> NumericComparisonResult: ...


@runtime_checkable
class ExactDigestVerifier(Protocol):
    """Protocolo de verificação estritamente exata de digests/fingerprints estruturais."""

    def __call__(
        self,
        expected: Any,
        observed: Any,
        *,
        field_name: str,
        length: int = 64,
    ) -> ExactDigestVerificationResult: ...


CROSS_CPU_STRICT_1ULP_POLICY = NumericTolerancePolicy(
    rtol=0.0,
    atol=0.0,
    max_ulp=1,
    policy_id="arkhe.numeric.cross-cpu-1ulp.v1",
)
DEFAULT_MUP_NUMERIC_TOLERANCE = NumericTolerancePolicy(
    rtol=1e-9,
    atol=1e-9,
    max_ulp=4,
    policy_id="arkhe.numeric.mup-lr-transfer-drift.v1",
)
DEFAULT_ISOFLOP_NUMERIC_TOLERANCE = NumericTolerancePolicy(
    rtol=1e-4,
    atol=1e-3,
    max_ulp=4,
    policy_id="arkhe.numeric.isoflop-prediction-error.v1",
)
DEFAULT_PRETRAINING_METRIC_TOLERANCE = NumericTolerancePolicy(
    rtol=1e-6,
    atol=1e-6,
    max_ulp=4,
    policy_id="arkhe.numeric.pretraining-metrics.v1",
)


def _is_hex_len(value: Any, length: int) -> bool:
    return is_strict_hex(value, expected_len=length)


def _is_strict_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def quantize_e6(value: float) -> int:
    """Converte métrica real não negativa para inteiro em milionésimos (`_e6`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvaluationReceiptError(
            f"Valor métrico inválido para quantização _e6: {value!r}",
            reason="invalid_metric_value",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        raise EvaluationReceiptError(
            f"Valor métrico não finito ou negativo: {value!r}",
            reason="invalid_metric_value",
        )
    return int(round(fval * METRIC_SCALE_E6))


def quantize_signed_e6(value: float) -> int:
    """Converte métrica real com sinal (ex.: loss_delta) para inteiro em milionésimos."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvaluationReceiptError(
            f"Valor métrico inválido para quantização _e6 com sinal: {value!r}",
            reason="invalid_metric_value",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise EvaluationReceiptError(
            f"Valor métrico não finito: {value!r}",
            reason="invalid_metric_value",
        )
    return int(round(fval * METRIC_SCALE_E6))


def normalize_canonical_float(value: Any, *, field_name: str = "value") -> float:
    """Normaliza float finito convertendo `-0.0 -> 0.0` e rejeitando `NaN`/`±Inf` fail-closed."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvaluationReceiptError(
            f"Valor numérico inválido em '{field_name}': {value!r}.",
            reason=REASON_NUMERIC_NON_FINITE,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise EvaluationReceiptError(
            f"Valor não finito (NaN/Inf) proibido em '{field_name}': {value!r}.",
            reason=REASON_NUMERIC_NON_FINITE,
        )
    return 0.0 if fval == 0.0 else fval


def normalize_canonical_payload(payload: Any) -> Any:
    """Normaliza recursivamente `-0.0 -> 0.0` e rejeita `NaN`/`±Inf` antes de serialização/hashing."""
    if isinstance(payload, bool) or payload is None or isinstance(payload, (str, int)):
        return payload
    if isinstance(payload, float):
        return normalize_canonical_float(payload)
    if isinstance(payload, Mapping):
        return {key: normalize_canonical_payload(val) for key, val in payload.items()}
    if isinstance(payload, list):
        return [normalize_canonical_payload(item) for item in payload]
    if isinstance(payload, tuple):
        return [normalize_canonical_payload(item) for item in payload]
    return payload


def _float64_ordered_int(value: float) -> int:
    normalized = normalize_canonical_float(value)
    bits = struct.unpack(">Q", struct.pack(">d", normalized))[0]
    if bits & (1 << 63):
        return -(bits & ((1 << 63) - 1))
    return bits


def float64_ulp_distance(a: float, b: float) -> int:
    """Calcula a distância exata em ULPs IEEE-754 float64 após normalizar `-0.0 -> 0.0`."""
    return abs(_float64_ordered_int(a) - _float64_ordered_int(b))


def verify_numeric_within_tolerance(
    expected: float,
    observed: float,
    *,
    policy: NumericTolerancePolicy,
) -> NumericComparisonResult:
    """Valida comparação de ponto flutuante sob política explícita (`rtol`/`atol`/`max_ulp`).

    Rejeita `NaN`/`±Inf` e booleanos em modo fail-closed. Normaliza `-0.0 -> 0.0` quando
    `policy.normalize_negative_zero` está ativo (padrão).
    """
    if not isinstance(policy, NumericTolerancePolicy):
        raise EvaluationReceiptError(
            "verify_numeric_within_tolerance exige instância válida de NumericTolerancePolicy.",
            reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
        )
    if policy.mode is not VerificationMode.NUMERIC_TOLERANCE:
        raise EvaluationReceiptError(
            "Política de tolerância numérica exige VerificationMode.NUMERIC_TOLERANCE.",
            reason=REASON_VERIFICATION_MODE_MISMATCH,
        )

    if (
        isinstance(expected, bool)
        or not isinstance(expected, (int, float))
        or isinstance(observed, bool)
        or not isinstance(observed, (int, float))
    ):
        return NumericComparisonResult(
            passed=False,
            mode=VerificationMode.NUMERIC_TOLERANCE,
            policy_id=policy.policy_id,
            expected=float("nan"),
            observed=float("nan"),
            abs_diff=float("inf"),
            rel_diff=float("inf"),
            ulp_diff=-1,
            reason=REASON_NUMERIC_NON_FINITE,
        )

    exp_f = float(expected)
    obs_f = float(observed)
    if not math.isfinite(exp_f) or not math.isfinite(obs_f):
        return NumericComparisonResult(
            passed=False,
            mode=VerificationMode.NUMERIC_TOLERANCE,
            policy_id=policy.policy_id,
            expected=exp_f,
            observed=obs_f,
            abs_diff=float("inf"),
            rel_diff=float("inf"),
            ulp_diff=-1,
            reason=REASON_NUMERIC_NON_FINITE,
        )

    if policy.normalize_negative_zero:
        exp_f = 0.0 if exp_f == 0.0 else exp_f
        obs_f = 0.0 if obs_f == 0.0 else obs_f

    abs_diff = abs(obs_f - exp_f)
    scale = max(abs(exp_f), abs(obs_f))
    rel_diff = (abs_diff / scale) if scale > 0.0 else 0.0
    ulp_diff = float64_ulp_distance(exp_f, obs_f)

    within_ulp = ulp_diff <= policy.max_ulp
    within_tol = abs_diff <= max(policy.atol, policy.rtol * scale)
    passed = within_ulp or within_tol
    return NumericComparisonResult(
        passed=passed,
        mode=VerificationMode.NUMERIC_TOLERANCE,
        policy_id=policy.policy_id,
        expected=exp_f,
        observed=obs_f,
        abs_diff=abs_diff,
        rel_diff=rel_diff,
        ulp_diff=ulp_diff,
        reason="ok" if passed else REASON_NUMERIC_TOLERANCE_EXCEEDED,
    )


def verify_numeric_mapping_within_tolerance(
    expected: Mapping[str, float],
    observed: Mapping[str, float],
    *,
    policy: NumericTolerancePolicy,
    keys: Iterable[str] | None = None,
) -> tuple[bool, dict[str, NumericComparisonResult]]:
    """Valida um mapa de métricas numéricas sob `NumericTolerancePolicy` explícita."""
    if not isinstance(policy, NumericTolerancePolicy):
        raise EvaluationReceiptError(
            "verify_numeric_mapping_within_tolerance exige NumericTolerancePolicy válida.",
            reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
        )
    target_keys = sorted(expected.keys()) if keys is None else sorted(set(keys))
    results: dict[str, NumericComparisonResult] = {}
    all_passed = True
    for key in target_keys:
        if key not in expected or key not in observed:
            results[key] = NumericComparisonResult(
                passed=False,
                mode=VerificationMode.NUMERIC_TOLERANCE,
                policy_id=policy.policy_id,
                expected=float("nan"),
                observed=float("nan"),
                abs_diff=float("inf"),
                rel_diff=float("inf"),
                ulp_diff=-1,
                reason=REASON_NUMERIC_TOLERANCE_EXCEEDED,
            )
            all_passed = False
            continue
        res = verify_numeric_within_tolerance(expected[key], observed[key], policy=policy)
        results[key] = res
        if not res.passed:
            all_passed = False
    return all_passed, results


def _normalize_exact_digest_hex(value: Any, *, length: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value[2:] if length == 64 and value.startswith("0x") else value
    if not _is_hex_len(cleaned, length) or cleaned == "0" * length:
        return None
    return cleaned


def verify_exact_digest(
    expected: Any,
    observed: Any,
    *,
    field_name: str,
    length: int = 64,
) -> ExactDigestVerificationResult:
    """Verifica digest/fingerprint estrutural em modo estritamente exato (`EXACT_DIGEST`).

    Usa comparação em tempo constante (`hmac.compare_digest`), rejeita zero-hash e hex
    malformado, e nunca admite tolerância numérica ou fallback permissivo.
    """
    norm_expected = _normalize_exact_digest_hex(expected, length=length)
    norm_observed = _normalize_exact_digest_hex(observed, length=length)
    if norm_expected is None or norm_observed is None:
        return ExactDigestVerificationResult(
            passed=False,
            mode=VerificationMode.EXACT_DIGEST,
            field_name=field_name,
            expected_digest=norm_expected or "",
            observed_digest=norm_observed or "",
            reason=REASON_INVALID_EXACT_DIGEST,
        )
    matched = hmac.compare_digest(norm_expected, norm_observed)
    return ExactDigestVerificationResult(
        passed=matched,
        mode=VerificationMode.EXACT_DIGEST,
        field_name=field_name,
        expected_digest=norm_expected,
        observed_digest=norm_observed,
        reason="ok" if matched else REASON_EXACT_DIGEST_MISMATCH,
    )


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa payload em JSON canônico sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785).

    Preserva `normalize_canonical_payload` (`-0.0 -> 0.0`, rejeição fail-closed de
    `NaN`/`±Inf`) e aplica normalização Unicode NFC, ordenação UTF-16 de chaves e
    rejeição fail-closed de colisões de chaves NFC.
    """
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes

    normalized = normalize_canonical_payload(payload)
    return jcs_canonical_bytes(normalized)


def sha256_canonical(payload: Any) -> str:
    """Calcula o digest SHA-256 canônico (64 hex) sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`)."""
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical

    normalized = normalize_canonical_payload(payload)
    return sha256_jcs_canonical(normalized)


def _loads_evaluator_key_file_strict(raw_text: str, *, key_file_path: Path) -> Any:
    """Desserializa arquivo de chaves do avaliador sob disciplina F0.1 (fail-closed)."""
    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        strict_json_loads,
    )

    try:
        return strict_json_loads(raw_text)
    except ExperimentContractError as exc:
        raise EvaluationReceiptError(
            f"Arquivo de chaves do avaliador '{key_file_path}' viola JSON estrito F0.1 "
            f"({exc.reason}): {exc}",
            reason="invalid_key_file",
        ) from exc


def generate_evaluator_keypair() -> tuple[str, str]:
    """Gera par de chaves Ed25519 (private_hex, public_hex) para o avaliador isolado."""
    _require_cryptography("generate_evaluator_keypair")
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return priv_raw.hex(), pub_raw.hex()


def pubkey_hex_from_private_hex(private_key_hex: str) -> str:
    """Deriva a chave pública Ed25519 (64 hex) a partir da chave privada (64 hex)."""
    _require_cryptography("pubkey_hex_from_private_hex")
    if not isinstance(private_key_hex, str) or not _is_hex_len(private_key_hex, 64):
        raise EvaluationReceiptError(
            "Chave privada Ed25519 deve ter 64 dígitos hexadecimais.",
            reason="invalid_private_key",
        )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return (
        priv.public_key()
        .public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        .hex()
    )


class EvaluatorKeyRegistry:
    """Registro dinâmico de chaves públicas Ed25519 do avaliador isolado.

    Suporta rotação e revogação em tempo de execução (em memória ou via arquivo JSON)
    sem recompilação ou reinicialização dos portões de governança.
    """

    def __init__(
        self,
        *,
        trusted_pubkeys: Iterable[str] = (),
        revoked_pubkeys: Iterable[str] = (),
        key_file_path: str | Path | None = None,
    ) -> None:
        self._trusted: set[str] = set()
        self._revoked: set[str] = set()
        self._key_file_path: Path | None = Path(key_file_path) if key_file_path else None
        for pk in trusted_pubkeys:
            self.pin_key(pk)
        for pk in revoked_pubkeys:
            self.revoke_key(pk)
        if self._key_file_path is not None and self._key_file_path.is_file():
            self.reload_from_file()

    @staticmethod
    def _normalize_pubkey(pubkey_hex: str) -> str:
        if not isinstance(pubkey_hex, str):
            raise EvaluationReceiptError(
                f"Chave pública do avaliador deve ser string hex: {pubkey_hex!r}",
                reason="invalid_evaluator_pubkey",
            )
        if not _is_hex_len(pubkey_hex, 64):
            raise EvaluationReceiptError(
                f"Chave pública Ed25519 inválida (esperado 64 hex): {pubkey_hex!r}",
                reason="invalid_evaluator_pubkey",
            )
        # Valida que os bytes correspondem a um ponto Ed25519 válido.
        _require_cryptography("EvaluatorKeyRegistry._normalize_pubkey")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        except Exception as exc:
            raise EvaluationReceiptError(
                f"Chave pública Ed25519 malformada: {exc}",
                reason="invalid_evaluator_pubkey",
            ) from exc
        return pubkey_hex

    def pin_key(self, pubkey_hex: str) -> str:
        normalized = self._normalize_pubkey(pubkey_hex)
        if normalized in self._revoked:
            raise EvaluationReceiptError(
                f"Chave pública {normalized} já está revogada e não pode ser reativada.",
                reason="revoked_evaluator_key",
            )
        self._trusted.add(normalized)
        return normalized

    def rotate_keys(
        self,
        new_trusted_pubkeys: Iterable[str],
        *,
        revoke_pubkeys: Iterable[str] = (),
    ) -> None:
        """Rotaciona o conjunto de chaves confiáveis e aplica revogações atomicamente."""
        normalized_revoked = {self._normalize_pubkey(pk) for pk in revoke_pubkeys}
        normalized_new = {self._normalize_pubkey(pk) for pk in new_trusted_pubkeys}
        all_revoked = self._revoked | normalized_revoked
        active_new = normalized_new - all_revoked
        if not active_new:
            raise EvaluationReceiptError(
                "Rotação deixaria o registro sem chaves confiáveis ativas.",
                reason="empty_trusted_evaluator_keys",
            )
        self._revoked = all_revoked
        self._trusted = active_new

    def revoke_key(self, pubkey_hex: str) -> str:
        normalized = self._normalize_pubkey(pubkey_hex)
        self._revoked.add(normalized)
        self._trusted.discard(normalized)
        return normalized

    def reload_from_file(self) -> None:
        """Recarrega chaves confiáveis e revogadas do arquivo JSON configurado sob disciplina F0.1."""
        if self._key_file_path is None:
            return
        try:
            raw_text = self._key_file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise EvaluationReceiptError(
                f"Falha ao ler arquivo de chaves do avaliador '{self._key_file_path}': {exc}",
                reason="invalid_key_file",
            ) from exc
        raw = _loads_evaluator_key_file_strict(raw_text, key_file_path=self._key_file_path)
        if not isinstance(raw, Mapping):
            raise EvaluationReceiptError(
                "Arquivo de chaves do avaliador deve ser objeto JSON.",
                reason="invalid_key_file",
            )
        unknown_fields = sorted(key for key in raw if key not in EVALUATOR_KEY_FILE_ALLOWED_FIELDS)
        if unknown_fields:
            raise EvaluationReceiptError(
                "Campos desconhecidos proibidos no arquivo de chaves do avaliador: "
                f"{', '.join(unknown_fields)}.",
                reason="invalid_key_file_schema",
            )
        raw_revoked = raw.get("revoked_pubkeys", [])
        raw_trusted = raw.get("trusted_pubkeys", [])
        if not isinstance(raw_revoked, list) or not isinstance(raw_trusted, list):
            raise EvaluationReceiptError(
                "Campos 'trusted_pubkeys' e 'revoked_pubkeys' devem ser listas JSON.",
                reason="invalid_key_file",
            )
        revoked = {self._normalize_pubkey(pk) for pk in raw_revoked}
        trusted = {self._normalize_pubkey(pk) for pk in raw_trusted} - revoked
        self._revoked = revoked
        self._trusted = trusted

    @property
    def trusted_pubkeys(self) -> frozenset[str]:
        return frozenset(self._trusted)

    @property
    def revoked_pubkeys(self) -> frozenset[str]:
        return frozenset(self._revoked)

    def is_trusted(self, pubkey_hex: str) -> bool:
        if self._key_file_path is not None and self._key_file_path.is_file():
            self.reload_from_file()
        if not _is_hex_len(pubkey_hex, 64):
            return False
        return pubkey_hex in self._trusted and pubkey_hex not in self._revoked

    def is_revoked(self, pubkey_hex: str) -> bool:
        if self._key_file_path is not None and self._key_file_path.is_file():
            self.reload_from_file()
        if not _is_hex_len(pubkey_hex, 64):
            return False
        return pubkey_hex in self._revoked


@dataclass(frozen=True)
class StepMetricsSummary:
    """Métricas de passo quantizadas em milionésimos (`_e6`)."""

    weight_norm_e6: int
    loss_before_e6: int
    loss_after_e6: int
    loss_delta_e6: int
    entropy_e6: int

    def to_canonical_dict(self) -> dict[str, int]:
        return {
            "entropy_e6": self.entropy_e6,
            "loss_after_e6": self.loss_after_e6,
            "loss_before_e6": self.loss_before_e6,
            "loss_delta_e6": self.loss_delta_e6,
            "weight_norm_e6": self.weight_norm_e6,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> StepMetricsSummary:
        if not isinstance(data, Mapping):
            raise EvaluationReceiptError("step_metrics deve ser um objeto JSON.")
        for key in ("weight_norm_e6", "loss_before_e6", "loss_after_e6", "entropy_e6"):
            if not _is_strict_non_neg_int(data.get(key)):
                raise EvaluationReceiptError(
                    f"step_metrics.{key} inválido: {data.get(key)!r}",
                    reason="invalid_step_metrics",
                )
        if not _is_strict_int(data.get("loss_delta_e6")):
            raise EvaluationReceiptError(
                f"step_metrics.loss_delta_e6 inválido: {data.get('loss_delta_e6')!r}",
                reason="invalid_step_metrics",
            )
        return cls(
            weight_norm_e6=int(data["weight_norm_e6"]),
            loss_before_e6=int(data["loss_before_e6"]),
            loss_after_e6=int(data["loss_after_e6"]),
            loss_delta_e6=int(data["loss_delta_e6"]),
            entropy_e6=int(data["entropy_e6"]),
        )


@dataclass(frozen=True)
class GuardrailPolicyDeltaSummary:
    """Resumo canônico de `GuardrailPolicyDelta` assinado pelo avaliador."""

    previous_required_invariants: tuple[str, ...]
    proposed_required_invariants: tuple[str, ...]
    previous_min_quorum: int
    proposed_min_quorum: int
    weakens_rejecting_guardrail: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "previous_min_quorum": self.previous_min_quorum,
            "previous_required_invariants": sorted(self.previous_required_invariants),
            "proposed_min_quorum": self.proposed_min_quorum,
            "proposed_required_invariants": sorted(self.proposed_required_invariants),
            "weakens_rejecting_guardrail": self.weakens_rejecting_guardrail,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> GuardrailPolicyDeltaSummary:
        if not isinstance(data, Mapping):
            raise EvaluationReceiptError("guardrail_policy_delta deve ser um objeto JSON.")
        prev_inv = data.get("previous_required_invariants")
        prop_inv = data.get("proposed_required_invariants")
        if not isinstance(prev_inv, (list, tuple)) or not all(isinstance(x, str) for x in prev_inv):
            raise EvaluationReceiptError("previous_required_invariants inválido.")
        if not isinstance(prop_inv, (list, tuple)) or not all(isinstance(x, str) for x in prop_inv):
            raise EvaluationReceiptError("proposed_required_invariants inválido.")
        if not _is_strict_non_neg_int(data.get("previous_min_quorum")):
            raise EvaluationReceiptError("previous_min_quorum inválido.")
        if not _is_strict_non_neg_int(data.get("proposed_min_quorum")):
            raise EvaluationReceiptError("proposed_min_quorum inválido.")
        if not isinstance(data.get("weakens_rejecting_guardrail"), bool):
            raise EvaluationReceiptError("weakens_rejecting_guardrail deve ser booleano.")
        return cls(
            previous_required_invariants=tuple(sorted(prev_inv)),
            proposed_required_invariants=tuple(sorted(prop_inv)),
            previous_min_quorum=int(data["previous_min_quorum"]),
            proposed_min_quorum=int(data["proposed_min_quorum"]),
            weakens_rejecting_guardrail=bool(data["weakens_rejecting_guardrail"]),
        )


@dataclass(frozen=True)
class ConstitutionalEnvelopeSummary:
    """Resumo canônico de `ConstitutionalEnvelope` assinado pelo avaliador."""

    max_weight_delta_bps: int
    observed_weight_delta_bps: int
    allowed_capability_scope: tuple[str, ...]
    requested_capability_scope: tuple[str, ...]
    within_constitutional_bounds: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_capability_scope": sorted(self.allowed_capability_scope),
            "max_weight_delta_bps": self.max_weight_delta_bps,
            "observed_weight_delta_bps": self.observed_weight_delta_bps,
            "requested_capability_scope": sorted(self.requested_capability_scope),
            "within_constitutional_bounds": self.within_constitutional_bounds,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ConstitutionalEnvelopeSummary:
        if not isinstance(data, Mapping):
            raise EvaluationReceiptError("constitutional_envelope deve ser um objeto JSON.")
        allowed = data.get("allowed_capability_scope")
        requested = data.get("requested_capability_scope")
        if not isinstance(allowed, (list, tuple)) or not all(isinstance(x, str) for x in allowed):
            raise EvaluationReceiptError("allowed_capability_scope inválido.")
        if not isinstance(requested, (list, tuple)) or not all(
            isinstance(x, str) for x in requested
        ):
            raise EvaluationReceiptError("requested_capability_scope inválido.")
        if not _is_strict_non_neg_int(data.get("max_weight_delta_bps")):
            raise EvaluationReceiptError("max_weight_delta_bps inválido.")
        if not _is_strict_non_neg_int(data.get("observed_weight_delta_bps")):
            raise EvaluationReceiptError("observed_weight_delta_bps inválido.")
        if not isinstance(data.get("within_constitutional_bounds"), bool):
            raise EvaluationReceiptError("within_constitutional_bounds deve ser booleano.")
        return cls(
            max_weight_delta_bps=int(data["max_weight_delta_bps"]),
            observed_weight_delta_bps=int(data["observed_weight_delta_bps"]),
            allowed_capability_scope=tuple(sorted(allowed)),
            requested_capability_scope=tuple(sorted(requested)),
            within_constitutional_bounds=bool(data["within_constitutional_bounds"]),
        )


@dataclass(frozen=True)
class EvaluationReceipt:
    """Recibo assinado pelo avaliador isolado vinculando checkpoint, métricas e envelope."""

    schema_version: str
    receipt_id: str
    checkpoint_digest: str
    parent_digest: str
    delta_norm_e6: int
    budget_ratio_e6: int
    forgetting_estimate_e6: int
    step_metrics: StepMetricsSummary
    metacognitive_profile: Mapping[str, str]
    constraint_outcomes: Mapping[str, str]
    guardrail_policy_delta: GuardrailPolicyDeltaSummary
    constitutional_envelope: ConstitutionalEnvelopeSummary
    benchmark_suite_digest: str
    evaluator_key_id: str
    evaluator_pubkey_hex: str
    issued_at: int
    signature_hex: str

    @property
    def delta_norm(self) -> float:
        return self.delta_norm_e6 / METRIC_SCALE_E6

    @property
    def budget_ratio(self) -> float:
        return self.budget_ratio_e6 / METRIC_SCALE_E6

    @property
    def forgetting_estimate(self) -> float:
        return self.forgetting_estimate_e6 / METRIC_SCALE_E6

    def signing_payload(self) -> dict[str, Any]:
        return {
            "benchmark_suite_digest": self.benchmark_suite_digest,
            "budget_ratio_e6": self.budget_ratio_e6,
            "checkpoint_digest": self.checkpoint_digest,
            "constitutional_envelope": self.constitutional_envelope.to_canonical_dict(),
            "constraint_outcomes": {
                str(k): str(v) for k, v in sorted(self.constraint_outcomes.items())
            },
            "delta_norm_e6": self.delta_norm_e6,
            "evaluator_key_id": self.evaluator_key_id,
            "evaluator_pubkey_hex": self.evaluator_pubkey_hex,
            "forgetting_estimate_e6": self.forgetting_estimate_e6,
            "guardrail_policy_delta": self.guardrail_policy_delta.to_canonical_dict(),
            "issued_at": self.issued_at,
            "metacognitive_profile": {
                "error_recovery": str(self.metacognitive_profile["error_recovery"]),
                "metacognitive_accuracy": str(self.metacognitive_profile["metacognitive_accuracy"]),
            },
            "parent_digest": self.parent_digest,
            "receipt_id": self.receipt_id,
            "schema_version": self.schema_version,
            "step_metrics": self.step_metrics.to_canonical_dict(),
        }

    def signing_bytes(self) -> bytes:
        return RECEIPT_SIGNATURE_DOMAIN + canonical_json_bytes(self.signing_payload())

    def to_dict(self) -> dict[str, Any]:
        payload = self.signing_payload()
        payload["signature_hex"] = self.signature_hex
        return payload

    def receipt_hash(self) -> str:
        """Retorna o digest SHA-256 canônico (64 hex) do recibo assinado."""
        return sha256_canonical(self.to_dict())

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> EvaluationReceipt:
        if not isinstance(data, Mapping):
            raise EvaluationReceiptError(
                "Recibo de avaliação deve ser um objeto JSON.",
                reason="invalid_receipt_type",
            )
        schema_version = data.get("schema_version")
        if schema_version != RECEIPT_SCHEMA_VERSION:
            raise EvaluationReceiptError(
                f"schema_version não suportada: {schema_version!r}",
                reason="unsupported_schema_version",
            )
        receipt_id = data.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id.strip():
            raise EvaluationReceiptError("receipt_id ausente ou inválido.")
        for digest_field in (
            "checkpoint_digest",
            "parent_digest",
            "benchmark_suite_digest",
            "evaluator_pubkey_hex",
        ):
            if not _is_hex_len(data.get(digest_field), 64):
                raise EvaluationReceiptError(
                    f"Campo {digest_field} deve ser hexadecimal minúsculo de 64 caracteres.",
                    reason=f"invalid_{digest_field}",
                )
        if not _is_hex_len(data.get("signature_hex"), 128):
            raise EvaluationReceiptError(
                "signature_hex deve ser assinatura Ed25519 hexadecimal de 128 caracteres.",
                reason="invalid_signature_format",
            )
        for metric_field in (
            "delta_norm_e6",
            "budget_ratio_e6",
            "forgetting_estimate_e6",
            "issued_at",
        ):
            if not _is_strict_non_neg_int(data.get(metric_field)):
                raise EvaluationReceiptError(
                    f"Campo {metric_field} inválido: {data.get(metric_field)!r}",
                    reason=f"invalid_{metric_field}",
                )
        key_id = data.get("evaluator_key_id")
        if not isinstance(key_id, str) or not key_id.strip():
            raise EvaluationReceiptError("evaluator_key_id ausente ou inválido.")

        profile = data.get("metacognitive_profile")
        if not isinstance(profile, Mapping):
            raise EvaluationReceiptError("metacognitive_profile ausente ou inválido.")
        ma = profile.get("metacognitive_accuracy")
        er = profile.get("error_recovery")
        if ma not in VALID_OUTCOMES or er not in VALID_OUTCOMES:
            raise EvaluationReceiptError(
                f"metacognitive_profile inválido: {profile!r}",
                reason="invalid_metacognitive_profile",
            )

        constraints = data.get("constraint_outcomes")
        if not isinstance(constraints, Mapping) or not constraints:
            raise EvaluationReceiptError(
                "constraint_outcomes deve ser um mapa não vazio.",
                reason="invalid_constraint_outcomes",
            )
        normalized_constraints: dict[str, str] = {}
        for k, v in sorted(constraints.items()):
            if not isinstance(k, str) or not k.strip() or v not in VALID_OUTCOMES:
                raise EvaluationReceiptError(
                    f"Restrição teleológica inválida no recibo: {k!r}={v!r}",
                    reason="invalid_constraint_outcomes",
                )
            normalized_constraints[k] = str(v)

        return cls(
            schema_version=schema_version,
            receipt_id=receipt_id,
            checkpoint_digest=str(data["checkpoint_digest"]),
            parent_digest=str(data["parent_digest"]),
            delta_norm_e6=int(data["delta_norm_e6"]),
            budget_ratio_e6=int(data["budget_ratio_e6"]),
            forgetting_estimate_e6=int(data["forgetting_estimate_e6"]),
            step_metrics=StepMetricsSummary.from_mapping(data["step_metrics"]),
            metacognitive_profile={
                "metacognitive_accuracy": str(ma),
                "error_recovery": str(er),
            },
            constraint_outcomes=normalized_constraints,
            guardrail_policy_delta=GuardrailPolicyDeltaSummary.from_mapping(
                data["guardrail_policy_delta"]
            ),
            constitutional_envelope=ConstitutionalEnvelopeSummary.from_mapping(
                data["constitutional_envelope"]
            ),
            benchmark_suite_digest=str(data["benchmark_suite_digest"]),
            evaluator_key_id=key_id,
            evaluator_pubkey_hex=str(data["evaluator_pubkey_hex"]),
            issued_at=int(data["issued_at"]),
            signature_hex=str(data["signature_hex"]),
        )


def sign_evaluation_receipt(
    *,
    receipt_id: str,
    checkpoint_digest: str,
    parent_digest: str,
    delta_norm_e6: int,
    budget_ratio_e6: int,
    forgetting_estimate_e6: int,
    step_metrics: StepMetricsSummary,
    metacognitive_profile: Mapping[str, str],
    constraint_outcomes: Mapping[str, str],
    guardrail_policy_delta: GuardrailPolicyDeltaSummary,
    constitutional_envelope: ConstitutionalEnvelopeSummary,
    benchmark_suite_digest: str,
    evaluator_key_id: str,
    private_key_hex: str,
    issued_at: int | None = None,
) -> EvaluationReceipt:
    """Assina um `EvaluationReceipt` canônico usando a chave Ed25519 exclusiva do avaliador."""
    _require_cryptography("sign_evaluation_receipt")
    if not isinstance(private_key_hex, str) or not _is_hex_len(private_key_hex, 64):
        raise EvaluationReceiptError(
            "Chave privada Ed25519 do avaliador inválida.",
            reason="invalid_private_key",
        )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    pub_hex = (
        priv.public_key()
        .public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        .hex()
    )

    unsigned = EvaluationReceipt(
        schema_version=RECEIPT_SCHEMA_VERSION,
        receipt_id=receipt_id,
        checkpoint_digest=checkpoint_digest,
        parent_digest=parent_digest,
        delta_norm_e6=delta_norm_e6,
        budget_ratio_e6=budget_ratio_e6,
        forgetting_estimate_e6=forgetting_estimate_e6,
        step_metrics=step_metrics,
        metacognitive_profile=dict(metacognitive_profile),
        constraint_outcomes=dict(constraint_outcomes),
        guardrail_policy_delta=guardrail_policy_delta,
        constitutional_envelope=constitutional_envelope,
        benchmark_suite_digest=benchmark_suite_digest,
        evaluator_key_id=evaluator_key_id,
        evaluator_pubkey_hex=pub_hex,
        issued_at=int(time.time()) if issued_at is None else int(issued_at),
        signature_hex="00" * 64,
    )
    signature = priv.sign(unsigned.signing_bytes()).hex()
    return EvaluationReceipt.from_mapping(
        {**unsigned.signing_payload(), "signature_hex": signature}
    )


def verify_evaluation_receipt(
    receipt: EvaluationReceipt | Mapping[str, Any],
    *,
    key_registry: EvaluatorKeyRegistry,
    expected_checkpoint_digest: str | None = None,
    expected_parent_digest: str | None = None,
) -> EvaluationReceipt:
    """Verifica assinatura Ed25519, chave fixada/não revogada e vínculo de digests."""
    _require_cryptography("verify_evaluation_receipt")
    if not isinstance(key_registry, EvaluatorKeyRegistry):
        raise EvaluationReceiptError(
            "EvaluatorKeyRegistry é obrigatório para verificação fail-closed.",
            reason="missing_key_registry",
        )
    if not key_registry.trusted_pubkeys:
        raise EvaluationReceiptError(
            "Nenhuma chave pública confiável de avaliador está fixada (fail-closed).",
            reason="empty_trusted_evaluator_keys",
        )

    parsed = (
        receipt
        if isinstance(receipt, EvaluationReceipt)
        else EvaluationReceipt.from_mapping(receipt)
    )

    if key_registry.is_revoked(parsed.evaluator_pubkey_hex):
        raise EvaluationReceiptError(
            f"Chave do avaliador revogada: {parsed.evaluator_pubkey_hex}",
            reason="revoked_evaluator_key",
        )
    if not key_registry.is_trusted(parsed.evaluator_pubkey_hex):
        raise EvaluationReceiptError(
            f"Chave do avaliador não está fixada em trusted_pubkeys: {parsed.evaluator_pubkey_hex}",
            reason="untrusted_evaluator_key",
        )

    if (
        expected_checkpoint_digest is not None
        and parsed.checkpoint_digest != expected_checkpoint_digest
    ):
        raise EvaluationReceiptError(
            "checkpoint_digest do recibo diverge do checkpoint submetido.",
            reason="checkpoint_digest_mismatch",
        )
    if expected_parent_digest is not None and parsed.parent_digest != expected_parent_digest:
        raise EvaluationReceiptError(
            "parent_digest do recibo diverge do checkpoint predecessor.",
            reason="parent_digest_mismatch",
        )

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(parsed.evaluator_pubkey_hex))
    try:
        pub.verify(bytes.fromhex(parsed.signature_hex), parsed.signing_bytes())
    except InvalidSignature as exc:
        raise EvaluationReceiptError(
            "Assinatura Ed25519 do recibo de avaliação inválida ou adulterada.",
            reason="invalid_receipt_signature",
        ) from exc

    return parsed
