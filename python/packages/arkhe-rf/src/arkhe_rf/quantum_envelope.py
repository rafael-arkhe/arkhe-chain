"""Contrato e adaptadores fail-closed para `schemas/quantum-execution-envelope.schema.json`.

Fornece:
- Validação fail-closed de envelopes de execução quântica (rejeitando ausência/invalidade
  de `execution_regime`, `authority_eligible != false`, digests placeholder, chaves JSON
  duplicadas e ausência de `calibration_timestamp` em regimes ruidosos/QPU).
- Adaptadores finos para Qiskit `StatevectorSampler` e `AerSimulator` (ideal e ruidoso).
- Stubs validados por contrato para IBM Quantum Runtime (`ibm_quantum_qpu`) e
  Azure Quantum (`azure_quantum_qpu`) que falham fechado quando credenciais reais não
  estão conectadas, impedindo resultados QPU forjados.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

QUANTUM_ENVELOPE_SCHEMA_VERSION = "1.0.0"

VALID_EXECUTION_REGIMES = frozenset(
    {
        "local_aer_ideal",
        "local_aer_noisy",
        "ibm_quantum_qpu",
        "azure_quantum_qpu",
    }
)

VALID_PROVIDERS = frozenset(
    {
        "qiskit_statevector_sampler",
        "qiskit_aer_simulator",
        "ibm_quantum_runtime",
        "azure_quantum",
    }
)

VALID_CIRCUIT_IR_FORMATS = frozenset({"openqasm3", "qir"})

VALID_SIGNATURE_ALGORITHMS = frozenset(
    {
        "sha256-envelope-digest-v1",
        "ed25519",
        "ml-dsa-65",
    }
)

_REGIME_ALLOWED_PROVIDERS: dict[str, frozenset[str]] = {
    "local_aer_ideal": frozenset({"qiskit_statevector_sampler", "qiskit_aer_simulator"}),
    "local_aer_noisy": frozenset({"qiskit_aer_simulator"}),
    "ibm_quantum_qpu": frozenset({"ibm_quantum_runtime"}),
    "azure_quantum_qpu": frozenset({"azure_quantum"}),
}

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_SIG_RE = re.compile(r"^[0-9a-f]{64,16384}$")
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")

FORBIDDEN_HISTORICAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("btc_bech32m_bc1p", re.compile(r"\bbc1p[0-9a-z]{30,}\b", re.IGNORECASE)),
    ("btc_bech32_bc1q", re.compile(r"\bbc1q[0-9a-z]{25,}\b", re.IGNORECASE)),
    ("krackpot_ref", re.compile(r"\bkrackpot\b", re.IGNORECASE)),
    ("puzzle71_ref", re.compile(r"\bpuzzle[\s_#-]*71\b", re.IGNORECASE)),
)

_REQUIRED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "execution_regime",
        "provider",
        "backend_name",
        "sdk_version",
        "circuit_ir_format",
        "circuit_hash",
        "seed",
        "shots",
        "calibration_timestamp",
        "noise_model_applied",
        "authority_eligible",
        "provenance_signature",
        "payload",
    }
)

_REQUIRED_SIG_KEYS = frozenset(
    {
        "algorithm",
        "payload_sha256",
        "signature_hex",
        "signer_id",
        "signed_at",
    }
)

_OPTIONAL_SIG_KEYS = frozenset({"observational_payload_sha256"})
_ALLOWED_SIG_KEYS = _REQUIRED_SIG_KEYS | _OPTIONAL_SIG_KEYS

SCHEMA_PATH = Path(__file__).resolve().parents[4] / "schemas" / "quantum-execution-envelope.schema.json"


class QuantumEnvelopeError(ValueError):
    """Erro fail-closed ao construir ou validar um envelope de execução quântica."""


class QuantumProviderUnavailableError(RuntimeError):
    """Erro fail-closed quando um provedor QPU/SDK não possui credenciais ou backend conectado."""


def _is_non_placeholder_sha256(digest: Any) -> bool:
    if not isinstance(digest, str) or not _HEX_64_RE.fullmatch(digest):
        return False
    if len(set(digest)) == 1:
        return False
    if digest.startswith("deadbeef") and digest.endswith("deadbeef"):
        return False
    return True


def _is_valid_rfc3339(ts: Any) -> bool:
    return isinstance(ts, str) and bool(_RFC3339_RE.fullmatch(ts))


def _default_utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_qiskit_sdk_version() -> str:
    """Retorna a versão instalada do Qiskit (ou indicador explícito quando ausente)."""
    try:
        import qiskit

        version = getattr(qiskit, "__version__", "unknown")
        return f"qiskit=={version}"
    except ImportError:
        return "qiskit==unavailable"


def export_circuit_openqasm3(circuit: Any) -> str:
    """Exporta um circuito Qiskit para OpenQASM 3 canônico."""
    try:
        from qiskit import qasm3

        return str(qasm3.dumps(circuit))
    except Exception:
        try:
            from qiskit import qasm2

            return f"// openqasm3-fallback-from-qasm2\n{qasm2.dumps(circuit)}"
        except Exception as exc:
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: não foi possível serializar circuito em OpenQASM 3: {exc}"
            ) from exc


def compute_circuit_ir_hash(ir_source: str) -> str:
    """Calcula SHA-256 hexadecimal minúsculo (64 chars) da representação OpenQASM 3 ou QIR."""
    if not isinstance(ir_source, str) or not ir_source.strip():
        raise QuantumEnvelopeError("FAIL_CLOSED: representação OpenQASM 3 / QIR vazia.")
    return hashlib.sha256(ir_source.encode("utf-8")).hexdigest()


def compute_provenance_payload_sha256(envelope: Mapping[str, Any]) -> str:
    """Calcula SHA-256 canônico dos metadados de proveniência (paridade com Rust)."""
    metadata = {
        "authority_eligible": envelope["authority_eligible"],
        "backend_name": envelope["backend_name"],
        "calibration_timestamp": envelope["calibration_timestamp"],
        "circuit_hash": envelope["circuit_hash"],
        "circuit_ir_format": envelope["circuit_ir_format"],
        "execution_regime": envelope["execution_regime"],
        "noise_model_applied": envelope["noise_model_applied"],
        "provider": envelope["provider"],
        "schema_version": envelope["schema_version"],
        "sdk_version": envelope["sdk_version"],
        "seed": envelope["seed"],
        "shots": envelope["shots"],
    }
    canonical = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_observational_payload_sha256(payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 canônico do objeto `payload` observacional (paridade byte-a-byte com Rust)."""
    if not isinstance(payload, Mapping):
        raise QuantumEnvelopeError("FAIL_CLOSED: payload deve ser um objeto JSON/dict.")
    try:
        canonical = json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: payload não serializável em JSON canônico: {exc}"
        ) from exc
    return hashlib.sha256(canonical).hexdigest()


def validate_quantum_execution_envelope(
    envelope: Mapping[str, Any],
    *,
    schema_path: Path | None = None,
    require_observational_payload_sha256: bool = False,
) -> dict[str, Any]:
    """Valida um envelope de execução quântica em modo estritamente fail-closed."""
    if not isinstance(envelope, Mapping):
        raise QuantumEnvelopeError("FAIL_CLOSED: envelope deve ser um objeto JSON/dict.")

    keys = set(envelope.keys())
    missing = _REQUIRED_TOP_LEVEL_KEYS - keys
    extra = keys - _REQUIRED_TOP_LEVEL_KEYS
    if missing:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: campos obrigatórios ausentes: {sorted(missing)}")
    if extra:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: campos desconhecidos rejeitados (additionalProperties=false): {sorted(extra)}"
        )

    if envelope["schema_version"] != QUANTUM_ENVELOPE_SCHEMA_VERSION:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: schema_version não suportada: {envelope['schema_version']!r}"
        )

    regime = envelope["execution_regime"]
    if not isinstance(regime, str) or regime not in VALID_EXECUTION_REGIMES:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: execution_regime ausente ou inválido: {regime!r}")

    # Identidade estrita de bool: 0 ou "false" não podem passar.
    if envelope["authority_eligible"] is not False:
        raise QuantumEnvelopeError("FAIL_CLOSED: authority_eligible deve ser estritamente booleano false.")

    provider = envelope["provider"]
    if not isinstance(provider, str) or provider not in VALID_PROVIDERS:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: provider inválido: {provider!r}")
    if provider not in _REGIME_ALLOWED_PROVIDERS[regime]:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: provider {provider!r} incompatível com execution_regime {regime!r}"
        )

    for text_field in ("backend_name", "sdk_version"):
        val = envelope[text_field]
        if not isinstance(val, str) or not val.strip():
            raise QuantumEnvelopeError(f"FAIL_CLOSED: campo {text_field!r} obrigatório e não vazio.")

    ir_format = envelope["circuit_ir_format"]
    if not isinstance(ir_format, str) or ir_format not in VALID_CIRCUIT_IR_FORMATS:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: circuit_ir_format inválido: {ir_format!r}")

    if not _is_non_placeholder_sha256(envelope["circuit_hash"]):
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: circuit_hash inválido ou placeholder trivial: {envelope['circuit_hash']!r}"
        )

    seed = envelope["seed"]
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int) or seed < 0):
        raise QuantumEnvelopeError(f"FAIL_CLOSED: seed deve ser inteiro >= 0 ou None, obtido {seed!r}")

    shots = envelope["shots"]
    if isinstance(shots, bool) or not isinstance(shots, int) or shots < 1:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: shots deve ser inteiro >= 1, obtido {shots!r}")

    noise_applied = envelope["noise_model_applied"]
    if not isinstance(noise_applied, bool):
        raise QuantumEnvelopeError("FAIL_CLOSED: noise_model_applied deve ser booleano.")
    expected_noise = regime != "local_aer_ideal"
    if noise_applied is not expected_noise:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: noise_model_applied={noise_applied} inválido para {regime!r}"
        )

    cal_ts = envelope["calibration_timestamp"]
    if expected_noise:
        if not _is_valid_rfc3339(cal_ts):
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: calibration_timestamp RFC 3339 obrigatório para {regime!r}"
            )
    elif cal_ts is not None and not _is_valid_rfc3339(cal_ts):
        raise QuantumEnvelopeError(f"FAIL_CLOSED: calibration_timestamp fora do formato RFC 3339: {cal_ts!r}")

    sig = envelope["provenance_signature"]
    if not isinstance(sig, Mapping):
        raise QuantumEnvelopeError("FAIL_CLOSED: provenance_signature deve ser um objeto.")
    sig_keys = set(sig.keys())
    missing_sig = _REQUIRED_SIG_KEYS - sig_keys
    extra_sig = sig_keys - _ALLOWED_SIG_KEYS
    if missing_sig or extra_sig:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: chaves inválidas em provenance_signature: {sorted(sig_keys)}"
        )
    if sig["algorithm"] not in VALID_SIGNATURE_ALGORITHMS:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: algoritmo de proveniência inválido: {sig['algorithm']!r}")
    if not isinstance(sig["signer_id"], str) or not sig["signer_id"].strip():
        raise QuantumEnvelopeError("FAIL_CLOSED: provenance_signature.signer_id vazio.")
    if not _is_valid_rfc3339(sig["signed_at"]):
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: provenance_signature.signed_at fora do formato RFC 3339: {sig['signed_at']!r}"
        )
    if not _is_non_placeholder_sha256(sig["payload_sha256"]):
        raise QuantumEnvelopeError("FAIL_CLOSED: provenance_signature.payload_sha256 inválido.")
    if not isinstance(sig["signature_hex"], str) or not _HEX_SIG_RE.fullmatch(sig["signature_hex"]):
        raise QuantumEnvelopeError("FAIL_CLOSED: provenance_signature.signature_hex inválido.")

    expected_digest = compute_provenance_payload_sha256(envelope)
    if sig["payload_sha256"] != expected_digest:
        raise QuantumEnvelopeError(
            f"FAIL_CLOSED: payload_sha256 divergente (esperado {expected_digest}, obtido {sig['payload_sha256']})"
        )
    if sig["algorithm"] == "sha256-envelope-digest-v1" and sig["signature_hex"] != expected_digest:
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: signature_hex deve coincidir com payload_sha256 em sha256-envelope-digest-v1"
        )

    if not isinstance(envelope["payload"], Mapping):
        raise QuantumEnvelopeError("FAIL_CLOSED: payload deve ser um objeto JSON/dict.")

    payload_obj = envelope["payload"]
    if "observational_payload_sha256" in sig:
        obs_sha256 = sig["observational_payload_sha256"]
        if not _is_non_placeholder_sha256(obs_sha256):
            raise QuantumEnvelopeError(
                "FAIL_CLOSED: provenance_signature.observational_payload_sha256 inválido ou placeholder."
            )
        expected_obs_digest = compute_observational_payload_sha256(payload_obj)
        if obs_sha256 != expected_obs_digest:
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: observational_payload_sha256 divergente "
                f"(esperado {expected_obs_digest}, obtido {obs_sha256})"
            )
    elif require_observational_payload_sha256:
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: provenance_signature.observational_payload_sha256 ausente (obrigatório em modo estrito)."
        )

    has_plasma_noise = False
    if "plasma_noise" in payload_obj:
        plasma_flag = payload_obj["plasma_noise"]
        if not isinstance(plasma_flag, bool):
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: payload.plasma_noise deve ser booleano, obtido {plasma_flag!r}"
            )
        has_plasma_noise = plasma_flag

    has_positive_density_perturb = False
    if "density_perturb" in payload_obj:
        dp_val = payload_obj["density_perturb"]
        if (
            isinstance(dp_val, bool)
            or not isinstance(dp_val, int | float)
            or not math.isfinite(float(dp_val))
        ):
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: payload.density_perturb deve ser numérico finito, obtido {dp_val!r}"
            )
        if float(dp_val) < 0.0:
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: payload.density_perturb deve ser >= 0.0, obtido {dp_val!r}"
            )
        has_positive_density_perturb = float(dp_val) > 0.0

    if (has_plasma_noise or has_positive_density_perturb) and (
        regime != "local_aer_noisy" or noise_applied is not True
    ):
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: metadados de perturbação de plasma (plasma_noise/density_perturb > 0) "
            "exigem execution_regime='local_aer_noisy' e noise_model_applied=True."
        )

    if "historical_archive" in payload_obj:
        hist_flag = payload_obj["historical_archive"]
        if not isinstance(hist_flag, bool):
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: payload.historical_archive deve ser booleano, obtido {hist_flag!r}"
            )
        if hist_flag is True:
            circuit_source = payload_obj.get("circuit_source")
            if not isinstance(circuit_source, str) or not circuit_source.strip():
                raise QuantumEnvelopeError(
                    "FAIL_CLOSED: envelope histórico deve incluir payload.circuit_source não vazio."
                )
            expected_circuit_hash = compute_circuit_ir_hash(circuit_source)
            if envelope["circuit_hash"] != expected_circuit_hash:
                raise QuantumEnvelopeError(
                    "FAIL_CLOSED: divergência entre circuit_hash e SHA-256 de payload.circuit_source."
                )

    resolved_schema = schema_path if schema_path is not None else SCHEMA_PATH
    if resolved_schema.is_file():
        try:
            import jsonschema

            schema = json.loads(resolved_schema.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(schema).validate(dict(envelope))
        except ImportError:
            pass
        except Exception as exc:
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: violação do JSON Schema {resolved_schema.name}: {exc}"
            ) from exc

    return dict(envelope)


def parse_quantum_envelope_json(
    raw_json: str | bytes,
    *,
    schema_path: Path | None = None,
    require_observational_payload_sha256: bool = False,
) -> dict[str, Any]:
    """Faz parsing estrito de JSON rejeitando chaves duplicadas e valida o envelope."""

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise QuantumEnvelopeError(f"FAIL_CLOSED: chave JSON duplicada rejeitada: {key!r}")
            out[key] = value
        return out

    try:
        parsed = json.loads(raw_json, object_pairs_hook=_no_duplicate_keys)
    except QuantumEnvelopeError:
        raise
    except Exception as exc:
        raise QuantumEnvelopeError(f"FAIL_CLOSED: JSON inválido: {exc}") from exc

    return validate_quantum_execution_envelope(
        parsed,
        schema_path=schema_path,
        require_observational_payload_sha256=require_observational_payload_sha256,
    )


def validate_historical_quantum_envelope(
    raw_json: str | bytes,
    *,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    """Valida um envelope quântico histórico arquivado em modo estritamente fail-closed.

    Exige:
    - Ausência de endereços BTC (`bc1p...`/`bc1q...`) e referências sanitizadas
      (`krackpot`, `puzzle 71`) em todo o conteúdo serializado.
    - Conformidade integral com `schemas/quantum-execution-envelope.schema.json`
      e `authority_eligible === false`.
    - Marcador explícito `payload.historical_archive === true`.
    - Integridade criptográfica entre `payload.circuit_source` e `circuit_hash`.
    """
    if isinstance(raw_json, bytes):
        try:
            raw_text = raw_json.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise QuantumEnvelopeError(f"FAIL_CLOSED: encoding UTF-8 inválido: {exc}") from exc
    elif isinstance(raw_json, str):
        raw_text = raw_json
    else:
        raise QuantumEnvelopeError("FAIL_CLOSED: envelope histórico deve ser str ou bytes JSON.")

    for label, pattern in FORBIDDEN_HISTORICAL_PATTERNS:
        if pattern.search(raw_text):
            raise QuantumEnvelopeError(
                f"FAIL_CLOSED: referência proibida ({label}) detectada no envelope histórico."
            )

    envelope = parse_quantum_envelope_json(raw_text, schema_path=schema_path)
    payload = envelope["payload"]

    if payload.get("historical_archive") is not True:
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: envelope histórico deve declarar payload.historical_archive === true."
        )

    circuit_source = payload.get("circuit_source")
    if not isinstance(circuit_source, str) or not circuit_source.strip():
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: envelope histórico deve incluir payload.circuit_source não vazio."
        )

    expected_circuit_hash = compute_circuit_ir_hash(circuit_source)
    if envelope["circuit_hash"] != expected_circuit_hash:
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: divergência entre circuit_hash e SHA-256 de payload.circuit_source."
        )

    return envelope


def build_quantum_execution_envelope(
    *,
    execution_regime: str,
    provider: str,
    backend_name: str,
    sdk_version: str,
    circuit_ir_format: str,
    circuit_hash: str,
    seed: int | None,
    shots: int,
    calibration_timestamp: str | None = None,
    noise_model_applied: bool | None = None,
    authority_eligible: bool = False,
    signer_id: str = "arkhe-rf-quantum-adapter",
    signed_at: str | None = None,
    payload: Mapping[str, Any] | None = None,
    plasma_noise: bool | None = None,
    density_perturb: float | None = None,
) -> dict[str, Any]:
    """Constrói, assina e valida fail-closed um envelope de execução quântica."""
    if authority_eligible is not False:
        raise QuantumEnvelopeError(
            "FAIL_CLOSED: authority_eligible=True é proibido; resultados quânticos exigem verificação independente."
        )

    resolved_noise = (
        (execution_regime != "local_aer_ideal") if noise_model_applied is None else noise_model_applied
    )
    resolved_signed_at = signed_at if signed_at is not None else _default_utc_timestamp()
    merged_payload: dict[str, Any] = dict(payload) if payload is not None else {}
    if plasma_noise is not None:
        merged_payload["plasma_noise"] = plasma_noise
    if density_perturb is not None:
        merged_payload["density_perturb"] = density_perturb

    envelope: dict[str, Any] = {
        "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": backend_name,
        "sdk_version": sdk_version,
        "circuit_ir_format": circuit_ir_format,
        "circuit_hash": circuit_hash,
        "seed": seed,
        "shots": shots,
        "calibration_timestamp": calibration_timestamp,
        "noise_model_applied": resolved_noise,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "observational_payload_sha256": "",
            "signature_hex": "",
            "signer_id": signer_id,
            "signed_at": resolved_signed_at,
        },
        "payload": merged_payload,
    }

    digest = compute_provenance_payload_sha256(envelope)
    obs_digest = compute_observational_payload_sha256(merged_payload)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["observational_payload_sha256"] = obs_digest
    envelope["provenance_signature"]["signature_hex"] = digest

    return validate_quantum_execution_envelope(envelope, require_observational_payload_sha256=True)


class StatevectorSamplerAdapter:
    """Adaptador fino para Qiskit `StatevectorSampler` (`local_aer_ideal`)."""

    execution_regime = "local_aer_ideal"
    provider = "qiskit_statevector_sampler"
    backend_name = "statevector_sampler"

    def __init__(self, *, signer_id: str = "arkhe-rf-statevector-sampler") -> None:
        self.signer_id = signer_id

    def run(
        self,
        circuit: Any,
        *,
        shots: int = 4096,
        seed: int = 0,
        classical_register: str = "c",
        payload: Mapping[str, Any] | None = None,
        signed_at: str | None = None,
    ) -> tuple[dict[str, int], dict[str, Any]]:
        try:
            from qiskit.primitives import StatevectorSampler
        except ImportError as exc:  # pragma: no cover
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: qiskit não instalado para StatevectorSamplerAdapter."
            ) from exc

        sampler = StatevectorSampler(seed=int(seed))
        job = sampler.run([circuit], shots=int(shots))
        pub_result = job.result()[0]
        reg_data = getattr(pub_result.data, classical_register)
        counts = dict(reg_data.get_counts())

        qasm3_src = export_circuit_openqasm3(circuit)
        circuit_hash = compute_circuit_ir_hash(qasm3_src)
        merged_payload = dict(payload) if payload is not None else {}
        merged_payload.setdefault("counts_total", len(counts))

        envelope = build_quantum_execution_envelope(
            execution_regime=self.execution_regime,
            provider=self.provider,
            backend_name=self.backend_name,
            sdk_version=detect_qiskit_sdk_version(),
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=int(seed),
            shots=int(shots),
            calibration_timestamp=None,
            noise_model_applied=False,
            authority_eligible=False,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload=merged_payload,
        )
        return counts, envelope


class AerSimulatorAdapter:
    """Adaptador fino para Qiskit `AerSimulator` (`local_aer_ideal` ou `local_aer_noisy`)."""

    provider = "qiskit_aer_simulator"

    def __init__(
        self,
        *,
        noise_model: Any | None = None,
        calibration_timestamp: str | None = None,
        backend_name: str = "aer_simulator",
        signer_id: str = "arkhe-rf-aer-simulator",
    ) -> None:
        self.noise_model = noise_model
        self.calibration_timestamp = calibration_timestamp
        self.backend_name = backend_name
        self.signer_id = signer_id

    @property
    def execution_regime(self) -> str:
        return "local_aer_noisy" if self.noise_model is not None else "local_aer_ideal"

    def run(
        self,
        circuit: Any,
        *,
        shots: int = 4096,
        seed: int | None = 42,
        payload: Mapping[str, Any] | None = None,
        signed_at: str | None = None,
    ) -> tuple[dict[str, int], dict[str, Any]]:
        try:
            from qiskit_aer import AerSimulator
        except ImportError as exc:  # pragma: no cover
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: qiskit-aer não instalado para AerSimulatorAdapter."
            ) from exc

        cal_ts = self.calibration_timestamp
        if self.noise_model is not None and cal_ts is None:
            cal_ts = _default_utc_timestamp()

        sim_kwargs: dict[str, Any] = {}
        if self.noise_model is not None:
            sim_kwargs["noise_model"] = self.noise_model
        if seed is not None:
            sim_kwargs["seed_simulator"] = int(seed)

        simulator = AerSimulator(**sim_kwargs)
        run_kwargs: dict[str, Any] = {"shots": int(shots)}
        if seed is not None:
            run_kwargs["seed_simulator"] = int(seed)
        counts = dict(simulator.run(circuit, **run_kwargs).result().get_counts())

        qasm3_src = export_circuit_openqasm3(circuit)
        circuit_hash = compute_circuit_ir_hash(qasm3_src)
        merged_payload = dict(payload) if payload is not None else {}
        merged_payload.setdefault("counts_total", len(counts))

        envelope = build_quantum_execution_envelope(
            execution_regime=self.execution_regime,
            provider=self.provider,
            backend_name=self.backend_name,
            sdk_version=detect_qiskit_sdk_version(),
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=int(seed) if seed is not None else None,
            shots=int(shots),
            calibration_timestamp=cal_ts,
            noise_model_applied=self.noise_model is not None,
            authority_eligible=False,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload=merged_payload,
        )
        return counts, envelope


class IbmQuantumRuntimeAdapter:
    """Stub validado por contrato para IBM Quantum Runtime (`ibm_quantum_qpu`).

    Falha fechado quando credenciais reais (`token` / `IBM_QUANTUM_TOKEN`) e cliente
    `qiskit-ibm-runtime` não estão conectados. Permite envelopar resultados QPU reais
    sob o contrato `quantum-execution-envelope.schema.json`.
    """

    execution_regime = "ibm_quantum_qpu"
    provider = "ibm_quantum_runtime"

    def __init__(
        self,
        *,
        backend_name: str,
        token: str | None = None,
        instance: str | None = None,
        signer_id: str = "arkhe-ibm-quantum-runtime-adapter",
    ) -> None:
        if not isinstance(backend_name, str) or not backend_name.strip():
            raise QuantumEnvelopeError("FAIL_CLOSED: backend_name obrigatório para IBM Quantum QPU.")
        self.backend_name = backend_name
        self._token = token if token is not None else os.environ.get("IBM_QUANTUM_TOKEN")
        self.instance = instance
        self.signer_id = signer_id

    @property
    def credentials_configured(self) -> bool:
        return bool(self._token and self._token.strip())

    def run(self, circuit: Any, *, shots: int = 4096) -> tuple[dict[str, int], dict[str, Any]]:
        if not self.credentials_configured:
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: credenciais IBM Quantum Runtime ausentes (IBM_QUANTUM_TOKEN não configurado)."
            )
        try:
            import qiskit_ibm_runtime  # noqa: F401
        except ImportError as exc:
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: SDK qiskit-ibm-runtime não instalado; execução QPU bloqueada."
            ) from exc

        raise QuantumProviderUnavailableError(
            "FAIL_CLOSED: submissão remota direta desabilitada neste stub; conecte uma sessão "
            "IBM Runtime autenticada e utilize wrap_qpu_result() com calibration_timestamp real."
        )

    def wrap_qpu_result(
        self,
        *,
        ir_source: str,
        circuit_ir_format: str = "openqasm3",
        sdk_version: str,
        shots: int,
        calibration_timestamp: str,
        seed: int | None = None,
        payload: Mapping[str, Any] | None = None,
        signed_at: str | None = None,
    ) -> dict[str, Any]:
        return build_quantum_execution_envelope(
            execution_regime=self.execution_regime,
            provider=self.provider,
            backend_name=self.backend_name,
            sdk_version=sdk_version,
            circuit_ir_format=circuit_ir_format,
            circuit_hash=compute_circuit_ir_hash(ir_source),
            seed=seed,
            shots=shots,
            calibration_timestamp=calibration_timestamp,
            noise_model_applied=True,
            authority_eligible=False,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload=payload,
        )


class AzureQuantumAdapter:
    """Stub validado por contrato para Azure Quantum (`azure_quantum_qpu`).

    Falha fechado quando credenciais reais (`resource_id` / `AZURE_QUANTUM_RESOURCE_ID`
    e `location` / `AZURE_QUANTUM_LOCATION`) e SDK `azure-quantum` não estão conectados.
    """

    execution_regime = "azure_quantum_qpu"
    provider = "azure_quantum"

    def __init__(
        self,
        *,
        backend_name: str,
        resource_id: str | None = None,
        location: str | None = None,
        signer_id: str = "arkhe-azure-quantum-adapter",
    ) -> None:
        if not isinstance(backend_name, str) or not backend_name.strip():
            raise QuantumEnvelopeError("FAIL_CLOSED: backend_name obrigatório para Azure Quantum QPU.")
        self.backend_name = backend_name
        self._resource_id = (
            resource_id if resource_id is not None else os.environ.get("AZURE_QUANTUM_RESOURCE_ID")
        )
        self._location = location if location is not None else os.environ.get("AZURE_QUANTUM_LOCATION")
        self.signer_id = signer_id

    @property
    def credentials_configured(self) -> bool:
        return bool(
            self._resource_id and self._resource_id.strip() and self._location and self._location.strip()
        )

    def run(self, circuit: Any, *, shots: int = 4096) -> tuple[dict[str, int], dict[str, Any]]:
        if not self.credentials_configured:
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: credenciais Azure Quantum ausentes (AZURE_QUANTUM_RESOURCE_ID / AZURE_QUANTUM_LOCATION)."
            )
        try:
            import azure.quantum  # noqa: F401
        except ImportError as exc:
            raise QuantumProviderUnavailableError(
                "FAIL_CLOSED: SDK azure-quantum não instalado; execução QPU bloqueada."
            ) from exc

        raise QuantumProviderUnavailableError(
            "FAIL_CLOSED: submissão remota direta desabilitada neste stub; conecte um workspace "
            "Azure Quantum autenticado e utilize wrap_qpu_result() com calibration_timestamp real."
        )

    def wrap_qpu_result(
        self,
        *,
        ir_source: str,
        circuit_ir_format: str = "qir",
        sdk_version: str,
        shots: int,
        calibration_timestamp: str,
        seed: int | None = None,
        payload: Mapping[str, Any] | None = None,
        signed_at: str | None = None,
    ) -> dict[str, Any]:
        return build_quantum_execution_envelope(
            execution_regime=self.execution_regime,
            provider=self.provider,
            backend_name=self.backend_name,
            sdk_version=sdk_version,
            circuit_ir_format=circuit_ir_format,
            circuit_hash=compute_circuit_ir_hash(ir_source),
            seed=seed,
            shots=shots,
            calibration_timestamp=calibration_timestamp,
            noise_model_applied=True,
            authority_eligible=False,
            signer_id=self.signer_id,
            signed_at=signed_at,
            payload=payload,
        )


__all__ = [
    "AerSimulatorAdapter",
    "AzureQuantumAdapter",
    "FORBIDDEN_HISTORICAL_PATTERNS",
    "IbmQuantumRuntimeAdapter",
    "QUANTUM_ENVELOPE_SCHEMA_VERSION",
    "QuantumEnvelopeError",
    "QuantumProviderUnavailableError",
    "SCHEMA_PATH",
    "StatevectorSamplerAdapter",
    "VALID_CIRCUIT_IR_FORMATS",
    "VALID_EXECUTION_REGIMES",
    "VALID_PROVIDERS",
    "build_quantum_execution_envelope",
    "compute_circuit_ir_hash",
    "compute_observational_payload_sha256",
    "compute_provenance_payload_sha256",
    "detect_qiskit_sdk_version",
    "export_circuit_openqasm3",
    "parse_quantum_envelope_json",
    "validate_historical_quantum_envelope",
    "validate_quantum_execution_envelope",
]
