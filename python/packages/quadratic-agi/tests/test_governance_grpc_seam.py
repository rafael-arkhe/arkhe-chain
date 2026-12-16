"""Teste de costura do consumidor `quadratic_agi.governance` sobre malha gRPC mTLS.

Falha se a integração gRPC mTLS (`GovernanceGrpcClient` / `CognitionBridgeClient`)
for removida ou degradada para subprocesso/HTTP.
"""

from __future__ import annotations

from concurrent import futures
import datetime
import pytest

grpc = pytest.importorskip("grpc")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from quadratic_agi.governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceGrpcClient,
    GovernanceGrpcConfig,
)
from quadratic_agi.proto.arkhe.federation.v1 import (
    federation_pb2 as pb,
    federation_pb2_grpc as pb_grpc,
)

PROTOCOL_VERSION = "arkhe.federation.v1"


def _provision_test_mtls(tmp_path):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arkhe-seam-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    def _leaf(cn: str) -> tuple[bytes, bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName(cn)]),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )

    srv_cert, srv_key = _leaf("runtime.arkhe.local")
    cli_cert, cli_key = _leaf("quadratic-agi.arkhe.local")

    ca_path = tmp_path / "ca.pem"
    cli_cert_path = tmp_path / "client.pem"
    cli_key_path = tmp_path / "client-key.pem"
    ca_path.write_bytes(ca_pem)
    cli_cert_path.write_bytes(cli_cert)
    cli_key_path.write_bytes(cli_key)
    return ca_pem, srv_cert, srv_key, ca_path, cli_cert_path, cli_key_path


class _SeamRuntimeServicer(
    pb_grpc.WorkSubmissionServiceServicer, pb_grpc.CognitionServiceServicer
):
    def __init__(self) -> None:
        self.submit_calls = 0
        self.propose_calls = 0

    def SubmitWork(self, request, context):
        self.submit_calls += 1
        assert request.protocol_version == PROTOCOL_VERSION
        assert request.HasField("intent")
        assert len(request.intent.signature) == 64
        assert len(request.intent.canonical_digest) == 32
        assert request.HasField("telemetry_attestation")
        assert len(request.telemetry_attestation.signature) == 64
        return pb.SubmitWorkResponse(
            protocol_version=PROTOCOL_VERSION,
            authenticated_actor="quadratic-agi.arkhe.local",
            verdict=pb.FormalVerdict(
                protocol_version=PROTOCOL_VERSION,
                verdict_id="verd-seam-1",
                verdict_code=pb.AGI_VERDICT_CODE_OK,
                approved=True,
                reason="OK",
            ),
            receipt=pb.ExecutionReceipt(
                protocol_version=PROTOCOL_VERSION,
                receipt_id="rcpt-seam-1",
                intent_digest=request.intent.canonical_digest,
                status="EXECUTED",
            ),
        )

    def Propose(self, request, context):
        self.propose_calls += 1
        assert request.protocol_version == PROTOCOL_VERSION
        assert request.HasField("intent")
        return pb.ProposeResponse(
            protocol_version=PROTOCOL_VERSION,
            proposal=pb.CognitiveProposal(
                protocol_version=PROTOCOL_VERSION,
                proposal_id="prop-seam-1",
                intent_digest=request.intent.canonical_digest,
                proposed_output="MAINTAIN_STEADY_STATE",
                safety_e6=950_000,
                utility_e6=900_000,
                capability_e6=600_000,
                confidence_bps=9400,
                model_id="arkhe-cognition-mtls",
            ),
        )


def test_governance_grpc_mtls_roundtrip(tmp_path):
    """Teste obrigatório de consumidor: falha se a integração gRPC mTLS for removida."""
    ca_pem, srv_cert, srv_key, ca_path, cli_cert_path, cli_key_path = _provision_test_mtls(tmp_path)
    servicer = _SeamRuntimeServicer()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pb_grpc.add_WorkSubmissionServiceServicer_to_server(servicer, server)
    pb_grpc.add_CognitionServiceServicer_to_server(servicer, server)
    creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=ca_pem,
        require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    try:
        signing_key = ed25519.Ed25519PrivateKey.generate()
        grpc_cfg = GovernanceGrpcConfig(
            runtime_target=f"127.0.0.1:{port}",
            cognition_target=f"127.0.0.1:{port}",
            ca_cert_path=ca_path,
            client_cert_path=cli_cert_path,
            client_key_path=cli_key_path,
            server_domain="runtime.arkhe.local",
            cognition_server_domain="runtime.arkhe.local",
            signing_key_hex=signing_key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ).hex(),
            actor="quadratic-agi.arkhe.local",
            tenant_id="tenant-seam",
        )
        grpc_client = GovernanceGrpcClient(grpc_cfg)
        receipt = grpc_client.submit_work(
            prompt="verify governed constitutional invariant",
            capability="simulate",
            telemetry={"cpu_usage": 22.0, "network_latency": 12.0},
        )
        assert receipt.receipt.status == "EXECUTED"
        assert receipt.authenticated_actor == "quadratic-agi.arkhe.local"
        assert servicer.submit_calls == 1

        bridge = CognitionBridgeClient(
            CognitionBridgeConfig(
                runtime_dir=None,
                grpc_config=grpc_cfg,
                allow_deterministic_fallback=False,
            )
        )
        decision = bridge.query_cognition(
            {"cpu_usage": 22.0, "network_latency": 12.0, "active_connections": 2.0, "memory_usage": 30.0},
            external_goal="MAINTAIN_STABILITY",
        )
        assert decision.fallback_used is False
        assert decision.l4_gate_allowed is True
        assert decision.action == "MAINTAIN_STEADY_STATE"
        assert servicer.propose_calls == 1
    finally:
        server.stop(0)
