"""Testes parametrizados de contrato gRPC mTLS para os stubs Python de `federation.proto`."""

from __future__ import annotations

from concurrent import futures
import pytest

grpc = pytest.importorskip("grpc")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import datetime

from quadratic_agi.proto.arkhe.federation.v1 import (
    federation_pb2 as pb,
    federation_pb2_grpc as pb_grpc,
)

PROTOCOL_VERSION = "arkhe.federation.v1"


def _make_mtls_materials() -> tuple[bytes, bytes, bytes, bytes, bytes]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arkhe-py-test-ca")])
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
    return ca_pem, srv_cert, srv_key, cli_cert, cli_key


class _ContractWorkServicer(pb_grpc.WorkSubmissionServiceServicer):
    def SubmitWork(self, request, context):
        if request.protocol_version != PROTOCOL_VERSION:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "FAIL_CLOSED: version mismatch")
        if not request.HasField("telemetry_attestation"):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "FAIL_CLOSED: SignedHostTelemetryBundle obrigatório ausente",
            )
        return pb.SubmitWorkResponse(
            protocol_version=PROTOCOL_VERSION,
            authenticated_actor="quadratic-agi.arkhe.local",
            receipt=pb.ExecutionReceipt(
                protocol_version=PROTOCOL_VERSION,
                receipt_id="rcpt-contract-1",
                status="EXECUTED",
            ),
        )


class _ContractEvidenceServicer(pb_grpc.EvidenceQueryServiceServicer):
    def GetObject(self, request, context):
        if request.kind == pb.OBJECT_KIND_UNSPECIFIED:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "FAIL_CLOSED: ObjectKind inválido")
        return pb.GetObjectResponse(
            protocol_version=PROTOCOL_VERSION,
            found=True,
            kind=request.kind,
            digest=request.digest,
            payload=b"\x01\x02canonical-bytes",
        )


@pytest.mark.parametrize(
    "object_kind",
    [
        pb.OBJECT_KIND_WORK_INTENT,
        pb.OBJECT_KIND_WORKER_EXECUTION_RECORD,
        pb.OBJECT_KIND_CALIBRATION_PREDICTION,
        pb.OBJECT_KIND_CALIBRATION_OUTCOME,
        pb.OBJECT_KIND_CALIBRATION_REPORT,
    ],
)
def test_grpc_mtls_contract_object_kinds_and_work_submission(object_kind):
    ca_pem, srv_cert, srv_key, cli_cert, cli_key = _make_mtls_materials()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pb_grpc.add_WorkSubmissionServiceServicer_to_server(_ContractWorkServicer(), server)
    pb_grpc.add_EvidenceQueryServiceServicer_to_server(_ContractEvidenceServicer(), server)
    creds = grpc.ssl_server_credentials(
        [(srv_key, srv_cert)],
        root_certificates=ca_pem,
        require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    try:
        cli_creds = grpc.ssl_channel_credentials(
            root_certificates=ca_pem,
            private_key=cli_key,
            certificate_chain=cli_cert,
        )
        with grpc.secure_channel(
            f"127.0.0.1:{port}",
            cli_creds,
            options=[("grpc.ssl_target_name_override", "runtime.arkhe.local")],
        ) as channel:
            ev_stub = pb_grpc.EvidenceQueryServiceStub(channel)
            obj_resp = ev_stub.GetObject(
                pb.GetObjectRequest(
                    protocol_version=PROTOCOL_VERSION,
                    tenant_id="tenant-test",
                    kind=object_kind,
                    digest=b"\xaa" * 32,
                )
            )
            assert obj_resp.found is True
            assert obj_resp.kind == object_kind
            assert obj_resp.payload == b"\x01\x02canonical-bytes"

            work_stub = pb_grpc.WorkSubmissionServiceStub(channel)
            with pytest.raises(grpc.RpcError) as exc_info:
                work_stub.SubmitWork(
                    pb.SubmitWorkRequest(
                        protocol_version=PROTOCOL_VERSION,
                        intent=pb.WorkIntent(
                            protocol_version=PROTOCOL_VERSION,
                            requested_by="quadratic-agi",
                            prompt="check",
                        ),
                    )
                )
            assert exc_info.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    finally:
        server.stop(0)
