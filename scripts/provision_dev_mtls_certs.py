#!/usr/bin/env python3
"""Provisiona certificados mTLS X.509 efêmeros para desenvolvimento local da malha gRPC Arkhe.

Nunca desabilita TLS/mTLS: gera uma CA efêmera e certificados folha assinados com SANs
DNS/URI para `arkhe-runtime`, `cognition`, `verifier`, `anchor`, `arkhe-os`,
`arkhe-solana` e `quadratic-agi`.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_WORKLOADS: dict[str, tuple[list[str], str]] = {
    "runtime": (["runtime.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-runtime"),
    "cognition": (["cognition.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-cognition"),
    "verifier": (["verifier.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-verifier"),
    "anchor": (["anchor.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-anchor"),
    "arkhe-os": (["arkhe-os.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-os"),
    "arkhe-solana": (["arkhe-solana.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/arkhe-solana"),
    "quadratic-agi": (["quadratic-agi.arkhe.local", "localhost"], "spiffe://arkhe.local/ns/dev/sa/quadratic-agi"),
}


def _write_pem(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    path.write_bytes(data)
    os.chmod(path, mode)


def provision_dev_mtls_certs(out_dir: Path, *, validity_hours: int = 24) -> dict[str, Path]:
    if validity_hours <= 0 or validity_hours > 168:
        raise ValueError("validity_hours deve estar entre 1 e 168 horas para certificados efêmeros.")

    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(hours=validity_hours)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Arkhe Local Dev CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "arkhe-dev-root-ca"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    ca_cert_path = out_dir / "ca.pem"
    ca_key_path = out_dir / "ca-key.pem"
    _write_pem(ca_cert_path, ca_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    _write_pem(
        ca_key_path,
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        mode=0o600,
    )

    outputs: dict[str, Path] = {"ca_cert": ca_cert_path, "ca_key": ca_key_path}

    for workload, (dns_names, spiffe_uri) in DEFAULT_WORKLOADS.items():
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Arkhe Local Dev"),
                x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0]),
            ]
        )
        san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_names]
        san_entries.append(x509.UniformResourceIdentifier(spiffe_uri))
        san_entries.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))

        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )

        cert_path = out_dir / f"{workload}.pem"
        key_path = out_dir / f"{workload}-key.pem"
        _write_pem(cert_path, leaf_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
        _write_pem(
            key_path,
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            mode=0o600,
        )
        outputs[f"{workload}_cert"] = cert_path
        outputs[f"{workload}_key"] = key_path

    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Provisiona certificados mTLS efêmeros para desenvolvimento local."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("/tmp/arkhe-dev-mtls"),
        help="Diretório de saída para os arquivos PEM gerados",
    )
    parser.add_argument(
        "--validity-hours",
        type=int,
        default=24,
        help="Validade em horas dos certificados efêmeros (1..168)",
    )
    args = parser.parse_args()
    outputs = provision_dev_mtls_certs(args.out_dir, validity_hours=args.validity_hours)
    print(f"Certificados mTLS efêmeros gerados em {args.out_dir} ({len(outputs)} arquivos).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
