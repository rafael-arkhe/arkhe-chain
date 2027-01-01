use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateError, NativeCertificateRegistry, Purpose, RevocationCheckInput,
    RevocationChecker, RevocationDecision,
};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::psp::{CobCalendario, CobRequest, CobValor, OAuth2Config};
use arkhe_pix_bcb_native::x509::{
    certificate_sha256, parse_pem_certificates, verify_certificate_for_registration, verify_crl,
    verify_ocsp, HttpOcspCrlRevocationChecker, IcpBrasilPolicy, TrustAnchorStore,
};
use arkhe_pix_bcb_native::NativeBcbClient;
use arkhe_pix_receipt::*;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_CERT_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REVOCATION_FILE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Parser)]
#[command(name = "arkhe-pix")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliPurpose {
    Certpic,
    Certpia,
}

impl From<CliPurpose> for Purpose {
    fn from(value: CliPurpose) -> Self {
        match value {
            CliPurpose::Certpic => Purpose::CertpicChannel,
            CliPurpose::Certpia => Purpose::CertpiaMessage,
        }
    }
}

#[derive(Args)]
struct PspChannelArgs {
    /// HTTPS base URL of the BCB Pix API v2.10.0 PSP endpoint.
    #[arg(long)]
    base_url: String,
    /// PEM-encoded client CERTPIC certificate chain (leaf first, optional intermediates after).
    #[arg(long)]
    client_cert: PathBuf,
    /// PEM-encoded private key matching the CERTPIC leaf certificate.
    #[arg(long)]
    client_key: PathBuf,
    /// PEM-encoded trusted server CA bundle for the PSP HTTPS endpoint.
    #[arg(long)]
    server_ca: PathBuf,
    /// Optional operator override root CA PEM bundle for ICP-Brasil CERTPIC validation.
    #[arg(long)]
    ca_bundle: Option<PathBuf>,
    /// Optional offline DER CRL file(s) for CERTPIC chain revocation checks.
    #[arg(long)]
    crl: Vec<PathBuf>,
    /// Optional pre-acquired OAuth2 bearer token.
    #[arg(long)]
    bearer_token: Option<String>,
    /// Optional OAuth2 token endpoint URL (exchanged over mTLS when provided).
    #[arg(long)]
    oauth_token_url: Option<String>,
    /// OAuth2 client_id (required when --oauth-token-url is set).
    #[arg(long)]
    oauth_client_id: Option<String>,
    /// OAuth2 client_secret (required when --oauth-token-url is set).
    #[arg(long)]
    oauth_client_secret: Option<String>,
    /// Optional OAuth2 scope.
    #[arg(long)]
    oauth_scope: Option<String>,
    /// Optional UNIX timestamp override for deterministic validation.
    #[arg(long)]
    now: Option<u64>,
    /// Strict end-to-end HTTP/mTLS timeout in seconds.
    #[arg(long, default_value_t = 15)]
    timeout_secs: u64,
    /// Permit loopback PSP endpoints (`localhost`, `127.0.0.0/8`, `::1`) for local integration tests (fail-closed default: false).
    #[arg(long, default_value_t = false)]
    allow_loopback: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a signed receipt against a pinned signer key.
    Verify {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        signer_hex: String,
    },
    /// Print the JCS canonical bytes (for debugging).
    Canonicalize {
        #[arg(long)]
        receipt: PathBuf,
    },
    /// Emit a fixture (TEST-ONLY, seed [7u8;32]).
    IssueFixture {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 12_500)]
        amount_cents: u64,
    },
    /// Validate an ICP-Brasil X.509 certificate chain and revocation status in-process.
    VerifyX509 {
        /// Leaf X.509 certificate file (PEM or DER).
        #[arg(long)]
        cert: PathBuf,
        /// Optional intermediate CA certificate file(s) (PEM or DER).
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        /// Optional operator override root CA PEM bundle (defaults to bundled ITI AC-Raiz roots).
        #[arg(long)]
        ca_bundle: Option<PathBuf>,
        /// Intended BCB Pix certificate purpose (certpic or certpia).
        #[arg(long, value_enum, default_value_t = CliPurpose::Certpic)]
        purpose: CliPurpose,
        /// Optional offline DER CRL file(s); when omitted alongside --ocsp, uses live AIA OCSP with CDP CRL fallback.
        #[arg(long)]
        crl: Vec<PathBuf>,
        /// Optional offline DER OCSP response file for the leaf certificate.
        #[arg(long)]
        ocsp: Option<PathBuf>,
        /// Optional UNIX timestamp override for deterministic validation.
        #[arg(long)]
        now: Option<u64>,
        /// Strict end-to-end revocation HTTP timeout in seconds.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
    },
    /// Query PSP settlement status for a Pix e2eid over mTLS (GET /pix/{e2eid}).
    VerifySettlement {
        /// Pix End-to-End ID (32 ASCII alphanumeric characters starting with 'E').
        #[arg(long)]
        e2eid: String,
        #[command(flatten)]
        channel: PspChannelArgs,
    },
    /// Create an immediate Pix charge over mTLS (POST /cob or PUT /cob/{txid}).
    CreateCob {
        /// Optional caller-defined txid (uses PUT /cob/{txid} when provided, POST /cob otherwise).
        #[arg(long)]
        txid: Option<String>,
        /// Charge amount in BRL cents.
        #[arg(long)]
        amount_cents: u64,
        /// Recipient Pix key (chave).
        #[arg(long)]
        chave: String,
        /// Charge expiration in seconds.
        #[arg(long, default_value_t = 3_600)]
        expiracao: u32,
        /// Optional payer prompt (solicitacaoPagador).
        #[arg(long)]
        solicitacao_pagador: Option<String>,
        #[command(flatten)]
        channel: PspChannelArgs,
    },
}

struct OfflineRevocationChecker {
    crls: Vec<Vec<u8>>,
    ocsp_der: Option<Vec<u8>>,
    leaf_sha256: [u8; 32],
}

impl RevocationChecker for OfflineRevocationChecker {
    fn check_revocation(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, NativeCertificateError> {
        let cert = arkhe_pix_bcb_native::x509::parse_certificate(input.certificate_der)?;
        let issuer = arkhe_pix_bcb_native::x509::parse_certificate(input.issuer_der)?;

        if input.certificate_sha256 == self.leaf_sha256 {
            if let Some(ocsp_der) = &self.ocsp_der {
                return verify_ocsp(ocsp_der, &cert.cert, &issuer.cert, input.now);
            }
        }

        let mut last_err = None;
        for crl_der in &self.crls {
            match verify_crl(crl_der, &cert.cert, &issuer.cert, input.now) {
                Ok(decision) => return Ok(decision),
                Err(NativeCertificateError::TrustNotChecked) => {
                    return Err(NativeCertificateError::TrustNotChecked);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            NativeCertificateError::RevocationCheckFailed(
                "no matching offline CRL or OCSP evidence provided".into(),
            )
        }))
    }
}

fn current_unix_secs(override_now: Option<u64>) -> anyhow::Result<u64> {
    match override_now {
        Some(ts) => Ok(ts),
        None => Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
    }
}

fn build_revocation_checker(
    leaf_sha256: [u8; 32],
    crl_paths: &[PathBuf],
    ocsp_path: Option<&Path>,
    timeout_secs: u64,
) -> anyhow::Result<Box<dyn RevocationChecker>> {
    if crl_paths.is_empty() && ocsp_path.is_none() {
        let checker = HttpOcspCrlRevocationChecker::new(Duration::from_secs(timeout_secs))?;
        return Ok(Box::new(checker));
    }
    let mut crls = Vec::with_capacity(crl_paths.len());
    for path in crl_paths {
        crls.push(read_bounded_bytes(path, MAX_REVOCATION_FILE_BYTES)?);
    }
    let ocsp_der = match ocsp_path {
        Some(path) => Some(read_bounded_bytes(path, MAX_REVOCATION_FILE_BYTES)?),
        None => None,
    };
    Ok(Box::new(OfflineRevocationChecker {
        crls,
        ocsp_der,
        leaf_sha256,
    }))
}

fn setup_psp_client(
    channel: &PspChannelArgs,
) -> anyhow::Result<(NativeBcbClient, NativeCertificateRegistry, [u8; 32], u64)> {
    let now = current_unix_secs(channel.now)?;
    let client_cert_pem = read_bounded_bytes(&channel.client_cert, MAX_CERT_FILE_BYTES)?;
    let client_key_pem = read_bounded_bytes(&channel.client_key, MAX_CERT_FILE_BYTES)?;
    let server_ca_pem = read_bounded_bytes(&channel.server_ca, MAX_CERT_FILE_BYTES)?;

    let parsed_chain = parse_pem_certificates(&client_cert_pem)?;
    anyhow::ensure!(
        !parsed_chain.is_empty(),
        "client certificate PEM contains no certificates"
    );
    let leaf_der = &parsed_chain[0].der;
    let leaf_fp = certificate_sha256(leaf_der);
    let inter_slices: Vec<&[u8]> = parsed_chain[1..].iter().map(|c| c.der.as_slice()).collect();

    let anchors = TrustAnchorStore::load_icp_brasil_or_override(channel.ca_bundle.as_deref())?;
    let checker = build_revocation_checker(leaf_fp, &channel.crl, None, channel.timeout_secs)?;

    let mut registry = NativeCertificateRegistry::empty();
    let registered_fp = registry.register_x509(
        leaf_der,
        &inter_slices,
        Purpose::CertpicChannel,
        Environment::Pix,
        &anchors,
        &IcpBrasilPolicy::default(),
        checker.as_ref(),
        now,
    )?;
    anyhow::ensure!(registered_fp == leaf_fp, "CERTPIC fingerprint mismatch");

    let transport = Arc::new(RustlsPspTransport::new(RustlsPspTransportConfig {
        client_cert_chain_pem: client_cert_pem,
        client_private_key_pem: client_key_pem,
        channel_certificate_sha256: leaf_fp,
        server_ca_certs_pem: server_ca_pem,
        timeout: Duration::from_secs(channel.timeout_secs),
        allow_loopback: channel.allow_loopback,
    })?);

    let mut client = NativeBcbClient::new(&channel.base_url).with_transport(transport);
    if let Some(token) = &channel.bearer_token {
        client = client.with_bearer_token(token.clone());
    }

    if let Some(token_url) = &channel.oauth_token_url {
        let client_id = channel.oauth_client_id.clone().ok_or_else(|| {
            anyhow::anyhow!("--oauth-client-id is required with --oauth-token-url")
        })?;
        let client_secret = channel.oauth_client_secret.clone().ok_or_else(|| {
            anyhow::anyhow!("--oauth-client-secret is required with --oauth-token-url")
        })?;
        client = client.with_oauth2(OAuth2Config {
            token_url: token_url.clone(),
            client_id,
            client_secret,
            scope: channel.oauth_scope.clone(),
            refresh_margin_secs: 30,
        });
    }

    Ok((client, registry, leaf_fp, now))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::IssueFixture { out, amount_cents } => {
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let r = PixReceipt {
                v: 1,
                profile: "arkhe-pix-receipt@1".into(),
                label: "synthetic-poc".into(),
                end_to_end_id: "E12345678202610231500abcdefghijk".into(),
                txid: "abc123def456ghi789jkl000mno".into(),
                amount_cents,
                currency: "BRL".into(),
                settled_at: 1_761_200_000,
                payer: PartyRef {
                    tax_id_kind: TaxIdKind::Cnpj,
                    value: "11222333000181".into(),
                    display_name: None,
                },
                recipient: PartyRef {
                    tax_id_kind: TaxIdKind::Cnpj,
                    value: "99888777000166".into(),
                    display_name: None,
                },
                purpose_hash: Some("aa".repeat(32)),
                passport_digest: Some("bb".repeat(32)),
                metadata: Default::default(),
            };
            let signed = SignedReceipt::sign(r, &sk)?;
            if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&out)?;
            file.write_all(&serde_json::to_vec_pretty(&signed)?)?;
            println!(
                "signer_pub_hex={}",
                hex::encode(sk.verifying_key().to_bytes())
            );
            Ok(())
        }
        Cmd::Verify {
            receipt,
            signer_hex,
        } => {
            let input = read_bounded(&receipt)?;
            let out = arkhe_pix_receipt::verify_receipt_json(&input, &signer_hex);
            let parsed: serde_json::Value = serde_json::from_str(&out)?;
            let code = if parsed["verdict"] == "signature_valid_synthetic" {
                0
            } else {
                1
            };
            println!("{out}");
            std::process::exit(code);
        }
        Cmd::Canonicalize { receipt } => {
            let input = read_bounded(&receipt)?;
            let signed: SignedReceipt = serde_json::from_str(&input)?;
            signed.receipt.validate()?;
            let canonical = serde_jcs::to_vec(&signed.receipt)?;
            println!("{}", hex::encode(&canonical));
            Ok(())
        }
        Cmd::VerifyX509 {
            cert,
            intermediate,
            ca_bundle,
            purpose,
            crl,
            ocsp,
            now,
            timeout_secs,
        } => {
            let now_ts = current_unix_secs(now)?;
            let leaf_bytes = read_bounded_bytes(&cert, MAX_CERT_FILE_BYTES)?;
            let parsed_leaf = arkhe_pix_bcb_native::x509::parse_certificate(&leaf_bytes)?;
            let leaf_fp = certificate_sha256(&parsed_leaf.der);

            let mut inter_bufs = Vec::with_capacity(intermediate.len());
            for path in &intermediate {
                inter_bufs.push(read_bounded_bytes(path, MAX_CERT_FILE_BYTES)?);
            }
            let inter_slices: Vec<&[u8]> = inter_bufs.iter().map(Vec::as_slice).collect();

            let anchors = TrustAnchorStore::load_icp_brasil_or_override(ca_bundle.as_deref())?;
            let checker = build_revocation_checker(leaf_fp, &crl, ocsp.as_deref(), timeout_secs)?;

            let reg = verify_certificate_for_registration(
                &parsed_leaf.der,
                &inter_slices,
                purpose.into(),
                Environment::Pix,
                &anchors,
                &IcpBrasilPolicy::default(),
                checker.as_ref(),
                now_ts,
            )?;

            let out = serde_json::json!({
                "verdict": "x509_valid",
                "purpose": reg.purpose,
                "environment": reg.environment,
                "certificate_sha256": hex::encode(reg.certificate_sha256),
                "public_key_sha256": hex::encode(reg.public_key_sha256),
                "valid_from": reg.valid_from,
                "valid_until": reg.valid_until,
                "revocation_good_until": reg.revocation_good_until,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Cmd::VerifySettlement { e2eid, channel } => {
            let (client, registry, leaf_fp, now) = setup_psp_client(&channel)?;
            let settlement =
                client.get_pix_settlement(&registry, &leaf_fp, Environment::Pix, now, &e2eid)?;
            let out = serde_json::json!({
                "verdict": "psp_settlement_confirmed",
                "source": "psp_api",
                "channel_certificate_sha256": hex::encode(leaf_fp),
                "settlement": settlement,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Cmd::CreateCob {
            txid,
            amount_cents,
            chave,
            expiracao,
            solicitacao_pagador,
            channel,
        } => {
            let (client, registry, leaf_fp, now) = setup_psp_client(&channel)?;
            let request = CobRequest {
                txid: None,
                calendario: CobCalendario { expiracao },
                devedor: None,
                valor: CobValor::from_cents(amount_cents)?,
                chave,
                solicitacao_pagador,
                info_adicionais: None,
            };
            let cob = match txid.as_deref() {
                Some(txid_str) => client.put_cob(
                    &registry,
                    &leaf_fp,
                    Environment::Pix,
                    now,
                    txid_str,
                    &request,
                )?,
                None => client.create_cob(&registry, &leaf_fp, Environment::Pix, now, &request)?,
            };
            let out = serde_json::json!({
                "verdict": "psp_cob_created",
                "source": "psp_api",
                "channel_certificate_sha256": hex::encode(leaf_fp),
                "cob": cob,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
    }
}

fn read_bounded(path: &Path) -> anyhow::Result<String> {
    let bytes = read_bounded_bytes(path, 32_768)?;
    Ok(String::from_utf8(bytes)?)
}

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= max_bytes,
        "input {} exceeds {} bytes",
        path.display(),
        max_bytes
    );
    Ok(bytes)
}
