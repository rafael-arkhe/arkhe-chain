use anyhow::{bail, Context};
use arkhe_pix_bcb::certificates::{
    CertificateRegistry, Environment, Purpose, TrustBrokerKey, TrustBrokerKeySet,
};
use arkhe_pix_bcb::{
    BcbClient, GatewayClientAuth, GatewayClientConfig, GatewayEndpoint, GatewayHttpClient,
    DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_RESPONSE_BYTES,
};
use arkhe_pix_bcb_native::certificates::{
    NativeCertificateError, RevocationCheckInput, RevocationChecker, RevocationDecision,
};
use arkhe_pix_bcb_native::x509::{
    verify_certificate_for_registration, verify_crl, verify_ocsp, HttpOcspCrlRevocationChecker,
    IcpBrasilPolicy, TrustAnchorStore,
};
use arkhe_pix_receipt::*;
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, ValueEnum)]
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

#[derive(Parser)]
#[command(name = "arkhe-pix")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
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
    /// Validate an ICP-Brasil X.509 CERTPIC or CERTPIA certificate chain and revocation status.
    VerifyX509 {
        /// Leaf certificate file (PEM or DER).
        #[arg(long)]
        cert: PathBuf,
        /// Optional intermediate CA certificate file(s) (PEM or DER, repeatable).
        #[arg(long)]
        intermediate: Vec<PathBuf>,
        /// Intended BCB Pix certificate purpose (certpic or certpia).
        #[arg(long, value_enum)]
        purpose: CliPurpose,
        /// Optional root CA override file or directory (defaults to bundled ITI ICP-Brasil AC-Raiz roots).
        #[arg(long)]
        root_ca: Option<PathBuf>,
        /// Offline DER CRL file(s) for chain revocation verification (repeatable).
        #[arg(long)]
        crl: Vec<PathBuf>,
        /// Offline DER OCSP response file(s) for chain revocation verification (repeatable).
        #[arg(long)]
        ocsp: Vec<PathBuf>,
        /// Query live AIA OCSP responders with CDP CRL fallback over HTTP(S).
        #[arg(long, default_value_t = false)]
        live_revocation: bool,
        /// Optional Unix timestamp override (defaults to current system time).
        #[arg(long)]
        now: Option<u64>,
        /// Timeout in seconds for live OCSP/CRL HTTP queries.
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
    },
    /// Query live Pix bank settlement (`GET /pix/{e2eid}`) via an operator-managed gateway.
    VerifySettlement {
        /// 32-character Pix endToEndId starting with 'E'.
        #[arg(long)]
        e2eid: String,
        /// Gateway TCP address (e.g. 127.0.0.1:8443).
        #[arg(long)]
        gateway_tcp: Option<SocketAddr>,
        /// Gateway Unix domain socket path.
        #[cfg(unix)]
        #[arg(long)]
        gateway_unix: Option<PathBuf>,
        /// Client node Ed25519 key identifier.
        #[arg(long)]
        client_key_id: String,
        /// 64-char hex Ed25519 client node signing key seed (node auth only, NOT CERTPIC/CERTPIA).
        #[arg(long)]
        client_signing_key_hex: String,
        /// Expected gateway Ed25519 key identifier.
        #[arg(long)]
        gateway_key_id: String,
        /// 64-char hex Ed25519 gateway public key.
        #[arg(long)]
        gateway_pub_hex: String,
        /// Optional trust-broker key identifier (defaults to --gateway-key-id).
        #[arg(long)]
        broker_key_id: Option<String>,
        /// Optional 64-char hex Ed25519 trust-broker public key (defaults to --gateway-pub-hex).
        #[arg(long)]
        broker_pub_hex: Option<String>,
        /// Optional 64-char hex CERTPIC fingerprint (defaults to first attested CERTPIC from gateway).
        #[arg(long)]
        certpic_sha256: Option<String>,
        /// HTTP Host header sent to the internal gateway.
        #[arg(long, default_value = "pix-gateway.internal")]
        host_header: String,
        /// Gateway I/O timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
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
            purpose,
            root_ca,
            crl,
            ocsp,
            live_revocation,
            now,
            timeout_secs,
        } => {
            let now = match now {
                Some(ts) => ts,
                None => current_unix_secs()?,
            };
            let anchors = TrustAnchorStore::with_override_or_default(root_ca.as_deref())
                .context("load trust anchors")?;
            let cert_bytes = std::fs::read(&cert)
                .with_context(|| format!("read certificate {}", cert.display()))?;
            let mut inter_buffers = Vec::with_capacity(intermediate.len());
            for path in &intermediate {
                inter_buffers.push(
                    std::fs::read(path)
                        .with_context(|| format!("read intermediate {}", path.display()))?,
                );
            }
            let inter_slices: Vec<&[u8]> = inter_buffers.iter().map(Vec::as_slice).collect();

            let checker: Box<dyn RevocationChecker> = if live_revocation {
                Box::new(
                    HttpOcspCrlRevocationChecker::new(Duration::from_secs(timeout_secs.max(1)))
                        .context("create live OCSP/CRL checker")?,
                )
            } else {
                let mut crls = Vec::with_capacity(crl.len());
                for path in &crl {
                    crls.push(
                        std::fs::read(path)
                            .with_context(|| format!("read CRL {}", path.display()))?,
                    );
                }
                let mut ocsps = Vec::with_capacity(ocsp.len());
                for path in &ocsp {
                    ocsps.push(
                        std::fs::read(path)
                            .with_context(|| format!("read OCSP {}", path.display()))?,
                    );
                }
                Box::new(OfflineEvidenceChecker { crls, ocsps })
            };

            match verify_certificate_for_registration(
                &cert_bytes,
                &inter_slices,
                purpose.into(),
                Environment::Pix,
                &anchors,
                &IcpBrasilPolicy::default(),
                checker.as_ref(),
                now,
            ) {
                Ok(reg) => {
                    let report = serde_json::json!({
                        "verdict": "x509_valid",
                        "certificate_sha256": hex::encode(reg.certificate_sha256),
                        "public_key_sha256": hex::encode(reg.public_key_sha256),
                        "purpose": reg.purpose,
                        "environment": reg.environment,
                        "valid_from": reg.valid_from,
                        "valid_until": reg.valid_until,
                        "revocation_good_until": reg.revocation_good_until,
                        "settlement": "NOT_VERIFIED",
                    });
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    Ok(())
                }
                Err(err) => {
                    let report = serde_json::json!({
                        "verdict": "x509_invalid",
                        "error": err.to_string(),
                        "settlement": "NOT_VERIFIED",
                    });
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    std::process::exit(1);
                }
            }
        }
        Cmd::VerifySettlement {
            e2eid,
            gateway_tcp,
            #[cfg(unix)]
            gateway_unix,
            client_key_id,
            client_signing_key_hex,
            gateway_key_id,
            gateway_pub_hex,
            broker_key_id,
            broker_pub_hex,
            certpic_sha256,
            host_header,
            timeout_secs,
        } => {
            let endpoint = if let Some(addr) = gateway_tcp {
                GatewayEndpoint::Tcp(addr)
            } else {
                #[cfg(unix)]
                if let Some(path) = gateway_unix {
                    GatewayEndpoint::UnixSocket(path)
                } else {
                    bail!("either --gateway-tcp or --gateway-unix must be provided");
                }
                #[cfg(not(unix))]
                bail!("--gateway-tcp must be provided");
            };

            let now = current_unix_secs()?;
            let client_sk = parse_signing_key(&client_signing_key_hex)?;
            let gateway_vk = parse_verifying_key(&gateway_pub_hex)?;
            let gateway_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
                gateway_key_id.clone(),
                gateway_vk,
                0,
                u64::MAX,
            )
            .context("build gateway key")?])
            .context("build gateway key set")?;

            let broker_id = broker_key_id.unwrap_or(gateway_key_id);
            let broker_vk = match broker_pub_hex {
                Some(hex_str) => parse_verifying_key(&hex_str)?,
                None => gateway_vk,
            };
            let broker_keys = TrustBrokerKeySet::new(vec![TrustBrokerKey::new(
                broker_id,
                broker_vk,
                0,
                u64::MAX,
            )
            .context("build broker key")?])
            .context("build broker key set")?;

            let timeout = Duration::from_secs(timeout_secs.max(1));
            let gw = GatewayHttpClient::new(GatewayClientConfig {
                endpoint,
                host_header,
                connect_timeout: timeout,
                io_timeout: timeout,
                max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
                max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
                client_auth: GatewayClientAuth::new(client_key_id, client_sk)
                    .context("build gateway client auth")?,
                gateway_keys,
            })
            .context("build gateway HTTP client")?;

            let client = BcbClient::new("gateway://pix", gw);
            let attestations = client
                .fetch_attestations(Environment::Pix)
                .context("fetch signed trust-broker attestations from gateway")?;

            let target_fp = if let Some(fp_hex) = certpic_sha256 {
                parse_bytes32(&fp_hex, "certpic_sha256")?
            } else {
                attestations
                    .iter()
                    .find(|att| att.payload.registration.purpose == Purpose::CertpicChannel)
                    .map(|att| att.payload.registration.certificate_sha256)
                    .ok_or_else(|| {
                        anyhow::anyhow!("gateway returned no attested CERTPIC credential")
                    })?
            };

            let registry = CertificateRegistry::new(attestations, &broker_keys, now)
                .context("verify gateway trust-broker attestations")?;
            let settlement = client
                .get_pix_settlement(&registry, &target_fp, Environment::Pix, now, &e2eid)
                .context("query Pix settlement through gateway")?;

            let report = serde_json::json!({
                "verdict": "psp_settlement_verified",
                "source": "psp_gateway",
                "end_to_end_id": settlement.end_to_end_id,
                "txid": settlement.txid,
                "valor": settlement.valor,
                "horario": settlement.horario,
                "chave": settlement.chave,
                "devolucoes": settlement.devolucoes,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

struct OfflineEvidenceChecker {
    crls: Vec<Vec<u8>>,
    ocsps: Vec<Vec<u8>>,
}

impl RevocationChecker for OfflineEvidenceChecker {
    fn check_revocation(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, NativeCertificateError> {
        let leaf = arkhe_pix_bcb_native::x509::parse_certificate(input.certificate_der)?.cert;
        let issuer = arkhe_pix_bcb_native::x509::parse_certificate(input.issuer_der)?.cert;

        let mut last_err = None;
        for ocsp_der in &self.ocsps {
            match verify_ocsp(ocsp_der, &leaf, &issuer, input.now) {
                Ok(decision) => return Ok(decision),
                Err(NativeCertificateError::TrustNotChecked) => {
                    return Err(NativeCertificateError::TrustNotChecked);
                }
                Err(err) => last_err = Some(err),
            }
        }
        for crl_der in &self.crls {
            match verify_crl(crl_der, &leaf, &issuer, input.now) {
                Ok(decision) => return Ok(decision),
                Err(NativeCertificateError::TrustNotChecked) => {
                    return Err(NativeCertificateError::TrustNotChecked);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            NativeCertificateError::RevocationCheckFailed(
                "no matching offline CRL or OCSP evidence provided (pass --crl, --ocsp, or --live-revocation)".into(),
            )
        }))
    }
}

fn current_unix_secs() -> anyhow::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before unix epoch")?
        .as_secs())
}

fn parse_bytes32(hex_str: &str, label: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).with_context(|| format!("decode {label} hex"))?;
    <[u8; 32]>::try_from(bytes)
        .map_err(|_| anyhow::anyhow!("{label} must be 32 bytes (64 hex chars)"))
}

fn parse_signing_key(hex_str: &str) -> anyhow::Result<SigningKey> {
    Ok(SigningKey::from_bytes(&parse_bytes32(
        hex_str,
        "client_signing_key_hex",
    )?))
}

fn parse_verifying_key(hex_str: &str) -> anyhow::Result<VerifyingKey> {
    let bytes = parse_bytes32(hex_str, "public_key_hex")?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 verifying key")
}

fn read_bounded(path: &std::path::Path) -> anyhow::Result<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(32769)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= 32768, "receipt exceeds 32 KiB");
    Ok(String::from_utf8(bytes)?)
}
