use anyhow::{bail, Context, Result};
use arkhe_pix_bcb::certificates::{Environment, Purpose, TrustBrokerKey, TrustBrokerKeySet};
use arkhe_pix_bcb::DEFAULT_MAX_CLOCK_SKEW_SECS;
use arkhe_pix_bcb_native::certificates::{NativeCertificateRegistry, RevocationChecker};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::signer::{MessageSigner, SigningAlgorithm};
use arkhe_pix_bcb_native::x509::{
    CrlOcspRevocationChecker, HttpOcspCrlRevocationChecker, IcpBrasilPolicy,
    InMemoryRevocationSource, RevocationEvidence, TrustAnchorStore,
};
use arkhe_pix_bcb_native::{NativeBcbClient, OAuth2Config};
use arkhe_pix_gateway::{
    PixGatewayConfig, PixGatewayServer, DEFAULT_ATTESTATION_TTL_SECS, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_SERVER_IO_TIMEOUT,
};
use clap::{Parser, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum SignerBackend {
    Pkcs11,
    AwsKms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliSigningAlgorithm {
    Rs256,
    Es256,
    Es384,
}

impl From<CliSigningAlgorithm> for SigningAlgorithm {
    fn from(value: CliSigningAlgorithm) -> Self {
        match value {
            CliSigningAlgorithm::Rs256 => SigningAlgorithm::RsaPkcs1v15Sha256,
            CliSigningAlgorithm::Es256 => SigningAlgorithm::EcdsaP256Sha256,
            CliSigningAlgorithm::Es384 => SigningAlgorithm::EcdsaP384Sha384,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "arkhe-pix-gateway",
    about = "Operator-managed Pix signing and mTLS PSP gateway daemon"
)]
struct Args {
    /// Base URL of the BCB Pix API v2.10.0 PSP endpoint (https://...).
    #[arg(long)]
    psp_base_url: String,

    /// PEM/DER leaf CERTPIC certificate file for mTLS channel authentication.
    #[arg(long)]
    certpic_cert: PathBuf,

    /// PEM private key matching the CERTPIC leaf certificate.
    #[arg(long)]
    certpic_key: PathBuf,

    /// Optional intermediate CA certificate(s) for CERTPIC chain validation (repeatable).
    #[arg(long)]
    certpic_intermediate: Vec<PathBuf>,

    /// PEM bundle of trusted PSP server CA certificates.
    #[arg(long)]
    psp_server_ca: PathBuf,

    /// Optional root CA override file or directory (defaults to bundled ITI ICP-Brasil AC-Raiz roots).
    #[arg(long)]
    root_ca_override: Option<PathBuf>,

    /// Optional offline DER CRL file for CERTPIC enrollment (otherwise uses live AIA OCSP / CDP CRL).
    #[arg(long)]
    revocation_crl: Option<PathBuf>,

    /// Optional offline DER OCSP response file for CERTPIC enrollment.
    #[arg(long)]
    revocation_ocsp: Option<PathBuf>,

    /// Optional PEM/DER leaf CERTPIA certificate file for Pix message signing (private key remains in HSM or KMS).
    #[arg(long)]
    certpia_cert: Option<PathBuf>,

    /// Optional intermediate CA certificate(s) for CERTPIA chain validation (repeatable).
    #[arg(long)]
    certpia_intermediate: Vec<PathBuf>,

    /// Optional offline DER CRL file for CERTPIA enrollment (otherwise uses live AIA OCSP / CDP CRL).
    #[arg(long)]
    certpia_revocation_crl: Option<PathBuf>,

    /// Optional offline DER OCSP response file for CERTPIA enrollment.
    #[arg(long)]
    certpia_revocation_ocsp: Option<PathBuf>,

    /// Non-exportable signing backend for CERTPIA message signing (`pkcs11` or `aws-kms`).
    #[arg(long, value_enum)]
    certpia_signer_backend: Option<SignerBackend>,

    /// Cryptographic signing algorithm for CERTPIA message signing (`rs256`, `es256`, `es384`).
    #[arg(long, value_enum, default_value_t = CliSigningAlgorithm::Es256)]
    certpia_signing_algorithm: CliSigningAlgorithm,

    /// Path to the PKCS#11 HSM shared library (required when --certpia-signer-backend=pkcs11).
    #[arg(long)]
    pkcs11_module: Option<PathBuf>,

    /// PKCS#11 token slot index (used with --certpia-signer-backend=pkcs11).
    #[arg(long, default_value_t = 0)]
    pkcs11_slot_index: usize,

    /// PKCS#11 user PIN (required when --certpia-signer-backend=pkcs11).
    #[arg(long)]
    pkcs11_user_pin: Option<String>,

    /// PKCS#11 private key CKA_LABEL (required when --certpia-signer-backend=pkcs11).
    #[arg(long)]
    pkcs11_key_label: Option<String>,

    /// Optional hex-encoded PKCS#11 private key CKA_ID.
    #[arg(long)]
    pkcs11_key_id_hex: Option<String>,

    /// AWS KMS key ID or ARN (required when --certpia-signer-backend=aws-kms).
    #[arg(long)]
    aws_kms_key_id: Option<String>,

    /// AWS region for KMS signing (required when --certpia-signer-backend=aws-kms).
    #[arg(long)]
    aws_kms_region: Option<String>,

    /// AWS IAM access key ID (required when --certpia-signer-backend=aws-kms).
    #[arg(long)]
    aws_kms_access_key_id: Option<String>,

    /// AWS IAM secret access key (required when --certpia-signer-backend=aws-kms).
    #[arg(long)]
    aws_kms_secret_access_key: Option<String>,

    /// Optional AWS STS session token for IAM role credentials.
    #[arg(long)]
    aws_kms_session_token: Option<String>,

    /// Optional custom HTTPS endpoint URL for AWS KMS.
    #[arg(long)]
    aws_kms_endpoint_url: Option<String>,

    /// PEM bundle of trusted server CA certificates for AWS KMS TLS pinning (required when --certpia-signer-backend=aws-kms).
    #[arg(long)]
    aws_kms_server_ca: Option<PathBuf>,

    /// Optional static OAuth2 bearer token.
    #[arg(long)]
    bearer_token: Option<String>,

    /// Optional OAuth2 token endpoint URL (client_credentials grant over mTLS).
    #[arg(long)]
    oauth_token_url: Option<String>,

    /// OAuth2 client_id (used with --oauth-token-url).
    #[arg(long, default_value = "")]
    oauth_client_id: String,

    /// OAuth2 client_secret (used with --oauth-token-url).
    #[arg(long, default_value = "")]
    oauth_client_secret: String,

    /// Optional OAuth2 scope (used with --oauth-token-url).
    #[arg(long)]
    oauth_scope: Option<String>,

    /// Gateway Ed25519 key identifier advertised in X-Arkhe-Gateway-Key-Id.
    #[arg(long)]
    gateway_key_id: String,

    /// 64-char hex Ed25519 signing key seed for gateway responses.
    #[arg(long)]
    gateway_signing_key_hex: String,

    /// Optional trust-broker key identifier (defaults to --gateway-key-id).
    #[arg(long)]
    broker_key_id: Option<String>,

    /// Optional 64-char hex Ed25519 signing key seed for trust attestations.
    #[arg(long)]
    broker_signing_key_hex: Option<String>,

    /// Authorized client node Ed25519 public key in `<key_id>=<64-char-hex>` format (repeatable).
    #[arg(long, required = true)]
    client_key: Vec<String>,

    /// TCP socket address to bind (e.g. 127.0.0.1:8443).
    #[arg(long)]
    listen_tcp: Option<SocketAddr>,

    /// Unix domain socket path to bind.
    #[cfg(unix)]
    #[arg(long)]
    listen_unix: Option<PathBuf>,

    /// HTTP timeout in seconds for PSP and revocation calls.
    #[arg(long, default_value_t = 10)]
    timeout_secs: u64,
}

#[derive(Debug, Clone)]
enum CertpiaSignerSpec {
    Pkcs11 {
        module_path: PathBuf,
        slot_index: usize,
        user_pin: String,
        key_label: String,
        key_id: Option<Vec<u8>>,
    },
    AwsKms {
        key_id: String,
        region: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        endpoint_url: Option<String>,
        server_ca_path: PathBuf,
    },
}

#[derive(Debug, Clone)]
struct CertpiaStartupConfig {
    cert_path: PathBuf,
    intermediate_paths: Vec<PathBuf>,
    revocation_crl: Option<PathBuf>,
    revocation_ocsp: Option<PathBuf>,
    algorithm: SigningAlgorithm,
    signer: CertpiaSignerSpec,
}

fn validate_certpia_config(args: &Args) -> Result<Option<CertpiaStartupConfig>> {
    let has_pkcs11_flags = args.pkcs11_module.is_some()
        || args.pkcs11_slot_index != 0
        || args.pkcs11_user_pin.is_some()
        || args.pkcs11_key_label.is_some()
        || args.pkcs11_key_id_hex.is_some();
    let has_aws_kms_flags = args.aws_kms_key_id.is_some()
        || args.aws_kms_region.is_some()
        || args.aws_kms_access_key_id.is_some()
        || args.aws_kms_secret_access_key.is_some()
        || args.aws_kms_session_token.is_some()
        || args.aws_kms_endpoint_url.is_some()
        || args.aws_kms_server_ca.is_some();
    let has_any_certpia_flag = args.certpia_cert.is_some()
        || !args.certpia_intermediate.is_empty()
        || args.certpia_revocation_crl.is_some()
        || args.certpia_revocation_ocsp.is_some()
        || args.certpia_signer_backend.is_some()
        || has_pkcs11_flags
        || has_aws_kms_flags;

    if !has_any_certpia_flag {
        return Ok(None);
    }

    let Some(cert_path) = args.certpia_cert.clone() else {
        bail!("partial CERTPIA configuration: --certpia-cert is required");
    };
    let Some(backend) = args.certpia_signer_backend else {
        bail!("partial CERTPIA configuration: --certpia-signer-backend is required when --certpia-cert is set");
    };

    let signer = match backend {
        SignerBackend::Pkcs11 => {
            if has_aws_kms_flags {
                bail!("invalid CERTPIA configuration: AWS KMS flags cannot be combined with --certpia-signer-backend=pkcs11");
            }
            let Some(module_path) = args.pkcs11_module.clone() else {
                bail!("partial CERTPIA PKCS#11 configuration: --pkcs11-module is required");
            };
            let user_pin = args
                .pkcs11_user_pin
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA PKCS#11 configuration: --pkcs11-user-pin is required"
                    )
                })?;
            let key_label = args
                .pkcs11_key_label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA PKCS#11 configuration: --pkcs11-key-label is required"
                    )
                })?;
            let key_id = match &args.pkcs11_key_id_hex {
                Some(raw) => {
                    let decoded = hex::decode(raw.trim())
                        .context("decode --pkcs11-key-id-hex as hex bytes")?;
                    if decoded.is_empty() {
                        bail!("--pkcs11-key-id-hex must not be empty");
                    }
                    Some(decoded)
                }
                None => None,
            };
            CertpiaSignerSpec::Pkcs11 {
                module_path,
                slot_index: args.pkcs11_slot_index,
                user_pin,
                key_label,
                key_id,
            }
        }
        SignerBackend::AwsKms => {
            if has_pkcs11_flags {
                bail!("invalid CERTPIA configuration: PKCS#11 flags cannot be combined with --certpia-signer-backend=aws-kms");
            }
            let key_id = args
                .aws_kms_key_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA AWS KMS configuration: --aws-kms-key-id is required"
                    )
                })?;
            let region = args
                .aws_kms_region
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA AWS KMS configuration: --aws-kms-region is required"
                    )
                })?;
            let access_key_id = args
                .aws_kms_access_key_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA AWS KMS configuration: --aws-kms-access-key-id is required"
                    )
                })?;
            let secret_access_key = args
                .aws_kms_secret_access_key
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "partial CERTPIA AWS KMS configuration: --aws-kms-secret-access-key is required"
                    )
                })?;
            let Some(server_ca_path) = args.aws_kms_server_ca.clone() else {
                bail!("partial CERTPIA AWS KMS configuration: --aws-kms-server-ca is required");
            };
            CertpiaSignerSpec::AwsKms {
                key_id,
                region,
                access_key_id,
                secret_access_key,
                session_token: args.aws_kms_session_token.clone(),
                endpoint_url: args.aws_kms_endpoint_url.clone(),
                server_ca_path,
            }
        }
    };

    Ok(Some(CertpiaStartupConfig {
        cert_path,
        intermediate_paths: args.certpia_intermediate.clone(),
        revocation_crl: args.certpia_revocation_crl.clone(),
        revocation_ocsp: args.certpia_revocation_ocsp.clone(),
        algorithm: args.certpia_signing_algorithm.into(),
        signer,
    }))
}

fn build_revocation_checker(
    leaf_bytes: &[u8],
    ocsp_path: Option<&Path>,
    crl_path: Option<&Path>,
    timeout: Duration,
    label: &str,
) -> Result<Box<dyn RevocationChecker>> {
    if ocsp_path.is_some() || crl_path.is_some() {
        let mut source = InMemoryRevocationSource::new();
        if let Some(ocsp_path) = ocsp_path {
            let der = std::fs::read(ocsp_path)
                .with_context(|| format!("read {label} OCSP file {}", ocsp_path.display()))?;
            let parsed = arkhe_pix_bcb_native::x509::parse_certificate(leaf_bytes)
                .with_context(|| format!("parse {label} certificate for OCSP"))?;
            let fp = arkhe_pix_bcb_native::x509::certificate_sha256(&parsed.der);
            source = source.with_cert_evidence(fp, RevocationEvidence::OcspDer(der));
        }
        if let Some(crl_path) = crl_path {
            let der = std::fs::read(crl_path)
                .with_context(|| format!("read {label} CRL file {}", crl_path.display()))?;
            source = source.with_default_crl(der);
        }
        Ok(Box::new(CrlOcspRevocationChecker::new(Arc::new(source))))
    } else {
        Ok(Box::new(
            HttpOcspCrlRevocationChecker::new(timeout).with_context(|| {
                format!("initialize live OCSP/CRL revocation checker for {label}")
            })?,
        ))
    }
}

fn enroll_certpia_certificate(
    registry: &mut NativeCertificateRegistry,
    certpia_bytes: &[u8],
    intermediate_slices: &[&[u8]],
    anchors: &TrustAnchorStore,
    rev_checker: &dyn RevocationChecker,
    now: u64,
) -> Result<[u8; 32]> {
    registry
        .register_x509(
            certpia_bytes,
            intermediate_slices,
            Purpose::CertpiaMessage,
            Environment::Pix,
            anchors,
            &IcpBrasilPolicy::default(),
            rev_checker,
            now,
        )
        .context("validate and enroll CERTPIA certificate")
}

#[allow(unused_variables)]
fn build_certpia_signer(
    certpia_fp: [u8; 32],
    spec: &CertpiaSignerSpec,
    algorithm: SigningAlgorithm,
    timeout: Duration,
) -> Result<Arc<dyn MessageSigner>> {
    match spec {
        CertpiaSignerSpec::Pkcs11 {
            module_path,
            slot_index,
            user_pin,
            key_label,
            key_id,
        } => {
            #[cfg(feature = "hsm-pkcs11")]
            {
                use arkhe_pix_bcb_native::signer::pkcs11::{
                    Pkcs11Config, Pkcs11KeyRef, Pkcs11MessageSigner,
                };
                let signer = Pkcs11MessageSigner::new(Pkcs11Config {
                    module_path: module_path.clone(),
                    slot_index: *slot_index,
                    user_pin: user_pin.clone(),
                    algorithm,
                })
                .bind_key(
                    certpia_fp,
                    Pkcs11KeyRef {
                        label: key_label.clone(),
                        id: key_id.clone(),
                    },
                );
                Ok(Arc::new(signer))
            }
            #[cfg(not(feature = "hsm-pkcs11"))]
            {
                bail!("PKCS#11 HSM signer requires building arkhe-pix-gateway with --features hsm-pkcs11")
            }
        }
        CertpiaSignerSpec::AwsKms {
            key_id,
            region,
            access_key_id,
            secret_access_key,
            session_token,
            endpoint_url,
            server_ca_path,
        } => {
            #[cfg(feature = "kms-aws")]
            {
                use arkhe_pix_bcb_native::signer::aws_kms::{AwsKmsConfig, AwsKmsSigningBackend};
                use arkhe_pix_bcb_native::signer::KmsMessageSigner;
                let server_ca_certs_pem = std::fs::read(server_ca_path).with_context(|| {
                    format!("read AWS KMS server CA {}", server_ca_path.display())
                })?;
                let backend = Arc::new(
                    AwsKmsSigningBackend::new(AwsKmsConfig {
                        region: region.clone(),
                        access_key_id: access_key_id.clone(),
                        secret_access_key: secret_access_key.clone(),
                        session_token: session_token.clone(),
                        endpoint_url: endpoint_url.clone(),
                        server_ca_certs_pem,
                        timeout,
                    })
                    .context("initialize AWS KMS signing backend")?,
                );
                let signer =
                    KmsMessageSigner::new(algorithm, backend).bind_key(certpia_fp, key_id.clone());
                Ok(Arc::new(signer))
            }
            #[cfg(not(feature = "kms-aws"))]
            {
                bail!("AWS KMS signer requires building arkhe-pix-gateway with --features kms-aws")
            }
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let certpia_config = validate_certpia_config(&args)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before unix epoch")?
        .as_secs();

    let anchors = TrustAnchorStore::with_override_or_default(args.root_ca_override.as_deref())
        .context("load ICP-Brasil trust anchors")?;
    let certpic_bytes = std::fs::read(&args.certpic_cert)
        .with_context(|| format!("read CERTPIC cert {}", args.certpic_cert.display()))?;
    let certpic_key_bytes = std::fs::read(&args.certpic_key)
        .with_context(|| format!("read CERTPIC key {}", args.certpic_key.display()))?;
    let psp_server_ca_bytes = std::fs::read(&args.psp_server_ca)
        .with_context(|| format!("read PSP server CA {}", args.psp_server_ca.display()))?;

    let mut inter_buffers = Vec::with_capacity(args.certpic_intermediate.len());
    for path in &args.certpic_intermediate {
        inter_buffers.push(
            std::fs::read(path)
                .with_context(|| format!("read intermediate CA {}", path.display()))?,
        );
    }
    let inter_slices: Vec<&[u8]> = inter_buffers.iter().map(Vec::as_slice).collect();

    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let rev_checker = build_revocation_checker(
        &certpic_bytes,
        args.revocation_ocsp.as_deref(),
        args.revocation_crl.as_deref(),
        timeout,
        "CERTPIC",
    )?;

    let mut registry = NativeCertificateRegistry::empty();
    let certpic_fp = registry
        .register_x509(
            &certpic_bytes,
            &inter_slices,
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &IcpBrasilPolicy::default(),
            rev_checker.as_ref(),
            now,
        )
        .context("validate and enroll CERTPIC certificate")?;

    let transport = Arc::new(
        RustlsPspTransport::new(RustlsPspTransportConfig {
            client_cert_chain_pem: certpic_bytes,
            client_private_key_pem: certpic_key_bytes,
            channel_certificate_sha256: certpic_fp,
            server_ca_certs_pem: psp_server_ca_bytes,
            timeout,
        })
        .context("initialize mTLS PSP transport")?,
    );

    let mut client = NativeBcbClient::new(args.psp_base_url).with_transport(transport);
    if let Some(token_url) = args.oauth_token_url {
        client = client.with_oauth2(OAuth2Config {
            token_url,
            client_id: args.oauth_client_id,
            client_secret: args.oauth_client_secret,
            scope: args.oauth_scope,
            refresh_margin_secs: 30,
        });
    } else if let Some(token) = args.bearer_token {
        client = client.with_bearer_token(token);
    }

    let mut certpia_fp_opt = None;
    if let Some(certpia) = certpia_config {
        let certpia_bytes = std::fs::read(&certpia.cert_path)
            .with_context(|| format!("read CERTPIA cert {}", certpia.cert_path.display()))?;
        let mut certpia_inter_buffers = Vec::with_capacity(certpia.intermediate_paths.len());
        for path in &certpia.intermediate_paths {
            certpia_inter_buffers.push(
                std::fs::read(path)
                    .with_context(|| format!("read CERTPIA intermediate CA {}", path.display()))?,
            );
        }
        let certpia_inter_slices: Vec<&[u8]> =
            certpia_inter_buffers.iter().map(Vec::as_slice).collect();
        let certpia_rev_checker = build_revocation_checker(
            &certpia_bytes,
            certpia.revocation_ocsp.as_deref(),
            certpia.revocation_crl.as_deref(),
            timeout,
            "CERTPIA",
        )?;
        let certpia_fp = enroll_certpia_certificate(
            &mut registry,
            &certpia_bytes,
            &certpia_inter_slices,
            &anchors,
            certpia_rev_checker.as_ref(),
            now,
        )?;
        let signer = build_certpia_signer(certpia_fp, &certpia.signer, certpia.algorithm, timeout)?;
        client = client.with_signer(signer);
        certpia_fp_opt = Some(certpia_fp);
    }

    let gateway_signing_key = parse_signing_key(&args.gateway_signing_key_hex)?;
    let broker_key_id = args
        .broker_key_id
        .unwrap_or_else(|| args.gateway_key_id.clone());
    let broker_signing_key = match args.broker_signing_key_hex {
        Some(hex_str) => parse_signing_key(&hex_str)?,
        None => gateway_signing_key.clone(),
    };

    let mut parsed_client_keys = Vec::with_capacity(args.client_key.len());
    for spec in &args.client_key {
        let Some((key_id, pub_hex)) = spec.split_once('=') else {
            bail!("--client-key must have format <key_id>=<64-char-hex>");
        };
        let pub_bytes: [u8; 32] = hex::decode(pub_hex)
            .context("decode client public key hex")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("client public key must be 32 bytes"))?;
        let vk = VerifyingKey::from_bytes(&pub_bytes).context("invalid Ed25519 client key")?;
        parsed_client_keys
            .push(TrustBrokerKey::new(key_id, vk, 0, u64::MAX).context("build client trust key")?);
    }
    let client_keys = TrustBrokerKeySet::new(parsed_client_keys).context("build client key set")?;

    let server = PixGatewayServer::new(
        PixGatewayConfig {
            gateway_key_id: args.gateway_key_id,
            gateway_signing_key,
            broker_key_id,
            broker_signing_key,
            client_keys,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            io_timeout: DEFAULT_SERVER_IO_TIMEOUT,
            attestation_ttl_secs: DEFAULT_ATTESTATION_TTL_SECS,
        },
        Arc::new(client),
        Arc::new(registry),
    )?;

    if let Some(addr) = args.listen_tcp {
        let listener =
            TcpListener::bind(addr).with_context(|| format!("bind TCP listener {addr}"))?;
        eprintln!(
            "arkhe-pix-gateway listening on tcp://{addr} (certpic={}, certpia={})",
            hex::encode(certpic_fp),
            certpia_fp_opt
                .map(hex::encode)
                .unwrap_or_else(|| "disabled".to_owned()),
        );
        server.serve_tcp(listener, None)?;
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(path) = args.listen_unix {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("bind Unix socket {}", path.display()))?;
        eprintln!(
            "arkhe-pix-gateway listening on unix://{} (certpic={}, certpia={})",
            path.display(),
            hex::encode(certpic_fp),
            certpia_fp_opt
                .map(hex::encode)
                .unwrap_or_else(|| "disabled".to_owned()),
        );
        server.serve_unix(listener, None)?;
        return Ok(());
    }

    bail!("either --listen-tcp or --listen-unix must be provided")
}

fn parse_signing_key(hex_str: &str) -> Result<SigningKey> {
    let bytes: [u8; 32] = hex::decode(hex_str.trim())
        .context("decode Ed25519 signing key hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signing key must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pix_bcb_native::certificates::{
        NativeCertificateError, RevocationCheckInput, RevocationDecision,
    };
    use const_oid::db::rfc5280::{
        ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
        ID_KP_CLIENT_AUTH,
    };
    use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
    use const_oid::ObjectIdentifier;
    use der::asn1::{BitString, OctetString, UtcTime};
    use der::Encode;
    use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
    use p256::pkcs8::EncodePublicKey;
    use rand_core::OsRng;
    use signature::Signer;
    use std::str::FromStr;
    use x509_cert::ext::pkix::certpolicy::PolicyInformation;
    use x509_cert::ext::pkix::{
        BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage, KeyUsages,
    };
    use x509_cert::ext::Extension;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{Certificate, TbsCertificate, Version};

    const ICP_BRASIL_PIX_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.76.1.2.101.1");

    fn base_cli_args() -> Vec<&'static str> {
        vec![
            "arkhe-pix-gateway",
            "--psp-base-url",
            "https://psp.example.com/pix/v2",
            "--certpic-cert",
            "/tmp/certpic.pem",
            "--certpic-key",
            "/tmp/certpic.key",
            "--psp-server-ca",
            "/tmp/ca.pem",
            "--gateway-key-id",
            "gw-1",
            "--gateway-signing-key-hex",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--client-key",
            "node-1=0202020202020202020202020202020202020202020202020202020202020202",
            "--listen-tcp",
            "127.0.0.1:8443",
        ]
    }

    #[test]
    fn startup_validation_accepts_no_certpia_and_rejects_partial_certpia_configurations() {
        // No CERTPIA flags -> None
        let args = Args::try_parse_from(base_cli_args()).unwrap();
        assert!(validate_certpia_config(&args).unwrap().is_none());

        // --certpia-cert without --certpia-signer-backend -> rejected
        let mut partial = base_cli_args();
        partial.extend(["--certpia-cert", "/tmp/certpia.pem"]);
        let args = Args::try_parse_from(partial).unwrap();
        assert!(validate_certpia_config(&args).is_err());

        // Signer backend without --certpia-cert -> rejected
        let mut partial = base_cli_args();
        partial.extend(["--certpia-signer-backend", "pkcs11"]);
        let args = Args::try_parse_from(partial).unwrap();
        assert!(validate_certpia_config(&args).is_err());

        // Partial PKCS#11 (missing PIN and key label) -> rejected
        let mut partial = base_cli_args();
        partial.extend([
            "--certpia-cert",
            "/tmp/certpia.pem",
            "--certpia-signer-backend",
            "pkcs11",
            "--pkcs11-module",
            "/usr/lib/softhsm/libsofthsm2.so",
        ]);
        let args = Args::try_parse_from(partial).unwrap();
        assert!(validate_certpia_config(&args).is_err());

        // Partial AWS KMS (missing server CA) -> rejected
        let mut partial = base_cli_args();
        partial.extend([
            "--certpia-cert",
            "/tmp/certpia.pem",
            "--certpia-signer-backend",
            "aws-kms",
            "--aws-kms-key-id",
            "arn:aws:kms:sa-east-1:123456789012:key/pix-certpia",
            "--aws-kms-region",
            "sa-east-1",
            "--aws-kms-access-key-id",
            "AKIAEXAMPLE",
            "--aws-kms-secret-access-key",
            "secret-example",
        ]);
        let args = Args::try_parse_from(partial).unwrap();
        assert!(validate_certpia_config(&args).is_err());

        // Mixing PKCS#11 and AWS KMS flags -> rejected
        let mut mixed = base_cli_args();
        mixed.extend([
            "--certpia-cert",
            "/tmp/certpia.pem",
            "--certpia-signer-backend",
            "pkcs11",
            "--pkcs11-module",
            "/usr/lib/softhsm/libsofthsm2.so",
            "--pkcs11-user-pin",
            "1234",
            "--pkcs11-key-label",
            "pix-certpia",
            "--aws-kms-region",
            "sa-east-1",
        ]);
        let args = Args::try_parse_from(mixed).unwrap();
        assert!(validate_certpia_config(&args).is_err());

        // Complete PKCS#11 configuration -> accepted
        let mut complete_pkcs11 = base_cli_args();
        complete_pkcs11.extend([
            "--certpia-cert",
            "/tmp/certpia.pem",
            "--certpia-signer-backend",
            "pkcs11",
            "--pkcs11-module",
            "/usr/lib/softhsm/libsofthsm2.so",
            "--pkcs11-user-pin",
            "1234",
            "--pkcs11-key-label",
            "pix-certpia",
        ]);
        let args = Args::try_parse_from(complete_pkcs11).unwrap();
        assert!(validate_certpia_config(&args).unwrap().is_some());

        // Complete AWS KMS configuration -> accepted
        let mut complete_kms = base_cli_args();
        complete_kms.extend([
            "--certpia-cert",
            "/tmp/certpia.pem",
            "--certpia-signer-backend",
            "aws-kms",
            "--aws-kms-key-id",
            "arn:aws:kms:sa-east-1:123456789012:key/pix-certpia",
            "--aws-kms-region",
            "sa-east-1",
            "--aws-kms-access-key-id",
            "AKIAEXAMPLE",
            "--aws-kms-secret-access-key",
            "secret-example",
            "--aws-kms-server-ca",
            "/tmp/kms-ca.pem",
        ]);
        let args = Args::try_parse_from(complete_kms).unwrap();
        assert!(validate_certpia_config(&args).unwrap().is_some());
    }

    struct GoodRevocation(u64);
    impl RevocationChecker for GoodRevocation {
        fn check_revocation(
            &self,
            _input: &RevocationCheckInput<'_>,
        ) -> std::result::Result<RevocationDecision, NativeCertificateError> {
            Ok(RevocationDecision {
                revoked: false,
                good_until: self.0,
            })
        }
    }

    fn alg() -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: ECDSA_WITH_SHA_256,
            parameters: None,
        }
    }

    fn utc(ts: u64) -> Time {
        Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(ts)).unwrap())
    }

    fn ext(oid: ObjectIdentifier, critical: bool, value: &impl Encode) -> Extension {
        Extension {
            extn_id: oid,
            critical,
            extn_value: OctetString::new(value.to_der().unwrap()).unwrap(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cert(
        serial: u64,
        subject_dn: &str,
        issuer_dn: &str,
        subject_key: &P256SigningKey,
        issuer_key: &P256SigningKey,
        not_before: u64,
        not_after: u64,
        extensions: Vec<Extension>,
    ) -> Certificate {
        let spki_der = subject_key.verifying_key().to_public_key_der().unwrap();
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::from(serial),
            signature: alg(),
            issuer: Name::from_str(issuer_dn).unwrap(),
            validity: Validity {
                not_before: utc(not_before),
                not_after: utc(not_after),
            },
            subject: Name::from_str(subject_dn).unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned::try_from(spki_der.as_bytes())
                .unwrap(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions),
        };
        let tbs_der = tbs.to_der().unwrap();
        let sig: DerSignature = issuer_key.sign(&tbs_der);
        Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg(),
            signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
        }
    }

    #[test]
    fn startup_enrollment_rejects_reuse_of_certpic_public_key_for_certpia() {
        let now = 1_760_000_000u64;
        let not_before = now - 3_600;
        let not_after = now + 86_400;

        let ca_dn = "CN=AC Raiz Startup Test,O=ICP-Brasil,C=BR";
        let ca_key = P256SigningKey::random(&mut OsRng);
        let ca_cert = build_cert(
            1,
            ca_dn,
            ca_dn,
            &ca_key,
            &ca_key,
            not_before,
            not_after,
            vec![
                ext(
                    ID_CE_BASIC_CONSTRAINTS,
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: Some(0),
                    },
                ),
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                ),
            ],
        );

        let shared_key = P256SigningKey::random(&mut OsRng);
        let certpic = build_cert(
            2,
            "CN=certpic.pix.example.br,O=Participante,C=BR",
            ca_dn,
            &shared_key,
            &ca_key,
            not_before,
            not_after,
            vec![
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::DigitalSignature.into()),
                ),
                ext(
                    ID_CE_EXT_KEY_USAGE,
                    false,
                    &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
                ),
                ext(
                    ID_CE_CERTIFICATE_POLICIES,
                    false,
                    &CertificatePolicies(vec![PolicyInformation {
                        policy_identifier: ICP_BRASIL_PIX_OID,
                        policy_qualifiers: None,
                    }]),
                ),
            ],
        );
        // CERTPIA with proper key usage (DigitalSignature + NonRepudiation, no ClientAuth)
        // but reusing the exact same public key as CERTPIC.
        let reused_certpia = build_cert(
            3,
            "CN=certpia.pix.example.br,O=Participante,C=BR",
            ca_dn,
            &shared_key,
            &ca_key,
            not_before,
            not_after,
            vec![
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
                ),
                ext(
                    ID_CE_CERTIFICATE_POLICIES,
                    false,
                    &CertificatePolicies(vec![PolicyInformation {
                        policy_identifier: ICP_BRASIL_PIX_OID,
                        policy_qualifiers: None,
                    }]),
                ),
            ],
        );

        let mut anchors = TrustAnchorStore::empty();
        anchors.add_root_ca(&ca_cert.to_der().unwrap()).unwrap();
        let rev = GoodRevocation(now + 3_600);

        let mut registry = NativeCertificateRegistry::empty();
        registry
            .register_x509(
                &certpic.to_der().unwrap(),
                &[],
                Purpose::CertpicChannel,
                Environment::Pix,
                &anchors,
                &IcpBrasilPolicy::default(),
                &rev,
                now,
            )
            .unwrap();

        let err = enroll_certpia_certificate(
            &mut registry,
            &reused_certpia.to_der().unwrap(),
            &[],
            &anchors,
            &rev,
            now,
        )
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<NativeCertificateError>(),
            Some(&NativeCertificateError::ReusedCredential)
        );
    }
}
