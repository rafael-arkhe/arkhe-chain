use anyhow::{bail, Context, Result};
use arkhe_pix_bcb::certificates::{Environment, Purpose, TrustBrokerKey, TrustBrokerKeySet};
use arkhe_pix_bcb::DEFAULT_MAX_CLOCK_SKEW_SECS;
use arkhe_pix_bcb_native::certificates::{NativeCertificateRegistry, RevocationChecker};
use arkhe_pix_bcb_native::psp::rustls_http::{RustlsPspTransport, RustlsPspTransportConfig};
use arkhe_pix_bcb_native::signer::{
    RemoteMessageSigner, RemoteSignerConfig, RemoteSignerEndpoint, SigningAlgorithm,
};
use arkhe_pix_bcb_native::x509::{
    CrlOcspRevocationChecker, HttpOcspCrlRevocationChecker, IcpBrasilPolicy,
    InMemoryRevocationSource, RevocationEvidence, TrustAnchorStore,
};
use arkhe_pix_bcb_native::{NativeBcbClient, OAuth2Config};
use arkhe_pix_gateway::{
    PixGatewayConfig, PixGatewayServer, DEFAULT_ATTESTATION_TTL_SECS, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_SERVER_IO_TIMEOUT,
};
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

    /// Optional PEM/DER leaf CERTPIA certificate file for Pix message signing.
    #[arg(long)]
    certpia_cert: Option<PathBuf>,

    /// Optional intermediate CA certificate(s) for CERTPIA chain validation (repeatable).
    #[arg(long)]
    certpia_intermediate: Vec<PathBuf>,

    /// Optional remote signing sidecar URL (`https://...`, loopback `http://...`, or `unix:///...` / socket path).
    #[arg(long)]
    certpia_signer_url: Option<String>,

    /// Optional PEM bundle of trusted CA certificates for pinning an HTTPS `--certpia-signer-url`.
    #[arg(long)]
    certpia_signer_ca: Option<PathBuf>,

    /// Signing algorithm used by the CERTPIA remote signer (`RS256`, `ES256`, `ES384`).
    #[arg(long, default_value = "RS256")]
    certpia_algorithm: String,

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

fn main() -> Result<()> {
    let args = Args::parse();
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
    let rev_checker: Box<dyn RevocationChecker> = if let Some(ocsp_path) = &args.revocation_ocsp {
        let der = std::fs::read(ocsp_path)
            .with_context(|| format!("read OCSP file {}", ocsp_path.display()))?;
        let parsed = arkhe_pix_bcb_native::x509::parse_certificate(&certpic_bytes)
            .context("parse CERTPIC for OCSP")?;
        let fp = arkhe_pix_bcb_native::x509::certificate_sha256(&parsed.der);
        Box::new(CrlOcspRevocationChecker::new(Arc::new(
            InMemoryRevocationSource::new()
                .with_cert_evidence(fp, RevocationEvidence::OcspDer(der)),
        )))
    } else if let Some(crl_path) = &args.revocation_crl {
        let der = std::fs::read(crl_path)
            .with_context(|| format!("read CRL file {}", crl_path.display()))?;
        Box::new(CrlOcspRevocationChecker::new(Arc::new(
            InMemoryRevocationSource::new().with_default_crl(der),
        )))
    } else {
        Box::new(
            HttpOcspCrlRevocationChecker::new(timeout)
                .context("initialize live OCSP/CRL revocation checker")?,
        )
    };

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
    match (&args.certpia_cert, &args.certpia_signer_url) {
        (Some(certpia_path), Some(signer_url)) => {
            let certpia_bytes = std::fs::read(certpia_path)
                .with_context(|| format!("read CERTPIA cert {}", certpia_path.display()))?;
            let mut certpia_inter_buffers = Vec::with_capacity(args.certpia_intermediate.len());
            for path in &args.certpia_intermediate {
                certpia_inter_buffers
                    .push(std::fs::read(path).with_context(|| {
                        format!("read CERTPIA intermediate {}", path.display())
                    })?);
            }
            let certpia_inter_slices: Vec<&[u8]> =
                certpia_inter_buffers.iter().map(Vec::as_slice).collect();

            let certpia_fp = registry
                .register_x509(
                    &certpia_bytes,
                    &certpia_inter_slices,
                    Purpose::CertpiaMessage,
                    Environment::Pix,
                    &anchors,
                    &IcpBrasilPolicy::default(),
                    rev_checker.as_ref(),
                    now,
                )
                .context("validate and enroll CERTPIA certificate")?;

            let algorithm = parse_signing_algorithm(&args.certpia_algorithm)?;
            let endpoint =
                RemoteSignerEndpoint::parse(signer_url).context("parse --certpia-signer-url")?;
            let server_ca_certs_pem = match &args.certpia_signer_ca {
                Some(path) => Some(
                    std::fs::read(path)
                        .with_context(|| format!("read CERTPIA signer CA {}", path.display()))?,
                ),
                None => None,
            };
            let remote_signer = Arc::new(
                RemoteMessageSigner::new(RemoteSignerConfig {
                    endpoint,
                    algorithm,
                    server_ca_certs_pem,
                    timeout,
                })
                .context("initialize CERTPIA remote message signer")?,
            );
            client = client.with_signer(remote_signer);
            eprintln!("enrolled CERTPIA certificate ({})", hex::encode(certpia_fp));
        }
        (Some(_), None) => {
            bail!("--certpia-signer-url is required when --certpia-cert is provided");
        }
        (None, Some(_)) => {
            bail!("--certpia-cert is required when --certpia-signer-url is provided");
        }
        (None, None) => {}
    }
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
            "arkhe-pix-gateway listening on tcp://{addr} (certpic={})",
            hex::encode(certpic_fp)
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
            "arkhe-pix-gateway listening on unix://{} (certpic={})",
            path.display(),
            hex::encode(certpic_fp)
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

fn parse_signing_algorithm(raw: &str) -> Result<SigningAlgorithm> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "RS256" | "RSA-PKCS1V15-SHA256" => Ok(SigningAlgorithm::RsaPkcs1v15Sha256),
        "ES256" | "ECDSA-P256-SHA256" => Ok(SigningAlgorithm::EcdsaP256Sha256),
        "ES384" | "ECDSA-P384-SHA384" => Ok(SigningAlgorithm::EcdsaP384Sha384),
        other => {
            bail!("unsupported --certpia-algorithm '{other}' (expected RS256, ES256, or ES384)")
        }
    }
}
