use crate::cid::CidV1;
use arkhe_p2p::{EndpointPolicy, Limits};
use arkhe_p2p_guard::{P2pGuardPolicy, TokenBucketRateLimiter};
use futures::StreamExt;
use libp2p_connection_limits::{self as connection_limits, ConnectionLimits};
use libp2p_core::{upgrade, Multiaddr, Transport};
use libp2p_identity::{Keypair, PeerId};
use libp2p_noise as noise;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::{self as swarm, NetworkBehaviour, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_yamux as yamux;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::oneshot;
use url::Url;

/// Protocolo libp2p request-response para recuperação de chunks endereçados por conteúdo.
pub const CHUNK_FETCH_PROTOCOL: &str = "/arkhe/omninode/chunk/1.0.0";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub trait ContentAddressedFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError>;
    fn verify_chunk(&self, cid: &CidV1, data: &[u8]) -> bool {
        let computed = CidV1::from_bytes(data);
        computed == *cid
    }
}

/// Buscador de chunks endereçados por conteúdo sobre transporte HTTP Blossom,
/// com limites explícitos de bytes/tempo e verificação obrigatória via BLAKE3 (`verify_chunk`).
#[derive(Clone, Debug)]
pub struct BlossomHttpFetcher {
    client: reqwest::Client,
    origins: Vec<Url>,
    limits: Limits,
}

impl BlossomHttpFetcher {
    /// Cria um cliente Blossom HTTP validando origens contra [`EndpointPolicy`] e [`Limits`].
    pub fn new(
        origins: Vec<Url>,
        policy: EndpointPolicy,
        limits: Limits,
    ) -> Result<Self, FetchError> {
        let limits = limits
            .validate()
            .map_err(|err| FetchError::InvalidConfig(err.to_string()))?;
        if origins.is_empty()
            || origins.len() > 16
            || origins
                .iter()
                .any(|u| !policy.allows(u, false) || u.query().is_some())
        {
            return Err(FetchError::InvalidConfig(
                "origens Blossom inválidas ou bloqueadas pela política de endpoint".into(),
            ));
        }

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| FetchError::Transport(err.to_string()))?;

        Ok(Self {
            client,
            origins,
            limits,
        })
    }

    /// Busca um chunk via HTTP Blossom (`GET {origin}/{blake3_hex}`), aplica limites de tamanho
    /// e prazo, e valida a integridade criptográfica do conteúdo com `verify_chunk`.
    pub async fn fetch_async(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        let hex_digest = cid.multihash.digest.to_hex();
        let mut last_error: Option<FetchError> = None;

        for origin in &self.origins {
            let url = origin
                .join(&hex_digest)
                .map_err(|err| FetchError::InvalidConfig(err.to_string()))?;

            match self.fetch_from_url(url, cid).await {
                Ok(bytes) => return Ok(bytes),
                Err(FetchError::IntegrityMismatch(expected)) => {
                    return Err(FetchError::IntegrityMismatch(expected));
                }
                Err(err) => {
                    last_error = Some(err);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| FetchError::NotFound(cid.to_string_repr())))
    }

    async fn fetch_from_url(&self, url: Url, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        let max_bytes = self.limits.max_bytes;
        let result = tokio::time::timeout(self.limits.deadline, async {
            let mut response = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|err| FetchError::Transport(err.to_string()))?;

            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(FetchError::NotFound(cid.to_string_repr()));
            }
            if response.status() != reqwest::StatusCode::OK {
                return Err(FetchError::Transport(format!(
                    "status HTTP inesperado {}",
                    response.status().as_u16()
                )));
            }
            if response
                .content_length()
                .is_some_and(|len| len > max_bytes as u64)
            {
                return Err(FetchError::TooLarge { max_bytes });
            }

            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| FetchError::Transport(err.to_string()))?
            {
                if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                    return Err(FetchError::TooLarge { max_bytes });
                }
                bytes.extend_from_slice(&chunk);
            }

            if !self.verify_chunk(cid, &bytes) {
                return Err(FetchError::IntegrityMismatch(cid.to_string_repr()));
            }
            Ok(bytes)
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(FetchError::Timeout),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChunkRequest {
    cid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChunkResponse {
    data: Option<Vec<u8>>,
}

mod chunk_server_behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p_swarm::derive_prelude")]
    pub(super) struct ChunkServerBehaviour {
        pub(super) connection_limits: connection_limits::Behaviour,
        pub(super) request_response: request_response::cbor::Behaviour<ChunkRequest, ChunkResponse>,
    }
}

use chunk_server_behaviour::{ChunkServerBehaviour, ChunkServerBehaviourEvent};

fn build_tcp_swarm<B: NetworkBehaviour>(
    identity: Keypair,
    behaviour: B,
    idle_connection_timeout: Duration,
) -> Result<Swarm<B>, FetchError> {
    let peer_id = identity.public().to_peer_id();
    let noise_cfg =
        noise::Config::new(&identity).map_err(|e| FetchError::Transport(e.to_string()))?;
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise_cfg)
        .multiplex(yamux::Config::default())
        .boxed();
    let config =
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(idle_connection_timeout);
    Ok(Swarm::new(transport, behaviour, peer_id, config))
}

/// Servidor leve sobre `libp2p` (TCP + Noise + Yamux + request-response CBOR)
/// blindado com `connection_limits::Behaviour`, identidade persistente, allowlist fail-closed
/// de `PeerId` e `TokenBucketRateLimiter<PeerId>`.
pub struct Libp2pChunkServer {
    peer_id: PeerId,
    listen_addr: Multiaddr,
    storage: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Libp2pChunkServer {
    /// Inicia um nó provedor `libp2p` escutando em `listen_addr` (ex.: `/ip4/127.0.0.1/tcp/0`)
    /// com identidade persistente `identity`, política `P2pGuardPolicy` e allowlist fail-closed de `PeerId`.
    pub async fn start(
        listen_addr: Multiaddr,
        identity: Keypair,
        policy: P2pGuardPolicy,
        allowed_peers: impl IntoIterator<Item = PeerId>,
    ) -> Result<Self, FetchError> {
        let allowed_peers: HashSet<PeerId> = allowed_peers.into_iter().collect();
        let rate_limiter = TokenBucketRateLimiter::<PeerId>::from_policy(&policy);
        let conn_limits = ConnectionLimits::default()
            .with_max_established_incoming(Some(policy.max_established_incoming))
            .with_max_established_outgoing(Some(policy.max_established_outgoing))
            .with_max_established(Some(policy.max_established_total))
            .with_max_established_per_peer(Some(policy.max_established_per_peer))
            .with_max_pending_incoming(Some(policy.max_pending_incoming))
            .with_max_pending_outgoing(Some(policy.max_pending_outgoing));

        let mut swarm = build_tcp_swarm(
            identity,
            ChunkServerBehaviour {
                connection_limits: connection_limits::Behaviour::new(conn_limits),
                request_response:
                    request_response::cbor::Behaviour::<ChunkRequest, ChunkResponse>::new(
                        [(
                            StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                            ProtocolSupport::Full,
                        )],
                        request_response::Config::default(),
                    ),
            },
            Duration::from_secs(30),
        )?;

        let peer_id = *swarm.local_peer_id();
        swarm
            .listen_on(listen_addr)
            .map_err(|e| FetchError::Transport(e.to_string()))?;

        let bound_addr = loop {
            if let Some(SwarmEvent::NewListenAddr { address, .. }) = swarm.next().await {
                break address;
            }
        };

        let storage = Arc::new(RwLock::new(HashMap::<String, Vec<u8>>::new()));
        let task_storage = Arc::clone(&storage);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    event = swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(ChunkServerBehaviourEvent::RequestResponse(
                            request_response::Event::Message {
                                peer,
                                message: request_response::Message::Request {
                                    request,
                                    channel,
                                    ..
                                },
                                ..
                            },
                        )) = event
                        {
                            // Fail-closed: allowlist vazia ou PeerId não autorizado rejeita sem consultar storage
                            if allowed_peers.is_empty() || !allowed_peers.contains(&peer) {
                                drop(channel);
                                let _ = swarm.disconnect_peer_id(peer);
                                continue;
                            }
                            if !rate_limiter.check_and_consume(&peer) {
                                drop(channel);
                                continue;
                            }
                            let data = task_storage
                                .read()
                                .ok()
                                .and_then(|map| map.get(&request.cid).cloned());
                            let _ = swarm
                                .behaviour_mut()
                                .request_response
                                .send_response(channel, ChunkResponse { data });
                        }
                    }
                }
            }
        });

        Ok(Self {
            peer_id,
            listen_addr: bound_addr,
            storage,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn listen_addr(&self) -> &Multiaddr {
        &self.listen_addr
    }

    /// Armazena um chunk indexado pelo seu `CidV1`.
    pub fn insert(&self, cid: &CidV1, data: Vec<u8>) {
        if let Ok(mut map) = self.storage.write() {
            map.insert(cid.to_string_repr(), data);
        }
    }

    /// Armazena bytes arbitrários sob uma chave CID específica (útil para testes de adulteração).
    pub fn insert_raw(&self, cid_str: impl Into<String>, data: Vec<u8>) {
        if let Ok(mut map) = self.storage.write() {
            map.insert(cid_str.into(), data);
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Libp2pChunkServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Cliente real `ContentAddressedFetcher` baseado em `libp2p` (TCP + Noise + Yamux + CBOR).
#[derive(Clone, Debug)]
pub struct Libp2pContentFetcher {
    peers: Vec<(PeerId, Multiaddr)>,
    identity: Keypair,
    timeout: Duration,
}

impl Libp2pContentFetcher {
    pub fn new(peers: Vec<(PeerId, Multiaddr)>) -> Self {
        Self {
            peers,
            identity: Keypair::generate_ed25519(),
            timeout: DEFAULT_FETCH_TIMEOUT,
        }
    }

    /// Define uma identidade `libp2p` persistente para autenticação do cliente perante a allowlist.
    pub fn with_identity(mut self, identity: Keypair) -> Self {
        self.identity = identity;
        self
    }

    /// Retorna o `PeerId` associado à identidade deste cliente.
    pub fn peer_id(&self) -> PeerId {
        self.identity.public().to_peer_id()
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn add_peer(&mut self, peer_id: PeerId, addr: Multiaddr) {
        self.peers.push((peer_id, addr));
    }

    /// Busca e verifica criptograficamente um chunk sobre transporte `libp2p`.
    pub async fn fetch_async(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        if self.peers.is_empty() {
            return Err(FetchError::Transport(
                "nenhum peer libp2p configurado para busca de chunks".to_string(),
            ));
        }

        let mut last_err: Option<FetchError> = None;
        for (peer_id, addr) in &self.peers {
            match self.fetch_from_peer(*peer_id, addr.clone(), cid).await {
                Ok(data) => return Ok(data),
                Err(FetchError::IntegrityMismatch(expected)) => {
                    return Err(FetchError::IntegrityMismatch(expected));
                }
                Err(FetchError::NotFound(_)) => continue,
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| FetchError::NotFound(cid.to_string_repr())))
    }

    async fn fetch_from_peer(
        &self,
        peer_id: PeerId,
        addr: Multiaddr,
        cid: &CidV1,
    ) -> Result<Vec<u8>, FetchError> {
        let mut swarm = build_tcp_swarm(
            self.identity.clone(),
            request_response::cbor::Behaviour::<ChunkRequest, ChunkResponse>::new(
                [(
                    StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                    ProtocolSupport::Outbound,
                )],
                request_response::Config::default().with_request_timeout(self.timeout),
            ),
            self.timeout,
        )?;

        swarm.add_peer_address(peer_id, addr.clone());
        swarm
            .dial(addr)
            .map_err(|e| FetchError::Transport(e.to_string()))?;

        let cid_str = cid.to_string_repr();
        let mut request_sent = false;

        let fetch_future = async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished {
                        peer_id: connected, ..
                    } if connected == peer_id && !request_sent => {
                        request_sent = true;
                        swarm.behaviour_mut().send_request(
                            &peer_id,
                            ChunkRequest {
                                cid: cid_str.clone(),
                            },
                        );
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        return Err(FetchError::Transport(format!("falha ao conectar: {error}")));
                    }
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Response { response, .. },
                        ..
                    }) => {
                        let data = response
                            .data
                            .ok_or_else(|| FetchError::NotFound(cid_str.clone()))?;
                        if !self.verify_chunk(cid, &data) {
                            return Err(FetchError::IntegrityMismatch(cid_str.clone()));
                        }
                        return Ok(data);
                    }
                    SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                        error,
                        ..
                    }) => {
                        return Err(FetchError::Transport(format!(
                            "falha na requisição libp2p: {error}"
                        )));
                    }
                    _ => {}
                }
            }
        };

        tokio::time::timeout(self.timeout, fetch_future)
            .await
            .map_err(|_| FetchError::Timeout)?
    }
}

impl ContentAddressedFetcher for Libp2pContentFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        let fetcher = self.clone();
        let cid = cid.clone();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| handle.block_on(fetcher.fetch_async(&cid)));
            }
            return std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| FetchError::Transport(e.to_string()))?;
                rt.block_on(fetcher.fetch_async(&cid))
            })
            .join()
            .map_err(|_| {
                FetchError::Transport("thread auxiliar de busca libp2p falhou".to_string())
            })?;
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| FetchError::Transport(e.to_string()))?;
        rt.block_on(fetcher.fetch_async(&cid))
    }
}

impl ContentAddressedFetcher for BlossomHttpFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            let fetcher = self.clone();
            let cid_clone = cid.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| FetchError::Transport(err.to_string()))?;
                rt.block_on(fetcher.fetch_async(&cid_clone))
            })
            .join()
            .map_err(|_| FetchError::Transport("thread de busca HTTP interrompida".into()))?
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| FetchError::Transport(err.to_string()))?;
            rt.block_on(self.fetch_async(cid))
        }
    }
}

#[cfg(any(test, feature = "mock-fetcher"))]
pub struct MockLibp2pFetcher {
    storage: HashMap<String, Vec<u8>>,
}

#[cfg(any(test, feature = "mock-fetcher"))]
impl MockLibp2pFetcher {
    pub fn new() -> Self {
        Self {
            storage: HashMap::new(),
        }
    }

    pub fn insert(&mut self, cid: &CidV1, data: Vec<u8>) {
        self.storage.insert(cid.to_string_repr(), data);
    }
}

#[cfg(any(test, feature = "mock-fetcher"))]
impl Default for MockLibp2pFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "mock-fetcher"))]
impl ContentAddressedFetcher for MockLibp2pFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        self.storage
            .get(&cid.to_string_repr())
            .cloned()
            .ok_or_else(|| FetchError::NotFound(cid.to_string_repr()))
    }
}

#[derive(thiserror::Error, Debug)]
pub enum FetchError {
    #[error("Configuração inválida do transporte Blossom: {0}")]
    InvalidConfig(String),
    #[error("Chunk não encontrado na DHT P2P ou origem Blossom: {0}")]
    NotFound(String),
    #[error("Falha de integridade do chunk: esperado {0}")]
    IntegrityMismatch(String),
    #[error("Chunk excede o limite máximo de {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("Tempo limite excedido ao buscar chunk")]
    Timeout,
    #[error("Erro de transporte de rede: {0}")]
    Transport(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_blossom_loopback(
        blobs: HashMap<String, Vec<u8>>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let blobs = Arc::new(blobs);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let blobs = Arc::clone(&blobs);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let key = path.trim_start_matches('/');
                    if let Some(body) = blobs.get(key) {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    } else {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    let _ = stream.flush().await;
                });
            }
        });

        let origin = Url::parse(&format!("http://{addr}/")).expect("valid loopback url");
        (origin, handle)
    }

    #[test]
    fn test_fetch_and_verify() {
        let mut fetcher = MockLibp2pFetcher::new();
        let chunk_data = b"llama3-block-0-tensor";
        let cid = CidV1::from_bytes(chunk_data);
        fetcher.insert(&cid, chunk_data.to_vec());

        let retrieved = fetcher.fetch(&cid).unwrap();
        assert!(fetcher.verify_chunk(&cid, &retrieved));
        assert!(!fetcher.verify_chunk(&cid, b"corrupted-data"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_blossom_http_fetcher_fetches_valid_chunk_and_rejects_corrupted_payload() {
        let valid_chunk = b"arkhe-omninode-verified-weight-shard-0".to_vec();
        let valid_cid = CidV1::from_bytes(&valid_chunk);

        let corrupted_target_chunk = b"arkhe-omninode-expected-weight-shard-1".to_vec();
        let corrupted_cid = CidV1::from_bytes(&corrupted_target_chunk);

        let mut blobs = HashMap::new();
        blobs.insert(valid_cid.multihash.digest.to_hex(), valid_chunk.clone());
        blobs.insert(
            corrupted_cid.multihash.digest.to_hex(),
            b"tampered-corrupted-bytes".to_vec(),
        );

        let (origin, server_handle) = spawn_blossom_loopback(blobs).await;
        let fetcher = BlossomHttpFetcher::new(
            vec![origin],
            EndpointPolicy {
                allow_cleartext_loopback: true,
            },
            Limits {
                max_bytes: 1024 * 1024,
                deadline: Duration::from_secs(5),
            },
        )
        .expect("blossom fetcher");

        // 1. Valid chunk fetched over real loopback HTTP matches expected bytes
        let fetched = fetcher.fetch(&valid_cid).expect("valid chunk fetch");
        assert_eq!(fetched, valid_chunk);
        assert!(fetcher.verify_chunk(&valid_cid, &fetched));

        // 2. Corrupted payload returned by remote server is rejected with IntegrityMismatch
        let err = fetcher
            .fetch(&corrupted_cid)
            .expect_err("corrupted payload must fail integrity verification");
        assert!(matches!(err, FetchError::IntegrityMismatch(_)));

        // 3. Missing chunk returns NotFound
        let missing_cid = CidV1::from_bytes(b"non-existent-shard");
        let missing_err = fetcher
            .fetch(&missing_cid)
            .expect_err("missing chunk must return NotFound");
        assert!(matches!(missing_err, FetchError::NotFound(_)));

        server_handle.abort();
    }
}
