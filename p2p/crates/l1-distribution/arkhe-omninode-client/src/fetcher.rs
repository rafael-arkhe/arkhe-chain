use crate::cid::CidV1;
use arkhe_p2p::{EndpointPolicy, Limits};
use arkhe_p2p_guard::{
    connection_limits_behaviour, BoundedWorkerPool, P2pGuardPolicy, PeerAdmissionPolicy,
    TokenBucketRateLimiter,
};
use futures::StreamExt;
use libp2p_connection_limits as connection_limits;
use libp2p_core::{upgrade, Multiaddr, Transport};
use libp2p_identity::{Keypair, PeerId};
use libp2p_noise as noise;
use libp2p_request_response::{self as request_response, ProtocolSupport};
use libp2p_swarm::dial_opts::DialOpts;
use libp2p_swarm::{self as swarm, NetworkBehaviour, StreamProtocol, Swarm, SwarmEvent};
use libp2p_tcp as tcp;
use libp2p_yamux as yamux;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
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

        let client = arkhe_kernel_core::egress::build_hardened_http_client(
            Duration::from_secs(30),
            Duration::from_secs(5),
            policy.allow_cleartext_loopback,
        )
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

/// Limite máximo de bytes por frame CBOR no protocolo `/arkhe/omninode/chunk/1.0.0`.
pub const MAX_CHUNK_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkRequest {
    pub cid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkResponse {
    pub data: Option<Vec<u8>>,
}

mod behaviour {
    #![allow(unreachable_code)]
    use super::*;

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p_swarm::derive_prelude")]
    pub(super) struct ChunkServerBehaviour {
        pub(super) connection_limits: connection_limits::Behaviour,
        pub(super) chunks: request_response::Behaviour<
            request_response::cbor::codec::Codec<ChunkRequest, ChunkResponse>,
        >,
    }
}

use behaviour::{ChunkServerBehaviour, ChunkServerBehaviourEvent};

fn bounded_chunk_codec() -> request_response::cbor::codec::Codec<ChunkRequest, ChunkResponse> {
    request_response::cbor::codec::Codec::<ChunkRequest, ChunkResponse>::default()
        .set_request_size_maximum(MAX_CHUNK_FRAME_BYTES as u64)
        .set_response_size_maximum(MAX_CHUNK_FRAME_BYTES as u64)
}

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

/// Servidor sobre `libp2p` (TCP + Noise + Yamux + request-response CBOR) com identidade
/// persistente, `connection_limits::Behaviour`, política de admissão fail-closed,
/// `TokenBucketRateLimiter<PeerId>` e `BoundedWorkerPool`.
pub struct Libp2pChunkServer {
    peer_id: PeerId,
    listen_addr: Multiaddr,
    storage: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Libp2pChunkServer {
    /// Inicia um nó provedor `libp2p` com identidade persistente (`Keypair`), política de
    /// admissão fail-closed (`PeerAdmissionPolicy`) e limites de recursos (`P2pGuardPolicy`).
    pub async fn start(
        identity: Keypair,
        listen_addr: Multiaddr,
        admission_policy: Arc<dyn PeerAdmissionPolicy>,
        guard_policy: P2pGuardPolicy,
    ) -> Result<Self, FetchError> {
        let rate_limiter = TokenBucketRateLimiter::<PeerId>::from_policy(&guard_policy);
        let worker_pool = BoundedWorkerPool::from_policy(&guard_policy);
        let reply_capacity = guard_policy
            .worker_pool_concurrency
            .saturating_mul(4)
            .max(16);
        let (reply_tx, mut reply_rx) = mpsc::channel::<(
            request_response::ResponseChannel<ChunkResponse>,
            ChunkResponse,
        )>(reply_capacity);

        let mut swarm = build_tcp_swarm(
            identity,
            ChunkServerBehaviour {
                connection_limits: connection_limits_behaviour(&guard_policy),
                chunks: request_response::Behaviour::with_codec(
                    bounded_chunk_codec(),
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
                    Some((channel, response)) = reply_rx.recv() => {
                        let _ = swarm.behaviour_mut().chunks.send_response(channel, response);
                    }
                    event = swarm.select_next_some() => {
                        match event {
                            SwarmEvent::ConnectionEstablished { peer_id: remote_peer, .. } => {
                                if admission_policy.check_peer(&remote_peer).is_err() {
                                    let _ = swarm.disconnect_peer_id(remote_peer);
                                }
                            }
                            SwarmEvent::Behaviour(ChunkServerBehaviourEvent::Chunks(
                                request_response::Event::Message {
                                    peer,
                                    message: request_response::Message::Request {
                                        request,
                                        channel,
                                        ..
                                    },
                                    ..
                                }
                            )) => {
                                if admission_policy.check_peer(&peer).is_err() {
                                    let _ = swarm.disconnect_peer_id(peer);
                                    continue;
                                }
                                if !rate_limiter.check_and_consume(&peer) {
                                    let _ = swarm
                                        .behaviour_mut()
                                        .chunks
                                        .send_response(channel, ChunkResponse { data: None });
                                    continue;
                                }
                                let storage_ref = Arc::clone(&task_storage);
                                let tx = reply_tx.clone();
                                if worker_pool
                                    .try_spawn(async move {
                                        let data = storage_ref
                                            .read()
                                            .ok()
                                            .and_then(|map| map.get(&request.cid).cloned());
                                        let _ = tx.send((channel, ChunkResponse { data })).await;
                                    })
                                    .is_err()
                                {
                                    // Pool saturado: falha fechada descartando a requisição sem bloquear o swarm.
                                }
                            }
                            _ => {}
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

/// Cliente real `ContentAddressedFetcher` baseado em `libp2p` (TCP + Noise + Yamux + CBOR)
/// com identidade persistente e autenticação mútua do `PeerId` remoto no handshake Noise.
#[derive(Clone)]
pub struct Libp2pContentFetcher {
    identity: Keypair,
    peers: Vec<(PeerId, Multiaddr)>,
    timeout: Duration,
}

impl fmt::Debug for Libp2pContentFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Libp2pContentFetcher")
            .field("local_peer_id", &self.local_peer_id())
            .field("peers", &self.peers)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Libp2pContentFetcher {
    /// Cria um cliente `libp2p` com identidade persistente (`Keypair`) e lista de provedores autenticados.
    pub fn new(identity: Keypair, peers: Vec<(PeerId, Multiaddr)>) -> Self {
        Self {
            identity,
            peers,
            timeout: DEFAULT_FETCH_TIMEOUT,
        }
    }

    /// Retorna o `PeerId` persistente deste cliente.
    pub fn local_peer_id(&self) -> PeerId {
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
            request_response::Behaviour::with_codec(
                bounded_chunk_codec(),
                [(
                    StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                    ProtocolSupport::Outbound,
                )],
                request_response::Config::default().with_request_timeout(self.timeout),
            ),
            self.timeout,
        )?;

        let dial_opts = DialOpts::peer_id(peer_id).addresses(vec![addr]).build();
        swarm
            .dial(dial_opts)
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
                    SwarmEvent::ConnectionClosed {
                        peer_id: closed, ..
                    } if closed == peer_id => {
                        return Err(FetchError::Transport(
                            "conexão encerrada pelo par remoto durante a busca".to_string(),
                        ));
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

    #[tokio::test]
    async fn blossom_fetcher_rejects_private_egress_and_enforces_timeouts() {
        let strict_policy = EndpointPolicy {
            allow_cleartext_loopback: false,
        };
        let limits = Limits {
            max_bytes: 1024 * 1024,
            deadline: Duration::from_secs(5),
        };

        for bad_origin in [
            "https://10.0.0.1/",
            "https://100.64.0.1/",
            "https://[fc00::1]/",
            "https://[fd00:ec2::254]/",
            "https://metadata.google.internal/",
            "http://127.0.0.1:8080/",
        ] {
            let url = Url::parse(bad_origin).unwrap();
            assert!(
                BlossomHttpFetcher::new(vec![url], strict_policy, limits).is_err(),
                "BlossomHttpFetcher::new deve rejeitar origem privada/metadata/loopback estrito: {bad_origin}"
            );
        }

        // SafeEgressResolver falha fechado em resolução para IPs privados/metadata e loopback em modo estrito.
        let strict_resolver = arkhe_kernel_core::egress::SafeEgressResolver::new(false);
        for private_addr in [
            "10.0.0.1:443",
            "100.64.0.1:443",
            "[fc00::1]:443",
            "[fd00:ec2::254]:80",
            "127.0.0.1:8080",
        ] {
            assert!(
                strict_resolver
                    .validate_addrs(vec![private_addr.parse().unwrap()])
                    .is_err(),
                "SafeEgressResolver estrito deve rejeitar {private_addr}"
            );
        }

        let strict_fetcher = BlossomHttpFetcher::new(
            vec![Url::parse("https://blossom.example.com/").unwrap()],
            strict_policy,
            limits,
        )
        .expect("origem pública HTTPS válida");
        let started = std::time::Instant::now();
        assert!(
            strict_fetcher
                .client
                .get("http://metadata.google.internal/")
                .send()
                .await
                .is_err(),
            "cliente HTTP do BlossomHttpFetcher deve bloquear metadata via SafeEgressResolver"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "SafeEgressResolver deve rejeitar metadata imediatamente sem I/O"
        );
        let loopback_probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let loopback_port = loopback_probe.local_addr().expect("addr").port();
        assert!(
            strict_fetcher
                .client
                .get(format!("http://localhost:{loopback_port}/"))
                .send()
                .await
                .is_err(),
            "BlossomHttpFetcher estrito (allow_cleartext_loopback=false) deve bloquear localhost via SafeEgressResolver"
        );

        // Valida enforcement de timeout em servidor silencioso.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let silent_addr = silent_listener.local_addr().expect("addr");
        let silent_handle = tokio::spawn(async move {
            if let Ok((_stream, _)) = silent_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let timeout_fetcher = BlossomHttpFetcher::new(
            vec![Url::parse(&format!("http://{silent_addr}/")).unwrap()],
            EndpointPolicy {
                allow_cleartext_loopback: true,
            },
            Limits {
                max_bytes: 1024 * 1024,
                deadline: Duration::from_millis(150),
            },
        )
        .expect("fetcher loopback para teste de timeout");
        let cid = CidV1::from_bytes(b"timeout-probe");
        let err = timeout_fetcher
            .fetch_async(&cid)
            .await
            .expect_err("servidor silencioso deve falhar por timeout");
        assert!(
            matches!(err, FetchError::Timeout),
            "esperado FetchError::Timeout, obtido: {err:?}"
        );
        silent_handle.abort();
    }

    #[tokio::test]
    async fn cbor_chunk_protocol_rejects_unknown_fields() {
        use futures::io::Cursor;
        use libp2p_request_response::Codec as _;

        #[derive(Clone, Debug, Serialize, Deserialize)]
        struct WireChunkRequestWithExtra {
            cid: String,
            shadow_field: String,
        }

        #[derive(Clone, Debug, Serialize, Deserialize)]
        struct WireChunkResponseWithExtra {
            data: Option<Vec<u8>>,
            shadow_field: String,
        }

        let protocol = StreamProtocol::new(CHUNK_FETCH_PROTOCOL);
        let mut strict_codec = bounded_chunk_codec();

        // 1. Round-trip válido de ChunkRequest e ChunkResponse via codec CBOR
        let mut valid_req_buf = Vec::new();
        strict_codec
            .write_request(
                &protocol,
                &mut Cursor::new(&mut valid_req_buf),
                ChunkRequest {
                    cid: "bafk-valid-cid".into(),
                },
            )
            .await
            .expect("serialização CBOR de ChunkRequest válido");
        let decoded_req = strict_codec
            .read_request(&protocol, &mut Cursor::new(valid_req_buf))
            .await
            .expect("desserialização CBOR de ChunkRequest válido");
        assert_eq!(decoded_req.cid, "bafk-valid-cid");

        let mut valid_resp_buf = Vec::new();
        strict_codec
            .write_response(
                &protocol,
                &mut Cursor::new(&mut valid_resp_buf),
                ChunkResponse {
                    data: Some(b"chunk-bytes".to_vec()),
                },
            )
            .await
            .expect("serialização CBOR de ChunkResponse válido");
        let decoded_resp = strict_codec
            .read_response(&protocol, &mut Cursor::new(valid_resp_buf))
            .await
            .expect("desserialização CBOR de ChunkResponse válido");
        assert_eq!(decoded_resp.data, Some(b"chunk-bytes".to_vec()));

        // 2. ChunkRequest CBOR com campo desconhecido deve ser rejeitado
        let mut extra_codec = request_response::cbor::codec::Codec::<
            WireChunkRequestWithExtra,
            WireChunkResponseWithExtra,
        >::default();
        let mut bad_req_buf = Vec::new();
        extra_codec
            .write_request(
                &protocol,
                &mut Cursor::new(&mut bad_req_buf),
                WireChunkRequestWithExtra {
                    cid: "bafk-shadow".into(),
                    shadow_field: "unexpected".into(),
                },
            )
            .await
            .expect("serialização CBOR de ChunkRequest com campo extra");
        let req_err = strict_codec
            .read_request(&protocol, &mut Cursor::new(bad_req_buf))
            .await
            .expect_err("ChunkRequest deve rejeitar campos desconhecidos em CBOR");
        assert!(
            req_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em ChunkRequest: {req_err}"
        );

        // 3. ChunkResponse CBOR com campo desconhecido deve ser rejeitado
        let mut bad_resp_buf = Vec::new();
        extra_codec
            .write_response(
                &protocol,
                &mut Cursor::new(&mut bad_resp_buf),
                WireChunkResponseWithExtra {
                    data: Some(b"chunk-bytes".to_vec()),
                    shadow_field: "unexpected".into(),
                },
            )
            .await
            .expect("serialização CBOR de ChunkResponse com campo extra");
        let resp_err = strict_codec
            .read_response(&protocol, &mut Cursor::new(bad_resp_buf))
            .await
            .expect_err("ChunkResponse deve rejeitar campos desconhecidos em CBOR");
        assert!(
            resp_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em ChunkResponse: {resp_err}"
        );
    }
}
