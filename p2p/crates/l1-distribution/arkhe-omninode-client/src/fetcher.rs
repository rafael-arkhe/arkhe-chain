use crate::cid::CidV1;
use arkhe_p2p::{EndpointPolicy, Limits};
#[cfg(any(test, feature = "mock-fetcher"))]
use std::collections::HashMap;
use url::Url;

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
