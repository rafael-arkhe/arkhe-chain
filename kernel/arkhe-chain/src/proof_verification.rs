use std::time::Duration;

use serde_json::{json, Value};

use crate::ethereum::keccak256;
use crate::ChainError;

pub const PHASE0_SELECTOR: [u8; 4] = [0x73, 0xc4, 0x57, 0xba];
pub const SEAL_LEN: usize = 260;

/// Tempo limite padrão para chamadas `eth_call` ao verificador Groth16 EVM.
pub const DEFAULT_EVM_VERIFIER_TIMEOUT: Duration = Duration::from_secs(10);

/// Assinatura ABI canônica de `Groth16Verifier.verifyProof`.
const VERIFY_PROOF_SIGNATURE: &[u8] =
    b"verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[2])";

pub fn check_shape(selector: [u8; 4], seal: &[u8], anchor: &[u8; 37]) -> Result<(), ChainError> {
    if selector != PHASE0_SELECTOR {
        return Err(ChainError::InvalidSelector);
    }
    if seal.len() != SEAL_LEN {
        return Err(ChainError::InvalidSealLength {
            expected: SEAL_LEN,
            got: seal.len(),
        });
    }
    if &anchor[..5] != b"ARKHE" {
        return Err(ChainError::InvalidAnchorPrefix);
    }
    Ok(())
}

pub trait Groth16Verifier {
    fn verify(&self, selector: [u8; 4], seal: &[u8], anchor: &[u8; 37])
        -> Result<bool, ChainError>;
}

/// No verifier contract is deployed.
#[derive(Debug, Default, Clone, Copy)]
pub struct UndeployedVerifier;

impl Groth16Verifier for UndeployedVerifier {
    fn verify(
        &self,
        _selector: [u8; 4],
        _seal: &[u8],
        _anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        Err(ChainError::VerifierAbsent)
    }
}

/// Deployed stand-in for `Groth16Verifier.sol`: shape is checked, then the
/// proof is rejected. Pairing is not executed.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectingVerifier;

impl Groth16Verifier for RejectingVerifier {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        Ok(false)
    }
}

/// Verificador Groth16 BN254 que delega a verificação de pareamento ao contrato
/// `Groth16Verifier.sol` via JSON-RPC EVM (`eth_call` somente leitura).
///
/// Falha fechado em todas as condições de erro: valida o formato local via
/// [`check_shape`] antes de qualquer requisição de rede, retorna
/// [`ChainError::RpcUnavailable`] em falha de transporte/HTTP/timeout/JSON e
/// retorna [`ChainError::ProofRejected`] em reversão EVM ou retorno ABI inválido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmStaticCallGroth16Verifier {
    rpc_url: String,
    verifier_address: [u8; 20],
    timeout: Duration,
    second_public_input: [u8; 32],
}

impl EvmStaticCallGroth16Verifier {
    /// Cria um verificador apontando para `rpc_url` e o endereço EVM de `Groth16Verifier.sol`.
    pub fn new(rpc_url: impl Into<String>, verifier_address: [u8; 20]) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            verifier_address,
            timeout: DEFAULT_EVM_VERIFIER_TIMEOUT,
            second_public_input: [0u8; 32],
        }
    }

    /// Configura o timeout por requisição HTTP JSON-RPC.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configura o segundo escalar público (`input[1]`) enviado para `verifyProof`.
    pub fn with_second_public_input(mut self, input1: [u8; 32]) -> Self {
        self.second_public_input = input1;
        self
    }

    /// Retorna o seletor ABI de 4 bytes de `verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[2])`.
    pub fn verify_proof_selector() -> [u8; 4] {
        let hash = keccak256(VERIFY_PROOF_SIGNATURE);
        [hash[0], hash[1], hash[2], hash[3]]
    }

    /// Codifica o calldata ABI de 324 bytes para `Groth16Verifier.verifyProof`.
    pub fn encode_verify_proof_calldata(
        seal: &[u8],
        anchor: &[u8; 37],
        input1: [u8; 32],
    ) -> Result<Vec<u8>, ChainError> {
        if seal.len() != SEAL_LEN {
            return Err(ChainError::InvalidSealLength {
                expected: SEAL_LEN,
                got: seal.len(),
            });
        }
        if &anchor[..5] != b"ARKHE" {
            return Err(ChainError::InvalidAnchorPrefix);
        }

        let mut calldata = Vec::with_capacity(4 + (SEAL_LEN - 4) + 32 + 32);
        calldata.extend_from_slice(&Self::verify_proof_selector());
        // `seal[4..260]` contém os 8 words de 32 bytes: a[2], b[2][2], c[2].
        calldata.extend_from_slice(&seal[4..SEAL_LEN]);
        // `anchor[5..37]` contém o commitment/state_root de 32 bytes (`input[0]`).
        calldata.extend_from_slice(&anchor[5..37]);
        calldata.extend_from_slice(&input1);
        Ok(calldata)
    }

    fn decode_abi_bool(hex_result: &str) -> Result<bool, ChainError> {
        let stripped = hex_result
            .strip_prefix("0x")
            .or_else(|| hex_result.strip_prefix("0X"))
            .ok_or(ChainError::ProofRejected)?;
        let raw = hex::decode(stripped).map_err(|_| ChainError::ProofRejected)?;
        if raw.len() != 32 {
            return Err(ChainError::ProofRejected);
        }
        if raw[..31].iter().any(|&b| b != 0) {
            return Err(ChainError::ProofRejected);
        }
        match raw[31] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ChainError::ProofRejected),
        }
    }

    fn execute_eth_call(&self, calldata: &[u8]) -> Result<bool, ChainError> {
        let rpc_url = self.rpc_url.clone();
        let timeout = self.timeout;
        let to_hex = format!("0x{}", hex::encode(self.verifier_address));
        let data_hex = format!("0x{}", hex::encode(calldata));
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": "eth_call",
            "params": [
                {
                    "to": to_hex,
                    "data": data_hex
                },
                "latest"
            ]
        });

        let run_future = move || -> Result<Value, ChainError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| ChainError::RpcUnavailable)?;
            rt.block_on(async move {
                let client = reqwest::Client::builder()
                    .timeout(timeout)
                    .build()
                    .map_err(|_| ChainError::RpcUnavailable)?;
                let response = client
                    .post(&rpc_url)
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|_| ChainError::RpcUnavailable)?;
                if !response.status().is_success() {
                    return Err(ChainError::RpcUnavailable);
                }
                response
                    .json::<Value>()
                    .await
                    .map_err(|_| ChainError::RpcUnavailable)
            })
        };

        let body = if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::spawn(run_future)
                .join()
                .map_err(|_| ChainError::RpcUnavailable)??
        } else {
            run_future()?
        };

        if body.get("error").is_some_and(|err| !err.is_null()) {
            return Err(ChainError::ProofRejected);
        }

        let result_hex = body
            .get("result")
            .and_then(Value::as_str)
            .ok_or(ChainError::RpcUnavailable)?;
        Self::decode_abi_bool(result_hex)
    }
}

impl Groth16Verifier for EvmStaticCallGroth16Verifier {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        if self.verifier_address == [0u8; 20] {
            return Err(ChainError::VerifierAbsent);
        }
        if self.rpc_url.trim().is_empty() {
            return Err(ChainError::RpcUnavailable);
        }
        let calldata = Self::encode_verify_proof_calldata(seal, anchor, self.second_public_input)?;
        self.execute_eth_call(&calldata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AbsentRpc, RpcOutcome, SettlementRpc, ValidityBridge};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FlagVerifier {
        pass: bool,
    }

    impl Groth16Verifier for FlagVerifier {
        fn verify(
            &self,
            selector: [u8; 4],
            seal: &[u8],
            anchor: &[u8; 37],
        ) -> Result<bool, ChainError> {
            check_shape(selector, seal, anchor)?;
            Ok(self.pass)
        }
    }

    struct Receipt([u8; 32]);

    impl SettlementRpc for Receipt {
        fn settle(&self, request: &crate::SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
            let _ = request;
            Ok(RpcOutcome::Mined { tx_hash: self.0 })
        }
    }

    struct CountingRpc {
        tx_hash: [u8; 32],
        calls: AtomicUsize,
    }

    impl SettlementRpc for CountingRpc {
        fn settle(&self, _request: &crate::SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(RpcOutcome::Mined {
                tx_hash: self.tx_hash,
            })
        }
    }

    fn fixture_bn254_verifier_and_proof(
        state_root: &[u8; 32],
    ) -> (ArkworksBn254Groth16Verifier, [u8; SEAL_LEN], [u8; 37]) {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let vk = Bn254VerifyingKey {
            alpha1: (g1 * Fr::from(2u64)).into_affine(),
            beta2: g2,
            gamma2: g2,
            delta2: g2,
            ic: [
                (g1 * Fr::from(3u64)).into_affine(),
                (g1 * Fr::from(5u64)).into_affine(),
            ],
        };
        let verifier = ArkworksBn254Groth16Verifier::new(vk).expect("valid BN254 VK");

        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        anchor[5..37].copy_from_slice(state_root);

        let x = Fr::from_be_bytes_mod_order(state_root);
        let a = (g1 * Fr::from(11u64)).into_affine();
        let b = (g2 * Fr::from(13u64)).into_affine();
        // e(-A, B) * e(alpha, beta) * e(ic0 + x*ic1, gamma) * e(C, delta) == 1
        // => -(11 * 13) + 2 + (3 + 5*x) + c_scalar == 0 (mod r)
        let c_scalar = Fr::from(143u64) - Fr::from(2u64) - (Fr::from(3u64) + Fr::from(5u64) * x);
        let c = (g1 * c_scalar).into_affine();

        let seal = encode_bn254_seal(PHASE0_SELECTOR, a, b, c);
        (verifier, seal, anchor)
    }

    #[test]
    fn test_submit_proof_fails_closed_when_verifier_absent() {
        let verifier = UndeployedVerifier;
        let mock_seal = vec![0u8; 260];
        let mock_anchor = [0u8; 37];
        let result = verifier.verify(PHASE0_SELECTOR, &mock_seal, &mock_anchor);
        assert_eq!(result, Err(ChainError::VerifierAbsent));
    }

    #[test]
    fn test_submit_proof_rejects_bad_shape() {
        let verifier = RejectingVerifier;
        let seal = vec![0xffu8; 260];
        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        assert_eq!(
            verifier.verify([0, 0, 0, 1], &seal, &anchor),
            Err(ChainError::InvalidSelector)
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &[0xff; 10], &anchor),
            Err(ChainError::InvalidSealLength {
                expected: 260,
                got: 10
            })
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &[0u8; 37]),
            Err(ChainError::InvalidAnchorPrefix)
        );
    }

    #[test]
    fn test_submit_proof_succeeds_with_valid_260b_seal() {
        let verifier = FlagVerifier { pass: true };
        let mock_seal = vec![0xffu8; 260];
        let mut mock_anchor = [0u8; 37];
        mock_anchor[..5].copy_from_slice(b"ARKHE");
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &mock_seal, &mock_anchor),
            Ok(true)
        );

        let bridge = ValidityBridge {
            evm_bridge_address: Some([0x22; 20]),
        };
        let root = [0x44; 32];
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &verifier,
                    &AbsentRpc,
                )
                .unwrap_err(),
            ChainError::RpcAbsent
        );
        let scripted = [0xab; 32];
        assert_ne!(scripted, *blake3::hash(&mock_seal).as_bytes());
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &verifier,
                    &Receipt(scripted),
                )
                .unwrap(),
            scripted
        );
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &FlagVerifier { pass: false },
                    &Receipt(scripted),
                )
                .unwrap_err(),
            ChainError::ProofRejected
        );
    }

    fn spawn_mock_rpc(
        status_line: &'static str,
        response_body: String,
        delay: Duration,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<std::sync::Mutex<Option<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(None));
        let hits_bg = Arc::clone(&hits);
        let captured_bg = Arc::clone(&captured);

        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none() {
                                if let Some(pos) =
                                    buf.windows(4).position(|window| window == b"\r\n\r\n")
                                {
                                    let headers = String::from_utf8_lossy(&buf[..pos]);
                                    let content_len = headers
                                        .lines()
                                        .find_map(|line| {
                                            let lower = line.to_ascii_lowercase();
                                            lower
                                                .strip_prefix("content-length:")
                                                .and_then(|v| v.trim().parse::<usize>().ok())
                                        })
                                        .unwrap_or(0);
                                    expected_total = Some(pos + 4 + content_len);
                                }
                            }
                            if let Some(total) = expected_total {
                                if buf.len() >= total {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                    let body = String::from_utf8_lossy(&buf[pos + 4..]).to_string();
                    *captured_bg.lock().expect("lock captured") = Some(body);
                }
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                let http_resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(http_resp.as_bytes());
                let _ = stream.flush();
            }
        });

        (format!("http://{addr}"), hits, captured, handle)
    }

    fn sample_valid_seal_and_anchor() -> (Vec<u8>, [u8; 37]) {
        let mut seal = vec![0xabu8; SEAL_LEN];
        seal[..4].copy_from_slice(&PHASE0_SELECTOR);
        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        anchor[5..37].fill(0x44);
        (seal, anchor)
    }

    #[test]
    fn test_evm_static_call_verifier_accepts_true_and_encodes_verify_proof_calldata() {
        let abi_true = format!("0x{:0>64}", "1");
        let resp = json!({"jsonrpc": "2.0", "id": 1, "result": abi_true}).to_string();
        let (url, hits, captured, handle) = spawn_mock_rpc("200 OK", resp, Duration::ZERO);

        let verifier_addr = [0x11u8; 20];
        let mut input1 = [0u8; 32];
        input1[31] = 0x07;
        let verifier = EvmStaticCallGroth16Verifier::new(&url, verifier_addr)
            .with_timeout(Duration::from_secs(2))
            .with_second_public_input(input1);

        let (seal, anchor) = sample_valid_seal_and_anchor();
        assert_eq!(verifier.verify(PHASE0_SELECTOR, &seal, &anchor), Ok(true));
        handle.join().expect("join mock server");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let req_body = captured
            .lock()
            .expect("lock captured")
            .clone()
            .expect("captured request body");
        let parsed: Value = serde_json::from_str(&req_body).expect("valid json-rpc request");
        assert_eq!(parsed["method"], "eth_call");
        assert_eq!(
            parsed["params"][0]["to"],
            format!("0x{}", hex::encode(verifier_addr))
        );
        let expected_calldata =
            EvmStaticCallGroth16Verifier::encode_verify_proof_calldata(&seal, &anchor, input1)
                .expect("encode calldata");
        assert_eq!(expected_calldata.len(), 324);
        assert_eq!(
            parsed["params"][0]["data"],
            format!("0x{}", hex::encode(&expected_calldata))
        );
    }

    #[test]
    fn test_evm_static_call_verifier_returns_false_and_bridge_rejects() {
        let abi_false = format!("0x{:0>64}", "0");
        let resp = json!({"jsonrpc": "2.0", "id": 1, "result": abi_false}).to_string();
        let (url, _hits, _captured, handle) = spawn_mock_rpc("200 OK", resp, Duration::ZERO);

        let verifier = EvmStaticCallGroth16Verifier::new(&url, [0x22; 20]);
        let (seal, _) = sample_valid_seal_and_anchor();
        let bridge = ValidityBridge {
            evm_bridge_address: Some([0x33; 20]),
        };
        let root = [0x44; 32];
        let err = bridge
            .submit_validity_proof(
                7,
                &root,
                PHASE0_SELECTOR,
                &seal,
                &verifier,
                &Receipt([0x99; 32]),
            )
            .unwrap_err();
        handle.join().expect("join mock server");
        assert_eq!(err, ChainError::ProofRejected);
    }

    #[test]
    fn test_evm_static_call_verifier_fails_closed_on_revert_and_malformed_result() {
        let (seal, anchor) = sample_valid_seal_and_anchor();

        // 1. JSON-RPC error (EVM revert) -> ProofRejected
        let revert_resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": { "code": 3, "message": "execution reverted" }
        })
        .to_string();
        let (url, _, _, handle) = spawn_mock_rpc("200 OK", revert_resp, Duration::ZERO);
        let verifier = EvmStaticCallGroth16Verifier::new(&url, [0x22; 20]);
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::ProofRejected)
        );
        handle.join().expect("join revert server");

        // 2. Retorno ABI vazio (`0x`) -> ProofRejected
        let empty_resp = json!({"jsonrpc": "2.0", "id": 1, "result": "0x"}).to_string();
        let (url2, _, _, handle2) = spawn_mock_rpc("200 OK", empty_resp, Duration::ZERO);
        let verifier2 = EvmStaticCallGroth16Verifier::new(&url2, [0x22; 20]);
        assert_eq!(
            verifier2.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::ProofRejected)
        );
        handle2.join().expect("join empty server");

        // 3. Booleano ABI não canônico (`0x...02`) -> ProofRejected
        let non_canonical = format!("0x{:0>64}", "2");
        let bad_bool_resp = json!({"jsonrpc": "2.0", "id": 1, "result": non_canonical}).to_string();
        let (url3, _, _, handle3) = spawn_mock_rpc("200 OK", bad_bool_resp, Duration::ZERO);
        let verifier3 = EvmStaticCallGroth16Verifier::new(&url3, [0x22; 20]);
        assert_eq!(
            verifier3.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::ProofRejected)
        );
        handle3.join().expect("join bad bool server");
    }

    #[test]
    fn test_evm_static_call_verifier_fails_closed_on_timeout_and_http_error() {
        let (seal, anchor) = sample_valid_seal_and_anchor();

        // 1. Timeout -> RpcUnavailable
        let resp =
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{:0>64}", "1")}).to_string();
        let (url, _, _, handle) = spawn_mock_rpc("200 OK", resp, Duration::from_millis(300));
        let verifier = EvmStaticCallGroth16Verifier::new(&url, [0x22; 20])
            .with_timeout(Duration::from_millis(50));
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::RpcUnavailable)
        );
        handle.join().expect("join slow server");

        // 2. HTTP 500 -> RpcUnavailable
        let (url2, _, _, handle2) = spawn_mock_rpc(
            "500 Internal Server Error",
            "upstream error".to_string(),
            Duration::ZERO,
        );
        let verifier2 = EvmStaticCallGroth16Verifier::new(&url2, [0x22; 20]);
        assert_eq!(
            verifier2.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::RpcUnavailable)
        );
        handle2.join().expect("join 500 server");
    }

    #[test]
    fn test_evm_static_call_verifier_validates_shape_before_any_rpc_call() {
        let verifier = EvmStaticCallGroth16Verifier::new("http://127.0.0.1:1", [0x22; 20])
            .with_timeout(Duration::from_millis(100));
        let (seal, anchor) = sample_valid_seal_and_anchor();

        // Shape inválido falha antes de qualquer chamada de rede.
        assert_eq!(
            verifier.verify([0, 0, 0, 1], &seal, &anchor),
            Err(ChainError::InvalidSelector)
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &[0xff; 16], &anchor),
            Err(ChainError::InvalidSealLength {
                expected: SEAL_LEN,
                got: 16
            })
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &[0u8; 37]),
            Err(ChainError::InvalidAnchorPrefix)
        );

        // Endereço zero do contrato verificador -> VerifierAbsent.
        let zero_addr = EvmStaticCallGroth16Verifier::new("http://127.0.0.1:1", [0u8; 20]);
        assert_eq!(
            zero_addr.verify(PHASE0_SELECTOR, &seal, &anchor),
            Err(ChainError::VerifierAbsent)
        );
    }
}
