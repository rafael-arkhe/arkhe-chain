mod common;

use arkhe_chain::{
    check_shape, ChainError, EvmStaticCallGroth16Verifier, GatewaySettlementConfig,
    GatewaySettlementRpc, Groth16Verifier, RejectingVerifier, RpcOutcome, SettleRequest,
    SettlementRpc, ValidityBridge, GENESIS_ACCOUNT, GENESIS_SUPPLY, PHASE0_SELECTOR,
};
#[cfg(feature = "test-stubs")]
use arkhe_chain::{AbsentRpc, UndeployedVerifier};

#[cfg(not(feature = "test-stubs"))]
#[derive(Debug, Default, Clone, Copy)]
struct UndeployedVerifier;
#[cfg(not(feature = "test-stubs"))]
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

#[cfg(not(feature = "test-stubs"))]
#[derive(Debug, Default, Clone, Copy)]
struct AbsentRpc;
#[cfg(not(feature = "test-stubs"))]
impl SettlementRpc for AbsentRpc {
    fn settle(&self, _request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        Err(ChainError::RpcAbsent)
    }
}

const TS: u64 = 1_700_000_000;

struct TimeoutRpc;
impl SettlementRpc for TimeoutRpc {
    fn settle(&self, _request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        Err(ChainError::RpcTimeout)
    }
}

struct UnavailableRpc;
impl SettlementRpc for UnavailableRpc {
    fn settle(&self, _request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        Err(ChainError::RpcUnavailable)
    }
}

struct ScriptedReceipt([u8; 32]);
impl SettlementRpc for ScriptedReceipt {
    fn settle(&self, request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        assert_eq!(request.seal.len(), 260);
        Ok(RpcOutcome::Mined { tx_hash: self.0 })
    }
}

struct Accepting;
impl Groth16Verifier for Accepting {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        Ok(true)
    }
}

#[test]
fn absent_bridge_and_rpc_failures_do_not_invent_a_receipt() {
    let node = common::node();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let header = node.header_at(1).unwrap();
    let bound = proof(
        &header.block_number.to_be_bytes(),
        &header.state_root,
        &header.parent_hash,
    );
    let seal = &bound[76..336];
    let absent = ValidityBridge {
        evm_bridge_address: None,
    };
    assert_eq!(
        absent
            .submit_validity_proof(
                1,
                &header.state_root,
                bound[..4].try_into().unwrap(),
                seal,
                &UndeployedVerifier,
                &AbsentRpc,
            )
            .unwrap_err(),
        ChainError::VerifierAbsent
    );
    assert_eq!(
        node.relay_settlement(&bound, &absent, &UndeployedVerifier, &AbsentRpc)
            .unwrap_err(),
        ChainError::VerifierAbsent
    );
    let hold = node.settlement_contingency().unwrap().unwrap();
    assert!(!hold.settled);
    assert!(!hold.broadcast);
    assert!(hold.receipt.is_none());
    assert_eq!(&hold.anchor[..5], b"ARKHE");

    let bridge = ValidityBridge {
        evm_bridge_address: Some([0x11; 20]),
    };
    assert_eq!(
        node.relay_settlement(
            &bound,
            &bridge,
            &RejectingVerifier,
            &ScriptedReceipt([0xab; 32]),
        )
        .unwrap_err(),
        ChainError::ProofRejected
    );
    assert!(node
        .settlement_contingency()
        .unwrap()
        .unwrap()
        .receipt
        .is_none());
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &Accepting, &AbsentRpc)
            .unwrap_err(),
        ChainError::RpcAbsent
    );
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &Accepting, &TimeoutRpc)
            .unwrap_err(),
        ChainError::RpcTimeout
    );
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &Accepting, &UnavailableRpc)
            .unwrap_err(),
        ChainError::RpcUnavailable
    );
    let held = node.settlement_contingency().unwrap().unwrap();
    assert!(!held.settled);
    assert!(held.receipt.is_none());
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.balance("bob").unwrap(), 7);

    let mut zero_seal = bound.clone();
    zero_seal[76..].fill(0);
    assert_eq!(
        node.relay_settlement(&zero_seal, &bridge, &Accepting, &TimeoutRpc)
            .unwrap_err(),
        ChainError::ProofRejected
    );
    assert!(node
        .settlement_contingency()
        .unwrap()
        .unwrap()
        .receipt
        .is_none());

    let scripted = [0xab; 32];
    let local = *blake3::hash(seal).as_bytes();
    assert_ne!(scripted, local);
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &Accepting, &ScriptedReceipt(scripted))
            .unwrap(),
        scripted
    );
    let settled = node.settlement_contingency().unwrap().unwrap();
    assert!(settled.settled);
    assert!(!settled.broadcast);
    assert_eq!(settled.receipt, Some(scripted));
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
}

fn proof(number: &[u8], root: &[u8; 32], parent: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0x73, 0xc4, 0x57, 0xba];
    out.extend_from_slice(number);
    out.extend_from_slice(root);
    out.extend_from_slice(parent);
    out.extend(std::iter::repeat_n(0x11, 260));
    out
}

#[test]
fn contract_settle_block_with_proof_abi_encoding() {
    use arkhe_chain::{
        keccak256, proof_scheme_bn254_groth16_tee_v1, HttpSettlementRpc, PHASE0_SELECTOR, SEAL_LEN,
    };

    let expected_selector = &keccak256(
        b"settleBlockWithProof(uint256,bytes32,bytes32,uint256[2],uint256[2][2],uint256[2],uint256[2],bytes)",
    )[..4];
    assert_eq!(
        HttpSettlementRpc::settle_block_with_proof_selector(),
        expected_selector
    );

    let mut seal = vec![0xabu8; SEAL_LEN];
    seal[..4].copy_from_slice(&PHASE0_SELECTOR);
    let state_root = [0x44u8; 32];
    let scheme_id = proof_scheme_bn254_groth16_tee_v1();
    let tee_att = b"sgx-quote-v1";

    let calldata = HttpSettlementRpc::encode_settle_block_with_proof_calldata(
        42,
        &state_root,
        &scheme_id,
        &seal,
        tee_att,
    )
    .expect("valid settleBlockWithProof calldata");

    // 4-byte selector + 14 head words (448B) + 32B length + 32B padded tail = 516 bytes.
    assert_eq!(calldata.len(), 4 + 14 * 32 + 32 + 32);
    assert_eq!(&calldata[0..4], expected_selector);
    // Word 0: blockNumber = 42
    assert_eq!(calldata[4 + 31], 42);
    // Word 1: stateRoot
    assert_eq!(&calldata[4 + 32..4 + 64], &state_root);
    // Word 2: proofSchemeId
    assert_eq!(&calldata[4 + 64..4 + 96], &scheme_id);
    // Words 3..11: seal[4..260]
    assert_eq!(&calldata[4 + 96..4 + 352], &seal[4..SEAL_LEN]);
    // Word 12: input[1] == blockNumber (42)
    assert_eq!(calldata[4 + 384 + 31], 42);
    // Word 13: dynamic offset == 448 (0x1c0)
    assert_eq!(
        u16::from_be_bytes([calldata[4 + 416 + 30], calldata[4 + 416 + 31]]),
        0x01c0
    );
    // Tail length == tee_att.len()
    assert_eq!(calldata[4 + 448 + 31] as usize, tee_att.len());
    // Tail payload + zero padding
    assert_eq!(&calldata[4 + 480..4 + 480 + tee_att.len()], tee_att);
    assert!(calldata[4 + 480 + tee_att.len()..].iter().all(|&b| b == 0));

    // Rejects invalid block number, zero state root, and bad seal length.
    assert_eq!(
        HttpSettlementRpc::encode_settle_block_with_proof_calldata(
            0,
            &state_root,
            &scheme_id,
            &seal,
            tee_att
        )
        .unwrap_err(),
        ChainError::ProofRejected
    );
    assert_eq!(
        HttpSettlementRpc::encode_settle_block_with_proof_calldata(
            42, &[0u8; 32], &scheme_id, &seal, tee_att
        )
        .unwrap_err(),
        ChainError::ProofRejected
    );
    assert_eq!(
        HttpSettlementRpc::encode_settle_block_with_proof_calldata(
            42,
            &state_root,
            &scheme_id,
            &seal[..10],
            tee_att
        )
        .unwrap_err(),
        ChainError::InvalidSealLength {
            expected: SEAL_LEN,
            got: 10
        }
    );
}

#[test]
fn contract_receipt_parsing_and_revert_mapping() {
    use arkhe_chain::{HttpSettlementRpc, SettlementBridgeConfig};
    use serde_json::json;

    let tx_hash = [0xcd; 32];
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));
    let zero_hash_hex = format!("0x{}", hex::encode([0u8; 32]));

    // Pending receipt -> Ok(None)
    assert_eq!(
        HttpSettlementRpc::parse_receipt_outcome(&json!(null), tx_hash).unwrap(),
        None
    );

    // Mined receipt (status 0x1) -> Mined { tx_hash }
    let mined = json!({
        "status": "0x1",
        "transactionHash": tx_hash_hex
    });
    assert_eq!(
        HttpSettlementRpc::parse_receipt_outcome(&mined, tx_hash).unwrap(),
        Some(RpcOutcome::Mined { tx_hash })
    );

    // Reverted receipt (status 0x0) -> Reverted(ProofRejected)
    let reverted = json!({
        "status": "0x0",
        "transactionHash": tx_hash_hex
    });
    assert_eq!(
        HttpSettlementRpc::parse_receipt_outcome(&reverted, tx_hash).unwrap(),
        Some(RpcOutcome::Reverted(ChainError::ProofRejected))
    );

    // Zero transaction hash -> RpcUnavailable
    let zero_receipt = json!({
        "status": "0x1",
        "transactionHash": zero_hash_hex
    });
    assert_eq!(
        HttpSettlementRpc::parse_receipt_outcome(&zero_receipt, tx_hash).unwrap_err(),
        ChainError::RpcUnavailable
    );
    assert_eq!(
        HttpSettlementRpc::parse_tx_hash_hex(&zero_hash_hex).unwrap_err(),
        ChainError::RpcUnavailable
    );

    // JSON-RPC revert error -> Reverted(ProofRejected)
    let revert_err = json!({
        "code": 3,
        "message": "execution reverted: InvalidValidityProof",
        "data": "0xdeadbeef"
    });
    assert_eq!(
        HttpSettlementRpc::map_jsonrpc_error(&revert_err).unwrap(),
        RpcOutcome::Reverted(ChainError::ProofRejected)
    );

    // Zero bridge/verifier addresses fail closed before any network call.
    assert_eq!(
        SettlementBridgeConfig::new([0u8; 20], [0x22; 20], "http://127.0.0.1:8545")
            .validate()
            .unwrap_err(),
        ChainError::VerifierAbsent
    );
    assert_eq!(
        SettlementBridgeConfig::new([0x11; 20], [0u8; 20], "http://127.0.0.1:8545")
            .validate()
            .unwrap_err(),
        ChainError::VerifierAbsent
    );
    assert_eq!(
        SettlementBridgeConfig::new([0x11; 20], [0x22; 20], "")
            .validate()
            .unwrap_err(),
        ChainError::RpcAbsent
    );
}

#[test]
fn contract_evm_static_call_verifier_parity_and_auth_check() {
    use arkhe_chain::{
        btc_op_return, EvmStaticCallGroth16Verifier, RpcAuth, PHASE0_SELECTOR, SEAL_LEN,
    };

    let mut seal = vec![0xabu8; SEAL_LEN];
    seal[..4].copy_from_slice(&PHASE0_SELECTOR);
    let state_root = [0x55u8; 32];
    let anchor = btc_op_return(&state_root);
    let mut input1 = [0u8; 32];
    input1[31] = 1;

    let calldata =
        EvmStaticCallGroth16Verifier::encode_verify_proof_calldata(&seal, &anchor, input1)
            .expect("valid verifyProof calldata");
    assert_eq!(calldata.len(), 4 + 256 + 32 + 32);
    assert_eq!(&calldata[4..260], &seal[4..SEAL_LEN]);
    assert_eq!(&calldata[260..292], &state_root);
    assert_eq!(&calldata[292..324], &input1);

    // Invalid auth header fails closed with RpcAuth before any network call.
    let bad_auth = EvmStaticCallGroth16Verifier::new("http://127.0.0.1:1", [0x22; 20])
        .with_auth(Some(RpcAuth::Bearer("bad\r\ntoken".to_string())));
    assert_eq!(
        bad_auth
            .verify(PHASE0_SELECTOR, &seal, &anchor)
            .unwrap_err(),
        ChainError::RpcAuth
    );
}

type CapturedRequests = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;
type CapturedHttpRequest = std::sync::Arc<std::sync::Mutex<Option<(String, String)>>>;

fn read_test_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    use std::io::Read;
    use std::time::Duration;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut expected_total = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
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
    buf
}

fn spawn_scripted_jsonrpc_server(
    responses: Vec<(&'static str, String, std::time::Duration)>,
) -> (String, CapturedRequests, std::thread::JoinHandle<()>) {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock jsonrpc");
    let addr = listener.local_addr().expect("local addr");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_bg = Arc::clone(&requests);

    let handle = std::thread::spawn(move || {
        for (status_line, body, delay) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let buf = read_test_http_request(&mut stream);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buf[..pos]).to_string();
                let req_body = String::from_utf8_lossy(&buf[pos + 4..]).to_string();
                requests_bg
                    .lock()
                    .expect("lock requests")
                    .push((headers, req_body));
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let http_resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(http_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://{addr}"), requests, handle)
}

fn spawn_single_http_server(
    status_line: &'static str,
    response_body: String,
) -> (String, CapturedHttpRequest, std::thread::JoinHandle<()>) {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http server");
    let addr = listener.local_addr().expect("mock local addr");
    let captured = Arc::new(Mutex::new(None));
    let captured_bg = Arc::clone(&captured);

    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let buf = read_test_http_request(&mut stream);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                let body = String::from_utf8_lossy(&buf[pos + 4..]).to_string();
                *captured_bg.lock().expect("lock captured") = Some((head, body));
            }
            let http_resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(http_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://{addr}/v1/settle"), captured, handle)
}

fn valid_phase0_proof(number: u64, root: &[u8; 32], parent: &[u8; 32]) -> Vec<u8> {
    use arkhe_chain::SEAL_LEN;
    let mut out = Vec::with_capacity(76 + SEAL_LEN);
    out.extend_from_slice(&PHASE0_SELECTOR);
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(root);
    out.extend_from_slice(parent);
    out.extend_from_slice(&PHASE0_SELECTOR);
    out.extend(std::iter::repeat_n(0x22u8, SEAL_LEN - 4));
    out
}

#[test]
fn live_http_settlement_and_evm_verifier_mine_receipt() {
    use arkhe_chain::SettlementBridgeConfig;
    use serde_json::{json, Value};
    use std::time::Duration;

    let expected_tx_hash = [0xefu8; 32];
    let tx_hash_hex = format!("0x{}", hex::encode(expected_tx_hash));
    let (rpc_url, requests, handle) = spawn_scripted_jsonrpc_server(vec![
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{:0>64}", "1")}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": tx_hash_hex}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 2, "result": null}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "status": "0x1",
                    "transactionHash": tx_hash_hex
                }
            })
            .to_string(),
            Duration::ZERO,
        ),
    ]);

    let config = SettlementBridgeConfig::new([0x11; 20], [0x22; 20], &rpc_url)
        .with_bearer_token("live-settlement-token")
        .with_timeout(Duration::from_secs(2))
        .with_poll_interval(Duration::from_millis(5))
        .with_max_poll_attempts(4);

    let node = common::node().with_settlement_bridge(config);
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let header = node.header_at(1).unwrap();
    let bound = valid_phase0_proof(header.block_number, &header.state_root, &header.parent_hash);

    let tx_hash = node
        .submit_proof_and_bridge_assets(&bound)
        .expect("submit_proof_and_bridge_assets must verify via EvmStaticCallGroth16Verifier and mine receipt via HttpSettlementRpc");
    assert_eq!(tx_hash, expected_tx_hash);

    let contingency = node
        .settlement_contingency()
        .unwrap()
        .expect("contingency recorded");
    assert!(contingency.settled);
    assert_eq!(contingency.receipt, Some(expected_tx_hash));
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);

    handle.join().expect("join mock rpc");
    let captured = requests.lock().expect("lock requests");
    assert_eq!(captured.len(), 4);
    let methods: Vec<String> = captured
        .iter()
        .map(|(headers, body)| {
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("authorization: bearer live-settlement-token"),
                "expected bearer auth header on request"
            );
            let parsed: Value = serde_json::from_str(body).expect("valid jsonrpc");
            parsed["method"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        methods,
        vec![
            "eth_call",
            "eth_sendRawTransaction",
            "eth_getTransactionReceipt",
            "eth_getTransactionReceipt"
        ]
    );
}

#[test]
fn http_settlement_and_evm_verifier_map_errors_without_settling() {
    use arkhe_chain::SettlementBridgeConfig;
    use serde_json::json;
    use std::time::Duration;

    let node = common::node();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let header = node.header_at(1).unwrap();
    let bound = valid_phase0_proof(header.block_number, &header.state_root, &header.parent_hash);

    // 1. Reverted receipt -> ProofRejected
    let tx_hash_hex = format!("0x{}", hex::encode([0x55u8; 32]));
    let (url_revert, _, h_revert) = spawn_scripted_jsonrpc_server(vec![
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{:0>64}", "1")}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": tx_hash_hex}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 2, "result": {"status": "0x0", "transactionHash": tx_hash_hex}}).to_string(),
            Duration::ZERO,
        ),
    ]);
    let cfg_revert = SettlementBridgeConfig::new([0x11; 20], [0x22; 20], &url_revert)
        .with_poll_interval(Duration::from_millis(5))
        .with_max_poll_attempts(2);
    node.set_settlement_bridge(Some(cfg_revert)).unwrap();
    assert_eq!(
        node.submit_proof_and_bridge_assets(&bound).unwrap_err(),
        ChainError::ProofRejected
    );
    h_revert.join().unwrap();

    // 2. HTTP 401 -> RpcAuth
    let (url_auth, _, h_auth) = spawn_scripted_jsonrpc_server(vec![(
        "401 Unauthorized",
        r#"{"error":"unauthorized"}"#.to_string(),
        Duration::ZERO,
    )]);
    node.set_settlement_bridge(Some(SettlementBridgeConfig::new(
        [0x11; 20], [0x22; 20], &url_auth,
    )))
    .unwrap();
    assert_eq!(
        node.submit_proof_and_bridge_assets(&bound).unwrap_err(),
        ChainError::RpcAuth
    );
    h_auth.join().unwrap();

    // 3. Receipt poll exhaustion -> RpcTimeout
    let (url_timeout, _, h_timeout) = spawn_scripted_jsonrpc_server(vec![
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{:0>64}", "1")}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": tx_hash_hex}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 2, "result": null}).to_string(),
            Duration::ZERO,
        ),
    ]);
    let cfg_timeout = SettlementBridgeConfig::new([0x11; 20], [0x22; 20], &url_timeout)
        .with_poll_interval(Duration::from_millis(5))
        .with_max_poll_attempts(1);
    node.set_settlement_bridge(Some(cfg_timeout)).unwrap();
    assert_eq!(
        node.submit_proof_and_bridge_assets(&bound).unwrap_err(),
        ChainError::RpcTimeout
    );
    h_timeout.join().unwrap();

    // 4. Zero tx hash -> RpcUnavailable
    let zero_hash_hex = format!("0x{}", hex::encode([0u8; 32]));
    let (url_zero, _, h_zero) = spawn_scripted_jsonrpc_server(vec![
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{:0>64}", "1")}).to_string(),
            Duration::ZERO,
        ),
        (
            "200 OK",
            json!({"jsonrpc": "2.0", "id": 1, "result": zero_hash_hex}).to_string(),
            Duration::ZERO,
        ),
    ]);
    node.set_settlement_bridge(Some(SettlementBridgeConfig::new(
        [0x11; 20], [0x22; 20], &url_zero,
    )))
    .unwrap();
    assert_eq!(
        node.submit_proof_and_bridge_assets(&bound).unwrap_err(),
        ChainError::RpcUnavailable
    );
    h_zero.join().unwrap();

    let hold = node
        .settlement_contingency()
        .unwrap()
        .expect("unsettled hold");
    assert!(!hold.settled);
    assert!(hold.receipt.is_none());
}

#[test]
fn gateway_settlement_contract_schema_auth_revert_and_verifier_parity() {
    let bridge_addr = [0x22u8; 20];
    let state_root = [0x44u8; 32];
    let mut seal = vec![0x55u8; 260];
    seal[..4].copy_from_slice(&PHASE0_SELECTOR);
    let req = SettleRequest {
        bridge: bridge_addr,
        block_number: 42,
        state_root,
        seal: &seal,
    };

    // 1. Contrato JSON do payload (`bridge`, `block_number`, `state_root`, `seal`).
    let payload = GatewaySettlementRpc::build_payload(&req);
    assert_eq!(payload["bridge"], format!("0x{}", hex::encode(bridge_addr)));
    assert_eq!(payload["block_number"], 42);
    assert_eq!(
        payload["state_root"],
        format!("0x{}", hex::encode(state_root))
    );
    assert_eq!(payload["seal"], format!("0x{}", hex::encode(&seal)));

    // 2. Rejeição local fail-closed de token Bearer vazio ou malformado antes da rede.
    for bad_token in ["", "   ", "tok\r\nen", "tok\nen", "tok\0en", "tok en"] {
        let rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
            endpoint: "http://127.0.0.1:1/v1/settle".into(),
            bearer_token: bad_token.into(),
        });
        assert_eq!(rpc.settle(&req), Err(ChainError::GatewayAuth));
    }

    // 3. HTTP 401 e HTTP 403 do gateway mapeiam para ChainError::GatewayAuth.
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let (endpoint, captured, handle) =
            spawn_single_http_server(status, r#"{"error":"unauthorized"}"#.into());
        let rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
            endpoint,
            bearer_token: "gw-token-rejected".into(),
        });
        assert_eq!(rpc.settle(&req), Err(ChainError::GatewayAuth));
        handle.join().expect("join auth server");
        let (head, _) = captured
            .lock()
            .expect("lock captured")
            .clone()
            .expect("captured auth request");
        assert!(head.contains("Authorization: Bearer gw-token-rejected\r\n"));
    }

    // 4. Reversão da bridge mapeia para RpcOutcome::Reverted(ChainError::ProofRejected).
    let (revert_url, _, revert_handle) = spawn_single_http_server(
        "200 OK",
        r#"{"status":"reverted","revert_reason":"InvalidValidityProof"}"#.into(),
    );
    let revert_rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: revert_url,
        bearer_token: "gw-token-ok".into(),
    });
    assert_eq!(
        revert_rpc.settle(&req),
        Ok(RpcOutcome::Reverted(ChainError::ProofRejected))
    );
    revert_handle.join().expect("join revert server");

    // 5. tx_hash zerado falha fechado com ChainError::RpcUnavailable.
    let zero_hash = format!("0x{}", hex::encode([0u8; 32]));
    let (zero_url, _, zero_handle) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"status":"mined","tx_hash":"{zero_hash}"}}"#),
    );
    let zero_rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: zero_url,
        bearer_token: "gw-token-ok".into(),
    });
    assert_eq!(zero_rpc.settle(&req), Err(ChainError::RpcUnavailable));
    zero_handle.join().expect("join zero-hash server");

    // 6. Paridade entre EvmStaticCallGroth16Verifier e GatewaySettlementRpc via ValidityBridge.
    let expected_tx = [0x9au8; 32];
    let abi_true = format!("0x{:0>64}", "1");
    let (verifier_url, _, verifier_handle) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{abi_true}"}}"#),
    );
    let (gw_url, gw_captured, gw_handle) = spawn_single_http_server(
        "200 OK",
        format!(
            r#"{{"status":"mined","tx_hash":"0x{}"}}"#,
            hex::encode(expected_tx)
        ),
    );
    let verifier = EvmStaticCallGroth16Verifier::new(verifier_url, [0x33u8; 20]);
    let rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: gw_url,
        bearer_token: "gw-token-valid".into(),
    });
    let bridge = ValidityBridge {
        evm_bridge_address: Some(bridge_addr),
    };
    let mined = bridge
        .submit_validity_proof(42, &state_root, PHASE0_SELECTOR, &seal, &verifier, &rpc)
        .expect("verified proof settles through gateway");
    assert_eq!(mined, expected_tx);
    verifier_handle.join().expect("join verifier server");
    gw_handle.join().expect("join gateway server");
    let (gw_head, gw_body) = gw_captured
        .lock()
        .expect("lock gw captured")
        .clone()
        .expect("captured gateway request");
    assert!(gw_head.contains("Authorization: Bearer gw-token-valid\r\n"));
    let parsed: serde_json::Value = serde_json::from_str(&gw_body).expect("gateway json");
    assert_eq!(parsed, payload);
}

#[test]
fn gateway_settlement_adapter_and_evm_verifier_mine_receipt() {
    let node = common::node();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let header = node.header_at(1).unwrap();
    let bound = proof(
        &header.block_number.to_be_bytes(),
        &header.state_root,
        &header.parent_hash,
    );
    let bridge = ValidityBridge {
        evm_bridge_address: Some([0x22u8; 20]),
    };

    // 1. Token vazio falha fechado com ChainError::GatewayAuth e mantém settled = false.
    let abi_true = format!("0x{:0>64}", "1");
    let (v_url_empty, _, v_handle_empty) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{abi_true}"}}"#),
    );
    let verifier_empty = EvmStaticCallGroth16Verifier::new(v_url_empty, [0x33u8; 20]);
    let rpc_empty = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: "http://127.0.0.1:1/v1/settle".into(),
        bearer_token: String::new(),
    });
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &verifier_empty, &rpc_empty)
            .unwrap_err(),
        ChainError::GatewayAuth
    );
    v_handle_empty.join().expect("join verifier empty");
    let hold_after_empty = node
        .settlement_contingency()
        .unwrap()
        .expect("contingency recorded on GatewayAuth");
    assert!(!hold_after_empty.settled);
    assert!(hold_after_empty.receipt.is_none());

    // 2. Token rejeitado pelo gateway (HTTP 401) falha fechado com ChainError::GatewayAuth e settled = false.
    let (v_url_unauth, _, v_handle_unauth) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{abi_true}"}}"#),
    );
    let (gw_url_unauth, _, gw_handle_unauth) =
        spawn_single_http_server("401 Unauthorized", r#"{"error":"invalid token"}"#.into());
    let verifier_unauth = EvmStaticCallGroth16Verifier::new(v_url_unauth, [0x33u8; 20]);
    let rpc_unauth = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: gw_url_unauth,
        bearer_token: "bad-token".into(),
    });
    assert_eq!(
        node.relay_settlement(&bound, &bridge, &verifier_unauth, &rpc_unauth)
            .unwrap_err(),
        ChainError::GatewayAuth
    );
    v_handle_unauth.join().expect("join verifier unauth");
    gw_handle_unauth.join().expect("join gw unauth");
    let hold_after_unauth = node
        .settlement_contingency()
        .unwrap()
        .expect("contingency still held");
    assert!(!hold_after_unauth.settled);
    assert!(hold_after_unauth.receipt.is_none());

    // 3. Prova válida verificada via eth_call + gateway autenticado mina recibo e persiste settled = true.
    let expected_tx = [0xefu8; 32];
    let (v_url_ok, v_captured_ok, v_handle_ok) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{abi_true}"}}"#),
    );
    let (gw_url_ok, gw_captured_ok, gw_handle_ok) = spawn_single_http_server(
        "200 OK",
        format!(
            r#"{{"status":"mined","tx_hash":"0x{}"}}"#,
            hex::encode(expected_tx)
        ),
    );
    let verifier_ok = EvmStaticCallGroth16Verifier::new(v_url_ok, [0x33u8; 20]);
    let rpc_ok = GatewaySettlementRpc::new(GatewaySettlementConfig {
        endpoint: gw_url_ok,
        bearer_token: "prod-gateway-token".into(),
    });
    let mined = node
        .relay_settlement(&bound, &bridge, &verifier_ok, &rpc_ok)
        .expect("relay_settlement mines receipt via gateway");
    assert_eq!(mined, expected_tx);
    v_handle_ok.join().expect("join verifier ok");
    gw_handle_ok.join().expect("join gw ok");

    let (_, v_body) = v_captured_ok
        .lock()
        .expect("lock verifier captured")
        .clone()
        .expect("verifier eth_call captured");
    let v_json: serde_json::Value = serde_json::from_str(&v_body).expect("eth_call json");
    assert_eq!(v_json["method"], "eth_call");

    let (gw_head, gw_body) = gw_captured_ok
        .lock()
        .expect("lock gw captured")
        .clone()
        .expect("gw request captured");
    assert!(gw_head.contains("Authorization: Bearer prod-gateway-token\r\n"));
    let gw_json: serde_json::Value = serde_json::from_str(&gw_body).expect("gw json");
    assert_eq!(gw_json["block_number"], 1);
    assert_eq!(
        gw_json["state_root"],
        format!("0x{}", hex::encode(header.state_root))
    );

    let settled = node
        .settlement_contingency()
        .unwrap()
        .expect("settled contingency persisted");
    assert!(settled.settled);
    assert_eq!(settled.receipt, Some(expected_tx));

    // 4. O consumidor `ArkheNode::submit_proof_and_bridge_assets` usa o pipeline configurado
    // (EvmStaticCallGroth16Verifier + GatewaySettlementRpc) sem recorrer a stubs.
    let node_configured = common::node();
    node_configured
        .ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 7))
        .unwrap();
    node_configured.propose_and_seal_block(TS).unwrap();
    let header_cfg = node_configured.header_at(1).unwrap();
    let bound_cfg = proof(
        &header_cfg.block_number.to_be_bytes(),
        &header_cfg.state_root,
        &header_cfg.parent_hash,
    );
    let expected_tx_cfg = [0xcd; 32];
    let (v_url_cfg, _, v_handle_cfg) = spawn_single_http_server(
        "200 OK",
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{abi_true}"}}"#),
    );
    let (gw_url_cfg, _, gw_handle_cfg) = spawn_single_http_server(
        "200 OK",
        format!(
            r#"{{"status":"mined","tx_hash":"0x{}"}}"#,
            hex::encode(expected_tx_cfg)
        ),
    );
    node_configured
        .configure_settlement(arkhe_chain::SettlementConfig {
            bridge_address: [0x22u8; 20],
            verifier_address: [0x33u8; 20],
            verifier_rpc_url: v_url_cfg,
            gateway: GatewaySettlementConfig {
                endpoint: gw_url_cfg,
                bearer_token: "prod-gateway-token".into(),
            },
        })
        .unwrap();
    let mined_via_consumer = node_configured
        .submit_proof_and_bridge_assets(&bound_cfg)
        .expect("submit_proof_and_bridge_assets delegates to verifier and gateway");
    assert_eq!(mined_via_consumer, expected_tx_cfg);
    v_handle_cfg.join().expect("join verifier cfg");
    gw_handle_cfg.join().expect("join gw cfg");
    let settled_cfg = node_configured
        .settlement_contingency()
        .unwrap()
        .expect("settled contingency persisted via consumer");
    assert!(settled_cfg.settled);
    assert_eq!(settled_cfg.receipt, Some(expected_tx_cfg));
}
