mod common;

use arkhe_chain::{
    ethereum_link_commitment, ethereum_link_preimage, AbsentExecutionRpc, ArkheNode, ChainError,
    EthereumExecutionId, ExecutionRpc, HttpExecutionRpc, ETH_LINK_DOMAIN, GENESIS_ACCOUNT,
    GENESIS_SUPPLY,
};

const TS: u64 = 1_700_000_000;

fn execution() -> EthereumExecutionId {
    EthereumExecutionId {
        number: 21_000_000,
        hash: [0xab; 32],
    }
}

#[test]
fn a_sealed_block_can_cite_an_execution_header_without_settling() {
    let node = common::node();
    let before = node.balance(GENESIS_ACCOUNT).unwrap();
    assert_eq!(before, GENESIS_SUPPLY);
    assert_eq!(
        node.cite_ethereum_execution(1, execution()).unwrap_err(),
        ChainError::UnknownBlock
    );

    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let tip = node.tip().unwrap();
    let header = node.header_at(1).unwrap();

    let link = node.cite_ethereum_execution(1, execution()).unwrap();
    assert!(!link.settled);
    assert_eq!(link.arkhe_height, 1);
    assert_eq!(link.arkhe_block_hash, tip);
    assert_eq!(link.state_root, header.state_root);
    assert_eq!(link.execution_number, 21_000_000);
    assert_eq!(link.execution_hash, [0xab; 32]);

    let preimage = ethereum_link_preimage(&header, &tip, execution());
    assert!(preimage.starts_with(ETH_LINK_DOMAIN));
    assert_eq!(link.commitment, ethereum_link_commitment(&preimage));

    let other = EthereumExecutionId {
        number: 21_000_000,
        hash: [0xcd; 32],
    };
    assert_eq!(
        node.cite_ethereum_execution(1, other).unwrap_err(),
        ChainError::EthereumConflict
    );
    assert_eq!(node.ethereum_citation(1).unwrap(), Some(link));
    assert_eq!(node.cite_ethereum_execution(1, execution()).unwrap(), link);

    assert_eq!(node.tip().unwrap(), tip);
    assert_eq!(node.balance(GENESIS_ACCOUNT).unwrap(), before - 25);
    assert_eq!(node.header_at(1).unwrap(), header);
}

#[test]
fn a_zero_execution_header_is_refused() {
    let node = common::node();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    for execution in [
        EthereumExecutionId {
            number: 0,
            hash: [0xab; 32],
        },
        EthereumExecutionId {
            number: 21_000_000,
            hash: [0u8; 32],
        },
    ] {
        assert_eq!(
            node.cite_ethereum_execution(1, execution).unwrap_err(),
            ChainError::EthereumHeader
        );
    }
    assert_eq!(
        node.cite_ethereum_execution(2, execution()).unwrap_err(),
        ChainError::UnknownBlock
    );
}

#[test]
fn a_reopened_file_keeps_one_citation_and_refuses_a_lower_execution_number() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-chain-ethlink-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let node = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    node.ingest(common::transfer(1, GENESIS_ACCOUNT, "bob", 1))
        .unwrap();
    node.propose_and_seal_block(TS + 1).unwrap();
    let link = node.cite_ethereum_execution(1, execution()).unwrap();
    assert_eq!(
        node.cite_ethereum_execution(
            2,
            EthereumExecutionId {
                number: 20_000_000,
                hash: [0xcd; 32],
            },
        )
        .unwrap_err(),
        ChainError::EthereumConflict
    );
    let later = node
        .cite_ethereum_execution(
            2,
            EthereumExecutionId {
                number: 21_000_001,
                hash: [0xcd; 32],
            },
        )
        .unwrap();
    assert!(!later.settled);
    drop(node);

    let again = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    assert_eq!(again.ethereum_citation(1).unwrap(), Some(link));
    assert_eq!(again.ethereum_citation(2).unwrap(), Some(later));
    assert!(std::fs::read(&path).unwrap().starts_with(b"AKGCHNS7"));

    let mut older = std::fs::read(&path).unwrap();
    older.truncate(older.len() - 32);
    older[..8].copy_from_slice(b"AKGCHNS5");
    older.truncate(older.len() - (4 + 2 * (8 + 8 + 32)));
    let older_path = path.with_extension("v5");
    std::fs::write(&older_path, &older).unwrap();
    let opened = ArkheNode::open(
        &older_path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    assert_eq!(opened.height().unwrap(), 2);
    assert_eq!(opened.ethereum_citation(1).unwrap(), None);
    drop(opened);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&older_path);
}

#[test]
fn a_failed_citation_write_keeps_the_file() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-chain-ethfail-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let node = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let before = std::fs::read(&path).unwrap();
    let tmp = path.with_extension("arkhe-tmp");
    std::fs::create_dir(&tmp).unwrap();
    assert_eq!(
        node.cite_ethereum_execution(1, execution()).unwrap_err(),
        ChainError::Snapshot
    );
    assert_eq!(node.ethereum_citation(1).unwrap(), None);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(node);
    std::fs::remove_dir(&tmp).unwrap();
    let _ = std::fs::remove_file(&path);
}

struct FixedHash([u8; 32]);

impl ExecutionRpc for FixedHash {
    fn execution_hash(&self, number: u64) -> Result<[u8; 32], ChainError> {
        assert_eq!(number, 21_000_000);
        Ok(self.0)
    }
}

#[test]
fn a_matching_execution_client_confirms_without_settling_or_writing() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-chain-ethconfirm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let node = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let stored = node.cite_ethereum_execution(1, execution()).unwrap();
    assert!(!stored.confirmed);
    let before = std::fs::read(&path).unwrap();

    assert_eq!(
        node.confirm_ethereum_execution(1, &AbsentExecutionRpc, None)
            .unwrap_err(),
        ChainError::RpcAbsent
    );
    assert_eq!(
        node.confirm_ethereum_execution(1, &FixedHash([0xcd; 32]), None)
            .unwrap_err(),
        ChainError::EthereumConflict
    );
    assert_eq!(
        node.confirm_ethereum_execution(1, &FixedHash([0u8; 32]), None)
            .unwrap_err(),
        ChainError::EthereumHeader
    );

    let confirmed = node
        .confirm_ethereum_execution(1, &FixedHash(execution().hash), None)
        .unwrap();
    assert!(confirmed.confirmed);
    assert!(!confirmed.settled);
    assert_eq!(confirmed.commitment, stored.commitment);
    assert_eq!(node.ethereum_citation(1).unwrap(), Some(stored));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(node);

    let again = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    let reopened = again.ethereum_citation(1).unwrap().unwrap();
    assert!(!reopened.confirmed);
    assert!(!reopened.settled);
    assert_eq!(reopened.commitment, stored.commitment);
    drop(again);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_http_execution_client_confirms_without_settling() {
    let hash = [0xab; 32];
    let endpoint = serve_execution(21, hash);
    let rpc = HttpExecutionRpc::new(endpoint);
    assert_eq!(rpc.head_number().unwrap(), 21);
    assert_eq!(rpc.execution_hash(21).unwrap(), hash);
    let node = common::node();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let stored = node
        .cite_ethereum_execution(1, EthereumExecutionId { number: 21, hash })
        .unwrap();
    assert!(!stored.confirmed);
    let confirmed = node.confirm_ethereum_execution(1, &rpc, None).unwrap();
    assert!(confirmed.confirmed);
    assert!(!confirmed.settled);
    assert_eq!(confirmed.execution_number, 21);
    assert_eq!(confirmed.execution_hash, hash);
    assert!(!node.ethereum_citation(1).unwrap().unwrap().confirmed);
}

fn serve_execution(head: u64, hash: [u8; 32]) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let read = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..read]);
            let body = if request.contains("eth_blockNumber") {
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{head:x}"}}"#)
            } else if request.contains("eth_getBlockByNumber") {
                let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{hex}"}}}}"#)
            } else {
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method"}}"#.to_string()
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = std::io::Write::write_all(&mut sock, response.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn serve_json(status: &str, body: &str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let status = status.to_string();
    let body = body.to_string();
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf = [0u8; 4096];
        let _ = std::io::Read::read(&mut sock, &mut buf);
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = std::io::Write::write_all(&mut sock, response.as_bytes());
    });
    format!("http://127.0.0.1:{port}")
}

#[test]
fn an_http_execution_client_reads_only_a_block_hash() {
    let rpc = HttpExecutionRpc::new("https://127.0.0.1:1");
    assert_eq!(
        rpc.execution_hash(1).unwrap_err(),
        ChainError::RpcUnavailable
    );
    let rpc = HttpExecutionRpc::new("http://127.0.0.1:1");
    assert_eq!(
        rpc.execution_hash(1).unwrap_err(),
        ChainError::RpcUnavailable
    );

    let endpoint = serve_json("500 Internal Server Error", "nope");
    assert_eq!(
        HttpExecutionRpc::new(endpoint)
            .execution_hash(1)
            .unwrap_err(),
        ChainError::RpcUnavailable
    );
    let endpoint = serve_json(
        "200 OK",
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"missing"}}"#,
    );
    assert_eq!(
        HttpExecutionRpc::new(endpoint)
            .execution_hash(1)
            .unwrap_err(),
        ChainError::RpcUnavailable
    );
    let endpoint = serve_json("200 OK", r#"{"jsonrpc":"2.0","id":1,"result":null}"#);
    assert_eq!(
        HttpExecutionRpc::new(endpoint)
            .execution_hash(1)
            .unwrap_err(),
        ChainError::RpcUnavailable
    );

    let hex = "ab".repeat(32);
    let endpoint = serve_json(
        "200 OK",
        &format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{hex}"}}}}"#),
    );
    assert_eq!(
        HttpExecutionRpc::new(endpoint).execution_hash(1).unwrap(),
        [0xab; 32]
    );
    let endpoint = serve_json(
        "200 OK",
        r#"{"jsonrpc":"2.0","id":1,"result":{"hash":"0x0000000000000000000000000000000000000000000000000000000000000000"}}"#,
    );
    assert_eq!(
        HttpExecutionRpc::new(endpoint).execution_hash(1).unwrap(),
        [0u8; 32]
    );
    let endpoint = serve_json("200 OK", r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#);
    assert_eq!(HttpExecutionRpc::new(endpoint).head_number().unwrap(), 16);
    let endpoint = serve_json("200 OK", r#"{"jsonrpc":"2.0","id":1,"result":null}"#);
    assert_eq!(
        HttpExecutionRpc::new(endpoint).head_number().unwrap_err(),
        ChainError::RpcUnavailable
    );

    let hex = "cd".repeat(32);
    let json = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{hex}"}}}}"#);
    let chunk = format!("{:x}\r\n{json}\r\n0\r\n\r\n", json.len());
    let endpoint = serve_raw(format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunk}"
    ));
    assert_eq!(
        HttpExecutionRpc::new(endpoint).execution_hash(1).unwrap(),
        [0xcd; 32]
    );
    let endpoint = serve_raw(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\n\r\n"
            .to_string(),
    );
    assert_eq!(
        HttpExecutionRpc::new(endpoint)
            .execution_hash(1)
            .unwrap_err(),
        ChainError::RpcUnavailable
    );
}

#[test]
fn finalized_storage_proof_authenticates_settles_and_persists_across_reload() {
    use arkhe_chain::{
        build_single_leaf_mpt_proof, encode_rlp_bytes, encode_rlp_list, keccak256,
        BeaconBlockHeader, BeaconTrustAnchor, EthStorageProof, EthereumSettlementProof,
        FinalizedExecutionHeader, ETH_BLS_DST,
    };
    use blst::min_pk::{AggregateSignature, SecretKey, Signature};
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!(
        "arkhe-chain-ethsettle-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let node = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let header = node.header_at(1).unwrap();
    let arkhe_root = header.state_root;
    let exec_number = 21_000_000u64;
    let exec_hash = [0xab; 32];
    let contract = [0x44; 20];
    let storage_key = [0x55; 32];

    // Build real Ethereum MPT storage and account proofs for arkhe_root.
    let first_non_zero = arkhe_root.iter().position(|&b| b != 0).unwrap_or(32);
    let slot_rlp = encode_rlp_bytes(&arkhe_root[first_non_zero..]);
    let (storage_hash, storage_proof) =
        build_single_leaf_mpt_proof(&keccak256(&storage_key), &slot_rlp);
    let account_rlp = encode_rlp_list(&[
        encode_rlp_bytes(&[]),
        encode_rlp_bytes(&[]),
        encode_rlp_bytes(&storage_hash),
        encode_rlp_bytes(&keccak256(&[])),
    ]);
    let (state_root, account_proof) =
        build_single_leaf_mpt_proof(&keccak256(&contract), &account_rlp);

    let exec_leaf = FinalizedExecutionHeader::execution_leaf(exec_number, &exec_hash, &state_root);
    let exec_sibling = [0x77; 32];
    let mut hasher = Sha256::new();
    hasher.update(exec_leaf);
    hasher.update(exec_sibling);
    let beacon_root: [u8; 32] = hasher.finalize().into();

    let finality_sibling = [0x88; 32];
    let mut fhasher = Sha256::new();
    fhasher.update(beacon_root);
    fhasher.update(finality_sibling);
    let attested_state_root: [u8; 32] = fhasher.finalize().into();

    let attested_header = BeaconBlockHeader {
        slot: 9_000_064,
        proposer_index: 7,
        parent_root: [0x12; 32],
        state_root: attested_state_root,
        body_root: [0x34; 32],
    };

    // Generate a 6-member sync committee and sign with 5 members (>= 2/3).
    let committee_size = 6usize;
    let signers = 5usize;
    let mut sks = Vec::with_capacity(committee_size);
    let mut pks = Vec::with_capacity(committee_size);
    for i in 0..committee_size {
        let mut ikm = [0u8; 32];
        ikm[0] = (i as u8) + 10;
        ikm[31] = (i as u8).wrapping_mul(29).wrapping_add(3);
        let sk = SecretKey::key_gen(&ikm, &[]).unwrap();
        pks.push(sk.sk_to_pk().to_bytes());
        sks.push(sk);
    }
    let trust_anchor = BeaconTrustAnchor {
        genesis_validators_root: [0xcc; 32],
        fork_version: [0x04, 0x00, 0x00, 0x00],
        sync_committee_pubkeys: pks,
    };

    let signing_root = trust_anchor.signing_root(&attested_header.hash_tree_root());
    let mut bits = vec![0u8; committee_size.div_ceil(8)];
    let mut sigs = Vec::with_capacity(signers);
    for (i, sk) in sks.iter().enumerate().take(signers) {
        bits[i / 8] |= 1u8 << (i % 8);
        sigs.push(sk.sign(&signing_root, ETH_BLS_DST, &[]));
    }
    let sig_refs: Vec<&Signature> = sigs.iter().collect();
    let agg_sig = AggregateSignature::aggregate(&sig_refs, true)
        .unwrap()
        .to_signature()
        .to_bytes();

    let exec_hash_hex = hex::encode(exec_hash);
    let state_root_hex = hex::encode(state_root);
    let storage_hash_hex = hex::encode(storage_hash);
    let arkhe_root_hex = hex::encode(arkhe_root);
    let beacon_root_hex = hex::encode(beacon_root);
    let exec_sibling_hex = hex::encode(exec_sibling);
    let finality_sibling_hex = hex::encode(finality_sibling);
    let attested_parent_hex = hex::encode(attested_header.parent_root);
    let attested_state_hex = hex::encode(attested_header.state_root);
    let attested_body_hex = hex::encode(attested_header.body_root);
    let bits_hex = hex::encode(&bits);
    let sig_hex = hex::encode(agg_sig);
    let acct_node_hex = hex::encode(&account_proof[0]);
    let stor_node_hex = hex::encode(&storage_proof[0]);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..24 {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let authed = req.contains("Authorization: Bearer eth-secret-token")
                || req.contains("X-API-Key: eth-api-key");
            if !authed {
                let resp =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
                continue;
            }
            let body = if req.contains("eth_getBlockByNumber") && req.contains("finalized") {
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{exec_number:x}","hash":"0x{exec_hash_hex}","stateRoot":"0x{state_root_hex}"}}}}"#
                )
            } else if req.contains("eth_getBlockByNumber") {
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{exec_hash_hex}"}}}}"#)
            } else if req.contains("arkhe_getFinalizedHeader") {
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"slot":9000001,"beaconBlockRoot":"0x{beacon_root_hex}","executionNumber":{exec_number},"executionHash":"0x{exec_hash_hex}","stateRoot":"0x{state_root_hex}","attestedHeader":{{"slot":9000064,"proposerIndex":7,"parentRoot":"0x{attested_parent_hex}","stateRoot":"0x{attested_state_hex}","bodyRoot":"0x{attested_body_hex}"}},"syncCommitteeBits":"0x{bits_hex}","syncCommitteeSignature":"0x{sig_hex}","attestedParticipants":{signers},"committeeSize":{committee_size},"finalityLeafIndex":0,"finalityBranch":["0x{finality_sibling_hex}"],"executionLeafIndex":0,"executionBranch":["0x{exec_sibling_hex}"]}}}}"#
                )
            } else if req.contains("eth_getProof") {
                format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"storageHash":"0x{storage_hash_hex}","accountProof":["0x{acct_node_hex}"],"storageProof":[{{"value":"0x{arkhe_root_hex}","proof":["0x{stor_node_hex}"]}}]}}}}"#
                )
            } else {
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method"}}"#.to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
        }
    });

    let cited = node
        .cite_ethereum_execution(
            1,
            EthereumExecutionId {
                number: exec_number,
                hash: exec_hash,
            },
        )
        .unwrap();
    assert!(!cited.settled);
    assert!(cited.proof_digest.is_none());

    // Unauthenticated RPC fails closed with GatewayAuth.
    let unauth_rpc = HttpExecutionRpc::new(format!("http://127.0.0.1:{port}"))
        .with_anchor_storage(contract, storage_key);
    assert_eq!(
        node.confirm_ethereum_execution(1, &unauth_rpc, Some(&trust_anchor))
            .unwrap_err(),
        ChainError::GatewayAuth
    );

    // Authenticated RPC without a pinned trust anchor fails closed.
    let authed_rpc = HttpExecutionRpc::new(format!("http://127.0.0.1:{port}"))
        .with_bearer_token("eth-secret-token")
        .with_anchor_storage(contract, storage_key);
    assert_eq!(
        node.confirm_ethereum_execution(1, &authed_rpc, None)
            .unwrap_err(),
        ChainError::EthereumProof("missing_trust_anchor")
    );

    // API-key authenticated RPC also works.
    let api_key_rpc = HttpExecutionRpc::new(format!("http://127.0.0.1:{port}"))
        .with_api_key("X-API-Key", "eth-api-key");
    assert_eq!(api_key_rpc.execution_hash(exec_number).unwrap(), exec_hash);

    // Authenticated RPC with pinned trust anchor verifies BLS12-381 + SSZ + MPT proof and persists settled: true.
    let settled = node
        .confirm_ethereum_execution(1, &authed_rpc, Some(&trust_anchor))
        .unwrap();
    assert!(settled.confirmed);
    assert!(settled.settled);
    assert!(settled.proof_digest.is_some());
    assert!(std::fs::read(&path).unwrap().starts_with(b"AKGCHN12"));
    drop(node);

    // Reload from disk and verify settled: true and proof_digest persist.
    let reopened = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    let loaded = reopened.ethereum_citation(1).unwrap().unwrap();
    assert!(loaded.settled);
    assert!(loaded.confirmed);
    assert_eq!(loaded.proof_digest, settled.proof_digest);
    drop(reopened);
    let _ = std::fs::remove_file(&path);

    // Verify cite_ethereum_execution_with_proof directly with real BLS12-381 proof and reject forged proof.
    let node2 = common::node();
    node2
        .ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node2.propose_and_seal_block(TS).unwrap();
    let proof = EthereumSettlementProof {
        finalized_header: FinalizedExecutionHeader {
            slot: 9_000_001,
            beacon_block_root: beacon_root,
            execution_number: exec_number,
            execution_hash: exec_hash,
            state_root,
            attested_header,
            attested_participants: signers as u32,
            committee_size: committee_size as u32,
            sync_committee_bits: bits,
            sync_committee_signature: agg_sig,
            finality_branch: vec![finality_sibling],
            finality_leaf_index: 0,
            execution_branch: vec![exec_sibling],
            execution_leaf_index: 0,
        },
        storage_proof: EthStorageProof {
            address: contract,
            storage_key,
            storage_value: arkhe_root,
            account_proof,
            storage_hash,
            storage_proof,
        },
    };
    let mut forged = proof.clone();
    forged.finalized_header.sync_committee_signature = [0u8; 96];
    assert!(matches!(
        node2
            .cite_ethereum_execution_with_proof(
                1,
                EthereumExecutionId {
                    number: exec_number,
                    hash: exec_hash,
                },
                &forged,
                &trust_anchor,
            )
            .unwrap_err(),
        ChainError::EthereumProof(_)
    ));
    assert!(node2.ethereum_citation(1).unwrap().is_none());

    let direct = node2
        .cite_ethereum_execution_with_proof(
            1,
            EthereumExecutionId {
                number: exec_number,
                hash: exec_hash,
            },
            &proof,
            &trust_anchor,
        )
        .unwrap();
    assert!(direct.settled);
    assert_eq!(direct.proof_digest, Some(proof.digest()));

    // Custom TLS root CA PEM is forwarded to post_json_with_config (malformed PEM fails closed).
    let tls_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _ = tls_listener.accept();
    });
    let bad_ca_rpc = HttpExecutionRpc::new(format!("https://127.0.0.1:{tls_port}"))
        .with_root_ca_pem(b"not-a-valid-pem-cert".to_vec());
    assert_eq!(
        bad_ca_rpc.execution_hash(exec_number).unwrap_err(),
        ChainError::GatewayAuth
    );
}

fn serve_raw(response: String) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf = [0u8; 4096];
        let _ = std::io::Read::read(&mut sock, &mut buf);
        let _ = std::io::Write::write_all(&mut sock, response.as_bytes());
    });
    format!("http://127.0.0.1:{port}")
}
