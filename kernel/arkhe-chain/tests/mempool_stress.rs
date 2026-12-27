mod common;

use arkhe_chain::{
    ChainError, Transaction, GENESIS_ACCOUNT, GENESIS_SUPPLY, MAX_MEMPOOL_PER_SENDER,
};

const TS: u64 = 1_700_000_000;
const FLOOD: u64 = 1_000;

#[test]
fn invalid_flood_stays_out_of_the_mempool() {
    let node = common::node();
    let valid = common::transfer(0, GENESIS_ACCOUNT, "bob", 500);
    node.ingest(valid.clone()).unwrap();

    for nonce in 0..FLOOD {
        let malformed = Transaction {
            nonce,
            sender: "attacker-node".into(),
            recipient: "target-node".into(),
            value: 999_999,
            payload: b"FORCE_REJECT".to_vec(),
            signature_mldsa: vec![0xFF; 64],
            sender_signature: [0u8; 64],
        };
        assert_eq!(
            node.ingest(malformed).unwrap_err(),
            ChainError::BadSignatureLength
        );
        assert_eq!(
            node.ingest(common::rejected_transfer(
                nonce,
                "attacker-node",
                "target-node",
                1
            ))
            .unwrap_err(),
            ChainError::Admission("not-allow")
        );
        assert_eq!(
            node.ingest(valid.clone()).unwrap_err(),
            ChainError::BadNonce
        );
    }

    let mismatched = common::mismatched_subject(&common::transfer(1, GENESIS_ACCOUNT, "bob", 1));
    assert_eq!(
        node.ingest(mismatched).unwrap_err(),
        ChainError::Admission("subject")
    );
    assert_eq!(
        node.ingest(common::transfer(
            0,
            "attacker-node",
            "target-node",
            GENESIS_SUPPLY
        ))
        .unwrap_err(),
        ChainError::InsufficientBalance
    );

    assert_eq!(node.mempool_len().unwrap(), 1);
    assert_eq!(node.balance(GENESIS_ACCOUNT).unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.balance("bob").unwrap(), 0);
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.height().unwrap(), 0);
    assert_eq!(node.mmr_count().unwrap(), 0);

    node.ingest(common::transfer(1, GENESIS_ACCOUNT, "carol", 10))
        .unwrap();
    assert_eq!(node.mempool_len().unwrap(), 2);
    let block = node.propose_and_seal_block(TS).unwrap().block.unwrap();
    assert_eq!(block.transactions.len(), 2);
    assert_eq!(node.balance("bob").unwrap(), 500);
    assert_eq!(node.balance("carol").unwrap(), 10);
    assert_eq!(node.balance(GENESIS_ACCOUNT).unwrap(), GENESIS_SUPPLY - 510);
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.height().unwrap(), 1);
    assert_eq!(node.mmr_count().unwrap(), 2);
    assert_eq!(node.mempool_len().unwrap(), 0);
}

#[test]
fn the_mempool_stops_at_one_thousand_and_a_block_seals_two_hundred_fifty() {
    let tier1_count: u16 = 25;
    let fanout: u16 = 10;
    let tier2_count: u16 = tier1_count * fanout; // 250 senders * 4 txs = 1_000
    let mut tier1 = Vec::with_capacity(tier1_count as usize);
    for index in 0..tier1_count {
        tier1.push(common::fresh_account(index));
    }
    let mut tier2 = Vec::with_capacity(tier2_count as usize);
    for index in 0..tier2_count {
        tier2.push(common::fresh_account(tier1_count + index));
    }
    let mut accounts = common::accounts();
    accounts.extend(tier1.iter().map(|(account, _)| account.clone()));
    accounts.extend(tier2.iter().map(|(account, _)| account.clone()));
    let node = arkhe_chain::ArkheNode::new(
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        accounts,
    )
    .unwrap();

    for (nonce, (account, _)) in tier1.iter().enumerate() {
        node.ingest(common::transfer(
            nonce as u64,
            GENESIS_ACCOUNT,
            &account.id,
            1_000,
        ))
        .unwrap();
    }
    let block1 = node.propose_and_seal_block(TS).unwrap().block.unwrap();
    assert_eq!(block1.transactions.len(), tier1_count as usize);
    assert_eq!(node.height().unwrap(), 1);
    assert_eq!(node.mempool_len().unwrap(), 0);

    for (parent_idx, (parent, parent_seed)) in tier1.iter().enumerate() {
        for child_offset in 0..fanout as usize {
            let (child, _) = &tier2[parent_idx * fanout as usize + child_offset];
            let tx = common::signed_transfer_for_seed(
                parent_seed,
                child_offset as u64,
                &parent.id,
                &child.id,
                50,
            );
            node.ingest(tx).unwrap();
        }
    }
    let block2 = node.propose_and_seal_block(TS + 1).unwrap().block.unwrap();
    assert_eq!(block2.transactions.len(), tier2_count as usize);
    assert_eq!(node.height().unwrap(), 2);
    assert_eq!(node.mempool_len().unwrap(), 0);

    for nonce in 0..4u64 {
        for (account, seed) in &tier2 {
            let tx = common::signed_transfer_for_seed(seed, nonce, &account.id, "bob", 1);
            node.ingest(tx).unwrap();
        }
    }
    assert_eq!(node.mempool_len().unwrap(), 1_000);
    assert_eq!(node.height().unwrap(), 2);

    let (overflow_account, overflow_seed) = &tier1[0];
    let overflow_tx = common::signed_transfer_for_seed(
        overflow_seed,
        fanout as u64,
        &overflow_account.id,
        "bob",
        1,
    );
    assert_eq!(
        node.ingest(overflow_tx).unwrap_err(),
        ChainError::MempoolFull
    );
    assert_eq!(node.mempool_len().unwrap(), 1_000);

    let block = node.propose_and_seal_block(TS + 2).unwrap().block.unwrap();
    assert_eq!(block.transactions.len(), 250);
    assert_eq!(node.mempool_len().unwrap(), 750);
    assert_eq!(node.balance("bob").unwrap(), 250);
    assert_eq!(
        node.balance(GENESIS_ACCOUNT).unwrap(),
        GENESIS_SUPPLY - (tier1_count as u64 * 1_000)
    );
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.height().unwrap(), 3);
    assert_eq!(
        node.mmr_count().unwrap(),
        tier1_count as u64 + tier2_count as u64 + 250
    );
}

#[test]
fn zero_value_flood_cannot_starve_mempool_or_exceed_sender_quota() {
    let (legit_account, legit_seed) = common::fresh_account(1_000);
    let mut accounts = common::accounts();
    accounts.push(legit_account.clone());
    let node = arkhe_chain::ArkheNode::new(
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        accounts,
    )
    .unwrap();

    node.ingest(common::transfer(0, GENESIS_ACCOUNT, &legit_account.id, 500))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    assert_eq!(node.mempool_len().unwrap(), 0);
    assert_eq!(node.balance(&legit_account.id).unwrap(), 500);

    // Zero-balance attacker attempting to flood the mempool with value == 0 transactions
    for attempt in 0..=(MAX_MEMPOOL_PER_SENDER + 16) {
        let recipient = format!("target-{attempt}");
        assert_eq!(
            node.ingest(common::transfer(0, "attacker-node", &recipient, 0))
                .unwrap_err(),
            ChainError::ZeroTransfer
        );
    }
    assert_eq!(node.mempool_len().unwrap(), 0);
    assert_eq!(node.balance("attacker-node").unwrap(), 0);
    assert_eq!(node.balance("target-0").unwrap(), 0);

    // Funded sender hits the explicit per-sender mempool quota
    for offset in 0..MAX_MEMPOOL_PER_SENDER {
        node.ingest(common::transfer(
            1 + offset as u64,
            GENESIS_ACCOUNT,
            "bob",
            1,
        ))
        .unwrap();
    }
    assert_eq!(node.mempool_len().unwrap(), MAX_MEMPOOL_PER_SENDER);
    assert_eq!(
        node.ingest(common::transfer(
            1 + MAX_MEMPOOL_PER_SENDER as u64,
            GENESIS_ACCOUNT,
            "bob",
            1,
        ))
        .unwrap_err(),
        ChainError::SenderMempoolQuotaExceeded
    );
    assert_eq!(node.mempool_len().unwrap(), MAX_MEMPOOL_PER_SENDER);

    // A second legitimate sender retains mempool capacity even while the first sender is at quota
    let legit_tx = common::signed_transfer_for_seed(&legit_seed, 0, &legit_account.id, "carol", 50);
    node.ingest(legit_tx).unwrap();
    assert_eq!(node.mempool_len().unwrap(), MAX_MEMPOOL_PER_SENDER + 1);

    let block = node.propose_and_seal_block(TS + 1).unwrap().block.unwrap();
    assert_eq!(block.transactions.len(), MAX_MEMPOOL_PER_SENDER + 1);
    assert_eq!(node.balance("carol").unwrap(), 50);
    assert_eq!(node.balance(&legit_account.id).unwrap(), 450);
    assert_eq!(node.balance("bob").unwrap(), MAX_MEMPOOL_PER_SENDER as u64);
    assert_eq!(node.supply().unwrap(), GENESIS_SUPPLY);
    assert_eq!(node.mempool_len().unwrap(), 0);
}
