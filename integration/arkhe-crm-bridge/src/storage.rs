use crate::{
    v2::{self, Bundle, Checkpoint, Policy, Request},
    witness::{ExternalCheckpointWitness, WitnessCheckpoint},
};
use anyhow::{ensure, Context, Result};
use arkhe_verify_core::mmr::Mmr;
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{path::Path, sync::Arc, time::Duration};

/// Avança a MMR incrementalmente com `hash` e verifica se a raiz corresponde a `expected_root`.
pub fn advance_and_verify_mmr(mmr: &mut Mmr, hash: &[u8; 32], expected_root: &str) -> Result<()> {
    mmr.append(*hash);
    let root = mmr.root();
    ensure!(hex::encode(root) == expected_root, "journal root mismatch");
    Ok(())
}

fn latest_local_checkpoint(connection: &Connection) -> Result<Option<WitnessCheckpoint>> {
    let row: Option<(i64, String)> = connection
        .query_row(
            "SELECT sequence, bundle FROM bridge_events ORDER BY sequence DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((sequence, json)) => {
            let epoch = u64::try_from(sequence).context("negative journal sequence")?;
            let saved: Bundle = serde_json::from_str(&json)?;
            ensure!(
                saved.checkpoint.leaf_count == epoch,
                "journal sequence mismatch"
            );
            Ok(Some(WitnessCheckpoint::from_checkpoint(&saved.checkpoint)))
        }
    }
}

fn verify_witness_state(
    witness: Option<&Arc<dyn ExternalCheckpointWitness>>,
    connection: &Connection,
) -> Result<()> {
    if let Some(witness) = witness {
        let local = latest_local_checkpoint(connection)?;
        witness.verify_monotonicity(local.as_ref())?;
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct VerifiedJournalState {
    pub(crate) mmr: Mmr,
    pub(crate) leaf_count: u64,
    pub(crate) last_checkpoint_hash: String,
    pub(crate) last_issued_at: u64,
    pub(crate) policy_hash: String,
    pub(crate) data_version: i64,
}

/// Valida integralmente o journal persistido em `O(N)` incremental via `advance_and_verify_mmr`.
pub(crate) fn verify_full_journal(
    tx: &Transaction<'_>,
    policy: &Policy,
) -> Result<VerifiedJournalState> {
    let policy_hash = policy.hash()?;
    let data_version: i64 = tx.pragma_query_value(None, "data_version", |r| r.get(0))?;
    let mut mmr = Mmr::new();
    let mut leaf_count = 0u64;
    let mut last_checkpoint_hash = "00".repeat(32);
    let mut last_issued_at = 0u64;

    {
        let mut statement = tx.prepare(
            "SELECT sequence, event_id, event_hash, bundle FROM bridge_events ORDER BY sequence",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (sequence, id, hash, json) = row?;
            let sequence = u64::try_from(sequence).context("negative journal sequence")?;
            let saved: Bundle = serde_json::from_str(&json)?;
            v2::verify(&saved, policy)?;
            ensure!(
                sequence == leaf_count + 1 && saved.checkpoint.leaf_count == sequence,
                "journal sequence mismatch"
            );
            ensure!(
                saved.request.event.event_id == id && saved.record_hash == hash,
                "journal identity mismatch"
            );
            ensure!(
                saved.checkpoint.previous_checkpoint_hash == last_checkpoint_hash
                    && saved.checkpoint.issued_at >= last_issued_at,
                "broken checkpoint chain"
            );
            advance_and_verify_mmr(&mut mmr, &v2::bytes32(&hash)?, &saved.checkpoint.root)?;
            leaf_count = sequence;
            last_checkpoint_hash = saved.checkpoint.hash()?;
            last_issued_at = saved.checkpoint.issued_at;
        }
    }

    Ok(VerifiedJournalState {
        mmr,
        leaf_count,
        last_checkpoint_hash,
        last_issued_at,
        policy_hash,
        data_version,
    })
}

fn cached_state_matches_tail(tx: &Transaction<'_>, state: &VerifiedJournalState) -> Result<bool> {
    let tail: Option<(i64, String)> = tx
        .query_row(
            "SELECT sequence, bundle FROM bridge_events ORDER BY sequence DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match tail {
        None => Ok(state.leaf_count == 0
            && state.last_checkpoint_hash == "00".repeat(32)
            && state.last_issued_at == 0),
        Some((sequence, json)) => {
            let Ok(sequence) = u64::try_from(sequence) else {
                return Ok(false);
            };
            if sequence != state.leaf_count {
                return Ok(false);
            }
            let Ok(saved) = serde_json::from_str::<Bundle>(&json) else {
                return Ok(false);
            };
            let Ok(checkpoint_hash) = saved.checkpoint.hash() else {
                return Ok(false);
            };
            Ok(saved.checkpoint.leaf_count == state.leaf_count
                && saved.checkpoint.issued_at == state.last_issued_at
                && saved.checkpoint.policy_hash == state.policy_hash
                && checkpoint_hash == state.last_checkpoint_hash)
        }
    }
}

pub struct Store {
    connection: Connection,
    state: Option<VerifiedJournalState>,
    witness: Option<Arc<dyn ExternalCheckpointWitness>>,
}
impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS bridge_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy_hash TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS bridge_events (
                sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
                event_hash TEXT NOT NULL, bundle TEXT NOT NULL);",
        )?;
        Ok(Self {
            connection,
            state: None,
            witness: None,
        })
    }

    /// Abre o banco SQLite e valida fail-closed a monotonicidade `(epoch, root_hash)`
    /// contra a testemunha externa informada antes de permitir qualquer operação.
    pub fn open_with_witness(
        path: &Path,
        witness: Arc<dyn ExternalCheckpointWitness>,
    ) -> Result<Self> {
        Self::open(path)?.with_witness(witness)
    }

    /// Associa uma testemunha externa a um `Store` já aberto, validando imediatamente
    /// a monotonicidade `(epoch, root_hash)` em modo fail-closed.
    pub fn with_witness(mut self, witness: Arc<dyn ExternalCheckpointWitness>) -> Result<Self> {
        verify_witness_state(Some(&witness), &self.connection)?;
        self.witness = Some(witness);
        Ok(self)
    }

    /// Commit event, replay key and response atomically; exact retries return the saved response.
    pub fn anchor(
        &mut self,
        request: Request,
        policy: &Policy,
        key: &SigningKey,
        now: u64,
    ) -> Result<Bundle> {
        request.authenticate(policy)?;
        ensure!(
            v2::public_key(key) == policy.bridge_public_key,
            "wrong bridge signing key"
        );
        let policy_hash = policy.hash()?;
        let event_hash = request.event.hash()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_witness_state(self.witness.as_ref(), &tx)?;
        let pinned: Option<String> = tx
            .query_row(
                "SELECT policy_hash FROM bridge_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(pinned) = pinned {
            ensure!(
                pinned == policy_hash,
                "policy migration requires explicit separate procedure"
            );
        } else {
            tx.execute("INSERT INTO bridge_meta VALUES (1, ?1)", [&policy_hash])?;
        }
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT bundle, event_hash FROM bridge_events WHERE event_id = ?1",
                [&request.event.event_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((json, saved_hash)) = existing {
            let saved: Bundle = serde_json::from_str(&json)?;
            v2::verify(&saved, policy)?;
            ensure!(
                saved.request.event.event_id == request.event.event_id
                    && saved.record_hash == saved_hash,
                "journal identity mismatch"
            );
            ensure!(
                saved_hash == event_hash && saved.request.signature == request.signature,
                "replay conflict: event_id already used"
            );
            tx.commit()?;
            return Ok(saved);
        }
        let data_version: i64 = tx.pragma_query_value(None, "data_version", |r| r.get(0))?;
        let mut state = match self.state.as_ref() {
            Some(cached)
                if cached.policy_hash == policy_hash
                    && cached.data_version == data_version
                    && cached_state_matches_tail(&tx, cached)? =>
            {
                cached.clone()
            }
            _ => verify_full_journal(&tx, policy)?,
        };
        request.fresh_at(policy, now)?;
        ensure!(now >= state.last_issued_at, "bridge clock moved backwards");
        let leaf_index = usize::try_from(state.mmr.append(v2::bytes32(&event_hash)?))
            .context("journal leaf index overflow")?;
        let root = state.mmr.root();
        let proof = state.mmr.generate_proof(leaf_index)?;
        let next_leaf_count = state.mmr.leaf_count();
        let checkpoint = Checkpoint {
            schema: 2,
            log_id: policy.log_id.clone(),
            root: hex::encode(root),
            leaf_count: next_leaf_count,
            previous_checkpoint_hash: state.last_checkpoint_hash,
            issued_at: now,
            policy_hash: policy_hash.clone(),
        };
        let next_checkpoint_hash = checkpoint.hash()?;
        let checkpoint_signature = checkpoint.sign(key)?;
        let bundle = Bundle {
            schema: 2,
            request,
            record_hash: event_hash,
            checkpoint,
            checkpoint_signature,
            proof,
        };
        v2::verify(&bundle, policy)?;
        let sequence =
            i64::try_from(bundle.checkpoint.leaf_count).context("journal sequence overflow")?;
        tx.execute(
            "INSERT INTO bridge_events VALUES (?1, ?2, ?3, ?4)",
            params![
                sequence,
                bundle.request.event.event_id,
                bundle.record_hash,
                serde_json::to_string(&bundle)?
            ],
        )?;
        if let Some(witness) = &self.witness {
            witness.record_checkpoint(&WitnessCheckpoint::from_checkpoint(&bundle.checkpoint))?;
        }
        tx.commit()?;
        state.leaf_count = next_leaf_count;
        state.last_checkpoint_hash = next_checkpoint_hash;
        state.last_issued_at = now;
        state.policy_hash = policy_hash;
        state.data_version = data_version;
        self.state = Some(state);
        Ok(bundle)
    }
    pub fn export(&self, event_id: &str, policy: &Policy) -> Result<Bundle> {
        verify_witness_state(self.witness.as_ref(), &self.connection)?;
        let json: String = self
            .connection
            .query_row(
                "SELECT bundle FROM bridge_events WHERE event_id=?1",
                [event_id],
                |r| r.get(0),
            )
            .optional()?
            .context("event not found")?;
        let bundle = serde_json::from_str(&json)?;
        v2::verify(&bundle, policy)?;
        ensure!(
            bundle.request.event.event_id == event_id,
            "export identity mismatch"
        );
        Ok(bundle)
    }
}
