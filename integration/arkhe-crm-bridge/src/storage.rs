use crate::{
    v2::{self, Bundle, Checkpoint, Policy, Request},
    witness::{ExternalCheckpointWitness, WitnessCheckpoint},
};
use anyhow::{ensure, Context, Result};
use arkhe_verify_core::mmr::Mmr;
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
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

pub struct Store {
    connection: Connection,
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
        if let Some((json, hash)) = tx
            .query_row(
                "SELECT bundle, event_hash FROM bridge_events WHERE event_id = ?1",
                [&request.event.event_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
        {
            let saved: Bundle = serde_json::from_str(&json)?;
            v2::verify(&saved, policy)?;
            ensure!(
                saved.request.event.event_id == request.event.event_id && saved.record_hash == hash,
                "journal identity mismatch"
            );
            ensure!(
                hash == event_hash && saved.request.signature == request.signature,
                "replay conflict: event_id already used"
            );
            tx.commit()?;
            return Ok(saved);
        }
        let mut mmr = Mmr::new();
        let mut previous = "00".repeat(32);
        let mut last_time = 0;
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
                    sequence == mmr.leaf_count() + 1 && saved.checkpoint.leaf_count == sequence,
                    "journal sequence mismatch"
                );
                ensure!(
                    saved.request.event.event_id == id && saved.record_hash == hash,
                    "journal identity mismatch"
                );
                ensure!(
                    saved.checkpoint.previous_checkpoint_hash == previous
                        && saved.checkpoint.issued_at >= last_time,
                    "broken checkpoint chain"
                );
                advance_and_verify_mmr(&mut mmr, &v2::bytes32(&hash)?, &saved.checkpoint.root)?;
                previous = saved.checkpoint.hash()?;
                last_time = saved.checkpoint.issued_at;
            }
        }
        request.fresh_at(policy, now)?;
        ensure!(now >= last_time, "bridge clock moved backwards");
        mmr.append(v2::bytes32(&event_hash)?);
        let root = mmr.root();
        let proof = mmr.generate_proof(mmr.len() - 1)?;
        let checkpoint = Checkpoint {
            schema: 2,
            log_id: policy.log_id.clone(),
            root: hex::encode(root),
            leaf_count: mmr.leaf_count(),
            previous_checkpoint_hash: previous,
            issued_at: now,
            policy_hash,
        };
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
