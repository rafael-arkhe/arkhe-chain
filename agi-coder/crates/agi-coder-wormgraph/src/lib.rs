//! An append-only in-process and WAL-durable MMR. External anchoring remains an adapter.
pub mod durable;
pub mod mmr;
pub mod transparency;
pub use durable::{DurableWormGraph, DurableWormGraphError};
pub use mmr::*;
pub use transparency::{accept_external_witness, local_checkpoint, transparency_status};
