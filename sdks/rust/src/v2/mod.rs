//! Ratify Protocol v2 (SPEC-v2): strict wire codecs and canonical encodings
//! for all nine signed object codes, typed hybrid signing, the status reducer
//! and security journal, rotation journal, witness and receipt logs,
//! transaction and verification receipts, the ordered live verifier, and the
//! committed-outcome release path.
//!
//! This module is independent of the v1 API and requires the `std` feature.

pub mod constraints;
pub mod context;
pub mod crypto;
pub mod evaluator;
pub mod errors;
pub(crate) mod json;
pub mod limits;
pub mod operation_context;
pub(crate) use crate::tzdb;
pub mod signer;
pub mod wire;

// Key generation lives in the shared crypto module because v1 and v2 use the
// same hybrid key types. It is re-exported here so a v2 caller can import
// everything it needs from `ratify_protocol::v2`.
pub use crate::crypto::{generate_hybrid_keypair, hybrid_keypair_from_seeds};

pub use constraints::*;
pub use context::*;
pub use crypto::*;
pub use evaluator::*;
pub use errors::*;
pub use json::canonical_json_v2;
pub use limits::*;
pub use operation_context::*;
pub use signer::*;
pub use wire::*;

pub mod receipt;
pub mod rotation;
pub mod transaction;
pub mod witness;

pub use receipt::*;
pub use rotation::*;
pub use transaction::*;
pub use witness::*;
pub mod status;
pub use status::*;
pub mod cross_sdk;
pub use cross_sdk::*;
pub mod checkpoint_ack;
pub mod journal;
pub mod journal_snapshot;
/// Preview client of the managed Ratify Verify MCP service; not part of
/// SPEC-v2 conformance.
pub mod mcp;
pub mod reference;
pub mod status_batch;
pub mod status_provenance;
pub mod status_publisher;
pub use checkpoint_ack::*;
pub use journal::*;
pub use journal_snapshot::*;
pub use status_batch::*;
pub use status_provenance::*;
pub use status_publisher::*;
pub mod archival;
pub mod audience;
pub mod authorization;
pub mod challenge_issuance;
pub mod claim_store;
pub mod context_policy;
pub mod evaluation_progress;
pub mod preflight;
pub mod rate_reservation;
pub mod release;
pub mod stream_sequence;
pub mod transaction_verify;
pub mod verify;
pub use archival::*;
pub use audience::*;
pub use authorization::*;
pub use challenge_issuance::*;
pub use claim_store::*;
pub use context_policy::*;
pub use evaluation_progress::*;
pub use preflight::*;
pub use rate_reservation::*;
pub use release::*;
pub use stream_sequence::*;
pub use transaction_verify::*;
pub use verify::*;
