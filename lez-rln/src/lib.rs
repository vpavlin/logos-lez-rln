//! Host-side library for the RLN (Rate Limiting Nullifier) zkVM programs.
//!
//! Companion code lives in two other places:
//! - `methods/guest/src/bin/` — zkVM guest programs compiled to RISC-V: `incremental_merkle_tree`
//!   (storage) and `rln_registration` (control).
//! - `src/bin/` — host CLIs (`run_setup`, `register_member`, `run_rln_proof`) that drive a live
//!   sequencer using the helpers in this library.

pub mod fr_bytes;
pub mod merkle_tree;
pub mod proof_circuit;
pub mod rln;
pub mod spel_seeds;
pub mod voucher;

#[cfg(all(test, feature = "rc5-state-tests"))]
mod cycle_harness;
#[cfg(all(test, feature = "rc5-state-tests"))]
mod state_tests;
