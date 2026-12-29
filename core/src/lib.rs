//! Voting protocol prototype. See PROTOCOL.md for the design and its limits.
//! Not for real elections: nobody outside this project has reviewed it.

pub mod ballot;
pub mod base;
pub mod blindrsa;
pub mod election;
pub mod elgamal;
pub mod log;
pub mod record;
pub mod roles;
pub mod shuffle;
pub mod verify;
#[cfg(target_arch = "wasm32")]
pub mod wasm;
