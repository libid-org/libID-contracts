//! Typed bindings, embedded forge artifacts, and deploy/upgrade helpers for
//! the libid identity stack. Every helper takes a provider already wired with
//! a wallet.
//!
//! - [`bindings`] — `alloy::sol!` bindings, read from the compiled ABIs, for
//!   every contract a consumer talks to.
//! - [`artifacts`] — creation bytecode of every deployable contract, embedded
//!   at compile time ([`Artifacts::embedded`]) or read from a forge `out/`
//!   tree ([`Artifacts::from_dir`]).
//! - [`deploy`] — deploy and upgrade over any alloy
//!   [`Provider`](alloy::providers::Provider): plain deploys, constructor
//!   args, ERC1967 proxies and UUPS upgrades.
//! - [`landed`] — an RPC client layer that reads every state after a
//!   receipt at that receipt's block, and the retry of a backend without it,
//!   which sends each transaction once.
//! - [`factory`] — install the canonical cross-network factory and its
//!   keyless CREATE2 deployer where missing, and deploy protocol proxies
//!   through it at name-derived CREATE3 addresses.
//! - [`platform_verifier`] — the Platform Verifier initializer, checked
//!   against its platform's circuit and `PlatformVerifierBase`'s rules.
//! - [`bind_error`] — a refused `bind` or wallet link or login, decoded by name.
//! - [`operation_list`] — the transaction data of one ceremony authorizing
//!   several Consumers' operations.
//! - [`circuits`] — the ceremony circuits' vendored UltraHonk verifiers:
//!   which circuit a platform proves under, and the deploy of its verifier.
//! - [`gas`] — what a simulation of a signed batch leaves out, from the
//!   wallet's gas snapshot.
//! - [`wallet_target`] — whether the wallet contracts vouch for an address.
//! - `testing` (feature `testing`) — a stand-in Platform Verifier for a
//!   consumer's tests: its binding, payload and deploy, and the wallet stack
//!   on it.

#![deny(dead_code)]
#![deny(missing_docs)]

pub mod artifacts;
pub mod bind_error;
#[rustfmt::skip]
mod bind_route;
pub mod bindings;
pub mod circuits;
pub mod deploy;
mod error;
pub mod factory;
pub mod gas;
pub mod landed;
pub mod operation_list;
pub mod platform_verifier;
#[cfg(feature = "testing")]
pub mod testing;
pub mod wallet_target;

pub use artifacts::Artifacts;
pub use bind_error::{
    BindError,
    WalletRegistryError,
};
pub use error::{
    Error,
    Result,
};
