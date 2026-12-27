//! Bindings for the identity registry (`solidity/contracts/identity/`), read
//! from the compiled artifact. Nodes are `SHA256(tag || value)`;
//! `libid_identity` computes them off chain.

#[expect(
    clippy::too_many_arguments,
    reason = "`alloy::sol!` writes this code from the ABI"
)]
mod inner {
    alloy::sol!(
        #[sol(rpc, all_derives, extra_derives(serde::Serialize, serde::Deserialize))]
        IdentityRegistry,
        concat!(env!("OUT_DIR"), "/abi/IdentityRegistry.json")
    );
}

/// `identity/IdentityRegistry.sol`.
pub use inner::IdentityRegistry;
