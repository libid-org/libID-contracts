//! Bindings for the deterministic deployment factory
//! (`solidity/contracts/factory/`), read from the compiled artifact.

mod inner {
    alloy::sol!(
        #[sol(rpc, all_derives)]
        LibidFactory,
        concat!(env!("OUT_DIR"), "/abi/LibidFactory.json")
    );
}

/// `factory/LibidFactory.sol`. Every protocol proxy is deployed through it via
/// CREATE3 with `salt = keccak256(bytes(name))`, so its address is a function
/// of (factory address, name) only; the factory lives at the same address on
/// every chain (see [`crate::factory`]).
pub use inner::LibidFactory;
