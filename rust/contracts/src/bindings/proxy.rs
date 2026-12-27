//! Proxy plumbing shared by every proxied contract, read from OpenZeppelin's
//! compiled artifacts: the ERC1967 proxy constructor and the UUPS upgrade
//! entrypoint.

mod erc1967_proxy {
    alloy::sol!(
        #[sol(rpc, all_derives)]
        ERC1967Proxy,
        concat!(env!("OUT_DIR"), "/abi/ERC1967Proxy.json")
    );
}

mod uups {
    alloy::sol!(
        #[sol(rpc, all_derives)]
        IUUPSUpgradeable,
        concat!(env!("OUT_DIR"), "/abi/UUPSUpgradeable.json")
    );
}

/// OpenZeppelin `ERC1967Proxy`, deployed with the implementation address and
/// the ABI-encoded initializer calldata.
pub use erc1967_proxy::ERC1967Proxy;
/// OpenZeppelin `UUPSUpgradeable`: the upgrade surface every proxied contract
/// here exposes.
pub use uups::IUUPSUpgradeable;
