//! Bindings for the handle escrow (`solidity/contracts/escrow/`), read from the
//! compiled artifact: value held against a handle node until its holder claims
//! it, refundable by its sender from its `refundableAt` until then.

#[expect(
    clippy::too_many_arguments,
    missing_docs,
    non_camel_case_types,
    unused_attributes,
    reason = "`alloy::sol!` writes this code from the ABI"
)]
mod inner {
    alloy::sol!(
        #[sol(rpc, all_derives)]
        HandleEscrow,
        "abi/HandleEscrow.json"
    );
}

#[expect(
    clippy::too_many_arguments,
    missing_docs,
    non_camel_case_types,
    unused_attributes,
    reason = "`alloy::sol!` writes this code from the ABI"
)]
mod legacy_events {
    alloy::sol!(
        #[sol(all_derives)]
        IHandleEscrowLegacyEvents,
        "abi/IHandleEscrowLegacyEvents.json"
    );
}

/// `escrow/HandleEscrow.sol`.
pub use inner::HandleEscrow;
/// `escrow/IHandleEscrowLegacyEvents.sol`: `Deposited` and `Forwarded` without
/// a `source`, as proxies upgraded from older code logged them. A log reader
/// decodes these beside [`HandleEscrow`]'s.
pub use legacy_events::IHandleEscrowLegacyEvents;

#[cfg(test)]
mod tests {
    use super::IHandleEscrowLegacyEvents::{
        Deposited,
        Forwarded,
    };
    use alloy::{
        primitives::b256,
        sol_types::SolEvent,
    };

    /// The topic0s deployed escrows log before the source.
    #[test]
    fn legacy_events_keep_the_deployed_topics() {
        assert_eq!(
            Deposited::SIGNATURE_HASH,
            b256!("590730108e214366abd2912d060c6195480c59b924619145601d0d07ab14a61d")
        );
        assert_eq!(
            Forwarded::SIGNATURE_HASH,
            b256!("afdf4d834a7c59206d8f48e1bb08e8625d11809b936b1eea92c3333534bdf7c3")
        );
    }
}
