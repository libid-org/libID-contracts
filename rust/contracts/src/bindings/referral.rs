//! Bindings for the referral splitters (`solidity/contracts/referral/`), read
//! from the compiled artifacts: the fee receiver of every bind through one,
//! which sends a referral's share to the referrer's handle through the escrow
//! and the rest to the treasury. `ReferralSplitter` takes exactly its fee and
//! logs `Referred` for a share above zero; the upgradeable `ReferralSplitterV2`
//! also takes a waived fee of one wei and the price of any discount its owner
//! allows, and logs `BindFee` for every bind, with `DiscountedBind` beside a
//! discounted one.

#[expect(
    clippy::too_many_arguments,
    missing_docs,
    reason = "`alloy::sol!` writes this code from the ABI"
)]
mod inner {
    alloy::sol!(
        #[sol(rpc, all_derives)]
        ReferralSplitter,
        concat!(env!("OUT_DIR"), "/abi/ReferralSplitter.json")
    );
    alloy::sol!(
        #[sol(rpc, all_derives)]
        ReferralSplitterV2,
        concat!(env!("OUT_DIR"), "/abi/ReferralSplitterV2.json")
    );
}

/// `referral/ReferralSplitter.sol`.
pub use inner::ReferralSplitter;
/// `referral/ReferralSplitterV2.sol`.
pub use inner::ReferralSplitterV2;
