//! The wallet error route a relayer decodes an onboarding batch's reverts
//! with.

use alloy::{
    primitives::*,
    sol_types::SolValue,
};
use libid_contracts::WalletRegistryError;

/// The onboarding batch's claim from an empty escrow, its bind, the bind's
/// fee and a discount fail on the wallet route, by name and the contracts that declare it.
#[test]
fn escrow_and_registry_refusals_decode_on_the_wallet_route() {
    let hash = B256::repeat_byte(0xe2).abi_encode();
    let fees = (U256::from(1), U256::from(2)).abi_encode_params();
    let discount = (1u16, U256::from(2)).abi_encode_params();
    for (signature, args, contracts) in [
        ("NothingHeld(bytes32)", &hash, &["HandleEscrow"][..]),
        ("NotYourHandle(bytes32)", &hash, &["IdentityRegistry"]),
        (
            "WrongBindFee(uint256,uint256)",
            &fees,
            &["ReferralSplitter", "ReferralSplitterV2"],
        ),
        (
            "DiscountShareIsZero(uint16,uint256)",
            &discount,
            &["ReferralSplitterV2"],
        ),
    ] {
        let mut data = keccak256(signature)[..4].to_vec();
        data.extend(args);
        let error = WalletRegistryError::decode(&data).expect(signature);
        assert_eq!(error.signature(), signature);
        assert_eq!(error.contracts(), contracts);
    }
}
