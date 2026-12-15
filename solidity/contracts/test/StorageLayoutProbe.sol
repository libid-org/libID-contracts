// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CeremonyProofVerifier} from "../ceremony/CeremonyProofVerifier.sol";
import {JwtRootsBase} from "../ceremony/JwtRootsBase.sol";
import {NotaryService} from "../ceremony/NotaryService.sol";
import {OidcPlatformVerifierBase} from "../ceremony/OidcPlatformVerifierBase.sol";
import {PlatformVerifierBase} from "../ceremony/PlatformVerifierBase.sol";
import {HandleEscrow} from "../escrow/HandleEscrow.sol";
import {IdentityRegistry} from "../identity/IdentityRegistry.sol";
import {ReferralSplitterV2} from "../referral/ReferralSplitterV2.sol";
import {WalletFactory} from "../wallet/WalletFactory.sol";
import {WalletRegistry} from "../wallet/WalletRegistry.sol";
import {WalletStorage} from "../wallet/WalletStorage.sol";

/// @notice Holds each upgradeable contract's namespaced struct as an ordinary
///         state variable, so the compiler's storage layout lists its fields.
///
/// @dev `forge inspect <Contract> storageLayout` is empty for these
///      contracts: every field they keep is under an ERC-7201 root, which the
///      layout output does not describe. Declared here, each struct's fields
///      come out with their slots and offsets relative to that root, and
///      `scripts/check-storage-layout.py` compares them with the snapshots
///      committed beside each contract. Never deployed; nothing calls it.
contract StorageLayoutProbe {
    CeremonyProofVerifier.ProofVerifierStorage internal ceremonyProofVerifier;
    NotaryService.NotaryServiceStorage internal notaryService;
    JwtRootsBase.JwtRootsStorage internal jwtRoots;
    PlatformVerifierBase.PlatformVerifierStorage internal platformVerifier;
    OidcPlatformVerifierBase.OidcStorage internal oidcPlatformVerifier;
    HandleEscrow.HandleEscrowStorage internal handleEscrow;
    IdentityRegistry.IdentityRegistryStorage internal identityRegistry;
    ReferralSplitterV2.ReferralSplitterStorage internal referralSplitter;
    WalletStorage.WalletState internal webWallet;
    WalletFactory.WalletFactoryStorage internal walletFactory;
    WalletRegistry.WalletRegistryStorage internal walletRegistry;
}
