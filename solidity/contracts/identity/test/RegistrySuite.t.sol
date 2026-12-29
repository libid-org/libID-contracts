// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Test} from "forge-std/Test.sol";

import {CeremonyProofVerifier} from "../../ceremony/CeremonyProofVerifier.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {IdentityRegistry} from "../IdentityRegistry.sol";

/// @notice An IdentityRegistry over a real Proof Verifier, each behind its proxy. A suite
///         sets its own clock and registers its own Platform Verifiers.
abstract contract RegistrySuite is Test {
    IdentityRegistry registry;
    CeremonyProofVerifier proofVerifier;

    /// A fresh registry and Proof Verifier on the current chain, `owner_`'s both.
    function _deployRegistry(address owner_) internal {
        registry = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (owner_)))
            )
        );
        proofVerifier = CeremonyProofVerifier(
            address(
                new ERC1967Proxy(
                    address(new CeremonyProofVerifier()), abi.encodeCall(CeremonyProofVerifier.initialize, (owner_))
                )
            )
        );
        vm.prank(owner_);
        registry.setProofVerifier(IProofVerifier(address(proofVerifier)));
    }

    /// `verifier` as version 1 of `platform`, registered by `owner_`.
    function _enable(address owner_, bytes32 platform, address verifier) internal {
        vm.prank(owner_);
        proofVerifier.setVerifier(platform, 1, IPlatformVerifier(verifier));
    }

    /// The holder's name if it is on `platformId`; a name on another platform fails the test.
    function _nameOn(address holder, bytes32 platformId) internal view returns (string memory handle) {
        bytes32 on;
        (on, handle) = registry.primaryHandleOf(holder);
        if (bytes(handle).length == 0) assertEq(on, bytes32(0), "a platform without a name");
        else assertEq(on, platformId, "the name is on another platform");
    }
}
