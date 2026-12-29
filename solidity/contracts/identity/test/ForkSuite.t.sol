// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {ICeremony} from "../../ceremony/ICeremony.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {IdentityRegistry} from "../IdentityRegistry.sol";
import {TestNodes} from "./TestNodes.sol";

/// @notice A deployed registry on a fork of `FORK_RPC_URL`. Its Proof Verifier stays in place, its
///         `quote` and `verify` mocked, so no proof is needed.
abstract contract ForkSuite is Test {
    IdentityRegistry registry;
    IProofVerifier proofVerifier;

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    uint16 constant V1 = 1;
    uint256 constant QUOTE = 0.002 ether;

    /// The address in `variable`, on the fork; skips the test and gives zero unless it and
    /// `FORK_RPC_URL` are set.
    function _forkedProxy(string memory variable) internal returns (address proxy) {
        string memory rpc = vm.envOr("FORK_RPC_URL", string(""));
        proxy = vm.envOr(variable, address(0));
        if (bytes(rpc).length == 0 || proxy == address(0)) {
            vm.skip(true);
            return address(0);
        }
        vm.createSelectFork(rpc);
    }

    /// Binds go through `registry_`, each quoted at QUOTE.
    function _useRegistry(IdentityRegistry registry_) internal {
        registry = registry_;
        proofVerifier = registry_.proofVerifier();
        vm.mockCall(address(proofVerifier), abi.encodeCall(IProofVerifier.quote, (X, V1)), abi.encode(QUOTE));
    }

    /// The payload `n` and the claim the mocked Proof Verifier returns for it: `binder`'s id `id`
    /// with `handle`, observed now.
    function _claimed(uint256 n, address binder, uint256 id, string memory handle)
        internal
        returns (bytes memory payload, ICeremony.VerifiedClaim memory claimed)
    {
        payload = abi.encode("fork payload", n);
        claimed = ICeremony.VerifiedClaim({
            sessionId: keccak256(abi.encode("fork session", n, block.number)),
            operationDomain: registry.OPERATION_DOMAIN(),
            transactionData: abi.encode(binder),
            ceremonyVersion: 1,
            clientIdentifier: "fork",
            idNode: TestNodes.idNode(X, vm.toString(id)),
            handleNode: TestNodes.handleNode(X, handle),
            metadataObservedAt: uint64(block.timestamp)
        });
        vm.mockCall(
            address(proofVerifier), abi.encodeCall(IProofVerifier.verify, (X, V1, payload)), abi.encode(claimed)
        );
        vm.mockCall(
            address(proofVerifier), abi.encodeCall(IProofVerifier.quoteFor, (X, V1, payload)), abi.encode(QUOTE)
        );
    }
}
