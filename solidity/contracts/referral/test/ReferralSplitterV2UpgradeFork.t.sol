// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {ICeremony} from "../../ceremony/ICeremony.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {ReferralSplitterV2} from "../ReferralSplitterV2.sol";

/// @notice Upgrades a deployed splitter proxy on a fork to this source, with a
///         bind through it before the upgrade and after. The settings the
///         deployed code wrote read back unchanged, no discount is allowed
///         until the owner allows one, and an allowed one is then paid.
/// @dev Runs only with `FORK_RPC_URL` and `FORK_REFERRAL_SPLITTER` set, e.g. a
///      testnet's RPC and its `referral_splitter`. The registry's Proof
///      Verifier stays in place, its `quote` and `verify` mocked, so no proof
///      is needed.
contract ReferralSplitterV2UpgradeForkTest is Test {
    ReferralSplitterV2 splitter;
    IdentityRegistry registry;
    IProofVerifier proofVerifier;

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    uint16 constant V1 = 1;
    uint16 constant HALF = 5_000;
    uint256 constant QUOTE = 0.002 ether;

    address binder = makeAddr("fork binder");

    function setUp() public {
        string memory rpc = vm.envOr("FORK_RPC_URL", string(""));
        address proxy = vm.envOr("FORK_REFERRAL_SPLITTER", address(0));
        if (bytes(rpc).length == 0 || proxy == address(0)) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        splitter = ReferralSplitterV2(proxy);
        registry = IdentityRegistry(address(splitter.REGISTRY()));
        proofVerifier = registry.proofVerifier();
        vm.mockCall(address(proofVerifier), abi.encodeCall(IProofVerifier.quote, (X, V1)), abi.encode(QUOTE));
        vm.deal(binder, 1 ether);
    }

    /// The payload `n`, its claim mocked: the binder's id `n` with handle `forksplit<n>`, observed now.
    function _payload(uint256 n) private returns (bytes memory payload) {
        payload = abi.encode("fork payload", n);
        ICeremony.VerifiedClaim memory claimed = ICeremony.VerifiedClaim({
            sessionId: keccak256(abi.encode("fork session", n, block.number)),
            operationDomain: registry.OPERATION_DOMAIN(),
            transactionData: abi.encode(binder),
            ceremonyVersion: 1,
            clientIdentifier: "fork",
            idNode: TestNodes.idNode(X, vm.toString(9_100_000_000 + n)),
            handleNode: TestNodes.handleNode(X, string.concat("forksplit", vm.toString(n))),
            metadataObservedAt: uint64(block.timestamp)
        });
        vm.mockCall(
            address(proofVerifier), abi.encodeCall(IProofVerifier.verify, (X, V1, payload)), abi.encode(claimed)
        );
        vm.mockCall(
            address(proofVerifier), abi.encodeCall(IProofVerifier.quoteFor, (X, V1, payload)), abi.encode(QUOTE)
        );
    }

    /// The binder binds payload `n` through the splitter, paying `paid` with no referral.
    function _bind(uint256 n, uint256 paid) private {
        bytes memory payload = _payload(n);
        vm.prank(binder);
        registry.bindWithFeeCall{value: QUOTE + paid}(X, V1, payload, "", false, paid, address(splitter), "");
    }

    function _settings() private view returns (bytes memory) {
        return
            abi.encode(
                splitter.owner(), splitter.pendingOwner(), splitter.treasury(), splitter.shareBps(), splitter.fee()
            );
    }

    function test_anUpgradeKeepsTheSettingsAndTakesAnAllowedDiscount() public {
        address treasury = splitter.treasury();
        address owner = splitter.owner();
        uint256 fee = splitter.fee();
        uint256 paidIn = treasury.balance;
        _bind(1, fee);
        assertEq(treasury.balance - paidIn, fee);
        bytes memory before = _settings();

        ReferralSplitterV2 impl = new ReferralSplitterV2(splitter.REGISTRY(), splitter.ESCROW());
        vm.prank(owner);
        splitter.upgradeToAndCall(address(impl), "");
        assertEq(address(uint160(uint256(vm.load(address(splitter), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(impl));
        assertEq(_settings(), before, "the upgrade changed what the splitter reads");
        assertEq(splitter.discounts().length, 0);

        uint256 half = (fee * HALF + 9_999) / 10_000;
        bytes memory payload = _payload(2);
        vm.prank(binder);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.WrongBindFee.selector, fee, half));
        registry.bindWithFeeCall{value: QUOTE + half}(X, V1, payload, "", false, half, address(splitter), "");

        vm.prank(owner);
        splitter.allowDiscount(HALF);
        assertEq(splitter.priceOf(HALF), half);
        paidIn = treasury.balance;
        _bind(2, half);
        assertEq(treasury.balance - paidIn, half);
        _bind(3, fee);
        assertEq(treasury.balance - paidIn, half + fee);
    }
}
