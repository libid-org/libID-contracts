// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {ReferralSplitterV2} from "../ReferralSplitterV2.sol";
import {ForkSuite} from "../../identity/test/ForkSuite.t.sol";

/// @notice Upgrades a deployed splitter proxy on a fork to this source, with a
///         bind through it before the upgrade and after. The settings the
///         deployed code wrote read back unchanged, no discount is allowed
///         until the owner allows one, and an allowed one is then paid.
/// @dev Runs under the `fork` profile alone. From `solidity/`, with the network's
///      RPC and the `referral_splitter` of its chain-configurations network file:
///
///      FOUNDRY_PROFILE=fork FORK_RPC_URL=<rpc> FORK_REFERRAL_SPLITTER=<referral_splitter> \
///      forge test --match-path contracts/referral/test/ReferralSplitterV2UpgradeFork.t.sol
///
///      Without the profile forge finds no test and still exits 0: look for `1 passed`.
///
///      The registry's Proof Verifier stays in place, its `quote` and `verify`
///      mocked, so no proof is needed.
contract ReferralSplitterV2UpgradeForkTest is ForkSuite {
    ReferralSplitterV2 splitter;

    uint16 constant HALF = 5_000;

    address binder = makeAddr("fork binder");

    function setUp() public {
        splitter = ReferralSplitterV2(_forkedProxy("FORK_REFERRAL_SPLITTER"));
        _useRegistry(IdentityRegistry(address(splitter.REGISTRY())));
        vm.deal(binder, 1 ether);
    }

    /// The payload `n`, its claim mocked: the binder's id `n` with handle `forksplit<n>`, observed now.
    function _payload(uint256 n) private returns (bytes memory payload) {
        (payload,) = _claimed(n, binder, 9_100_000_000 + n, string.concat("forksplit", vm.toString(n)));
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
