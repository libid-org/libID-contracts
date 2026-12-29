// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";

import {HandleEscrow} from "../../escrow/HandleEscrow.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {ReferralSplitter} from "../ReferralSplitter.sol";
import {ReferralSplitterV2} from "../ReferralSplitterV2.sol";
import {SplitterSuite} from "./SplitterSuite.t.sol";

/// @notice The splitter behind the registry's `bindWithFeeCall`, over a real
///         registry, Proof Verifier and escrow, and a stubbed Platform Verifier.
contract ReferralSplitterTest is SplitterSuite {
    function _construct(IIdentityRegistry registry_, HandleEscrow escrow_) internal override returns (address) {
        return address(new ReferralSplitter(registry_, escrow_, OWNER, treasury, SHARE_BPS, FEE));
    }

    function _deploySplitter() internal override returns (address) {
        return _construct(registry, escrow);
    }

    function _bindTopic() internal pure override returns (bytes32) {
        return ReferralSplitter.Referred.selector;
    }

    function _outcome(Vm.Log[] memory logs) internal view override returns (ReferralSplitterV2.Outcome outcome) {
        (,,,,, outcome) = abi.decode(
            _only(logs, _bindTopic()).data, (bytes32, bytes32, bytes32, uint256, uint256, ReferralSplitterV2.Outcome)
        );
    }

    function _expectPaid(bytes32 referrerNode, bytes32 handleNode) internal override {
        vm.expectEmit(true, true, false, true, address(splitter));
        emit ReferralSplitter.Referred(
            referrerNode, WALLET, bytes32(0), X, X, handleNode, FEE, SHARE, ReferralSplitter.Outcome.Paid
        );
    }

    // ─── Helpers ────────────────────────────────────────────────────

    function _referredCount(Vm.Log[] memory logs) private view returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(splitter) && logs[i].topics[0] == ReferralSplitter.Referred.selector) ++n;
        }
    }

    // ─── Paying the referrer ────────────────────────────────────────

    function test_noReferralPaysTheTreasuryTheWholeFee() public {
        vm.recordLogs();
        _referredBind("alice", FEE, "");
        assertEq(_referredCount(vm.getRecordedLogs()), 0);
        assertEq(treasury.balance, FEE);
    }

    function test_aZeroShareSendsTheWholeFeeAndNoReferral() public {
        vm.prank(OWNER);
        splitter.setShare(0);
        _hold(REFERRER, "carol");
        vm.recordLogs();
        _referredBind("alice", FEE, _referral(_node("carol")));
        assertEq(_referredCount(vm.getRecordedLogs()), 0);
        assertEq(treasury.balance, FEE);
    }

    function test_theConstructorRefusesAShareAboveTheWhole() public {
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitter.ShareAboveWhole.selector, uint16(10_001)));
        new ReferralSplitter(registry, escrow, OWNER, treasury, 10_001, FEE);
    }
}
