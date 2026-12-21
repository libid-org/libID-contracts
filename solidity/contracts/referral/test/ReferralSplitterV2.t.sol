// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {CeremonyProofVerifier} from "../../ceremony/CeremonyProofVerifier.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {HandleEscrow, NATIVE_TOKEN} from "../../escrow/HandleEscrow.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {ReferralSplitterV2} from "../ReferralSplitterV2.sol";
import {
    BurningHolder,
    LoggingWallet,
    RecordingTreasury,
    ReenteringHolder,
    RefusingHolder
} from "./ReferralSplitter.t.sol";

/// @notice The upgradeable splitter behind the registry's `bindWithFeeCall`, over a
///         real registry, Proof Verifier and escrow, and a stubbed Platform Verifier.
contract ReferralSplitterV2Test is Test {
    IdentityRegistry registry;
    CeremonyProofVerifier proofVerifier;
    StubPlatformVerifier verifier;
    HandleEscrow escrow;
    ReferralSplitterV2 splitter;

    address constant OWNER = address(0xA11CE);
    address constant WALLET = address(0xBEEF);
    address constant REFERRER = address(0xCAFE);
    address treasury = makeAddr("treasury");

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    bytes32 constant GITHUB = CeremonyProfile.PLATFORM_GITHUB;
    bytes32 constant DOMAIN = keccak256(bytes("libid.bind-identity"));
    uint256 constant QUOTE = 0.002 ether;
    uint256 constant FEE = 0.01 ether;
    uint16 constant SHARE_BPS = 3_000;
    uint256 constant SHARE = FEE * SHARE_BPS / 10_000;

    uint256 private nonce;
    uint256 private nextId = 1_000_000_000;

    function setUp() public {
        vm.warp(1_770_000_100);
        IdentityRegistry impl = new IdentityRegistry();
        registry = IdentityRegistry(
            address(new ERC1967Proxy(address(impl), abi.encodeCall(IdentityRegistry.initialize, (OWNER))))
        );
        CeremonyProofVerifier pvImpl = new CeremonyProofVerifier();
        proofVerifier = CeremonyProofVerifier(
            address(new ERC1967Proxy(address(pvImpl), abi.encodeCall(CeremonyProofVerifier.initialize, (OWNER))))
        );
        verifier = new StubPlatformVerifier(X, QUOTE);
        vm.startPrank(OWNER);
        registry.setProofVerifier(IProofVerifier(address(proofVerifier)));
        proofVerifier.setVerifier(X, 1, IPlatformVerifier(address(verifier)));
        vm.stopPrank();

        HandleEscrow escrowImpl = new HandleEscrow();
        escrow = HandleEscrow(
            address(
                new ERC1967Proxy(
                    address(escrowImpl), abi.encodeCall(HandleEscrow.initialize, (OWNER, IIdentityRegistry(registry)))
                )
            )
        );
        splitter = _deploy(OWNER, treasury, SHARE_BPS, FEE);
        vm.deal(WALLET, 100 ether);
    }

    // ─── Helpers ────────────────────────────────────────────────────

    function _deploy(address owner_, address treasury_, uint16 shareBps_, uint256 fee_)
        private
        returns (ReferralSplitterV2)
    {
        ReferralSplitterV2 impl = new ReferralSplitterV2(registry, escrow);
        return ReferralSplitterV2(
            address(
                new ERC1967Proxy(
                    address(impl), abi.encodeCall(ReferralSplitterV2.initialize, (owner_, treasury_, shareBps_, fee_))
                )
            )
        );
    }

    function _node(string memory handle) private pure returns (bytes32) {
        return TestNodes.handleNode(X, handle);
    }

    function _referral(bytes32 node) private pure returns (bytes memory) {
        return abi.encode(X, node);
    }

    /// The next payload for `target`, with the stub reporting a fresh id and `handle`.
    function _stage(address target, string memory handle) private returns (bytes memory) {
        verifier.set(vm.toString(++nextId), handle);
        return abi.encode(
            StubPlatformVerifier.StubPayload({
                ceremonyVersion: 1,
                operationDomain: DOMAIN,
                authorizationNonce: bytes32(++nonce),
                transactionData: abi.encode(target)
            })
        );
    }

    /// `who` binds `handle` with no fee.
    function _hold(address who, string memory handle) private {
        bytes memory payload = _stage(who, handle);
        vm.deal(who, who.balance + QUOTE);
        vm.prank(who);
        registry.bind{value: QUOTE}(X, 1, payload, "", false, 0, address(0));
    }

    /// WALLET binds `handle` through the splitter, paying `fee` with `feeData`.
    function _referredBind(string memory handle, uint256 fee, bytes memory feeData) private {
        bytes memory payload = _stage(WALLET, handle);
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + fee}(X, 1, payload, "", false, fee, address(splitter), feeData);
    }

    function _digest() private view returns (bytes32) {
        return keccak256(abi.encode(nonce));
    }

    /// The share and outcome of the one `BindFee` in `logs`; fails if there is none or more.
    function _logged(Vm.Log[] memory logs) private view returns (uint256 share, ReferralSplitterV2.Outcome outcome) {
        uint256 found;
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(splitter) && logs[i].topics[0] == ReferralSplitterV2.BindFee.selector) {
                (,,,,, share, outcome) = abi.decode(
                    logs[i].data, (bytes32, bytes32, bytes32, uint256, uint256, uint256, ReferralSplitterV2.Outcome)
                );
                ++found;
            }
        }
        assertEq(found, 1, "one BindFee per bind");
    }

    function _outcome(Vm.Log[] memory logs) private view returns (ReferralSplitterV2.Outcome outcome) {
        (, outcome) = _logged(logs);
    }

    // ─── Paying the referrer ────────────────────────────────────────

    function test_aReferralToAHeldHandlePaysItsHolder() public {
        _hold(REFERRER, "carol");
        bytes32 carol = _node("carol");
        bytes32 alice = _node("alice");
        uint256 referrerBefore = REFERRER.balance;

        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, true, true, address(escrow));
        emit HandleEscrow.Forwarded(
            carol, NATIVE_TOKEN, address(splitter), REFERRER, SHARE, SHARE, bytes32(0), bytes32(0)
        );
        vm.expectEmit(true, true, false, true, address(splitter));
        emit ReferralSplitterV2.BindFee(
            carol, WALLET, bytes32(0), X, X, alice, FEE, FEE, SHARE, ReferralSplitterV2.Outcome.Paid
        );
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + FEE}(X, 1, payload, "", false, FEE, address(splitter), _referral(carol));

        assertEq(REFERRER.balance - referrerBefore, SHARE);
        assertEq(treasury.balance, FEE - SHARE);
        assertEq(address(splitter).balance, 0);
    }

    function test_aReferralNamesTheBindsDigest() public {
        _hold(REFERRER, "carol");
        vm.recordLogs();
        _referredBind("alice", FEE, _referral(_node("carol")));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 digest = verifier.lastDigest();
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].topics[0] == ReferralSplitterV2.BindFee.selector) assertEq(logs[i].topics[3], digest);
        }
    }

    /// @dev However long the node stays unheld, its holder claims the share once bound.
    function test_aReferralToAnUnheldHandleIsHeldForItsHolder() public {
        bytes32 dave = _node("dave");
        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, true, false, address(escrow));
        emit HandleEscrow.Deposited(dave, NATIVE_TOKEN, address(splitter), 0, SHARE, 0, bytes32(0), bytes32(0), 0);
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + FEE}(X, 1, payload, "", false, FEE, address(splitter), _referral(dave));

        assertEq(escrow.escrowed(dave, NATIVE_TOKEN), SHARE);
        (uint256 booked,) = escrow.contribution(dave, NATIVE_TOKEN, address(splitter));
        assertEq(booked, SHARE);
        assertEq(treasury.balance, FEE - SHARE);

        vm.warp(vm.getBlockTimestamp() + 3650 days);
        _hold(REFERRER, "dave");
        address[] memory tokens = new address[](1);
        tokens[0] = NATIVE_TOKEN;
        uint256 before = REFERRER.balance;
        vm.prank(REFERRER);
        escrow.claim(dave, tokens, REFERRER);
        assertEq(REFERRER.balance - before, SHARE);
    }

    function test_noReferralPaysTheTreasuryTheWholeFeeAndLogsIt() public {
        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, false, true, address(splitter));
        emit ReferralSplitterV2.BindFee(
            bytes32(0),
            WALLET,
            bytes32(0),
            bytes32(0),
            X,
            _node("alice"),
            FEE,
            FEE,
            0,
            ReferralSplitterV2.Outcome.NoReferral
        );
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + FEE}(X, 1, payload, "", false, FEE, address(splitter), "");
        assertEq(treasury.balance, FEE);
    }

    /// @dev One wei more or less than the fee, or more than the waived amount, with a referral or without,
    ///      reverts the bind.
    function test_anyFeeButTheSplittersOrTheWaivedRevertsTheBind() public {
        _hold(REFERRER, "carol");
        uint256[3] memory fees = [FEE - 1, FEE + 1, splitter.WAIVED() + 1];
        bytes[2] memory feeData = [bytes(""), _referral(_node("carol"))];
        for (uint256 i = 0; i < fees.length; ++i) {
            for (uint256 j = 0; j < feeData.length; ++j) {
                bytes memory payload = _stage(WALLET, "alice");
                vm.prank(WALLET);
                vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.WrongBindFee.selector, FEE, fees[i]));
                registry.bindWithFeeCall{value: QUOTE + fees[i]}(
                    X, 1, payload, "", false, fees[i], address(splitter), feeData[j]
                );
            }
        }
        assertEq(registry.resolveHandle(X, "alice"), address(0));
        assertEq(treasury.balance, 0);
    }

    /// @dev The link paid the fee, so it counts as a paid referral; its referrer was due nothing.
    function test_aZeroShareSendsTheWholeFeeAndLogsAPaidReferralOfNothing() public {
        vm.prank(OWNER);
        splitter.setShare(0);
        _hold(REFERRER, "carol");
        uint256 before = REFERRER.balance;
        vm.recordLogs();
        _referredBind("alice", FEE, _referral(_node("carol")));
        (uint256 share, ReferralSplitterV2.Outcome outcome) = _logged(vm.getRecordedLogs());
        assertEq(share, 0);
        assertEq(uint8(outcome), uint8(ReferralSplitterV2.Outcome.Paid));
        assertEq(treasury.balance, FEE);
        assertEq(REFERRER.balance, before);
    }

    function test_theShareMayBeTheWholeFee() public {
        vm.prank(OWNER);
        splitter.setShare(10_000);
        _hold(REFERRER, "carol");
        uint256 before = REFERRER.balance;
        _referredBind("alice", FEE, _referral(_node("carol")));
        assertEq(REFERRER.balance - before, FEE);
        assertEq(treasury.balance, 0);
    }

    /// @dev The fee the owner sets is what a bind pays and what the share is taken from.
    function test_theShareIsTakenFromTheFeeAndRoundsDown() public {
        uint256 fee = 0.01 ether + 9_999;
        vm.prank(OWNER);
        splitter.setFee(fee);
        _hold(REFERRER, "carol");
        uint256 before = REFERRER.balance;
        _referredBind("alice", fee, _referral(_node("carol")));
        uint256 share = REFERRER.balance - before;
        assertEq(share, fee * SHARE_BPS / 10_000);
        assertEq(share + treasury.balance, fee);
    }

    // ─── Waived fee ─────────────────────────────────────────────────

    /// @dev A creator's 0% week: the link pays one wei, names its referrer, and books no share.
    function test_aWaivedFeeNamesItsReferrerAndPaysNoShare() public {
        _hold(REFERRER, "carol");
        bytes32 carol = _node("carol");
        uint256 waived = splitter.WAIVED();
        uint256 referrerBefore = REFERRER.balance;
        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, false, true, address(splitter));
        emit ReferralSplitterV2.BindFee(
            carol, WALLET, bytes32(0), X, X, _node("alice"), waived, FEE, 0, ReferralSplitterV2.Outcome.Waived
        );
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + waived}(
            X, 1, payload, "", false, waived, address(splitter), _referral(carol)
        );

        assertEq(registry.resolveHandle(X, "alice"), WALLET);
        assertEq(REFERRER.balance, referrerBefore);
        assertEq(treasury.balance, waived);
        assertEq(address(splitter).balance, 0);
    }

    /// @dev A referrer nobody holds yet is booked nothing in the escrow.
    function test_aWaivedFeeToAnUnheldHandleBooksNothing() public {
        bytes32 dave = _node("dave");
        uint256 waived = splitter.WAIVED();
        vm.recordLogs();
        _referredBind("alice", waived, _referral(dave));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.Waived));
        assertEq(escrow.escrowed(dave, NATIVE_TOKEN), 0);
        (uint256 booked,) = escrow.contribution(dave, NATIVE_TOKEN, address(splitter));
        assertEq(booked, 0);
        assertEq(treasury.balance, waived);
    }

    function test_aWaivedFeeWithNoReferrerIsWaived() public {
        uint256 waived = splitter.WAIVED();
        vm.recordLogs();
        _referredBind("alice", waived, "");
        (uint256 share, ReferralSplitterV2.Outcome outcome) = _logged(vm.getRecordedLogs());
        assertEq(share, 0);
        assertEq(uint8(outcome), uint8(ReferralSplitterV2.Outcome.Waived));
        assertEq(treasury.balance, waived);
    }

    /// @dev Self-referral reads the holder, which a waived fee never does: nothing is due either way.
    function test_aWaivedFeeReferringTheBindersOwnHandleIsWaived() public {
        _hold(WALLET, "carol");
        vm.recordLogs();
        _referredBind("alice", splitter.WAIVED(), _referral(_node("carol")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.Waived));
    }

    /// @dev The share a full fee pays is unchanged by the waived path beside it.
    function test_aFullFeeAfterAWaivedOnePaysTheShare() public {
        _hold(REFERRER, "carol");
        _referredBind("alice", splitter.WAIVED(), _referral(_node("carol")));
        uint256 before = REFERRER.balance;
        _referredBind("bob", FEE, _referral(_node("carol")));
        assertEq(REFERRER.balance - before, SHARE);
    }

    // ─── Self-referral ──────────────────────────────────────────────

    function test_aBinderReferringItsOwnHandlePaysTheTreasury() public {
        _hold(WALLET, "carol");
        uint256 before = WALLET.balance;
        vm.recordLogs();
        _referredBind("alice", FEE, _referral(_node("carol")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.SelfReferral));
        assertEq(treasury.balance, FEE);
        assertEq(before - WALLET.balance, QUOTE + FEE);
    }

    /// @dev A self-referral is one whatever the share comes to.
    function test_aZeroShareSelfReferralIsASelfReferral() public {
        vm.prank(OWNER);
        splitter.setShare(0);
        _hold(WALLET, "carol");
        vm.recordLogs();
        _referredBind("alice", FEE, _referral(_node("carol")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.SelfReferral));
        assertEq(treasury.balance, FEE);
    }

    /// @dev The callback follows the write, so referring the handle being bound is a self-referral.
    function test_referringTheHandleBeingBoundIsASelfReferral() public {
        vm.recordLogs();
        _referredBind("dave", FEE, _referral(_node("dave")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.SelfReferral));
        assertEq(treasury.balance, FEE);
        assertEq(escrow.escrowed(_node("dave"), NATIVE_TOKEN), 0);
    }

    // ─── Refused shares ─────────────────────────────────────────────

    function _expectRefused(bytes memory feeData) private {
        vm.recordLogs();
        _referredBind("alice", FEE, feeData);
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.Refused));
        assertEq(treasury.balance, FEE, "the treasury took the whole fee");
        assertEq(address(splitter).balance, 0);
    }

    function test_aHolderThatRefusesValueLosesItsShareToTheTreasury() public {
        address holder = address(new RefusingHolder());
        _hold(holder, "carol");
        _expectRefused(_referral(_node("carol")));
    }

    function test_aHolderThatBurnsGasLosesOnlyItsShare() public {
        address holder = address(new BurningHolder());
        _hold(holder, "carol");
        _expectRefused(_referral(_node("carol")));
    }

    function test_aPlatformNobodyCanBindRefusesTheShare() public {
        _expectRefused(abi.encode(GITHUB, TestNodes.handleNode(GITHUB, "dave")));
    }

    function test_anUnknownPlatformRefusesTheShare() public {
        _expectRefused(abi.encode(bytes32("no such platform"), _node("dave")));
    }

    // ─── Amounts ────────────────────────────────────────────────────

    /// @dev Value the splitter holds by force is never paid out.
    function test_theTreasuryIsPaidFromTheFeeNotTheBalance() public {
        vm.deal(address(splitter), 1 ether);
        _hold(REFERRER, "carol");
        _referredBind("alice", FEE, _referral(_node("carol")));
        assertEq(treasury.balance, FEE - SHARE);
        assertEq(address(splitter).balance, 1 ether);
    }

    function test_theTreasuryIsPaidAfterTheShare() public {
        RecordingTreasury recorder = new RecordingTreasury(escrow, _node("dave"));
        vm.prank(OWNER);
        splitter.setTreasury(address(recorder));
        _referredBind("alice", FEE, _referral(_node("dave")));
        assertEq(recorder.escrowedWhenPaid(), SHARE);
        assertEq(address(recorder).balance, FEE - SHARE);
    }

    function test_aTreasuryThatRefusesRevertsTheBind() public {
        address refusing = address(new RefusingHolder());
        vm.prank(OWNER);
        splitter.setTreasury(refusing);
        bytes memory payload = _stage(WALLET, "alice");
        vm.prank(WALLET);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.TreasuryRefused.selector, refusing, FEE));
        registry.bindWithFeeCall{value: QUOTE + FEE}(X, 1, payload, "", false, FEE, address(splitter), "");
        assertEq(registry.resolveHandle(X, "alice"), address(0));
    }

    // ─── Who may pay in ─────────────────────────────────────────────

    function test_onlyTheRegistryCallsTheSplitter() public {
        vm.deal(address(this), FEE);
        bytes32 alice = _node("alice");
        bytes memory feeData = _referral(_node("carol"));
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.NotRegistry.selector, address(this)));
        splitter.onBindFee{value: FEE}(WALLET, X, alice, bytes32(0), feeData);
    }

    function test_takesNoPlainTransfer() public {
        vm.deal(address(this), 1);
        (bool ok,) = address(splitter).call{value: 1}("");
        assertFalse(ok);
    }

    function test_refusesFeeDataOfAnyOtherShape() public {
        uint256[4] memory lengths = [uint256(32), 63, 65, 96];
        for (uint256 i = 0; i < lengths.length; ++i) {
            bytes memory payload = _stage(WALLET, "alice");
            vm.prank(WALLET);
            vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.BadFeeData.selector, lengths[i]));
            registry.bindWithFeeCall{value: QUOTE + FEE}(
                X, 1, payload, "", false, FEE, address(splitter), new bytes(lengths[i])
            );
        }
        assertEq(registry.resolveHandle(X, "alice"), address(0));
    }

    // ─── Reentrancy ─────────────────────────────────────────────────

    /// @dev The escrow is mid-deposit, so its guard refuses the holder's `refund`
    ///      and `deposit`; the holder swallows the refusals and takes the share.
    function test_aHolderReenteringTheEscrowLeavesTheTreasuryWhole() public {
        ReenteringHolder holder = new ReenteringHolder(escrow, _node("dave"), false);
        _hold(address(holder), "carol");

        _referredBind("alice", FEE, _referral(_node("carol")));

        bytes memory guarded = abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(holder.refundRefusal(), guarded);
        assertEq(holder.depositRefusal(), guarded);
        assertEq(address(holder).balance, SHARE);
        assertEq(treasury.balance, FEE - SHARE);
        assertEq(address(splitter).balance, 0);
    }

    /// @dev The same holder passing a refusal on: the deposit fails and the treasury takes the fee.
    function test_aHolderFailingOnReentryLosesItsShareToTheTreasury() public {
        ReenteringHolder holder = new ReenteringHolder(escrow, _node("dave"), true);
        _hold(address(holder), "carol");

        _expectRefused(_referral(_node("carol")));
    }

    // ─── Gas ────────────────────────────────────────────────────────

    /// Each gas limit in 1k steps around the bind's cost: the bind either reverts
    /// or ends in `expected`.
    function _sweep(bytes32 referrerNode, ReferralSplitterV2.Outcome expected) private {
        bytes memory payload = _stage(WALLET, "alice");
        bytes memory call = abi.encodeCall(
            IdentityRegistry.bindWithFeeCall,
            (X, 1, payload, "", false, FEE, address(splitter), _referral(referrerNode))
        );
        uint256 snap = vm.snapshotState();
        uint256 start = gasleft();
        vm.prank(WALLET);
        (bool ok,) = address(registry).call{value: QUOTE + FEE}(call);
        uint256 used = start - gasleft();
        assertTrue(ok, "the bind succeeds with ample gas");
        vm.revertToState(snap);

        uint256 successes;
        for (uint256 limit = used - 60_000; limit <= used + 120_000; limit += 1_000) {
            snap = vm.snapshotState();
            vm.recordLogs();
            vm.prank(WALLET);
            (ok,) = address(registry).call{value: QUOTE + FEE, gas: limit}(call);
            if (ok) {
                assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(expected), "a gas limit changed the outcome");
                ++successes;
            }
            vm.revertToState(snap);
        }
        assertGt(successes, 0);
    }

    function test_everyGasLimitRevertsOrBooksTheShare() public {
        _sweep(_node("dave"), ReferralSplitterV2.Outcome.Paid);
    }

    function test_everyGasLimitRevertsOrForwardsTheShare() public {
        address wallet = Clones.clone(address(new LoggingWallet()));
        _hold(wallet, "carol");
        _sweep(_node("carol"), ReferralSplitterV2.Outcome.Paid);
    }

    // ─── Discounts ──────────────────────────────────────────────────

    uint16 constant HALF = 5_000;

    function _allow(uint16 bps) private {
        vm.prank(OWNER);
        splitter.allowDiscount(bps);
    }

    /// WALLET binds "frank" paying `paid`, which the splitter refuses as `WrongBindFee` against `listed`.
    function _expectWrongFee(uint256 listed, uint256 paid) private {
        bytes memory payload = _stage(WALLET, "frank");
        vm.prank(WALLET);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.WrongBindFee.selector, listed, paid));
        registry.bindWithFeeCall{value: QUOTE + paid}(X, 1, payload, "", false, paid, address(splitter), "");
    }

    /// The `bps` of every `DiscountedBind` in `logs`, with the session it names; fails unless there is one.
    function _discounted(Vm.Log[] memory logs) private view returns (bytes32 sessionId, uint16 bps) {
        uint256 found;
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(splitter) && logs[i].topics[0] == ReferralSplitterV2.DiscountedBind.selector)
            {
                sessionId = logs[i].topics[1];
                bps = abi.decode(logs[i].data, (uint16));
                ++found;
            }
        }
        assertEq(found, 1, "one DiscountedBind per discounted bind");
    }

    function test_aNewSplitterAllowsNoDiscount() public view {
        assertEq(splitter.discounts().length, 0);
    }

    function test_anAllowedDiscountPaysTheScaledShareAndTheTreasuryTheRest() public {
        _allow(HALF);
        uint256 price = splitter.priceOf(HALF);
        assertEq(price, FEE / 2);
        uint256 share = price * SHARE_BPS / 10_000;
        bytes32 dave = _node("dave");

        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, true, false, address(escrow));
        emit HandleEscrow.Deposited(dave, NATIVE_TOKEN, address(splitter), 0, share, 0, bytes32(0), bytes32(0), 0);
        vm.expectEmit(true, true, false, true, address(splitter));
        emit ReferralSplitterV2.BindFee(
            dave, WALLET, bytes32(0), X, X, _node("alice"), price, FEE, share, ReferralSplitterV2.Outcome.Paid
        );
        vm.recordLogs();
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + price}(
            X, 1, payload, "", false, price, address(splitter), _referral(dave)
        );

        Vm.Log[] memory logs = vm.getRecordedLogs();
        (uint256 logged, ReferralSplitterV2.Outcome outcome) = _logged(logs);
        assertEq(logged, share);
        assertEq(uint8(outcome), uint8(ReferralSplitterV2.Outcome.Paid));
        (bytes32 sessionId, uint16 bps) = _discounted(logs);
        assertEq(sessionId, verifier.lastDigest());
        assertEq(bps, HALF);
        assertEq(escrow.escrowed(dave, NATIVE_TOKEN), share);
        assertEq(treasury.balance, price - share);
        assertEq(address(splitter).balance, 0);
    }

    /// @dev A discount changes the price, not who is paid: the outcome rules of a full fee hold.
    function test_aDiscountedBindFollowsTheFullFeesOutcomes() public {
        _allow(HALF);
        uint256 price = FEE / 2;
        _hold(WALLET, "carol");
        vm.recordLogs();
        _referredBind("alice", price, _referral(_node("carol")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.SelfReferral));

        vm.recordLogs();
        _referredBind("bob", price, "");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(uint8(_outcome(logs)), uint8(ReferralSplitterV2.Outcome.NoReferral));
        (, uint16 bps) = _discounted(logs);
        assertEq(bps, HALF);

        address refusing = address(new RefusingHolder());
        _hold(refusing, "dan");
        vm.recordLogs();
        _referredBind("eve", price, _referral(_node("dan")));
        assertEq(uint8(_outcome(vm.getRecordedLogs())), uint8(ReferralSplitterV2.Outcome.Refused));
        assertEq(treasury.balance, 3 * price);
    }

    function test_aFullFeeLogsNoDiscount() public {
        _allow(HALF);
        vm.recordLogs();
        _referredBind("alice", FEE, "");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != ReferralSplitterV2.DiscountedBind.selector);
        }
    }

    /// @dev Around an allowed price, a price nobody allowed, and one wei over the fee.
    function test_aValueNoAllowedDiscountGivesRevertsTheBind() public {
        _allow(HALF);
        uint256[5] memory paid = [FEE / 2 - 1, FEE / 2 + 1, FEE / 4, FEE + 1, FEE - 1];
        for (uint256 i = 0; i < paid.length; ++i) {
            _expectWrongFee(FEE, paid[i]);
        }
        assertEq(registry.resolveHandle(X, "frank"), address(0));
        assertEq(treasury.balance, 0);
    }

    /// @dev 12.5% of a fee one wei above 0.01 ether is 1.25e15 + 0.125 wei: the price is the ceiling.
    function test_aDiscountsPriceRoundsUp() public {
        uint256 fee = 0.01 ether + 1;
        uint16 eighth = 1_250;
        uint256 floor = fee * eighth / 10_000;
        vm.prank(OWNER);
        splitter.setFee(fee);
        _allow(eighth);
        assertEq(splitter.priceOf(eighth), floor + 1);

        _expectWrongFee(fee, floor);
        _hold(REFERRER, "carol");
        uint256 before = REFERRER.balance;
        _referredBind("alice", splitter.priceOf(eighth), _referral(_node("carol")));
        assertEq(REFERRER.balance - before, (floor + 1) * SHARE_BPS / 10_000);
        assertEq(treasury.balance, floor + 1 - (REFERRER.balance - before));
    }

    function test_priceOfIsTheCurrentFeesPriceOfAnAllowedDiscount() public {
        _allow(HALF);
        vm.prank(OWNER);
        splitter.setFee(0.03 ether);
        assertEq(splitter.priceOf(HALF), 0.015 ether);
        _referredBind("alice", splitter.priceOf(HALF), "");
        assertEq(treasury.balance, 0.015 ether);
    }

    function test_priceOfRefusesADiscountNotAllowed() public {
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountNotAllowed.selector, HALF));
        splitter.priceOf(HALF);
    }

    /// @dev One wei is a waived fee even beside discounts, and a discount never prices at it.
    function test_oneWeiStaysWaivedBesideDiscounts() public {
        _allow(HALF);
        _allow(1);
        _hold(REFERRER, "carol");
        vm.recordLogs();
        _referredBind("alice", splitter.WAIVED(), _referral(_node("carol")));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (uint256 share, ReferralSplitterV2.Outcome outcome) = _logged(logs);
        assertEq(share, 0);
        assertEq(uint8(outcome), uint8(ReferralSplitterV2.Outcome.Waived));
        for (uint256 i = 0; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != ReferralSplitterV2.DiscountedBind.selector);
        }
    }

    function test_aDisallowedDiscountsPriceRevertsAgain() public {
        _allow(HALF);
        _referredBind("alice", FEE / 2, "");
        vm.expectEmit(false, false, false, true, address(splitter));
        emit ReferralSplitterV2.DiscountDisallowed(HALF);
        vm.prank(OWNER);
        splitter.disallowDiscount(HALF);
        assertEq(splitter.discounts().length, 0);
        _expectWrongFee(FEE, FEE / 2);
    }

    /// @dev A later lower share, or a lower fee, can leave an allowed discount paying its referrer nothing.
    function test_aDiscountWhoseShareFellToZeroRevertsTheBind() public {
        _allow(HALF);
        vm.prank(OWNER);
        splitter.setShare(0);
        bytes memory refused = abi.encodeWithSelector(ReferralSplitterV2.DiscountShareIsZero.selector, HALF, FEE / 2);
        _hold(REFERRER, "carol");
        bytes[2] memory feeData = [bytes(""), _referral(_node("carol"))];
        for (uint256 j = 0; j < feeData.length; ++j) {
            bytes memory payload = _stage(WALLET, "alice");
            vm.prank(WALLET);
            vm.expectRevert(refused);
            registry.bindWithFeeCall{value: QUOTE + FEE / 2}(
                X, 1, payload, "", false, FEE / 2, address(splitter), feeData[j]
            );
        }

        vm.startPrank(OWNER);
        splitter.setShare(SHARE_BPS);
        splitter.setFee(6);
        vm.stopPrank();
        bytes memory payload3 = _stage(WALLET, "alice");
        vm.prank(WALLET);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountShareIsZero.selector, HALF, 3));
        registry.bindWithFeeCall{value: QUOTE + 3}(X, 1, payload3, "", false, 3, address(splitter), "");

        uint256 before = REFERRER.balance;
        _referredBind("alice", 6, _referral(_node("carol")));
        assertEq(registry.resolveHandle(X, "alice"), WALLET);
        assertEq(REFERRER.balance - before, 1);
        assertEq(treasury.balance, 5);
    }

    function test_priceOfRefusesAPriceALaterFeeOrShareLeftNoBindAccepts() public {
        _allow(HALF);
        vm.prank(OWNER);
        splitter.setShare(0);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountShareIsZero.selector, HALF, FEE / 2));
        splitter.priceOf(HALF);

        vm.startPrank(OWNER);
        splitter.setShare(SHARE_BPS);
        splitter.setFee(2);
        vm.stopPrank();
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountPriceNotAboveWaived.selector, HALF, 1));
        splitter.priceOf(HALF);
    }

    function test_onlyTheOwnerAllowsOrDisallowsADiscount() public {
        bytes memory notOwner = abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(this));
        vm.expectRevert(notOwner);
        splitter.allowDiscount(HALF);
        _allow(HALF);
        vm.expectRevert(notOwner);
        splitter.disallowDiscount(HALF);
        assertEq(splitter.discounts().length, 1);
    }

    function test_allowingAndDisallowingIsLoggedAndListed() public {
        vm.startPrank(OWNER);
        vm.expectEmit(false, false, false, true, address(splitter));
        emit ReferralSplitterV2.DiscountAllowed(HALF);
        splitter.allowDiscount(HALF);
        splitter.allowDiscount(1_300);
        splitter.allowDiscount(1_250);
        splitter.disallowDiscount(HALF);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountNotAllowed.selector, HALF));
        splitter.disallowDiscount(HALF);
        vm.stopPrank();
        uint16[] memory list = splitter.discounts();
        assertEq(list.length, 2);
        assertTrue(list[0] != list[1]);
        assertTrue(list[0] == 1_300 || list[0] == 1_250);
        assertTrue(list[1] == 1_300 || list[1] == 1_250);
    }

    function test_allowDiscountRefusesABpsOutsideTheFee() public {
        uint16[3] memory bad = [uint16(0), 10_000, 10_001];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.prank(OWNER);
            vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountOutOfRange.selector, bad[i]));
            splitter.allowDiscount(bad[i]);
        }
        _allow(1);
        _allow(9_999);
    }

    function test_allowDiscountRefusesADuplicate() public {
        _allow(HALF);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountAlreadyAllowed.selector, HALF));
        splitter.allowDiscount(HALF);
    }

    function test_allowDiscountRefusesAFullList() public {
        uint256 max = splitter.MAX_DISCOUNTS();
        for (uint256 i = 1; i <= max; ++i) {
            _allow(uint16(i * 1_000));
        }
        vm.prank(OWNER);
        vm.expectRevert(ReferralSplitterV2.TooManyDiscounts.selector);
        splitter.allowDiscount(9_500);
    }

    /// @dev The most discounts there may be, the price matching the last one searched.
    function test_aFullListPricesItsLastDiscount() public {
        uint256 max = splitter.MAX_DISCOUNTS();
        for (uint256 i = 1; i <= max; ++i) {
            _allow(uint16(i * 1_000));
        }
        uint16 last = uint16(max * 1_000);
        vm.recordLogs();
        _referredBind("alice", splitter.priceOf(last), "");
        (, uint16 bps) = _discounted(vm.getRecordedLogs());
        assertEq(bps, last);
    }

    /// @dev At a fee of 2 wei every discount prices at 1 wei, a waived fee.
    function test_allowDiscountRefusesAPriceNotAboveWaived() public {
        vm.prank(OWNER);
        splitter.setFee(2);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountPriceNotAboveWaived.selector, HALF, 1));
        splitter.allowDiscount(HALF);
    }

    /// @dev At a fee of 3 wei, 99.99% rounds up to the whole fee.
    function test_allowDiscountRefusesAPriceNotBelowTheFee() public {
        vm.prank(OWNER);
        splitter.setFee(3);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountPriceNotBelowFee.selector, 9_999, 3));
        splitter.allowDiscount(9_999);
    }

    /// @dev At a fee of 100 wei and a 30% share, 2% prices at 2 wei and shares 0.6 wei.
    function test_allowDiscountRefusesAPriceThatSharesNothing() public {
        vm.prank(OWNER);
        splitter.setFee(100);
        vm.prank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.DiscountShareIsZero.selector, 200, 2));
        splitter.allowDiscount(200);
    }

    // ─── Settings ───────────────────────────────────────────────────

    function test_onlyTheOwnerChangesTheSettings() public {
        bytes memory notOwner = abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(this));
        vm.expectRevert(notOwner);
        splitter.setShare(1);
        vm.expectRevert(notOwner);
        splitter.setTreasury(address(1));
        vm.expectRevert(notOwner);
        splitter.setFee(1);
    }

    function test_theSettingsAreBoundedAndLogged() public {
        vm.startPrank(OWNER);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.ShareAboveWhole.selector, uint16(10_001)));
        splitter.setShare(10_001);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.BadTreasury.selector, address(0)));
        splitter.setTreasury(address(0));
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.BadTreasury.selector, address(splitter)));
        splitter.setTreasury(address(splitter));
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.FeeNotAboveWaived.selector, 0));
        splitter.setFee(0);
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.FeeNotAboveWaived.selector, 1));
        splitter.setFee(1);

        vm.expectEmit(false, false, false, true, address(splitter));
        emit ReferralSplitterV2.ShareSet(2_500);
        splitter.setShare(2_500);
        vm.expectEmit(false, false, false, true, address(splitter));
        emit ReferralSplitterV2.TreasurySet(address(1));
        splitter.setTreasury(address(1));
        vm.expectEmit(false, false, false, true, address(splitter));
        emit ReferralSplitterV2.FeeSet(7);
        splitter.setFee(7);
        vm.stopPrank();

        assertEq(splitter.shareBps(), 2_500);
        assertEq(splitter.treasury(), address(1));
        assertEq(splitter.fee(), 7);
    }

    function test_ownershipMovesInTwoStepsAndStays() public {
        address next = makeAddr("next owner");
        vm.prank(OWNER);
        splitter.transferOwnership(next);
        assertEq(splitter.owner(), OWNER);
        vm.prank(next);
        splitter.acceptOwnership();
        assertEq(splitter.owner(), next);

        vm.prank(next);
        vm.expectRevert(ReferralSplitterV2.RenounceDisabled.selector);
        splitter.renounceOwnership();
    }

    function test_theConstructorChecksItsContracts() public {
        vm.expectRevert(ReferralSplitterV2.ZeroAddress.selector);
        new ReferralSplitterV2(IIdentityRegistry(address(0)), escrow);
        vm.expectRevert(ReferralSplitterV2.ZeroAddress.selector);
        new ReferralSplitterV2(registry, HandleEscrow(address(0)));

        IdentityRegistry other = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (OWNER)))
            )
        );
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.EscrowOfAnotherRegistry.selector, address(registry)));
        new ReferralSplitterV2(other, escrow);
    }

    function test_initializeChecksTheSettings() public {
        ReferralSplitterV2 impl = new ReferralSplitterV2(registry, escrow);
        bytes[3] memory bad = [
            abi.encodeCall(ReferralSplitterV2.initialize, (OWNER, treasury, 10_001, FEE)),
            abi.encodeCall(ReferralSplitterV2.initialize, (OWNER, address(0), SHARE_BPS, FEE)),
            abi.encodeCall(ReferralSplitterV2.initialize, (OWNER, treasury, SHARE_BPS, 1))
        ];
        bytes[3] memory refusals = [
            abi.encodeWithSelector(ReferralSplitterV2.ShareAboveWhole.selector, uint16(10_001)),
            abi.encodeWithSelector(ReferralSplitterV2.BadTreasury.selector, address(0)),
            abi.encodeWithSelector(ReferralSplitterV2.FeeNotAboveWaived.selector, 1)
        ];
        for (uint256 i = 0; i < bad.length; ++i) {
            vm.expectRevert(refusals[i]);
            new ERC1967Proxy(address(impl), bad[i]);
        }
    }

    function test_initializeSetsTheSettings() public view {
        assertEq(address(splitter.REGISTRY()), address(registry));
        assertEq(address(splitter.ESCROW()), address(escrow));
        assertEq(splitter.owner(), OWNER);
        assertEq(splitter.treasury(), treasury);
        assertEq(splitter.shareBps(), SHARE_BPS);
        assertEq(splitter.fee(), FEE);
    }

    function test_theProxyAndTheImplementationInitializeOnce() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        splitter.initialize(address(this), address(this), 0, FEE);

        ReferralSplitterV2 impl = new ReferralSplitterV2(registry, escrow);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this), address(this), 0, FEE);
    }

    // ─── Upgrade ────────────────────────────────────────────────────

    /// @dev The settings live in the proxy's storage, so a new implementation keeps them and the address.
    function test_theOwnerUpgradesAndTheSettingsStay() public {
        _hold(REFERRER, "carol");
        _referredBind("bob", FEE, _referral(_node("carol")));
        _allow(HALF);
        vm.startPrank(OWNER);
        splitter.setFee(0.02 ether);
        splitter.setShare(2_000);
        ReferralSplitterV2 next = new ReferralSplitterV2(registry, escrow);
        vm.expectEmit(true, false, false, false, address(splitter));
        emit IERC1967.Upgraded(address(next));
        splitter.upgradeToAndCall(address(next), "");
        vm.stopPrank();

        assertEq(address(uint160(uint256(vm.load(address(splitter), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(next));
        assertEq(splitter.owner(), OWNER);
        assertEq(splitter.treasury(), treasury);
        assertEq(splitter.shareBps(), 2_000);
        assertEq(splitter.fee(), 0.02 ether);
        assertEq(splitter.discounts().length, 1);
        assertEq(splitter.priceOf(HALF), 0.01 ether);

        uint256 before = REFERRER.balance;
        _referredBind("alice", 0.02 ether, _referral(_node("carol")));
        assertEq(REFERRER.balance - before, 0.02 ether * 2_000 / 10_000);
    }

    function test_onlyTheOwnerUpgrades() public {
        ReferralSplitterV2 next = new ReferralSplitterV2(registry, escrow);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(this)));
        splitter.upgradeToAndCall(address(next), "");
    }
}
