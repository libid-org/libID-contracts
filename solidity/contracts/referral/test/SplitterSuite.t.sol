// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {HandleEscrow, NATIVE_TOKEN} from "../../escrow/HandleEscrow.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {ReferralSplitterV2} from "../ReferralSplitterV2.sol";
import {RegistrySuite} from "../../identity/test/RegistrySuite.t.sol";

/// @notice What every version of the splitter does behind the registry's `bindWithFeeCall`, over a
///         real registry, Proof Verifier and escrow, and a stubbed Platform Verifier.
/// @dev `splitter` has version 2's type for either version: the calls, errors, settings events and the
///      first three outcomes that the tests here name are the same in both.
abstract contract SplitterSuite is RegistrySuite {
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
        _deployRegistry(OWNER);
        verifier = new StubPlatformVerifier(X, QUOTE);
        _enable(OWNER, X, address(verifier));

        HandleEscrow escrowImpl = new HandleEscrow();
        escrow = HandleEscrow(
            address(
                new ERC1967Proxy(
                    address(escrowImpl), abi.encodeCall(HandleEscrow.initialize, (OWNER, IIdentityRegistry(registry)))
                )
            )
        );
        splitter = ReferralSplitterV2(_deploySplitter());
        vm.deal(WALLET, 100 ether);
    }

    /// The version under test over `registry` and `escrow`, with OWNER, `treasury`, SHARE_BPS and FEE.
    function _deploySplitter() internal virtual returns (address);

    /// The version's constructor over these two contracts.
    function _construct(IIdentityRegistry registry_, HandleEscrow escrow_) internal virtual returns (address);

    /// The topic of the event that logs a referred bind.
    function _bindTopic() internal pure virtual returns (bytes32);

    /// The outcome in the one such event of `logs`.
    function _outcome(Vm.Log[] memory logs) internal view virtual returns (ReferralSplitterV2.Outcome);

    /// Expects the event of WALLET's bind of `handleNode` at FEE, SHARE delivered to `referrerNode`.
    function _expectPaid(bytes32 referrerNode, bytes32 handleNode) internal virtual;

    // ─── Helpers ────────────────────────────────────────────────────

    function _node(string memory handle) internal pure returns (bytes32) {
        return TestNodes.handleNode(X, handle);
    }

    function _referral(bytes32 node) internal pure returns (bytes memory) {
        return abi.encode(X, node);
    }

    /// The next payload for `target`, with the stub reporting a fresh id and `handle`.
    function _stage(address target, string memory handle) internal returns (bytes memory) {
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
    function _hold(address who, string memory handle) internal {
        bytes memory payload = _stage(who, handle);
        vm.deal(who, who.balance + QUOTE);
        vm.prank(who);
        registry.bind{value: QUOTE}(X, 1, payload, "", false, 0, address(0));
    }

    /// WALLET binds `handle` through the splitter, paying `fee` with `feeData`.
    function _referredBind(string memory handle, uint256 fee, bytes memory feeData) internal {
        bytes memory payload = _stage(WALLET, handle);
        vm.prank(WALLET);
        registry.bindWithFeeCall{value: QUOTE + fee}(X, 1, payload, "", false, fee, address(splitter), feeData);
    }

    /// The one log of the splitter in `logs` with `topic`; fails if there is none or more.
    function _only(Vm.Log[] memory logs, bytes32 topic) internal view returns (Vm.Log memory log) {
        uint256 found;
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(splitter) && logs[i].topics[0] == topic) {
                log = logs[i];
                ++found;
            }
        }
        assertEq(found, 1, "one such log per bind");
    }

    // ─── Paying the referrer ────────────────────────────────────────

    function test_aReferralToAHeldHandlePaysItsHolder() public {
        _hold(REFERRER, "carol");
        bytes32 carol = _node("carol");
        bytes32 alice = _node("alice");
        uint256 referrerBefore = REFERRER.balance;

        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, true, true, address(escrow));
        emit HandleEscrow.Forwarded(carol, NATIVE_TOKEN, address(splitter), REFERRER, SHARE, SHARE, 0, 0);
        _expectPaid(carol, alice);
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
        assertEq(_only(vm.getRecordedLogs(), _bindTopic()).topics[3], verifier.lastDigest());
    }

    /// @dev However long the node stays unheld, its holder claims the share once bound.
    function test_aReferralToAnUnheldHandleIsHeldForItsHolder() public {
        bytes32 dave = _node("dave");
        bytes memory payload = _stage(WALLET, "alice");
        vm.expectEmit(true, true, true, false, address(escrow));
        emit HandleEscrow.Deposited(dave, NATIVE_TOKEN, address(splitter), 0, SHARE, 0, 0, 0, 0);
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

    /// WALLET's bind at `fee` reverts, with a referral or without.
    function _refusesTheFee(uint256 fee) internal {
        _hold(REFERRER, "carol");
        bytes[2] memory feeData = [bytes(""), _referral(_node("carol"))];
        for (uint256 i = 0; i < feeData.length; ++i) {
            bytes memory payload = _stage(WALLET, "alice");
            vm.prank(WALLET);
            vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.WrongBindFee.selector, FEE, fee));
            registry.bindWithFeeCall{value: QUOTE + fee}(X, 1, payload, "", false, fee, address(splitter), feeData[i]);
        }
        assertEq(registry.resolveHandle(X, "alice"), address(0));
        assertEq(treasury.balance, 0);
    }

    function test_oneWeiLessThanTheFeeRevertsTheBind() public {
        _refusesTheFee(FEE - 1);
    }

    function test_oneWeiMoreThanTheFeeRevertsTheBind() public {
        _refusesTheFee(FEE + 1);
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
        _construct(IIdentityRegistry(address(0)), escrow);
        vm.expectRevert(ReferralSplitterV2.ZeroAddress.selector);
        _construct(registry, HandleEscrow(address(0)));

        IdentityRegistry other = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (OWNER)))
            )
        );
        vm.expectRevert(abi.encodeWithSelector(ReferralSplitterV2.EscrowOfAnotherRegistry.selector, address(registry)));
        _construct(other, escrow);
    }

    function test_aNewSplitterHoldsItsSettings() public view {
        assertEq(address(splitter.REGISTRY()), address(registry));
        assertEq(address(splitter.ESCROW()), address(escrow));
        assertEq(splitter.owner(), OWNER);
        assertEq(splitter.treasury(), treasury);
        assertEq(splitter.shareBps(), SHARE_BPS);
        assertEq(splitter.fee(), FEE);
    }
}

/// @notice Holds a handle and refuses any value.
contract RefusingHolder {}

/// @notice Holds a handle and spends all the gas any payment brings.
contract BurningHolder {
    receive() external payable {
        while (true) {}
    }
}

/// @notice A smart account's implementation, behind a clone: logs what it receives.
contract LoggingWallet {
    event Received(address indexed from, uint256 amount);

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }
}

/// @notice A treasury that records what the escrow held for a node when it was paid.
contract RecordingTreasury {
    HandleEscrow immutable ESCROW;
    bytes32 immutable NODE;
    uint256 public escrowedWhenPaid;

    constructor(HandleEscrow escrow, bytes32 node) {
        ESCROW = escrow;
        NODE = node;
    }

    receive() external payable {
        escrowedWhenPaid = ESCROW.escrowed(NODE, NATIVE_TOKEN);
    }
}

/// @notice Holds a handle; while its share is forwarded, calls the escrow's `refund`
///         and `deposit` for another node, keeping each refusal. `failing` passes the
///         first refusal on, failing the forward.
contract ReenteringHolder {
    HandleEscrow immutable ESCROW;
    bytes32 immutable NODE;
    bool immutable FAILING;
    bytes public refundRefusal;
    bytes public depositRefusal;

    constructor(HandleEscrow escrow, bytes32 node, bool failing) {
        ESCROW = escrow;
        NODE = node;
        FAILING = failing;
    }

    receive() external payable {
        (bool ok, bytes memory ret) =
            address(ESCROW).call(abi.encodeCall(HandleEscrow.refund, (NODE, NATIVE_TOKEN, address(this))));
        if (!ok && FAILING) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        refundRefusal = ok ? bytes("") : ret;
        (ok, ret) = address(ESCROW).call{value: msg.value}(
            abi.encodeCall(HandleEscrow.deposit, (bytes32(0), NODE, NATIVE_TOKEN, msg.value))
        );
        depositRefusal = ok ? bytes("") : ret;
    }
}
