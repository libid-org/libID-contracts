// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {Errors} from "@openzeppelin/contracts/utils/Errors.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {HandleTable} from "../../handles/test/HandleTable.sol";
import {IHandleReveal} from "../../handles/IHandleReveal.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {PrivacyScan} from "../../identity/test/PrivacyScan.sol";
import {CeremonyProofVerifier} from "../../ceremony/CeremonyProofVerifier.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {HandleEscrow, NATIVE_TOKEN} from "../HandleEscrow.sol";
import {IHandleEscrowLegacyEvents} from "../IHandleEscrowLegacyEvents.sol";
import {
    EscrowHelpers,
    FeeToken,
    InertToken,
    NotNodeKeyedRegistry,
    PreNodeRegistry,
    RefusingHandleNodeOfRegistry,
    RejectEther,
    SettableRegistry,
    TestERC20,
    one
} from "./EscrowMocks.sol";

// The native token as the escrow names it.
address constant NATIVE = NATIVE_TOKEN;

/// @notice Appends one field to the namespaced root, the only change the storage rule allows.
contract HandleEscrowV2 is HandleEscrow {
    /// @custom:storage-location erc7201:libid.storage.HandleEscrow
    struct V2Storage {
        mapping(bytes32 => mapping(address => uint256)) held;
        IIdentityRegistry registry;
        mapping(bytes32 => mapping(address => uint256)) round;
        mapping(bytes32 => mapping(address => mapping(uint256 => mapping(address => HandleEscrow.Contribution))))
            contributions;
        mapping(bytes32 => uint256) sourceFees;
        address sourceFeeRecipient;
        uint256 appended;
    }

    function _v2() private pure returns (V2Storage storage $) {
        assembly {
            $.slot := 0xfcca8d7d2c66f78c2760f3fcd99e0bf938b0aeb0d0b471f481dd50b8aff6b400
        }
    }

    function setAppended(uint256 v) external {
        _v2().appended = v;
    }

    function read(bytes32 node, address token, uint256 round_, address sender)
        external
        view
        returns (
            uint256 held,
            address registry_,
            uint256 round,
            HandleEscrow.Contribution memory contribution,
            uint256 appended
        )
    {
        V2Storage storage $ = _v2();
        return (
            $.held[node][token],
            address($.registry),
            $.round[node][token],
            $.contributions[node][token][round_][sender],
            $.appended
        );
    }
}

/// @notice A router paying a handle given as text; the router is the sender.
contract TextPayer {
    HandleEscrow private immutable ESCROW;
    IdentityRegistry private immutable REGISTRY;

    constructor(HandleEscrow escrow_, IdentityRegistry registry_) {
        (ESCROW, REGISTRY) = (escrow_, registry_);
    }

    function pay(bytes32 platformId, string calldata handle) external payable {
        ESCROW.deposit{value: msg.value}(platformId, REGISTRY.handleNodeOf(platformId, handle), NATIVE, msg.value);
    }
}

/// @notice Makes any call for anybody, as a multicall or payment router does.
contract SharedForwarder {
    function forward(address target, bytes calldata data) external payable {
        (bool ok, bytes memory result) = target.call{value: msg.value}(data);
        if (!ok) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }
}

/// @notice Takes a native payout and, from inside it, reads the books and repeats the call,
///         recording the refusal.
contract ObservingPayee {
    HandleEscrow private immutable ESCROW;
    bytes32 private immutable NODE;
    bytes private call_;
    bool private entered;
    uint256 public heldDuringPayout = type(uint256).max;
    uint256 public refundableDuringPayout = type(uint256).max;
    bytes public reentryError;

    constructor(HandleEscrow escrow_, bytes32 node_) {
        (ESCROW, NODE) = (escrow_, node_);
    }

    function fund(bytes32 handleNode) external payable {
        ESCROW.deposit{value: msg.value}(CeremonyProfile.PLATFORM_X, handleNode, NATIVE, msg.value);
    }

    function take(bytes calldata data) external payable {
        call_ = data;
        (bool ok,) = address(ESCROW).call{value: msg.value}(data);
        require(ok, "the payout failed");
    }

    receive() external payable {
        if (entered) return;
        entered = true;
        heldDuringPayout = ESCROW.escrowed(NODE, NATIVE);
        (refundableDuringPayout,) = ESCROW.contribution(NODE, NATIVE, address(this));
        (bool ok, bytes memory reason) = address(ESCROW).call(call_);
        require(!ok, "the reentry was let through");
        reentryError = reason;
    }
}

/// @notice A holder that, paid, tries to claim from inside the payment and records the refusal.
contract ClaimingHolder {
    HandleEscrow private immutable ESCROW;
    bytes32 private immutable NODE;
    bytes public reentryError;

    constructor(HandleEscrow escrow_, bytes32 node_) {
        (ESCROW, NODE) = (escrow_, node_);
    }

    receive() external payable {
        try ESCROW.claim(NODE, one(NATIVE), address(this)) {
            delete reentryError;
        } catch (bytes memory reason) {
            reentryError = reason;
        }
    }

    function clearReentryError() external {
        delete reentryError;
    }
}

/// @notice Registries `initialize` refuses.
contract RegistryWithAOneWordFallback {
    fallback() external {
        assembly {
            mstore(0, 0)
            return(0, 32)
        }
    }
}

contract RegistryWithASilentFallback {
    fallback() external {}
}

contract RegistryWithHandleBindingOnly {
    function handleBinding(bytes32) external pure returns (address, uint64) {}
}

/// @notice The handle node escrow, against the real registry.
contract HandleEscrowTest is PrivacyScan, EscrowHelpers {
    IdentityRegistry internal registry;
    CeremonyProofVerifier internal proofVerifier;
    StubPlatformVerifier internal xVerifier;
    HandleEscrow internal escrow;
    TestERC20 internal token;

    bytes32 internal constant X = CeremonyProfile.PLATFORM_X;
    bytes32 internal constant GITHUB = CeremonyProfile.PLATFORM_GITHUB;
    bytes32 internal constant GOOGLE = CeremonyProfile.PLATFORM_GOOGLE;
    uint16 internal constant V1 = 1;
    /// An X post id, numeric: a big-endian integer.
    bytes32 internal constant POST = bytes32(uint256(1866000000000000000));
    /// A YouTube video id, text: left-aligned and zero-padded.
    bytes32 internal constant VIDEO = bytes32("dQw4w9WgXcQ");
    bytes32 internal constant YOUTUBE = keccak256("youtube");

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal sender = makeAddr("sender");
    address internal owner = makeAddr("owner");
    address internal treasury = makeAddr("treasury");
    uint256 internal constant FEE = 0.001 ether;

    bytes32 internal aliceNode = TestNodes.handleNode(X, "alice");
    uint256 private nonce;

    function setUp() public {
        registry = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (owner)))
            )
        );
        proofVerifier = CeremonyProofVerifier(
            address(
                new ERC1967Proxy(
                    address(new CeremonyProofVerifier()), abi.encodeCall(CeremonyProofVerifier.initialize, (owner))
                )
            )
        );
        xVerifier = new StubPlatformVerifier(X, 0);
        vm.startPrank(owner);
        registry.setProofVerifier(IProofVerifier(address(proofVerifier)));
        proofVerifier.setVerifier(X, V1, IPlatformVerifier(address(xVerifier)));
        proofVerifier.setVerifier(GITHUB, V1, IPlatformVerifier(address(new StubPlatformVerifier(GITHUB, 0))));
        vm.stopPrank();

        escrow = _deploy(address(registry));
        token = new TestERC20();
        token.mint(sender, 1_000 ether);
        vm.prank(sender);
        token.approve(address(escrow), type(uint256).max);
        vm.deal(sender, 100 ether);
        vm.warp(1_000_000);
    }

    // ─── The node ───────────────────────────────────────────────────

    /// Every accepted row of the shared handle table lands on the node the registry binds.
    function test_everyVectorRowLandsOnTheNodeTheRegistryBinds() public view {
        HandleTable.Row[] memory rows = HandleTable.accepted();
        for (uint256 i = 0; i < rows.length; i++) {
            HandleTable.Row memory v = rows[i];
            assertEq(registry.handleNodeOf(keccak256(bytes(v.platform)), v.input), v.handleNode, vm.toString(i));
        }
    }

    /// Pinned to a `hashlib.sha256(b"libid.x.handlealice_1")` literal.
    function test_theNodeDerivationIsPinned() public view {
        bytes32 pinned = 0xe09c4f5bfbbc723bc35701ea9d718a1c5edb29b1ed5bb0cb0fabb3c43d8136af;
        assertEq(registry.handleNodeOf(X, "Alice_1"), pinned);
        assertEq(TestNodes.handleNode(X, "alice_1"), pinned);
        HandleTable.Row memory row = HandleTable.accepted()[0];
        assertEq(row.output, "alice_1");
        assertEq(row.handleNode, pinned);
    }

    /// Spellings of one handle, and a locally computed node, meet in one slot; the same handle on
    /// another platform is another node, and pays nobody on the first.
    function test_theSlotIsTheNormalizedHandleOnItsPlatform() public {
        bytes32 githubAlice = TestNodes.handleNode(GITHUB, "alice");
        _depositNative("Alice", 1 ether);
        _depositNative("ALICE", 2 ether);
        vm.startPrank(sender);
        escrow.deposit{value: 3 ether}(X, aliceNode, NATIVE, 3 ether);
        escrow.deposit{value: 4 ether}(GITHUB, githubAlice, NATIVE, 4 ether);
        vm.stopPrank();
        assertEq(escrow.escrowed(aliceNode, NATIVE), 6 ether);
        assertEq(escrow.escrowed(githubAlice, NATIVE), 4 ether);

        _bind(alice, "1", "alice", 100); // on X only
        _claimNative(alice, alice);
        assertEq(alice.balance, 6 ether);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NotTheHolder.selector, address(0), alice));
        escrow.claim(githubAlice, one(NATIVE), alice);
    }

    /// Text goes through `handleNodeOf`: text no platform sends lands on a node no proof binds, and
    /// the rest on the node a proof binds, booked under the router, not its caller.
    function test_textHashedByTheRegistryLandsOnTheProvedNode() public {
        TextPayer payer = new TextPayer(escrow, registry);
        vm.startPrank(sender);
        payer.pay{value: 1 ether}(X, "@alice");
        payer.pay{value: 1 ether}(X, "Alice");
        payer.pay{value: 2 ether}(X, "ALICE");
        vm.stopPrank();
        assertEq(escrow.escrowed(TestNodes.handleNode(X, "@alice"), NATIVE), 1 ether);
        assertEq(contributed(escrow, aliceNode, NATIVE, address(payer)), 3 ether);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 0);

        _bind(alice, "1", "Alice", 100);
        _claimNative(alice, alice);
        assertEq(alice.balance, 3 ether);
    }

    // ─── Depositing by handle ───────────────────────────────────────

    /// A deposit by text lands on the node `deposit` takes, names its platform and text, and is
    /// claimed like any other.
    function test_aPublicDepositIsClaimedFromTheNode() public {
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 1 ether, graceEnd(escrow), 0, 0, 0);
        vm.expectEmit(address(escrow));
        emit IHandleReveal.HandleRevealed(X, aliceNode, "alice");
        vm.prank(sender);
        escrow.depositToHandle{value: 1 ether}(X, "Alice", NATIVE, 1 ether);

        _bind(alice, "1", "alice", 100);
        _claimNative(alice, alice);
        assertEq(alice.balance, 1 ether);
    }

    /// Deposits by node and by text to one node share one balance.
    function test_depositsByNodeAndByTextToOneNodeSum() public {
        vm.startPrank(sender);
        escrow.depositToHandle{value: 1 ether}(X, "ALICE", NATIVE, 1 ether);
        escrow.deposit{value: 2 ether}(X, aliceNode, NATIVE, 2 ether);
        vm.stopPrank();
        assertEq(escrow.escrowed(aliceNode, NATIVE), 3 ether);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 3 ether);
    }

    /// Both modes refuse a platform the registry does not know with its `UnknownPlatform`.
    function test_aDepositRefusesAnUnknownPlatform() public {
        bytes32 nowhere = keccak256("nowhere");
        vm.startPrank(sender);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.UnknownPlatform.selector, nowhere));
        escrow.depositToHandle{value: 1 ether}(nowhere, "alice", NATIVE, 1 ether);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.UnknownPlatform.selector, nowhere));
        escrow.deposit{value: 1 ether}(nowhere, aliceNode, NATIVE, 1 ether);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.UnknownPlatform.selector, bytes32(0)));
        escrow.deposit{value: 1 ether}(bytes32(0), aliceNode, NATIVE, 1 ether);
        vm.stopPrank();
    }

    function test_aPublicDepositPassesOnTheRegistrysOtherRefusals() public {
        HandleEscrow refused = _deploy(address(new RefusingHandleNodeOfRegistry()));
        vm.prank(sender);
        vm.expectRevert(bytes("alice"));
        refused.depositToHandle{value: 1 ether}(X, "alice", NATIVE, 1 ether);
    }

    /// A public deposit to a held node is paid through and still names its handle.
    function test_aPublicDepositToAHeldNodeIsPaidThrough() public {
        _bind(alice, "1", "alice", 100);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, NATIVE, sender, alice, 1 ether, 1 ether, 0, 0);
        vm.expectEmit(address(escrow));
        emit IHandleReveal.HandleRevealed(X, aliceNode, "alice");
        vm.prank(sender);
        escrow.depositToHandle{value: 1 ether}(X, "Alice", NATIVE, 1 ether);
        assertEq(alice.balance, 1 ether);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 0);
    }

    /// A deposit by node carries no handle text in its calldata or logs; one by text carries it.
    function test_aDepositByNodePutsNoHandleOnChain() public {
        bytes memory byNodeCall = abi.encodeCall(HandleEscrow.deposit, (X, aliceNode, NATIVE, 1 ether));
        assertFalse(_containsAny(byNodeCall), "the handle in the calldata");
        vm.recordLogs();
        _send(byNodeCall);
        _assertLogsHideTheSecrets(vm.getRecordedLogs());

        bytes memory byTextCall = abi.encodeCall(HandleEscrow.depositToHandle, (X, "Alice", NATIVE, 1 ether));
        assertTrue(_containsAny(byTextCall), "the scan misses the handle in calldata");
        vm.recordLogs();
        _send(byTextCall);
        assertTrue(_containsAny(_loggedRun(vm.getRecordedLogs())), "the scan misses the handle in the logs");
        assertEq(escrow.escrowed(aliceNode, NATIVE), 2 ether);
    }

    /// Deposits by node and by text alike refuse to escrow on a known platform no verifier serves.
    function test_aDepositRefusesToEscrowOnAPlatformThatAcceptsNoBindings() public {
        bytes32 node = TestNodes.handleNode(GOOGLE, "alice@gmail.com");
        vm.startPrank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.PlatformAcceptsNoBindings.selector, GOOGLE));
        escrow.depositToHandle{value: 1 ether}(GOOGLE, "alice@gmail.com", NATIVE, 1 ether);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.PlatformAcceptsNoBindings.selector, GOOGLE));
        escrow.deposit{value: 1 ether}(GOOGLE, node, NATIVE, 1 ether);
        vm.stopPrank();
        assertEq(escrow.escrowed(node, NATIVE), 0);
    }

    /// A public deposit to a holder on a platform that no longer binds is paid through.
    function test_aPublicDepositPaysAHolderOnAPlatformThatAcceptsNoBindings() public {
        _bind(alice, "1", "alice", 100);
        vm.prank(owner);
        proofVerifier.setVerifier(X, V1, IPlatformVerifier(address(0)));
        assertFalse(registry.acceptsBindings(X));

        vm.prank(sender);
        escrow.depositToHandle{value: 1 ether}(X, "Alice", NATIVE, 1 ether);
        assertEq(alice.balance, 1 ether);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 0);
    }

    // ─── Depositing ─────────────────────────────────────────────────

    /// Unheld: held and announced. Held: paid straight through and announced, the earlier deposit
    /// still waiting for its claim.
    function test_anUnheldHandleEscrowsAndAHeldOnePaysThrough() public {
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, address(token), sender, 0, 10 ether, graceEnd(escrow), 0, 0, 0);
        vm.prank(sender);
        escrow.deposit(X, aliceNode, address(token), 10 ether);
        assertEq(token.balanceOf(address(escrow)), 10 ether);

        _bind(alice, "1", "alice", 100);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, NATIVE, sender, alice, 1 ether, 1 ether, 0, 0);
        vm.startPrank(sender);
        escrow.deposit{value: 1 ether}(X, aliceNode, NATIVE, 1 ether);
        escrow.deposit(X, aliceNode, address(token), 5 ether);
        vm.stopPrank();
        assertEq(alice.balance, 1 ether);
        assertEq(token.balanceOf(alice), 5 ether);
        assertEq(escrow.escrowed(aliceNode, address(token)), 10 ether, "the waiting balance moved");
    }

    /// A fee-on-transfer pay-through reports what was asked and what arrived.
    function test_aForwardedPaymentReportsWhatArrived() public {
        FeeToken fee = new FeeToken();
        fee.mint(sender, 100 ether);
        _bind(alice, "1", "alice", 100);
        vm.startPrank(sender);
        fee.approve(address(escrow), type(uint256).max);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, address(fee), sender, alice, 100 ether, 99 ether, 0, 0);
        escrow.deposit(X, aliceNode, address(fee), 100 ether);
        vm.stopPrank();
    }

    // ─── Depositing with a source ───────────────────────────────────

    /// Both source functions log their source in the deposit's event, escrowed or paid through,
    /// and no source as zero.
    function test_aSourceIsLoggedInTheDepositsEvent() public {
        vm.startPrank(sender);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 1 ether, graceEnd(escrow), X, POST, 0);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, X, POST);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, address(token), sender, 0, 2 ether, graceEnd(escrow), YOUTUBE, VIDEO, 0);
        vm.expectEmit(address(escrow));
        emit IHandleReveal.HandleRevealed(X, aliceNode, "alice");
        escrow.depositToHandleWithSource(X, "Alice", address(token), 2 ether, YOUTUBE, VIDEO);
        vm.stopPrank();

        _bind(alice, "1", "alice", 100);
        vm.startPrank(sender);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, NATIVE, sender, alice, 1 ether, 1 ether, GITHUB, POST);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, GITHUB, POST);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, NATIVE, sender, alice, 1 ether, 1 ether, YOUTUBE, VIDEO);
        vm.expectEmit(address(escrow));
        emit IHandleReveal.HandleRevealed(X, aliceNode, "alice");
        escrow.depositToHandleWithSource{value: 1 ether}(X, "Alice", NATIVE, 1 ether, YOUTUBE, VIDEO);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(aliceNode, NATIVE, sender, alice, 1 ether, 1 ether, 0, 0);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, 0, 0);
        vm.stopPrank();
        assertEq(alice.balance, 3 ether);
    }

    /// A source id without a source platform is refused by both functions before the registry
    /// is asked anything.
    function test_aSourceIdWithoutAPlatformIsRefused() public {
        bytes32 nowhere = keccak256("nowhere");
        bytes memory refused = abi.encodeWithSelector(HandleEscrow.SourceIdWithoutPlatform.selector, POST);
        vm.startPrank(sender);
        vm.expectRevert(refused);
        escrow.depositWithSource{value: 1 ether}(nowhere, aliceNode, NATIVE, 1 ether, 0, POST);
        vm.expectRevert(refused);
        escrow.depositToHandleWithSource{value: 1 ether}(nowhere, "Alice", NATIVE, 1 ether, 0, POST);
        vm.stopPrank();
    }

    /// A source platform without a source id is refused by both functions before the registry
    /// is asked anything.
    function test_aSourcePlatformWithoutAnIdIsRefused() public {
        bytes32 nowhere = keccak256("nowhere");
        bytes memory refused = abi.encodeWithSelector(HandleEscrow.SourceWithoutId.selector, X);
        vm.startPrank(sender);
        vm.expectRevert(refused);
        escrow.depositWithSource{value: 1 ether}(nowhere, aliceNode, NATIVE, 1 ether, X, 0);
        vm.expectRevert(refused);
        escrow.depositToHandleWithSource{value: 1 ether}(nowhere, "Alice", NATIVE, 1 ether, X, 0);
        vm.stopPrank();
    }

    /// The legacy events log what the escrow logged before `source`: topic0 of the signature
    /// literals, the three indexed fields as topics, the rest as data.
    function test_theLegacyEventsKeepTheirShape() public {
        vm.recordLogs();
        emit IHandleEscrowLegacyEvents.Deposited(aliceNode, NATIVE, sender, 1, 2, 3);
        emit IHandleEscrowLegacyEvents.Forwarded(aliceNode, NATIVE, sender, alice, 4, 5);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertLegacyLog(
            logs[0], keccak256("Deposited(bytes32,address,address,uint256,uint256,uint64)"), abi.encode(1, 2, uint64(3))
        );
        _assertLegacyLog(
            logs[1], keccak256("Forwarded(bytes32,address,address,address,uint256,uint256)"), abi.encode(alice, 4, 5)
        );
    }

    function _assertLegacyLog(Vm.Log memory log, bytes32 topic0, bytes memory data) private view {
        assertEq(log.topics.length, 4);
        assertEq(log.topics[0], topic0);
        assertEq(log.topics[1], aliceNode);
        assertEq(log.topics[2], bytes32(uint256(uint160(NATIVE))));
        assertEq(log.topics[3], bytes32(uint256(uint160(sender))));
        assertEq(log.data, data);
    }

    /// A holder paid through by either source function cannot claim from inside the payment.
    function test_aSourceDepositRefusesReentryFromTheHolder() public {
        ClaimingHolder holder = new ClaimingHolder(escrow, aliceNode);
        _depositNative("alice", 1 ether);
        _bind(address(holder), "1", "alice", 100);
        bytes memory guarded = abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);

        vm.prank(sender);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, X, POST);
        assertEq(holder.reentryError(), guarded);
        holder.clearReentryError();
        vm.prank(sender);
        escrow.depositToHandleWithSource{value: 1 ether}(X, "alice", NATIVE, 1 ether, X, POST);
        assertEq(holder.reentryError(), guarded);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 1 ether);
    }

    // ─── The source fee ─────────────────────────────────────────────

    /// An escrowed deposit with a source pays the fee to its recipient, in either token, and logs it.
    function test_anEscrowedSourceDepositPaysTheFee() public {
        _setSourceFee();
        vm.startPrank(sender);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 1 ether, graceEnd(escrow), X, POST, FEE);
        escrow.depositWithSource{value: 1 ether + FEE}(X, aliceNode, NATIVE, 1 ether, X, POST);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, address(token), sender, 0, 2 ether, graceEnd(escrow), X, POST, FEE);
        escrow.depositToHandleWithSource{value: FEE}(X, "Alice", address(token), 2 ether, X, POST);
        vm.stopPrank();
        assertEq(treasury.balance, 2 * FEE);
        assertEq(address(escrow).balance, escrow.escrowed(aliceNode, NATIVE));
    }

    /// The deposit is on the books before the fee leaves, and the guard refuses a second from inside.
    function test_aSourceDepositSettlesBeforeTheFeeAndTheGuardRefusesReentry() public {
        ObservingPayee payee = new ObservingPayee(escrow, aliceNode);
        _setSourceFee();
        vm.prank(owner);
        escrow.setSourceFeeRecipient(address(payee));

        payee.take{value: 1 ether + FEE}(
            abi.encodeCall(HandleEscrow.depositWithSource, (X, aliceNode, NATIVE, 1 ether, X, POST))
        );
        assertEq(payee.heldDuringPayout(), 1 ether);
        assertEq(payee.refundableDuringPayout(), 1 ether);
        assertEq(payee.reentryError(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector));
        assertEq(address(payee).balance, FEE);
        assertEq(address(escrow).balance, 1 ether);
    }

    /// Deposits without a source pay no fee, whichever function made them, nor does a source
    /// on a platform without a fee.
    function test_aDepositWithoutASourcePaysNoFee() public {
        _setSourceFee();
        vm.startPrank(sender);
        escrow.deposit{value: 1 ether}(X, aliceNode, NATIVE, 1 ether);
        escrow.depositToHandle{value: 1 ether}(X, "Alice", NATIVE, 1 ether);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 1 ether, graceEnd(escrow), 0, 0, 0);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, 0, 0);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 1 ether, graceEnd(escrow), YOUTUBE, VIDEO, 0);
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, YOUTUBE, VIDEO);
        vm.stopPrank();
        assertEq(treasury.balance, 0);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 4 ether);
    }

    /// A source deposit paid through to a holder sends the fee and gets it back, in either token.
    function test_aForwardedSourceDepositReturnsTheFee() public {
        _setSourceFee();
        _bind(alice, "1", "alice", 100);
        uint256 before = sender.balance;
        vm.startPrank(sender);
        escrow.depositWithSource{value: 1 ether + FEE}(X, aliceNode, NATIVE, 1 ether, X, POST);
        escrow.depositToHandleWithSource{value: FEE}(X, "Alice", address(token), 2 ether, X, POST);
        vm.stopPrank();
        assertEq(alice.balance, 1 ether);
        assertEq(token.balanceOf(alice), 2 ether);
        assertEq(sender.balance, before - 1 ether);
        assertEq(treasury.balance, 0);
    }

    /// A value that does not cover a set fee, or a token deposit's value other than the fee, is a
    /// `WrongSourceFee(fee, value)`; past the fee, a value other than the native amount is a
    /// `ValueMismatch(amount, value - fee)`, as it is with no fee.
    function test_aWrongSourceValueNamesThePartToFix() public {
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 1 ether, 2 ether));
        escrow.depositWithSource{value: 2 ether}(X, aliceNode, NATIVE, 1 ether, X, POST);
        _setSourceFee();
        vm.startPrank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.WrongSourceFee.selector, FEE, FEE - 1));
        escrow.depositWithSource{value: FEE - 1}(X, aliceNode, NATIVE, 1 ether, X, POST);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 1 ether, 1 ether - FEE));
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, X, POST);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 1 ether, 2 ether));
        escrow.depositWithSource{value: 2 ether + FEE}(X, aliceNode, NATIVE, 1 ether, X, POST);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.WrongSourceFee.selector, FEE, 2 * FEE));
        escrow.depositToHandleWithSource{value: 2 * FEE}(X, "Alice", address(token), 1 ether, X, POST);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.WrongSourceFee.selector, FEE, FEE - 1));
        escrow.depositToHandleWithSource{value: FEE - 1}(X, "Alice", address(token), 1 ether, X, POST);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 1 ether, 1 ether + FEE));
        escrow.deposit{value: 1 ether + FEE}(X, aliceNode, NATIVE, 1 ether);
        vm.stopPrank();
    }

    /// A fee no value can cover is refused as a fee, not with an arithmetic panic.
    function test_aHugeSourceFeeIsAWrongFee() public {
        _setSourceFee();
        vm.prank(owner);
        escrow.setSourceFee(X, type(uint256).max);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.WrongSourceFee.selector, type(uint256).max, 1 ether));
        escrow.depositWithSource{value: 1 ether}(X, aliceNode, NATIVE, 1 ether, X, POST);
    }

    /// Only the owner sets a platform's fee and the recipient, which must be payable before
    /// a fee is set; platform 0 takes no fee.
    function test_onlyTheOwnerSetsTheSourceFee() public {
        bytes memory unauthorized = abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, bob);
        vm.startPrank(bob);
        vm.expectRevert(unauthorized);
        escrow.setSourceFee(X, FEE);
        vm.expectRevert(unauthorized);
        escrow.setSourceFeeRecipient(bob);
        vm.stopPrank();
        vm.startPrank(owner);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadRecipient.selector, address(0)));
        escrow.setSourceFee(X, FEE);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadRecipient.selector, address(0)));
        escrow.setSourceFeeRecipient(address(0));
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadRecipient.selector, address(escrow)));
        escrow.setSourceFeeRecipient(address(escrow));
        escrow.setSourceFeeRecipient(treasury);
        vm.expectRevert(HandleEscrow.FeeWithoutPlatform.selector);
        escrow.setSourceFee(0, FEE);
        vm.stopPrank();
        assertEq(escrow.sourceFee(X), 0);
        assertEq(escrow.sourceFee(0), 0);
        _setSourceFee();
        assertEq(escrow.sourceFee(X), FEE);
        assertEq(escrow.sourceFee(YOUTUBE), 0);
        assertEq(escrow.sourceFeeRecipient(), treasury);
    }

    function test_badAmountsAreRefused() public {
        vm.startPrank(sender);
        vm.expectRevert(HandleEscrow.ZeroAmount.selector);
        escrow.deposit(X, aliceNode, NATIVE, 0);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 2 ether, 1 ether));
        escrow.deposit{value: 1 ether}(X, aliceNode, NATIVE, 2 ether);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.ValueMismatch.selector, 0, 1 ether));
        escrow.deposit{value: 1 ether}(X, aliceNode, address(token), 10 ether);
        vm.stopPrank();
    }

    /// A token with no code, zero included, is refused, held node or not.
    function test_aTokenWithNoCodeIsRefused() public {
        address[2] memory bad = [address(0), makeAddr("no code")];
        for (uint256 i = 0; i < 2; i++) {
            if (i == 1) _bind(alice, "1", "alice", 100);
            for (uint256 j = 0; j < 2; j++) {
                vm.prank(sender);
                vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadToken.selector, bad[j]));
                escrow.deposit(X, aliceNode, bad[j], 1 ether);
            }
        }
    }

    /// A token that reports success and moves nothing credits nothing, escrowed or paid through.
    function test_aTokenThatDeliversNothingIsRefused() public {
        InertToken inert = new InertToken();
        vm.prank(sender);
        vm.expectRevert(HandleEscrow.ZeroAmount.selector);
        escrow.deposit(X, aliceNode, address(inert), 10 ether);
        _bind(alice, "1", "alice", 100);
        vm.prank(sender);
        vm.expectRevert(HandleEscrow.ZeroAmount.selector);
        escrow.deposit(X, aliceNode, address(inert), 10 ether);
    }

    /// A holder paying its own node is refused before anything moves or is announced.
    function test_aHolderPayingItselfIsRefused() public {
        _bind(alice, "1", "alice", 100);
        vm.deal(alice, 10 ether);
        token.mint(alice, 10 ether);
        vm.startPrank(alice);
        token.approve(address(escrow), type(uint256).max);
        vm.recordLogs();
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.PayingYourself.selector, alice));
        escrow.deposit{value: 10 ether}(X, aliceNode, NATIVE, 10 ether);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.PayingYourself.selector, alice));
        escrow.deposit(X, aliceNode, address(token), 10 ether);
        vm.stopPrank();
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(token.balanceOf(alice), 10 ether);
    }

    /// Once a platform's verifier is retired, its escrowed deposits still refund, a new
    /// escrow there is refused, and a holder there is still paid through.
    function test_aPlatformThatStopsBindingRefundsWhatItHolds() public {
        bytes32 carol = TestNodes.handleNode(X, "carol");
        vm.prank(sender);
        escrow.deposit(X, carol, address(token), 1 ether);
        assertEq(escrow.escrowed(carol, address(token)), 1 ether);

        _bind(alice, "1", "alice", 100);
        vm.prank(owner);
        proofVerifier.setVerifier(X, V1, IPlatformVerifier(address(0)));
        assertFalse(registry.acceptsBindings(X));

        _depositNative("alice", 2 ether);
        assertEq(alice.balance, 2 ether, "the holder was not paid through");
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.PlatformAcceptsNoBindings.selector, X));
        escrow.deposit(X, carol, address(token), 1 ether);

        afterGrace(escrow);
        vm.prank(sender);
        escrow.refund(carol, address(token), sender);
        assertEq(address(escrow).balance, 0);
        assertEq(token.balanceOf(address(escrow)), 0);
    }

    // ─── Claiming ───────────────────────────────────────────────────

    /// One claim takes every listed token to the recipient the holder names, one `Claimed` each,
    /// closing each round; unlisted tokens stay.
    function test_oneClaimTakesTheListedTokens() public {
        _depositNative("alice", 1 ether);
        TestERC20 second = new TestERC20();
        second.mint(sender, 5 ether);
        vm.startPrank(sender);
        second.approve(address(escrow), type(uint256).max);
        escrow.deposit(X, aliceNode, address(token), 3 ether);
        escrow.deposit(X, aliceNode, address(second), 5 ether);
        vm.stopPrank();
        _bind(alice, "1", "alice", 100);

        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (NATIVE, address(token));
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Claimed(aliceNode, NATIVE, alice, bob, 0, 1 ether, 1 ether);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Claimed(aliceNode, address(token), alice, bob, 0, 3 ether, 3 ether);
        vm.prank(alice);
        escrow.claim(aliceNode, tokens, bob);

        assertEq(bob.balance, 1 ether);
        assertEq(token.balanceOf(bob), 3 ether);
        assertEq(escrow.escrowed(aliceNode, address(second)), 5 ether, "an unlisted token moved");
        assertEq(contributed(escrow, aliceNode, address(token), sender), 0, "the round stayed open");
    }

    /// A repeated token pays once, an empty one is skipped, and a claim that pays nothing reverts.
    function test_aClaimPaysEachHeldTokenOnceOrReverts() public {
        _depositNative("alice", 1 ether);
        _bind(alice, "1", "alice", 100);
        address[] memory tokens = new address[](3);
        (tokens[0], tokens[1], tokens[2]) = (NATIVE, address(token), NATIVE);
        vm.startPrank(alice);
        escrow.claim(aliceNode, tokens, bob);
        assertEq(bob.balance, 1 ether);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingHeld.selector, aliceNode));
        escrow.claim(aliceNode, tokens, bob);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingHeld.selector, aliceNode));
        escrow.claim(aliceNode, new address[](0), bob);
        vm.stopPrank();
    }

    /// Only the node's holder claims: not a stranger, not the depositor, not the owner, and nobody
    /// while the node is unheld.
    function test_onlyTheHolderClaims() public {
        _depositNative("alice", 1 ether);
        address[3] memory callers = [bob, sender, owner];
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NotTheHolder.selector, address(0), callers[i]));
            escrow.claim(aliceNode, one(NATIVE), callers[i]);
        }
        _bind(alice, "1", "alice", 100);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NotTheHolder.selector, alice, bob));
        escrow.claim(aliceNode, one(NATIVE), bob);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 1 ether);
    }

    /// No payout goes to nobody or back into the escrow, and one the recipient rejects fails whole.
    function test_badRecipientsAreRefused() public {
        _depositNative("alice", 1 ether);
        _bind(alice, "1", "alice", 100);
        address rejector = address(new RejectEther());
        address[2] memory bad = [address(0), address(escrow)];
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(alice);
            vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadRecipient.selector, bad[i]));
            escrow.claim(aliceNode, one(NATIVE), bad[i]);
            vm.prank(sender);
            vm.expectRevert(abi.encodeWithSelector(HandleEscrow.BadRecipient.selector, bad[i]));
            escrow.refund(aliceNode, NATIVE, bad[i]);
        }
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NativeTransferFailed.selector, rejector, 1 ether));
        escrow.claim(aliceNode, one(NATIVE), rejector);

        _bind(rejector, "2", "bob", 100);
        bytes32 bobNode = TestNodes.handleNode(X, "bob");
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NativeTransferFailed.selector, rejector, 1 ether));
        escrow.deposit{value: 1 ether}(X, bobNode, NATIVE, 1 ether);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 1 ether);
    }

    /// The claim empties the slot before paying, and the guard refuses a second claim from inside.
    function test_aClaimSettlesBeforePayingAndTheGuardRefusesReentry() public {
        ObservingPayee payee = new ObservingPayee(escrow, aliceNode);
        _depositNative("alice", 1 ether);
        _depositNative("bob", 1 ether);
        _bind(address(payee), "1", "alice", 100);

        payee.take(abi.encodeCall(HandleEscrow.claim, (aliceNode, one(NATIVE), address(payee))));
        assertEq(payee.heldDuringPayout(), 0);
        assertEq(payee.reentryError(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector));
        assertEq(address(payee).balance, 1 ether);
        assertEq(address(escrow).balance, 1 ether);
    }

    // ─── Refunding ──────────────────────────────────────────────────

    /// A refund opens `REFUND_GRACE` after the sender's last deposit to the node: a top-up moves
    /// the date for the whole contribution, and the refund pays the recipient the sender names.
    function test_aRefundOpensAtTheDateATopUpMoves() public {
        assertEq(escrow.REFUND_GRACE(), 30 days);
        _depositNative("alice", 1 ether);
        uint64 first = graceEnd(escrow);
        assertEq(refundableAt(escrow, aliceNode, NATIVE, sender), first);

        vm.warp(vm.getBlockTimestamp() + 20 days);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 0, 2 ether, graceEnd(escrow), 0, 0, 0);
        _depositNative("alice", 2 ether);
        uint64 second = graceEnd(escrow);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 3 ether);
        assertEq(refundableAt(escrow, aliceNode, NATIVE, sender), second);

        vm.warp(first);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.RefundLocked.selector, aliceNode, NATIVE, sender, second));
        escrow.refund(aliceNode, NATIVE, sender);

        vm.warp(second);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Refunded(aliceNode, NATIVE, sender, bob, 0, 3 ether, 3 ether);
        vm.prank(sender);
        escrow.refund(aliceNode, NATIVE, bob);
        assertEq(bob.balance, 3 ether);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 0);
        assertEq(refundableAt(escrow, aliceNode, NATIVE, sender), 0);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingToRefund.selector, aliceNode, NATIVE, sender));
        escrow.refund(aliceNode, NATIVE, sender);
    }

    /// Each sender refunds only its own contribution, and another's deposit does not move its date.
    function test_eachSenderRefundsOnlyItsOwn() public {
        _depositNative("alice", 1 ether);
        uint64 senders = graceEnd(escrow);
        vm.warp(vm.getBlockTimestamp() + 10 days);
        vm.deal(bob, 2 ether);
        vm.prank(bob);
        escrow.deposit{value: 2 ether}(X, aliceNode, NATIVE, 2 ether);
        uint64 bobs = graceEnd(escrow);
        assertEq(refundableAt(escrow, aliceNode, NATIVE, sender), senders);

        vm.warp(senders);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingToRefund.selector, aliceNode, NATIVE, alice));
        escrow.refund(aliceNode, NATIVE, alice);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.RefundLocked.selector, aliceNode, NATIVE, bob, bobs));
        escrow.refund(aliceNode, NATIVE, bob);
        vm.prank(sender);
        escrow.refund(aliceNode, NATIVE, sender);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 2 ether);
    }

    /// A deposit through a public pass-through belongs to the pass-through: its caller cannot
    /// refund it, anybody's 1 wei through it before the date pushes the date for all of it, and
    /// anybody calling `refund` through it can take it, to any recipient, though the pass-through
    /// takes no ether.
    function test_ACCEPTED_aPassThroughsDepositsAreAnybodysToRefundOrRelock() public {
        SharedForwarder forwarder = new SharedForwarder();
        vm.prank(sender);
        forwarder.forward{value: 1 ether}(
            address(escrow), abi.encodeCall(HandleEscrow.deposit, (X, aliceNode, NATIVE, 1 ether))
        );
        uint64 first = graceEnd(escrow);
        assertEq(contributed(escrow, aliceNode, NATIVE, address(forwarder)), 1 ether);

        vm.warp(first - 1);
        vm.deal(bob, 1);
        vm.prank(bob);
        forwarder.forward{value: 1}(address(escrow), abi.encodeCall(HandleEscrow.deposit, (X, aliceNode, NATIVE, 1)));
        uint64 pushed = graceEnd(escrow);
        vm.warp(first);
        bytes memory refundCall = abi.encodeCall(HandleEscrow.refund, (aliceNode, NATIVE, bob));
        vm.prank(bob);
        vm.expectRevert(
            abi.encodeWithSelector(HandleEscrow.RefundLocked.selector, aliceNode, NATIVE, address(forwarder), pushed)
        );
        forwarder.forward(address(escrow), refundCall);

        vm.warp(pushed);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingToRefund.selector, aliceNode, NATIVE, sender));
        escrow.refund(aliceNode, NATIVE, sender);
        vm.prank(bob);
        forwarder.forward(address(escrow), refundCall);
        assertEq(bob.balance, 1 ether + 1);
    }

    /// A node of no handle funds a slot nobody claims; its sender takes it back.
    function test_aWrongNodeIsRecoverableByRefund() public {
        bytes32 garbage = keccak256("not the node of any handle");
        vm.prank(sender);
        escrow.deposit{value: 1 ether}(X, garbage, NATIVE, 1 ether);
        afterGrace(escrow);
        vm.prank(sender);
        escrow.refund(garbage, NATIVE, sender);
        assertEq(address(escrow).balance, 0);
    }

    /// A contribution past `type(uint192).max` is refused.
    function test_aContributionPastItsWidthIsRefused() public {
        uint256 big = uint256(type(uint192).max);
        token.mint(sender, big + 1);
        vm.startPrank(sender);
        escrow.deposit(X, aliceNode, address(token), big);
        vm.expectRevert(
            abi.encodeWithSelector(HandleEscrow.ContributionTooLarge.selector, aliceNode, address(token), sender)
        );
        escrow.deposit(X, aliceNode, address(token), 1);
        vm.stopPrank();
    }

    /// The payee joining changes nothing: refundable from its date until the payee claims. Then
    /// refund and claim race, the first wins, and what a claim took never reads as refundable.
    function test_ACCEPTED_aRefundAndAClaimRaceUntilTheClaim() public {
        _depositNative("alice", 1 ether);
        uint64 date = graceEnd(escrow);
        _bind(alice, "1", "alice", 100);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.RefundLocked.selector, aliceNode, NATIVE, sender, date));
        escrow.refund(aliceNode, NATIVE, sender);
        afterGrace(escrow);
        uint256 staged = vm.snapshotState();

        vm.prank(sender);
        escrow.refund(aliceNode, NATIVE, sender);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingHeld.selector, aliceNode));
        escrow.claim(aliceNode, one(NATIVE), alice);

        vm.revertToState(staged);
        _claimNative(alice, alice);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 0);
        vm.prank(sender);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NothingToRefund.selector, aliceNode, NATIVE, sender));
        escrow.refund(aliceNode, NATIVE, sender);
        assertEq(alice.balance, 1 ether);
    }

    /// The refund settles the contribution and the slot before paying, and the guard refuses a second.
    function test_aRefundSettlesBeforePayingAndTheGuardRefusesReentry() public {
        ObservingPayee payee = new ObservingPayee(escrow, aliceNode);
        payee.fund{value: 1 ether}(aliceNode);
        _depositNative("alice", 1 ether);
        afterGrace(escrow);

        payee.take(abi.encodeCall(HandleEscrow.refund, (aliceNode, NATIVE, address(payee))));
        assertEq(payee.refundableDuringPayout(), 0);
        assertEq(payee.heldDuringPayout(), 1 ether);
        assertEq(payee.reentryError(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector));
        assertEq(address(payee).balance, 1 ether);
    }

    // ─── Accepted consequences ──────────────────────────────────────

    /// An unclaimed slot follows the handle, not the id: renamed away, the identity cannot claim,
    /// the sender can still refund from its date, and the handle's next holder claims.
    function test_ACCEPTED_aRecycledHandlePaysTheNewHolder() public {
        _depositNative("alice", 2 ether);
        _bind(alice, "1", "alice", 100);
        _bind(alice, "1", "alice2", 200);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(HandleEscrow.NotTheHolder.selector, address(0), alice));
        escrow.claim(aliceNode, one(NATIVE), alice);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 2 ether);
        uint256 staged = vm.snapshotState();
        afterGrace(escrow);
        vm.prank(sender);
        escrow.refund(aliceNode, NATIVE, sender);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 0);
        vm.revertToState(staged);

        _bind(bob, "2", "alice", 300);
        _claimNative(bob, bob);
        assertEq(bob.balance, 2 ether);
    }

    /// A deposit pays whoever holds the handle when it executes: after a takeover
    /// between signing and mining, the new holder, by node or by text.
    function test_ACCEPTED_aDepositPaysTheHolderWhenItExecutes() public {
        _bind(alice, "1", "alice", 100);
        _bind(alice, "1", "alice2", 200);
        _bind(bob, "2", "alice", 300);
        for (uint256 i = 0; i < 2; i++) {
            _depositAlice(i == 1);
        }
        assertEq(bob.balance, 2 ether);
        assertEq(alice.balance, 0);
        assertEq(escrow.escrowed(aliceNode, NATIVE), 0);
    }

    /// A claim reads the holder only, so a platform that stops accepting bindings does not stop it.
    function test_aRetiredPlatformDoesNotStopTheHolderClaiming() public {
        _depositNative("alice", 1 ether);
        _bind(alice, "1", "alice", 100);
        vm.prank(owner);
        proofVerifier.setVerifier(X, V1, IPlatformVerifier(address(0)));
        assertFalse(registry.acceptsBindings(X));

        _claimNative(alice, alice);
        assertEq(alice.balance, 1 ether);
    }

    /// Every event names its round: a claim closes the round it names, and the next deposit to the
    /// node opens the next one, which its refund names too.
    function test_theEventsNameTheRoundAClaimCloses() public {
        _depositNative("alice", 1 ether);
        _bind(alice, "1", "alice", 100);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Claimed(aliceNode, NATIVE, alice, alice, 0, 1 ether, 1 ether);
        _claimNative(alice, alice);

        _bind(alice, "1", "alice2", 200);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(aliceNode, NATIVE, sender, 1, 2 ether, graceEnd(escrow), 0, 0, 0);
        _depositNative("alice", 2 ether);
        afterGrace(escrow);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Refunded(aliceNode, NATIVE, sender, sender, 1, 2 ether, 2 ether);
        vm.prank(sender);
        escrow.refund(aliceNode, NATIVE, sender);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 0);
    }

    // ─── Wiring and upgrades ────────────────────────────────────────

    /// `initialize` takes only a registry that states `nodeKeyed()` true: one
    /// without the function reverts on the call, one that answers false
    /// reverts `RegistryNotNodeKeyed`.
    function test_initializeChecksTheRegistry() public {
        assertEq(address(escrow.registry()), address(registry));
        _assertRefused(address(0), abi.encodeWithSelector(HandleEscrow.NoRegistry.selector));
        _assertNoNodeKeyed(makeAddr("no code"));
        _assertNoNodeKeyed(address(new RegistryWithASilentFallback()));
        // Answers `handleBinding` but does not state `nodeKeyed`.
        _assertNoNodeKeyed(address(new PreNodeRegistry()));
        _assertNoNodeKeyed(address(new RegistryWithHandleBindingOnly()));
        _assertNotNodeKeyed(address(new RegistryWithAOneWordFallback()));
        _assertNotNodeKeyed(address(new NotNodeKeyedRegistry()));
        _deploy(address(new SettableRegistry()));

        HandleEscrow impl = new HandleEscrow();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(owner, IIdentityRegistry(address(registry)));
    }

    /// The guard's slot starts empty behind the proxy, and a guarded call
    /// leaves it not entered.
    function test_aGuardedCallLeavesTheReentrancyGuardNotEntered() public {
        bytes32 guardSlot = 0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;
        assertEq(uint256(vm.load(address(escrow), guardSlot)), 0);
        _depositNative("alice", 1 ether);
        assertEq(uint256(vm.load(address(escrow), guardSlot)), 1);
    }

    function test_onlyTheOwnerUpgradesAndOwnershipStays() public {
        vm.prank(owner);
        vm.expectRevert(HandleEscrow.RenounceDisabled.selector);
        escrow.renounceOwnership();
        HandleEscrow next = new HandleEscrow();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, bob));
        escrow.upgradeToAndCall(address(next), "");
        vm.prank(owner);
        escrow.upgradeToAndCall(address(next), abi.encodeCall(HandleEscrow.setSourceFeeRecipient, (treasury)));
        assertEq(escrow.sourceFeeRecipient(), treasury, "the upgrade call sets the recipient");
    }

    /// An upgrade that appends a field keeps every balance, round and contribution where it was.
    function test_balancesSurviveAnUpgrade() public {
        _depositNative("alice", 1 ether);
        _bind(alice, "1", "alice", 100);
        _claimNative(alice, alice);
        _bind(alice, "1", "alice2", 200);
        _depositNative("alice", 1 ether);
        uint64 date = graceEnd(escrow);

        HandleEscrowV2 next = new HandleEscrowV2();
        vm.prank(owner);
        escrow.upgradeToAndCall(address(next), "");
        HandleEscrowV2 upgraded = HandleEscrowV2(payable(address(escrow)));
        (uint256 held, address registry_, uint256 round, HandleEscrow.Contribution memory open, uint256 appended) =
            upgraded.read(aliceNode, NATIVE, 1, sender);
        (,,, HandleEscrow.Contribution memory closed,) = upgraded.read(aliceNode, NATIVE, 0, sender);
        assertEq(held, 1 ether);
        assertEq(registry_, address(registry));
        assertEq(round, 1);
        assertEq(open.amount, 1 ether);
        assertEq(open.refundableAt, date);
        assertEq(closed.amount, 1 ether);
        assertEq(appended, 0);
        upgraded.setAppended(7);
        assertEq(contributed(escrow, aliceNode, NATIVE, sender), 1 ether);
        assertEq(refundableAt(escrow, aliceNode, NATIVE, sender), date);
    }

    // ─── Helpers ────────────────────────────────────────────────────

    function _secrets() internal pure override returns (string[3] memory) {
        return ["Alice", "alice", "ALICE"];
    }

    /// Charge `FEE` on X sources, paid to `treasury`.
    function _setSourceFee() internal {
        vm.startPrank(owner);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.SourceFeeRecipientSet(treasury);
        escrow.setSourceFeeRecipient(treasury);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.SourceFeeSet(X, FEE);
        escrow.setSourceFee(X, FEE);
        vm.stopPrank();
    }

    /// Pay alice on X 1 ether, by text when `byText`, else by node.
    function _depositAlice(bool byText) internal {
        vm.prank(sender);
        if (byText) escrow.depositToHandle{value: 1 ether}(X, "Alice", NATIVE, 1 ether);
        else escrow.deposit{value: 1 ether}(X, aliceNode, NATIVE, 1 ether);
    }

    /// Send `data` to the escrow from `sender` with 1 ether.
    function _send(bytes memory data) internal {
        vm.prank(sender);
        (bool ok,) = address(escrow).call{value: 1 ether}(data);
        assertTrue(ok, "the deposit failed");
    }

    function _deploy(address registry_) internal returns (HandleEscrow) {
        return HandleEscrow(
            address(
                new ERC1967Proxy(
                    address(new HandleEscrow()),
                    abi.encodeCall(HandleEscrow.initialize, (owner, IIdentityRegistry(registry_)))
                )
            )
        );
    }

    /// The `nodeKeyed()` call itself reverts without data, which the proxy's
    /// constructor reports as `FailedCall`.
    function _assertNoNodeKeyed(address registry_) internal {
        _assertRefused(registry_, abi.encodeWithSelector(Errors.FailedCall.selector));
    }

    function _assertNotNodeKeyed(address registry_) internal {
        _assertRefused(registry_, abi.encodeWithSelector(HandleEscrow.RegistryNotNodeKeyed.selector, registry_));
    }

    function _assertRefused(address registry_, bytes memory reason) internal {
        HandleEscrow impl = new HandleEscrow();
        vm.expectRevert(reason);
        new ERC1967Proxy(address(impl), abi.encodeCall(HandleEscrow.initialize, (owner, IIdentityRegistry(registry_))));
    }

    /// Prove `handle` on X for `who`.
    function _bind(address who, string memory id, string memory handle, uint64 at) internal {
        xVerifier.set(id, handle);
        xVerifier.setObservedAt(at);
        bytes memory payload = abi.encode(
            StubPlatformVerifier.StubPayload({
                ceremonyVersion: 1,
                operationDomain: keccak256(bytes("libid.bind-identity")),
                authorizationNonce: bytes32(++nonce),
                transactionData: abi.encode(who)
            })
        );
        vm.prank(who);
        registry.bind(X, V1, payload, "", false, 0, address(0));
    }

    /// Deposit native value for text on X, at the node the registry names.
    function _depositNative(string memory handle, uint256 amount) internal {
        bytes32 handleNode = registry.handleNodeOf(X, handle);
        vm.prank(sender);
        escrow.deposit{value: amount}(X, handleNode, NATIVE, amount);
    }

    function _claimNative(address holder, address recipient) internal {
        vm.prank(holder);
        escrow.claim(aliceNode, one(NATIVE), recipient);
    }
}
