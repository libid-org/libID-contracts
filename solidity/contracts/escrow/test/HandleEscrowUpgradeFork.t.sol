// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {ILibIDRegistry} from "../../identity/ILibIDRegistry.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {HandleEscrow} from "../HandleEscrow.sol";
import {IHandleEscrowLegacyEvents} from "../IHandleEscrowLegacyEvents.sol";

/// @notice Upgrades a deployed escrow proxy on a fork to this source. Balances, rounds and
///         contributions the deployed code wrote read back unchanged, `deposit` still works
///         and logs no source, and the source functions log theirs.
/// @dev A manual check, run once per network before upgrading its proxy, under the `fork`
///      profile alone. It fails by design once that proxy runs the source code. From
///      `solidity/`, with the network's RPC and the `handle_escrow` of its chain-configurations
///      network file:
///
///      FOUNDRY_PROFILE=fork FORK_RPC_URL=<rpc> FORK_HANDLE_ESCROW=<handle_escrow> \
///      forge test --match-path contracts/escrow/test/HandleEscrowUpgradeFork.t.sol
///
///      Without the profile forge finds no test and still exits 0: look for `1 passed`.
///
///      Skips when the forked registry takes no X bindings. Holders are mocked on the
///      registry's `handleBinding`.
contract HandleEscrowUpgradeForkTest is Test {
    HandleEscrow escrow;
    IIdentityRegistry registry;
    address owner;
    address native;

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    /// An X post id, as a big-endian integer.
    bytes32 constant POST = bytes32(uint256(1866000000000000000));

    address depositor = makeAddr("fork depositor");
    address holder = makeAddr("fork holder");
    bytes32 claimedNode = TestNodes.handleNode(X, "forkescrow1");
    bytes32 openNode = TestNodes.handleNode(X, "forkescrow2");

    function setUp() public {
        escrow = HandleEscrow(vm.envAddress("FORK_HANDLE_ESCROW"));
        vm.createSelectFork(vm.envString("FORK_RPC_URL"));
        registry = escrow.registry();
        owner = escrow.owner();
        native = escrow.NATIVE();
        vm.skip(!registry.acceptsBindings(X), "the forked registry takes no X bindings");
        vm.deal(depositor, 10 ether);
    }

    function _depositBefore(bytes32 node, uint256 amount) private {
        vm.prank(depositor);
        escrow.deposit{value: amount}(X, node, native, amount);
    }

    function _hold(bytes32 node) private {
        vm.mockCall(
            address(registry), abi.encodeCall(ILibIDRegistry.handleBinding, (node)), abi.encode(holder, uint64(1))
        );
    }

    /// Everything the escrow stores about both nodes, read through its views.
    function _state() private view returns (bytes memory) {
        (uint256 claimedAmount, uint64 claimedAt) = escrow.contribution(claimedNode, native, depositor);
        (uint256 openAmount, uint64 openAt) = escrow.contribution(openNode, native, depositor);
        return abi.encode(
            escrow.owner(),
            escrow.pendingOwner(),
            escrow.registry(),
            escrow.escrowed(claimedNode, native),
            escrow.escrowed(openNode, native),
            claimedAmount,
            claimedAt,
            openAmount,
            openAt
        );
    }

    function test_anUpgradeKeepsTheBooksAndAddsTheSourceFunctions() public {
        vm.prank(depositor);
        (bool served,) = address(escrow).call{value: 1 ether}(
            abi.encodeCall(HandleEscrow.depositWithSource, (X, openNode, native, 1 ether, X, POST))
        );
        assertFalse(served, "the proxy already takes a source: run this before upgrading it");

        // claimedNode: round 0 claimed, 2 ether booked in round 1. openNode: 1 ether in round 0.
        // The deployed code logs the legacy `Deposited`.
        uint64 refundableAt = uint64(block.timestamp + escrow.REFUND_GRACE());
        vm.expectEmit(address(escrow));
        emit IHandleEscrowLegacyEvents.Deposited(claimedNode, native, depositor, 0, 1 ether, refundableAt);
        _depositBefore(claimedNode, 1 ether);
        _hold(claimedNode);
        address[] memory tokens = new address[](1);
        tokens[0] = native;
        vm.prank(holder);
        escrow.claim(claimedNode, tokens, holder);
        vm.clearMockedCalls();
        _depositBefore(claimedNode, 2 ether);
        _depositBefore(openNode, 1 ether);
        bytes memory before = _state();

        HandleEscrow impl = new HandleEscrow();
        vm.prank(owner);
        escrow.upgradeToAndCall(address(impl), "");
        assertEq(address(uint160(uint256(vm.load(address(escrow), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(impl));
        assertEq(_state(), before, "the upgrade changed what the escrow reads");
        (uint256 booked,) = escrow.contribution(claimedNode, native, depositor);
        assertEq(booked, 2 ether, "the round moved");
        assertEq(escrow.sourceFee(X), 0, "an upgrade charges no source fee");
        assertEq(escrow.sourceFeeRecipient(), address(0));

        // The next deposits book under round 1: `deposit` logs no source, the new ones their own.
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(claimedNode, native, depositor, 1, 1 ether, refundableAt, 0, 0, 0);
        _depositBefore(claimedNode, 1 ether);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(claimedNode, native, depositor, 1, 1 ether, refundableAt, X, POST, 0);
        vm.prank(depositor);
        escrow.depositWithSource{value: 1 ether}(X, claimedNode, native, 1 ether, X, POST);
        assertEq(escrow.escrowed(claimedNode, native), 4 ether);

        _hold(openNode);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(openNode, native, depositor, holder, 1 ether, 1 ether, X, POST);
        vm.prank(depositor);
        escrow.depositToHandleWithSource{value: 1 ether}(X, "ForkEscrow2", native, 1 ether, X, POST);
        assertEq(holder.balance, 2 ether);
    }
}
