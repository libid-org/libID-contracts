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
///         and logs an empty source, and the source functions log theirs.
/// @dev Runs only with `FORK_RPC_URL` and `FORK_HANDLE_ESCROW` set, e.g. a network's RPC and
///      its `handle_escrow`. Holders are mocked on the registry's `handleBinding`.
contract HandleEscrowUpgradeForkTest is Test {
    HandleEscrow escrow;
    IIdentityRegistry registry;
    address owner;
    address native;

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    string constant SOURCE = "https://x.com/i/status/1866000000000000000";

    address depositor = makeAddr("fork depositor");
    address holder = makeAddr("fork holder");
    bytes32 claimedNode = TestNodes.handleNode(X, "forkescrow1");
    bytes32 openNode = TestNodes.handleNode(X, "forkescrow2");

    function setUp() public {
        string memory rpc = vm.envOr("FORK_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        escrow = HandleEscrow(vm.envAddress("FORK_HANDLE_ESCROW"));
        registry = escrow.registry();
        owner = escrow.owner();
        native = escrow.NATIVE();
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
        vm.prank(depositor);
        (bool served,) = address(escrow).call{value: 1 ether}(
            abi.encodeCall(HandleEscrow.depositWithSource, (X, openNode, native, 1 ether, SOURCE))
        );
        assertFalse(served, "the deployed code already takes a source");

        HandleEscrow impl = new HandleEscrow();
        vm.prank(owner);
        escrow.upgradeToAndCall(address(impl), "");
        assertEq(address(uint160(uint256(vm.load(address(escrow), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(impl));
        assertEq(_state(), before, "the upgrade changed what the escrow reads");
        (uint256 booked,) = escrow.contribution(claimedNode, native, depositor);
        assertEq(booked, 2 ether, "the round moved");

        // The next deposits book under round 1: `deposit` logs an empty source, the new one its own.
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(claimedNode, native, depositor, 1, 1 ether, refundableAt, "");
        _depositBefore(claimedNode, 1 ether);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Deposited(claimedNode, native, depositor, 1, 1 ether, refundableAt, SOURCE);
        vm.prank(depositor);
        escrow.depositWithSource{value: 1 ether}(X, claimedNode, native, 1 ether, SOURCE);
        assertEq(escrow.escrowed(claimedNode, native), 4 ether);

        _hold(openNode);
        vm.expectEmit(address(escrow));
        emit HandleEscrow.Forwarded(openNode, native, depositor, holder, 1 ether, 1 ether, SOURCE);
        vm.prank(depositor);
        escrow.depositToHandleWithSource{value: 1 ether}(X, "ForkEscrow2", native, 1 ether, SOURCE);
        assertEq(holder.balance, 2 ether);
    }
}
