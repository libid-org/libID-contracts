// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {CeremonyProfile} from "../../ceremony/CeremonyProfile.sol";
import {CeremonyProofVerifier} from "../../ceremony/CeremonyProofVerifier.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {HandleEscrow, NATIVE_TOKEN} from "../HandleEscrow.sol";

/// @notice The gas of a native deposit to a node (`vm.lastFrameGas`), escrowed and paid
///         through, recorded in `snapshots/deposit.json` by `FOUNDRY_PROFILE=gas forge test`.
///         The call frame only: the transaction's intrinsic and calldata gas are not counted.
abstract contract HandleEscrowGasBase is Test {
    string constant GROUP = "deposit";

    bytes32 constant X = CeremonyProfile.PLATFORM_X;
    /// An X post id, as a big-endian integer.
    bytes32 constant POST = bytes32(uint256(1866000000000000000));

    address owner = makeAddr("owner");
    address holder = makeAddr("holder");
    address sender = makeAddr("sender");
    bytes32 openNode = TestNodes.handleNode(X, "open");
    bytes32 heldNode = TestNodes.handleNode(X, "held");

    HandleEscrow escrow;
    /// The escrow's `sourceFee(X)`, kept here so measuring reads none of the escrow's state.
    uint256 fee;

    function setUp() public virtual {
        IdentityRegistry registry = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (owner)))
            )
        );
        CeremonyProofVerifier proofVerifier = CeremonyProofVerifier(
            address(
                new ERC1967Proxy(
                    address(new CeremonyProofVerifier()), abi.encodeCall(CeremonyProofVerifier.initialize, (owner))
                )
            )
        );
        StubPlatformVerifier xVerifier = new StubPlatformVerifier(X, 0);
        vm.startPrank(owner);
        registry.setProofVerifier(IProofVerifier(address(proofVerifier)));
        proofVerifier.setVerifier(X, 1, IPlatformVerifier(address(xVerifier)));
        vm.stopPrank();
        escrow = HandleEscrow(
            address(
                new ERC1967Proxy(
                    address(new HandleEscrow()),
                    abi.encodeCall(HandleEscrow.initialize, (owner, IIdentityRegistry(address(registry))))
                )
            )
        );

        xVerifier.set("1", "held");
        xVerifier.setObservedAt(1);
        bytes memory payload = abi.encode(
            StubPlatformVerifier.StubPayload({
                ceremonyVersion: 1,
                operationDomain: keccak256(bytes("libid.bind-identity")),
                authorizationNonce: bytes32(uint256(1)),
                transactionData: abi.encode(holder)
            })
        );
        vm.prank(holder);
        registry.bind(X, 1, payload, "", false, 0, address(0));

        vm.deal(sender, 1 ether);
        vm.warp(1_000_000);
    }

    function _deposit(bytes32 node, string memory name) internal {
        vm.prank(sender);
        escrow.deposit{value: 1}(X, node, NATIVE_TOKEN, 1);
        vm.snapshotValue(GROUP, name, vm.lastFrameGas().gasTotalUsed);
    }

    function _depositWithSource(bytes32 node, string memory name) internal {
        vm.prank(sender);
        escrow.depositWithSource{value: 1 + fee}(X, node, NATIVE_TOKEN, 1, X, POST);
        vm.snapshotValue(GROUP, name, vm.lastFrameGas().gasTotalUsed);
    }
}

/// @notice The escrow's first deposit ever. It includes the first write of the reentrancy
///         guard's slot (about 20,000 gas), and paid through, the new-account charge (25,000)
///         for a holder with no balance.
contract HandleEscrowGasTest is HandleEscrowGasBase {
    function test_deposit() public {
        _deposit(openNode, "deposit(escrowed)");
    }

    function test_depositForwarded() public {
        _deposit(heldNode, "deposit(forwarded)");
    }

    function test_depositWithSource() public {
        _depositWithSource(openNode, "depositWithSource(escrowed)");
    }

    function test_depositWithSourceForwarded() public {
        _depositWithSource(heldNode, "depositWithSource(forwarded)");
    }
}

/// @notice A deposit after the escrow's first: the sender adds to its own contribution to the
///         node, and a holder with a balance is paid through.
contract HandleEscrowSteadyGasTest is HandleEscrowGasBase {
    function setUp() public override {
        super.setUp();
        vm.prank(sender);
        escrow.deposit{value: 1}(X, openNode, NATIVE_TOKEN, 1);
        vm.deal(holder, 1);
    }

    function test_deposit() public {
        _deposit(openNode, "deposit(escrowed, again)");
    }

    function test_depositForwarded() public {
        _deposit(heldNode, "deposit(forwarded, funded holder)");
    }
}

/// @notice A first deposit with a source fee of 1 wei, paid to a recipient with a balance, or
///         returned to the sender when the deposit is paid through.
contract HandleEscrowSourceFeeGasTest is HandleEscrowGasBase {
    function setUp() public override {
        super.setUp();
        address treasury = makeAddr("treasury");
        vm.deal(treasury, 1);
        fee = 1;
        vm.startPrank(owner);
        escrow.setSourceFeeRecipient(treasury);
        escrow.setSourceFee(X, fee);
        vm.stopPrank();
    }

    function test_depositWithSource() public {
        _depositWithSource(openNode, "depositWithSource(escrowed, fee)");
    }

    function test_depositWithSourceForwarded() public {
        _depositWithSource(heldNode, "depositWithSource(forwarded, fee)");
    }
}
