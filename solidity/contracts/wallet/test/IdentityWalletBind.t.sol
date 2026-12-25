// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {IOperationLists} from "../../ceremony/IOperationLists.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {operationList} from "../../ceremony/test/OperationListVector.sol";
import {NATIVE_TOKEN} from "../../common/Constants.sol";
import {HandleEscrow} from "../../escrow/HandleEscrow.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../identity/IIdentityRegistry.sol";
import {RecordingReceiver} from "../../identity/test/BindFeeCall.t.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {TestNodes} from "../../identity/test/TestNodes.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWebWallet} from "../IWebWallet.sol";
import {WalletBase} from "./WalletBase.sol";

/// @notice `libid.bind-wallet`: a login that names the WalletRegistry binds the handle to the wallet that registry
///         gives for the proven identity, so one login brings a newcomer the wallet, the handle and what waits for it.
contract IdentityWalletBindTest is WalletBase {
    // cast keccak "libid.bind-wallet"
    bytes32 internal constant BIND_WALLET = 0x9d9d9a9d80111c2012adacfe41c36b343047224ce9be0f5bbe63572590a6280f;
    uint256 internal constant FEE = 5;
    uint16 internal constant PAID = 2;

    IdentityRegistry internal identities;
    HandleEscrow internal escrow;
    StubPlatformVerifier internal paid;

    function setUp() public override {
        super.setUp();
        identities = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (owner)))
            )
        );
        paid = new StubPlatformVerifier(X, FEE);
        vm.startPrank(owner);
        identities.setProofVerifier(IProofVerifier(address(proofVerifier)));
        proofVerifier.setVerifier(X, PAID, IPlatformVerifier(address(paid)));
        vm.stopPrank();
        escrow = HandleEscrow(
            address(
                new ERC1967Proxy(
                    address(new HandleEscrow()),
                    abi.encodeCall(HandleEscrow.initialize, (owner, IIdentityRegistry(address(identities))))
                )
            )
        );
    }

    function _configure(address walletRegistry) internal {
        vm.prank(owner);
        identities.setWalletRegistry(walletRegistry);
    }

    /// One proof of `(platformId, idNode)` binding under `BIND_WALLET` data `named`, on its own or in a list.
    function _bindPayload(bytes32 platformId, bytes32 idNode, address named) internal returns (bytes memory) {
        return _payload(platformId, idNode, BIND_WALLET, abi.encode(named));
    }

    function _bind(address w, bytes32 platformId, bytes memory payload) internal {
        vm.prank(w);
        identities.bindPrivately(platformId, V1, payload, 0, address(0));
    }

    function _refused(address w, bytes32 platformId, bytes memory payload, bytes memory err) internal {
        vm.prank(w);
        vm.expectRevert(err);
        identities.bindPrivately(platformId, V1, payload, 0, address(0));
    }

    /// One login and one Notary Fee: the wallet, the handle bound to it, and the escrow's money in it.
    function test_oneLoginBringsTheWalletTheHandleAndTheMoney() public {
        _configure(address(registry));
        address w = factory.walletAddress(X, ALICE, 0);
        bytes32 handleNode = keccak256("some handle node");
        vm.deal(mallory, 1 ether);
        vm.prank(mallory);
        escrow.deposit{value: 1 ether}(X, handleNode, NATIVE_TOKEN, 1 ether);

        bytes memory session = abi.encode(vm.getChainId(), address(0), address(0), _key(ALICE_PK), _ph(_admin()));
        bytes memory login =
            _payload(X, ALICE, OPERATIONS, operationList(BIND_WALLET, abi.encode(registry), ADD, session));
        paid.setNodes(ALICE, handleNode);
        address[] memory tokens = new address[](1);
        tokens[0] = NATIVE_TOKEN;
        Execution[] memory x = new Execution[](3);
        x[0] = _x(w, FEE, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, PAID, login, _admin())));
        x[1] =
            _x(address(identities), 0, abi.encodeCall(IdentityRegistry.bindPrivately, (X, PAID, login, 0, address(0))));
        x[2] = _x(address(escrow), 0, abi.encodeCall(HandleEscrow.claim, (handleNode, tokens, w)));
        bytes memory data = _signedAt(w, 1, _pks(ALICE_PK), abi.encode(x), false);
        vm.deal(w, FEE);
        vm.prank(relayer);
        factory.createAndExecute(X, ALICE, 0, AUTHORIZED_MODE, data);

        assertEq(identities.resolveId(ALICE), w, "the handle is not the wallet's");
        assertEq(w.balance, 1 ether, "the escrow did not pay the wallet");
        assertEq(address(paid).balance, FEE, "not one Notary Fee");
        assertTrue(IWebWallet(w).sessionOf(_key(ALICE_PK)).admin, "no session");
    }

    /// The target is the wallet the identity is linked to, whatever its genesis, and only that wallet binds.
    function test_theHandleGoesToTheIdentitysWallet() public {
        _configure(address(registry));
        address w = _claim();
        _run(w, _one(_linkX(w, GITHUB, BOB, "")));
        bytes memory payload = _bindPayload(GITHUB, BOB, address(registry));
        address bobs = factory.walletAddress(GITHUB, BOB, 0);
        _refused(bobs, GITHUB, payload, abi.encodeWithSelector(IdentityRegistry.NotProofTarget.selector, w, bobs));
        _bind(w, GITHUB, payload);
        assertEq(identities.resolveId(BOB), w, "not bound to the identity's wallet");
        // The holder binds again, under either domain.
        _bind(w, GITHUB, _bindPayload(GITHUB, BOB, address(registry)));
        _bind(w, GITHUB, _payload(GITHUB, BOB, BIND, abi.encode(w)));
    }

    /// The entry binds through every bind function: with a listed handle, a service fee and a fee call.
    function test_everyBindFunctionTakesTheEntry() public {
        _configure(address(registry));
        address w = _claim();
        vm.deal(w, 3);
        address host = makeAddr("host");
        RecordingReceiver receiver = new RecordingReceiver(identities);
        bytes memory payload = _bindPayload(X, ALICE, address(registry));
        xStub.setNodes(ALICE, TestNodes.handleNode(X, "alice"));
        vm.prank(w);
        identities.bind{value: 1}(X, V1, payload, "alice", true, 1, host);
        (, string memory name) = identities.primaryHandleOf(w);
        assertEq(name, "alice", "the handle is not the wallet's name");
        assertEq(host.balance, 1, "no service fee");

        payload = _bindPayload(X, ALICE, address(registry));
        vm.prank(w);
        identities.bindWithFeeCall{value: 2}(X, V1, payload, "", false, 2, address(receiver), "data");
        assertEq(receiver.binder(), w, "the binder");
        assertEq(address(receiver).balance, 2, "no fee call");
    }

    /// Recovery from a lost wallet with one login: its list names the wallet at the next salt twice, for the session
    /// and for the handle. An entry under `BIND_WALLET` would not move the handle.
    function test_oneLoginMovesTheHandleOffALostWallet() public {
        _configure(address(registry));
        address lost = _claim();
        _bind(lost, X, _bindPayload(X, ALICE, address(registry)));
        address next = factory.walletAddress(X, ALICE, 1);
        bytes memory session = _txData(next, _key(ALICE2_PK), _ph(_admin()));
        for (uint256 i; i < 2; ++i) {
            bytes memory entries = i == 0
                ? operationList(BIND_WALLET, abi.encode(registry), ADD, session)
                : operationList(BIND, abi.encode(next), ADD, session);
            bytes memory login = _payload(X, ALICE, OPERATIONS, entries);
            bytes memory calls = _two(
                _x(next, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, login, _admin()))),
                _x(
                    address(identities),
                    0,
                    abi.encodeCall(IdentityRegistry.bindPrivately, (X, V1, login, 0, address(0)))
                )
            );
            bytes memory data = _signedAt(next, 1, _pks(ALICE2_PK), calls, false);
            if (i == 0) vm.expectRevert(abi.encodeWithSelector(IdentityRegistry.IdentityHeld.selector, lost));
            vm.prank(relayer);
            factory.createAndExecute(X, ALICE, 1, AUTHORIZED_MODE, data);
        }
        assertEq(registry.walletFor(X, ALICE), next, "the identity did not move");
        assertEq(identities.resolveId(ALICE), next, "the handle did not move");
    }

    /// The entry never moves an ID: one held by another address stays there until a login names the new address.
    function test_aHeldIdIsNotMoved() public {
        _configure(address(registry));
        address w = _claim();
        _bind(mallory, X, _payload(X, ALICE, BIND, abi.encode(mallory)));
        bytes memory payload = _bindPayload(X, ALICE, address(registry));
        _refused(w, X, payload, abi.encodeWithSelector(IdentityRegistry.IdentityHeld.selector, mallory));
        _bind(w, X, _payload(X, ALICE, BIND, abi.encode(w)));
        assertEq(identities.resolveId(ALICE), w, "a login naming the wallet did not move the ID");
    }

    /// The proof names the registry this one is set to; unset, no proof under the domain binds.
    function test_theProofNamesTheConfiguredRegistry() public {
        assertEq(identities.WALLET_BIND_DOMAIN(), BIND_WALLET, "the domain");
        // The Rust and TypeScript constants' tests read it here too.
        string memory vector = vm.readFile("contracts/wallet/test/fixtures/direct-execute-vector.json");
        assertEq(vm.parseJsonBytes32(vector, ".walletBindDomain"), BIND_WALLET, "the vector's domain");
        address w = _claim();
        bytes memory payload = _bindPayload(X, ALICE, address(registry));
        address none = address(0);
        _refused(
            w,
            X,
            payload,
            abi.encodeWithSelector(IdentityRegistry.WrongWalletRegistry.selector, none, address(registry))
        );
        _refused(
            w,
            X,
            _bindPayload(X, ALICE, none),
            abi.encodeWithSelector(IdentityRegistry.WrongWalletRegistry.selector, none, none)
        );
        _configure(address(registry));
        _refused(
            w,
            X,
            _bindPayload(X, ALICE, mallory),
            abi.encodeWithSelector(IdentityRegistry.WrongWalletRegistry.selector, address(registry), mallory)
        );
        _refused(
            w,
            X,
            _payload(X, ALICE, BIND_WALLET, abi.encode(registry, w)),
            abi.encodeWithSelector(IdentityRegistry.BadTransactionData.selector, 64)
        );
        _bind(w, X, payload);
    }

    /// A list carries one bind entry under the two domains together.
    function test_aListWithBothBindEntriesIsRefused() public {
        _configure(address(registry));
        address w = _claim();
        bytes memory wallet = abi.encode(registry);
        bytes memory list = operationList(BIND, abi.encode(w), BIND_WALLET, wallet);
        bytes memory several = abi.encodeWithSelector(IOperationLists.SeveralOwnOperations.selector);
        _refused(w, X, _payload(X, ALICE, OPERATIONS, list), several);
        list = operationList(BIND_WALLET, wallet, BIND_WALLET, wallet);
        _refused(w, X, _payload(X, ALICE, OPERATIONS, list), several);
        _refused(
            w,
            X,
            _payload(X, ALICE, OPERATIONS, operationList(ADD, hex"")),
            abi.encodeWithSelector(IOperationLists.NoOwnOperation.selector)
        );
        _refused(
            w,
            X,
            _payload(X, ALICE, ADD, wallet),
            abi.encodeWithSelector(IOperationLists.ForeignOperationDomain.selector, ADD)
        );
        _bind(w, X, _payload(X, ALICE, OPERATIONS, operationList(BIND_WALLET, wallet, ADD, hex"")));
    }

    /// The owner alone sets the wallet registry, and may unset it. It is at slot 10 of the namespace, which no field
    /// before it used, so an upgraded registry has none until it is set.
    function test_theOwnerSetsTheWalletRegistry() public {
        // cast index-erc7201 libid.storage.IdentityRegistry
        bytes32 slot = bytes32(0x3e5d6a26bfa3232a8c483e2003eb4b3008d01c0d1cf6c69b6ad133fd72694000 + uint256(10));
        assertEq(vm.load(address(identities), slot), 0, "slot 10 is in use");
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, mallory));
        identities.setWalletRegistry(mallory);
        address[2] memory next = [address(registry), address(0)];
        for (uint256 i; i < next.length; ++i) {
            vm.expectEmit(address(identities));
            emit IdentityRegistry.WalletRegistryConfigured(next[i]);
            _configure(next[i]);
            assertEq(identities.walletRegistry(), next[i], "the wallet registry");
            assertEq(vm.load(address(identities), slot), bytes32(uint256(uint160(next[i]))), "not at slot 10");
        }
    }
}
