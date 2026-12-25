// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {IWalletRegistry} from "../IWalletRegistry.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWalletCore, IWebWallet} from "../IWebWallet.sol";
import {WalletBase} from "./WalletBase.sol";

/// From its constructor, delegatecalls `initialize` of an implementation with a genesis that is not its own.
contract ForeignProxy {
    constructor(address impl, bytes32 platformId, bytes32 idNode) {
        (bool ok, bytes memory err) =
            impl.delegatecall(abi.encodeCall(IWalletCore.initialize, (platformId, idNode, uint256(0))));
        if (!ok) {
            assembly {
                revert(add(err, 0x20), mload(err))
            }
        }
    }
}

/// @notice The genesis: written only by a factory proxy's construction, and what gives a wallet its first session.
/// forge-config: default.evm_version = "prague"
contract WalletGenesisTest is WalletBase {
    function _refused(address w, uint256 pk, bytes memory calls, bytes memory err) internal {
        bytes memory data = _signed(w, _pks(pk), calls);
        vm.prank(mallory);
        vm.expectRevert(err);
        IWebWallet(w).execute(AUTHORIZED_MODE, data);
    }

    /// The first session is the genesis identity's admin session, from a login at the head of the wallet's own batch.
    function test_theFirstSessionRefusals() public {
        vm.prank(relayer);
        address w = factory.createWallet(X, ALICE, 0);
        bytes memory first = abi.encodeWithSelector(IWebWallet.FirstSessionRefused.selector);
        _refused(w, ALICE_PK, _one(_loginX(w, X, ALICE, ALICE_PK, _hitOnly())), first);
        _refused(w, ALICE_PK, _two(_hitX(), _loginX(w, X, ALICE, ALICE_PK, _admin())), first);
        bytes memory login = _loginPayload(w, relayer, X, ALICE, _key(ALICE_PK), _admin());
        vm.prank(relayer);
        vm.expectRevert(first);
        IWebWallet(w).addSessionByLogin(X, V1, login, _admin());

        // Identities the wallet links before it has a session: no batch does, since none of its signers exist.
        IIdentityAdmin.Policy memory p = _admin();
        for (uint256 i; i < 2; ++i) {
            (bytes32 platformId, bytes32 idNode) = i == 0 ? (X, ALICE) : (GITHUB, BOB);
            bytes memory link = _linkPayload(w, platformId, idNode, "", p);
            vm.prank(w);
            IWebWallet(w).linkIdentity(platformId, V1, link, p);
        }
        _refused(w, BOB_PK, _one(_loginX(w, GITHUB, BOB, BOB_PK, p)), first);
        login = _payload(X, ALICE, REMOVE, _txData(w, _key(ALICE_PK), _ph(p)));
        bytes memory removal = abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (X, V1, login, p));
        _refused(w, ALICE_PK, _one(_x(w, 0, removal)), first);
        assertFalse(IWebWallet(w).hadSession(), "a session");
    }

    /// A1: a stranger can neither start Alice's wallet with an identity of her own, nor run Alice's copied login in a
    /// batch of her own; Alice's batch still lands.
    function test_aStrangerCannotStartTheWallet() public {
        vm.prank(relayer);
        address w = factory.createWallet(X, ALICE, 0);
        bytes memory elsewhere = abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, address(0));
        _refused(w, MALLORY_PK, _one(_loginX(w, X, MALLORY, MALLORY_PK, _admin())), elsewhere);

        bytes memory login = _one(_loginX(w, X, ALICE, ALICE_PK, _admin()));
        bytes memory alices = _signed(w, _pks(ALICE_PK), login);
        _refused(w, MALLORY_PK, login, abi.encodeWithSelector(IWebWallet.ExecutionNotSigned.selector));
        vm.prank(relayer);
        IWebWallet(w).execute(AUTHORIZED_MODE, alices);
        assertTrue(IWebWallet(w).sessionOf(_key(ALICE_PK)).admin, "Alice did not onboard");
    }

    /// A link carries no key, the first one or a later one.
    function test_aLinkCarriesNoKey() public {
        vm.prank(relayer);
        address w = factory.createWallet(X, ALICE, 0);
        bytes memory refused = abi.encodeWithSelector(IWebWallet.LinkSessionRefused.selector);
        _refused(w, ALICE_PK, _one(_linkX(w, X, ALICE, _key(ALICE_PK), _admin())), refused);
        w = _claimAs(GITHUB, BOB, 0, BOB_PK);
        _refused(w, BOB_PK, _one(_linkX(w, X, MALLORY, _key(ALICE_PK), _admin())), refused);
    }

    /// Acceptance 8: `initialize` refused after construction, at the implementation, on an EOA, and in a
    /// proxy the factory did not deploy for that genesis.
    function test_initializeRefusals() public {
        address w = _claim();
        uint256 keyPk = 0x7702;
        address eoa = vm.addr(keyPk);
        vm.signAndAttachDelegation(impl1, keyPk);
        vm.prank(relayer);
        (bool ok,) = eoa.call("");
        ok;
        address[3] memory at = [w, impl1, eoa];
        for (uint256 i; i < at.length; ++i) {
            vm.prank(at[i], at[i]);
            vm.expectRevert(IWebWallet.InitializeRefused.selector);
            IWebWallet(at[i]).initialize(X, MALLORY, 0);
        }
        vm.expectRevert(IWebWallet.InitializeRefused.selector);
        new ForeignProxy(impl1, X, ALICE);
        (bytes32 p, bytes32 n,) = IWebWallet(w).genesisIdentity();
        assertEq(abi.encode(p, n), abi.encode(X, ALICE), "the genesis changed");
    }
}
