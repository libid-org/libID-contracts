// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {CeremonyAuthorization} from "../../ceremony/CeremonyAuthorization.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IWalletRegistry} from "../IWalletRegistry.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWalletCore, IWebWallet} from "../IWebWallet.sol";
import {Stranger} from "./WalletDirectory.t.sol";
import {WalletSuite} from "./WalletSuite.sol";

/// A Platform Verifier whose payload carries its identity and observation time, as a real proof does. The suite's stub
/// keeps both as state, so there an old proof sent late has the newest time.
contract BoundVerifier is IPlatformVerifier {
    struct Bound {
        bytes32 operationDomain;
        bytes32 authorizationNonce;
        bytes transactionData;
        bytes32 idNode;
        uint64 observedAt;
    }

    bytes32 private immutable PLATFORM;

    constructor(bytes32 platform) {
        PLATFORM = platform;
    }

    function platformId() external view returns (bytes32) {
        return PLATFORM;
    }

    function quote() external pure returns (uint256) {
        return 0;
    }

    function verify(bytes calldata payload) external payable returns (VerifiedClaim memory c) {
        Bound memory p = abi.decode(payload, (Bound));
        c.sessionId = CeremonyAuthorization.digest(p.operationDomain, 1, p.authorizationNonce, p.transactionData);
        (c.operationDomain, c.transactionData, c.ceremonyVersion) = (p.operationDomain, p.transactionData, 1);
        (c.idNode, c.handleNode, c.metadataObservedAt) = (p.idNode, keccak256("a handle node"), p.observedAt);
        c.clientIdentifier = "client";
    }
}

/// @notice Attacks on the rules of the identity's one wallet, with proofs that keep their own time. An attacker holds
///         a contract, an account key of their own, or a login they are named in, and sees every pending transaction.
/// forge-config: default.evm_version = "prague"
contract WalletDirectoryAttackTest is WalletSuite {
    uint256 internal constant KEY_PK = 0x7702;

    /// The newest observation time issued.
    uint64 internal clock = 1_780_000_000;
    uint256 private proofs;
    /// An EIP-7702 account.
    address internal a = vm.addr(KEY_PK);

    function setUp() public override {
        super.setUp();
        bytes32[2] memory platforms = [X, GOOGLE];
        for (uint256 i; i < platforms.length; ++i) {
            BoundVerifier verifier = new BoundVerifier(platforms[i]);
            vm.prank(owner);
            proofVerifier.setVerifier(platforms[i], V1, verifier);
        }
    }

    // ─── Proofs and calls ───────────────────────────────────────────

    function _proof(bytes32 idNode, bytes32 domain, bytes memory data, uint64 at) internal returns (bytes memory) {
        return abi.encode(BoundVerifier.Bound(domain, bytes32(++proofs), data, idNode, at));
    }

    /// A proof with no key that `by` submits to `w`, observed later than any before it.
    function _bare(bytes32 idNode, bytes32 domain, address w, address by) internal returns (bytes memory) {
        return _proof(idNode, domain, _txData(w, by, "", 0), ++clock);
    }

    /// `w`'s batch with the identity's newest login for `pk` at its head, signed by `pk`.
    function _open(address w, bytes32 platformId, bytes32 idNode, uint256 pk) internal returns (bool ok) {
        bytes memory login = _proof(idNode, ADD, _txData(w, _key(pk), _ph(_admin())), ++clock);
        bytes memory add = abi.encodeCall(IIdentityAdmin.addSessionByLogin, (platformId, V1, login, _admin()));
        bytes memory data = _signed(w, _pks(pk), _one(_x(w, 0, add)));
        (ok,) = w.call(abi.encodeCall(IWalletCore.execute, (AUTHORIZED_MODE, data)));
    }

    /// `w` links `idNode` on Google, by a proof observed at `at`.
    function _linkAt(address w, bytes32 idNode, uint64 at) internal {
        Execution memory link = _linkWith(w, GOOGLE, _proof(idNode, LINK, _txData(w, "", 0), at));
        vm.prank(w);
        (bool ok,) = w.call(link.callData);
        assertTrue(ok, "control: the link");
    }

    /// `by` sends `w` a removal login.
    function _tryRemove(address w, address by, bytes32 platformId, bytes memory login) internal returns (bool ok) {
        IIdentityAdmin.Policy memory none;
        vm.prank(by);
        (ok,) = w.call(abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (platformId, V1, login, none)));
    }

    /// The EIP-7702 account links Alice's X identity and has `ALICE_PK` as its admin.
    function _account() internal {
        vm.signAndAttachDelegation(deployCode("WalletForwarder.sol:WalletForwarder", abi.encode(factory)), KEY_PK);
        vm.prank(relayer);
        (bool ok,) = a.call("");
        assertTrue(ok, "control: the delegation");
        bytes memory calls = _two(
            _linkWith(a, X, _bare(ALICE, LINK, a, a)),
            _x(a, 0, abi.encodeCall(IIdentityAdmin.addSession, (_identity(X, ALICE), _key(ALICE_PK), _admin())))
        );
        vm.prank(a, a);
        IWebWallet(a).reset(calls);
        vm.deal(a, 1 ether);
        vm.warp(_now() + 1);
    }

    // ─── The rules ──────────────────────────────────────────────────

    /// A release login frees the identity from a hostile contract, which sees it first and sends it to `check`.
    function test_rule_aReleaseLoginFreesTheIdentityFromAHostileContract() public {
        Stranger s = new Stranger(Stranger.Answer.Nothing, "");
        s.spend(registry, LINK, X, _bare(ALICE, LINK, address(s), address(s)), address(s));
        assertEq(registry.walletFor(X, ALICE), address(s), "control: the contract has the entry");

        bytes memory release = _bare(ALICE, RELEASE, address(s), relayer);
        vm.startPrank(mallory);
        try s.spend(registry, REMOVE, X, release, relayer) {} catch {}
        try s.spend(registry, RELEASE, X, release, relayer) {} catch {}
        vm.stopPrank();
        vm.prank(relayer);
        registry.release(X, V1, release);
        assertEq(registry.walletFor(X, ALICE), factory.walletAddress(X, ALICE, 0), "the identity is not free");
    }

    /// Nor can the key of an EIP-7702 account that was reset stop it.
    function test_rule_aReleaseLoginFreesTheIdentityFromAResetAccount() public {
        _account();
        vm.prank(a, a);
        IWebWallet(a).reset(abi.encode(new Execution[](0)));
        assertEq(registry.walletFor(X, ALICE), a, "control: the reset kept the entry");

        bytes memory release = _bare(ALICE, RELEASE, a, relayer);
        vm.startPrank(a, a);
        try registry.check(REMOVE, X, V1, release, relayer, 0) {} catch {}
        try registry.check(RELEASE, X, V1, release, relayer, 0) {} catch {}
        vm.stopPrank();
        vm.prank(relayer);
        registry.release(X, V1, release);
        assertEq(registry.walletFor(X, ALICE), factory.walletAddress(X, ALICE, 0), "the identity is not free");
    }

    /// An identity has sessions in one wallet: the submitter of its removal login cannot use it to free the entry and
    /// leave the old sessions.
    function test_rule_anIdentityHasSessionsInOneWallet() public {
        _account();
        bytes memory removal = _bare(ALICE, REMOVE, a, relayer);
        vm.prank(relayer);
        try registry.release(X, V1, removal) {} catch {}
        address own = factory.createWallet(X, ALICE, 0);
        bool opened = _open(own, X, ALICE, ALICE2_PK);
        assertFalse(opened && IWebWallet(a).isLinked(_identity(X, ALICE)), "sessions in two wallets");
    }

    /// A removal login removes the sessions of a linked identity, whatever its submitter did with one before.
    function test_rule_aLoginRemovesTheSessionsOfALinkedIdentity() public {
        _account();
        bytes memory removal = _bare(ALICE, REMOVE, a, relayer);
        vm.prank(relayer);
        try registry.release(X, V1, removal) {} catch {}
        assertTrue(IWebWallet(a).sessionOf(_key(ALICE_PK)).admin, "control: the session lives");
        assertTrue(_tryRemove(a, relayer, X, _bare(ALICE, REMOVE, a, relayer)), "the removal was refused");
        assertEq(IWebWallet(a).sessionOf(_key(ALICE_PK)).identity, bytes32(0), "the session outlived the removal");
    }

    /// A phished link login older than Carol's removal does not link her after it.
    function test_rule_anOlderLinkDoesNotFollowANewerRemoval() public {
        address w = factory.createWallet(X, ALICE, 0);
        address m = factory.createWallet(X, MALLORY, 0);
        assertTrue(_open(w, X, ALICE, ALICE_PK) && _open(m, X, MALLORY, MALLORY_PK), "control: both open");
        _linkAt(w, CAROL, ++clock);
        bytes memory phished = _bare(CAROL, LINK, m, m);
        assertTrue(_tryRemove(w, relayer, GOOGLE, _bare(CAROL, REMOVE, w, relayer)), "control: Carol left");

        bytes memory data = _signed(m, _pks(MALLORY_PK), _one(_linkWith(m, GOOGLE, phished)));
        vm.prank(mallory);
        (bool ok,) = m.call(abi.encodeCall(IWalletCore.execute, (AUTHORIZED_MODE, data)));
        assertFalse(ok || IWebWallet(m).isLinked(_identity(GOOGLE, CAROL)), "an older login linked Carol");
        assertEq(registry.walletFor(GOOGLE, CAROL), factory.walletAddress(GOOGLE, CAROL, 0), "the entry");
    }

    /// A removal login older than Carol's newest link does not unlink her.
    function test_rule_anOlderRemovalDoesNotClearANewerLink() public {
        address w = factory.createWallet(X, ALICE, 0);
        assertTrue(_open(w, X, ALICE, ALICE_PK), "control: open");
        _linkAt(w, CAROL, ++clock);
        bytes memory unused = _bare(CAROL, REMOVE, w, mallory);
        assertTrue(_tryRemove(w, relayer, GOOGLE, _bare(CAROL, REMOVE, w, relayer)), "control: Carol left");
        _linkAt(w, CAROL, ++clock);

        assertFalse(_tryRemove(w, mallory, GOOGLE, unused), "an older removal ran");
        assertTrue(IWebWallet(w).isLinked(_identity(GOOGLE, CAROL)), "it unlinked Carol");
        assertEq(registry.walletFor(GOOGLE, CAROL), w, "it cleared the entry");
    }

    /// The head of a batch ends at a link, so the new identity's login keeps the next-second rule there.
    function test_aLinkThenItsLoginCannotSignTheBatch() public {
        address w = factory.createWallet(X, ALICE, 0);
        assertTrue(_open(w, X, ALICE, ALICE_PK), "control: open");
        vm.warp(_now() + 1);
        bytes memory login = _proof(CAROL, ADD, _txData(w, _key(NEW_PK), _ph(_admin())), clock + 2);
        Execution[] memory x = new Execution[](3);
        x[0] = _linkWith(w, GOOGLE, _bare(CAROL, LINK, w, w));
        x[1] = _x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (GOOGLE, V1, login, _admin())));
        x[2] = _hitX();
        _refusesBy(w, abi.encode(x), _pks(NEW_PK), IWebWallet.ExecutionNotSigned.selector);
        assertFalse(IWebWallet(w).isLinked(_identity(GOOGLE, CAROL)), "the link stayed");
        _runsBy(w, abi.encode(x), _pks(ALICE_PK));
    }

    /// A phished admin login older than Alice's removal adds no session after it. Two logins newer than the removal
    /// both land, the newer one first.
    function test_rule_anOlderLoginDoesNotFollowANewerRemoval() public {
        address w = factory.createWallet(X, ALICE, 0);
        assertTrue(_open(w, X, ALICE, ALICE_PK), "control: open");
        bytes memory phished = _proof(ALICE, ADD, _txData(w, mallory, _key(MALLORY_PK), _ph(_admin())), ++clock);
        assertTrue(_tryRemove(w, relayer, X, _bare(ALICE, REMOVE, w, relayer)), "control: the removal");
        uint64 removed = clock;
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, removed - 1, removed));
        IWebWallet(w).addSessionByLogin(X, V1, phished, _admin());

        uint256[2] memory pks = [ALICE2_PK, NEW_PK];
        for (uint64 i; i < 2; ++i) {
            bytes memory data = _txData(w, relayer, _key(pks[i]), _ph(_admin()));
            bytes memory login = _proof(ALICE, ADD, data, removed + 2 - i);
            vm.prank(relayer);
            IWebWallet(w).addSessionByLogin(X, V1, login, _admin());
            assertTrue(IWebWallet(w).sessionOf(_key(pks[i])).admin, "a newer login did not land");
        }
    }

    /// The accepted risk: the contract in the entry clears it just before Alice's release, which raises no time, so an
    /// older link enters once more. Her login at her own wallet, once the entry is empty, ends it.
    function test_aDodgedReleaseLetsAnOlderLinkInUntilHerNextLogin() public {
        Stranger s = new Stranger(Stranger.Answer.Nothing, "");
        s.spend(registry, LINK, X, _bare(ALICE, LINK, address(s), address(s)), address(s));
        bytes memory held = _bare(ALICE, LINK, address(s), address(s));
        bytes memory last = _bare(ALICE, LINK, address(s), address(s));
        for (uint256 i; i < 2; ++i) {
            bytes memory release = _bare(ALICE, RELEASE, address(s), relayer);
            vm.prank(address(s));
            registry.forget(_identity(X, ALICE));
            vm.prank(relayer);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, address(0)));
            registry.release(X, V1, release);
            if (i == 0) s.spend(registry, LINK, X, held, address(s));
        }
        address w = factory.createWallet(X, ALICE, 0);
        assertTrue(_open(w, X, ALICE, ALICE_PK), "her login was refused");
        vm.prank(address(s));
        registry.forget(_identity(X, ALICE));
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, w));
        s.spend(registry, LINK, X, last, address(s));
        // Nor once her entry is empty again.
        vm.prank(w);
        registry.forget(_identity(X, ALICE));
        vm.expectPartialRevert(IWalletRegistry.StaleProof.selector);
        s.spend(registry, LINK, X, last, address(s));
    }

    /// The accepted risk: Alice releases herself from an account that still links her. Her session there works, a
    /// removal there is refused, and a new link there gives it back.
    function test_aReleaseFromALiveAccountLeavesItsSessions() public {
        _account();
        bytes memory release = _bare(ALICE, RELEASE, a, relayer);
        vm.prank(relayer);
        registry.release(X, V1, release);
        assertTrue(IWebWallet(a).isLinked(_identity(X, ALICE)), "the release unlinked her");
        _run(a, _one(_hitX()));
        assertEq(target.last(), a, "her session does not work");
        IIdentityAdmin.Policy memory none;
        bytes memory removal = _bare(ALICE, REMOVE, a, relayer);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, address(0)));
        IWebWallet(a).removeSessionsByLogin(X, V1, removal, none);

        _run(a, _one(_linkWith(a, X, _bare(ALICE, LINK, a, a))));
        assertTrue(_tryRemove(a, relayer, X, _bare(ALICE, REMOVE, a, relayer)), "refused after a new link");
        assertFalse(IWebWallet(a).isLinked(_identity(X, ALICE)), "still linked");
    }
}
