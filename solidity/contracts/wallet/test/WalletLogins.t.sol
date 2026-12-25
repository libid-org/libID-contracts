// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import {IOperationLists} from "../../ceremony/IOperationLists.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {operationList} from "../../ceremony/test/OperationListVector.sol";
import {IdentityRegistry} from "../../identity/IdentityRegistry.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {IWalletRegistry} from "../IWalletRegistry.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWalletCore, IWebWallet} from "../IWebWallet.sol";
import {OtherClientVerifier, WalletSuite} from "./WalletSuite.sol";

/// Submits a removal login: anyone may, so a batch can reach the wallet's entry through it below quorum.
contract Remover {
    function run(address w, bytes32 platformId, uint16 version, bytes calldata payload) external {
        IIdentityAdmin.Policy memory none;
        IWebWallet(w).removeSessionsByLogin(platformId, version, payload, none);
    }
}

/// Verifies as the stub, and while it does, has the wallet run the call it was armed with.
contract CallbackVerifier is IPlatformVerifier {
    StubPlatformVerifier private immutable STUB;
    address private wallet;
    bytes private armed;

    constructor(StubPlatformVerifier stub) {
        STUB = stub;
    }

    function arm(address w, bytes calldata data) external {
        (wallet, armed) = (w, data);
    }

    function verify(bytes calldata payload) external payable returns (VerifiedClaim memory c) {
        c = STUB.verify(payload);
        address w = wallet;
        if (w == address(0)) return c;
        wallet = address(0);
        (bool ok,) = w.call(armed);
        require(ok, "the armed call failed");
    }

    function quote() external view returns (uint256) {
        return STUB.quote();
    }

    function platformId() external view returns (bytes32) {
        return STUB.platformId();
    }
}

/// @notice Logins that add and remove sessions, the threshold they lower, app lists and Operation List entries:
///         0e2721f's WalletLogins, WalletLoginsAbuse and OperationListWallet suites.
contract WalletLoginsTest is WalletSuite {
    /// X at this version verifies through `OtherClientVerifier`, client "another-app".
    uint16 internal constant OTHER_APP = 2;
    bytes32 internal constant DAVE = keccak256("dave's GitHub id node");

    function setUp() public override {
        super.setUp();
        OtherClientVerifier other = new OtherClientVerifier(xStub);
        vm.prank(owner);
        proofVerifier.setVerifier(X, OTHER_APP, other);
    }

    /// Alice's genesis X admin, then Bob's GitHub and Carol's Google admins up to `platforms`, at threshold `t`.
    function _wallet(uint8 platforms, uint8 t) internal returns (address w) {
        w = _claim();
        if (platforms > 1) _link(w, GITHUB, BOB, _key(BOB_PK), _admin());
        if (platforms > 2) _link(w, GOOGLE, CAROL, _key(CAROL_PK), _admin());
        if (t > 1) _threshold(w, t);
        vm.warp(_now() + 1);
    }

    function _none() internal pure returns (IIdentityAdmin.Policy memory none) {}

    /// A removal login with no key that `by` submits to `w`.
    function _removePayload(address w, address by, bytes32 platformId, bytes32 idNode) internal returns (bytes memory) {
        return _payload(platformId, idNode, REMOVE, _txData(w, by, "", 0));
    }

    /// A stranger submits a removal login of `(platformId, idNode)` for `w`.
    function _loginRemove(address w, bytes32 platformId, bytes32 idNode) internal {
        bytes memory payload = _removePayload(w, mallory, platformId, idNode);
        vm.prank(mallory);
        IWebWallet(w).removeSessionsByLogin(platformId, V1, payload, _none());
    }

    /// Dave's entry names `w`, which has not linked him: only the key's own check at an EIP-7702 account leaves this.
    function _enterDave(address w) internal {
        bytes memory payload = _linkPayload(w, GITHUB, DAVE, "", _none());
        vm.prank(w);
        registry.check(LINK, GITHUB, V1, payload, w, 0);
    }

    function _loginAdd(address w, bytes32 platformId, bytes32 idNode, uint256 pk, IIdentityAdmin.Policy memory p)
        internal
    {
        _addByLogin(relayer, platformId, idNode, w, _key(pk), p);
    }

    function _delay(uint32 d) internal pure returns (bytes memory) {
        return abi.encodeCall(IIdentityAdmin.setRootDelay, (d));
    }

    function _apps(bytes memory a) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = keccak256(a);
    }

    /// Sets Alice's list.
    function _setApps(address w, bytes32[] memory apps) internal {
        vm.prank(w);
        IWebWallet(w).setAppList(_identity(X, ALICE), apps);
    }

    /// The position + 1 of the first log of `w` with `topic0`, else 0.
    function _logged(Vm.Log[] memory logs, address w, bytes32 topic0) internal pure returns (uint256) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == w && logs[i].topics[0] == topic0) return i + 1;
        }
        return 0;
    }

    // ─── Removal by login ───────────────────────────────────────────

    /// With no key: kills the identity's sessions, unlinks it, voids every queued root operation and lowers the
    /// threshold to the platforms left.
    function test_aRemovalKillsUnlinksVoidsAndLowersTheThreshold() public {
        address w = _wallet(3, 3);
        bytes32 bob = _identity(GITHUB, BOB);
        _addSession(w, bob, _key(NEW_PK), _admin());
        bytes32 id = _queueW(w, _delay(1 days));
        uint32 gen = IWebWallet(w).generationOf(bob);
        vm.warp(_now() + 1);

        vm.recordLogs();
        _loginRemove(w, GITHUB, BOB);
        assertGt(_logged(vm.getRecordedLogs(), w, IWebWallet.SessionsRemovedByLogin.selector), 0, "no event");
        assertFalse(IWebWallet(w).isLinked(bob), "a non-genesis identity stays linked");
        assertGt(IWebWallet(w).generationOf(bob), gen, "the generation did not move");
        assertEq(IWebWallet(w).linkedPlatforms(), 2, "platforms");
        assertEq(IWebWallet(w).threshold(), 2, "not min(3, 2)");
        assertEq(IWebWallet(w).rootReadyAt(id), 0, "the queued operation survived");
        vm.warp(_now() + 1 days);
        vm.expectRevert(abi.encodeWithSelector(IWebWallet.RootOperationVoid.selector, id));
        IWebWallet(w).executeRoot(id);

        bytes memory hit = _one(_hitX());
        _refusesBy(w, hit, _pks(ALICE_PK, BOB_PK), NOT_SIGNED);
        _refusesBy(w, hit, _pks(ALICE_PK, NEW_PK), NOT_SIGNED);
        _runsBy(w, hit, _pks(ALICE_PK, CAROL_PK));
    }

    /// Two identities on one platform: removing one leaves the platform, and the threshold.
    function test_aRemovalCountsPlatformsNotIdentities() public {
        address w = _wallet(2, 2);
        _link(w, GITHUB, DAVE, "", _admin());
        _loginRemove(w, GITHUB, DAVE);
        assertEq(IWebWallet(w).linkedPlatforms(), 2, "platforms");
        assertEq(IWebWallet(w).threshold(), 2, "the threshold dropped");
    }

    function test_aGenesisRemovalKeepsTheLink() public {
        address w = _wallet(2, 2);
        bytes32 alice = _identity(X, ALICE);
        _addSession(w, alice, _key(ALICE2_PK), _admin());
        bytes32 id = _queueW(w, _delay(1 days));
        vm.warp(_now() + 1);

        _loginRemove(w, X, ALICE);
        assertTrue(IWebWallet(w).isLinked(alice), "the genesis was unlinked");
        assertEq(IWebWallet(w).threshold(), 2, "threshold");
        assertEq(IWebWallet(w).rootReadyAt(id), 0, "the queued operation survived");
        bytes memory hit = _one(_hitX());
        _refusesBy(w, hit, _pks(ALICE_PK, BOB_PK), NOT_SIGNED);
        _refusesBy(w, hit, _pks(ALICE2_PK, BOB_PK), NOT_SIGNED);

        // The user signs in again.
        _loginAdd(w, X, ALICE, NEW_PK, _admin());
        vm.warp(_now() + 1);
        _runsBy(w, hit, _pks(NEW_PK, BOB_PK));
    }

    /// The last admin goes too, with no refusal; signing in again gives the wallet back.
    function test_aRemovalNeverRevertsOnTheLastAdminOrTheThreshold() public {
        address w = _wallet(2, 2);
        _loginRemove(w, GITHUB, BOB);
        assertEq(IWebWallet(w).threshold(), 1, "not min(2, 1)");
        _loginRemove(w, X, ALICE);
        assertEq(IWebWallet(w).threshold(), 1, "threshold");
        bytes memory hit = _one(_hitX());
        _refusesBy(w, hit, _pks(ALICE_PK), NOT_SIGNED);

        _loginAdd(w, X, ALICE, NEW_PK, _admin());
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "not by login");
        vm.warp(_now() + 1);
        _runsBy(w, hit, _pks(NEW_PK));
    }

    /// The drop is to the platforms left, not to those holding an admin.
    function test_aRemovalDropsToPlatformsNotAdminPlatforms() public {
        address w = _wallet(3, 3);
        _loginRemove(w, X, ALICE);
        _loginRemove(w, GITHUB, BOB);
        assertEq(IWebWallet(w).threshold(), 2, "not min(3, 2)");
        _refusesBy(w, _one(_hitX()), _pks(CAROL_PK), NOT_SIGNED);
    }

    /// An unlink may leave the wallet no admin session.
    function test_theWalletsOwnUnlinkMayLeaveNoAdmin() public {
        address w = _wallet(2, 1);
        _revoke(w, _key(ALICE_PK));
        _rootW(w, abi.encodeCall(IIdentityAdmin.unlink, (_identity(GITHUB, BOB))));
        assertEq(IWebWallet(w).threshold(), 1, "threshold");
        _refusesBy(w, _one(_hitX()), _pks(BOB_PK), NOT_SIGNED);

        _loginAdd(w, X, ALICE, NEW_PK, _admin());
        vm.warp(_now() + 1);
        _runsBy(w, _one(_hitX()), _pks(NEW_PK));
    }

    function test_aRemovalMayBeAnOperationListEntry() public {
        address w = _wallet(2, 1);
        bytes memory data = _txData(w, mallory, "", 0);
        bytes memory payload = _payload(GITHUB, BOB, OPERATIONS, operationList(REMOVE, data, BIND, abi.encode(w)));
        vm.prank(mallory);
        IWebWallet(w).removeSessionsByLogin(GITHUB, V1, payload, _none());
        assertFalse(IWebWallet(w).isLinked(_identity(GITHUB, BOB)), "not removed");
        assertTrue(registry.spentDigests(_digestOf(payload)), "not spent");
    }

    function test_aRemovalWithAKeyReplacesTheSessions() public {
        _replaceBob(false);
    }

    /// Beside another Consumer's entry.
    function test_aRemovalWithAKeyMayBeAListEntry() public {
        _replaceBob(true);
    }

    /// With a key: Bob's login on a 2-of-2 wallet kills his sessions, keeps his link, voids the queued root
    /// operations, and adds NEW_PK as a login session.
    function _replaceBob(bool list) internal {
        address w = _wallet(2, 2);
        bytes32 bob = _identity(GITHUB, BOB);
        bytes32 id = _queueW(w, _delay(1 days));
        vm.warp(_now() + 1);

        bytes memory data = _txData(w, mallory, _key(NEW_PK), _ph(_admin()));
        bytes memory payload = list
            ? _payload(GITHUB, BOB, OPERATIONS, operationList(REMOVE, data, BIND, abi.encode(w)))
            : _payload(GITHUB, BOB, REMOVE, data);
        vm.recordLogs();
        vm.prank(mallory);
        IWebWallet(w).removeSessionsByLogin(GITHUB, V1, payload, _admin());

        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 removed = _logged(logs, w, IWebWallet.SessionsRemovedByLogin.selector);
        uint256 added = _logged(logs, w, IWebWallet.SessionAdded.selector);
        assertTrue(removed != 0 && removed < added, "not removed, then added");
        assertTrue(IWebWallet(w).isLinked(bob), "unlinked");
        assertEq(IWebWallet(w).threshold(), 2, "threshold");
        assertEq(IWebWallet(w).rootReadyAt(id), 0, "the queued operation survived");
        IIdentityAdmin.Session memory s = IWebWallet(w).sessionOf(_key(NEW_PK));
        assertTrue(s.byProof && s.identity == bob, "not Bob's session by login");

        vm.warp(_now() + 1);
        bytes memory hit = _one(_hitX());
        _refusesBy(w, hit, _pks(ALICE_PK, BOB_PK), NOT_SIGNED);
        _runsBy(w, hit, _pks(ALICE_PK, NEW_PK));
    }

    // ─── The submitter ──────────────────────────────────────────────

    /// A login names its submitter. Copied out of the wallet's signed batch, it fails for a stranger and spends
    /// nothing; the batch, the wallet itself, runs it. Data naming no submitter is refused.
    function test_aLoginServesOnlyItsNamedSubmitter() public {
        address w = _wallet(1, 1);
        bytes memory payload = _loginPayload(w, w, X, ALICE, _key(NEW_PK), _admin());
        bytes memory calls =
            _one(_x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, payload, _admin()))));
        bytes memory env = _direct(w, _pks(ALICE_PK), calls, false);
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongSubmitter.selector, mallory, w));
        IWebWallet(w).addSessionByLogin(X, V1, payload, _admin());
        assertFalse(registry.spentDigests(_digestOf(payload)), "a stranger spent the copy");
        _run(w, calls, env);
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "the batch's login did not run");

        bytes memory none = _payload(X, ALICE, ADD, _txData(w, address(0), _key(APP_PK), _ph(_admin())));
        vm.prank(relayer);
        vm.expectRevert(IWalletRegistry.ZeroSubmitter.selector);
        IWebWallet(w).addSessionByLogin(X, V1, none, _admin());
    }

    // ─── Login sessions and the threshold ───────────────────────────

    /// In an AUTHORIZED batch and in a UserOperation alike.
    function test_aLimitedLoginSessionActsAloneOnlyAtThresholdOne() public {
        address w = _wallet(2, 2);
        _loginAdd(w, X, ALICE, APP_PK, _hitGas());
        IIdentityAdmin.Session memory s = IWebWallet(w).sessionOf(_key(APP_PK));
        assertTrue(s.byProof, "not byProof");
        assertEq(s.activeAt, _now(), "not from the next second");
        _addSession(w, _identity(X, ALICE), _key(NEW_PK), _hitGas());
        vm.warp(_now() + 1);

        bytes memory hit = _one(_hitX());
        _refuses(w, hit, _direct(w, _pks(APP_PK), hit, true), NOT_SIGNED);
        _refused(_hitOp(w, APP_PK), "a login session alone at 2");
        // The wallet's own limited session acts alone at 2: the refusal is byProof's.
        _runs(w, hit, _direct(w, _pks(NEW_PK), hit, true));
        _handle(_hitOp(w, NEW_PK));
        _threshold(w, 1);
        _runs(w, hit, _direct(w, _pks(APP_PK), hit, true));
        _handle(_hitOp(w, APP_PK));
        assertEq(target.calls(), 4, "the sessions' operations did not run");
    }

    /// `pk`'s UserOperation of one `hit()`, below quorum.
    function _hitOp(address w, uint256 pk) internal view returns (PackedUserOperation memory) {
        return _signedWith(_op(w, _hitCall()), _pks(pk), _hitProofs(1));
    }

    /// ERC-1271 too: a login session signs for an app alone only at threshold 1.
    function test_aLoginSessionSignsForAnAppAloneOnlyAtThresholdOne() public {
        address w = _wallet(2, 2);
        bytes32 app = keccak256("an app's domain separator");
        IIdentityAdmin.Policy memory p = _hitOnly();
        p.rules.domainsRoot = _domainLeaf(app);
        _loginAdd(w, X, ALICE, APP_PK, p);
        _addSession(w, _identity(X, ALICE), _key(NEW_PK), p);
        vm.warp(_now() + 1);
        bytes32[] memory none = new bytes32[](0);

        (bytes32 h, bytes memory sig) = _typedSigBy(w, _pks(APP_PK), app, none);
        assertEq(IWebWallet(w).isValidSignature(h, sig), bytes4(0xffffffff), "a login session alone at 2");
        (h, sig) = _typedSigBy(w, _pks(NEW_PK), app, none);
        assertEq(IWebWallet(w).isValidSignature(h, sig), MAGIC, "control: the wallet's own session");
        _threshold(w, 1);
        (h, sig) = _typedSigBy(w, _pks(APP_PK), app, none);
        assertEq(IWebWallet(w).isValidSignature(h, sig), MAGIC, "a login session alone at 1");
    }

    // ─── A login in its own batch ───────────────────────────────────

    function _three(Execution memory a, Execution memory b, Execution memory c) internal pure returns (bytes memory) {
        Execution[] memory x = new Execution[](3);
        (x[0], x[1], x[2]) = (a, b, c);
        return abi.encode(x);
    }

    /// A new device's login and transfer in one batch, signed by its key alone.
    function test_aLoginAtTheHeadSignsItsBatch() public {
        address w = _wallet(1, 1);
        _runsBy(w, _then(_loginX(w, X, ALICE, NEW_PK, _admin())), _pks(NEW_PK));
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).activeAt, _now() - 1, "not a second earlier");
    }

    /// At 2 of 3, two platforms' admin logins at the head sign their batch; one login, admin or limited, does not.
    function test_twoLoginsAtTheHeadReachQuorum() public {
        address w = _wallet(3, 2);
        Execution memory bob = _loginX(w, GITHUB, BOB, APP_PK, _admin());
        bob.target = address(0);
        _runsBy(w, _three(_loginX(w, X, ALICE, NEW_PK, _admin()), bob, _hitX()), _pks(NEW_PK, APP_PK));

        bytes memory admin = _then(_loginX(w, X, ALICE, ALICE2_PK, _admin()));
        _refuses(w, admin, _direct(w, _pks(ALICE2_PK), admin, true), NOT_SIGNED);
        bytes memory limited = _then(_loginX(w, X, ALICE, ALICE2_PK, _hitOnly()));
        _refuses(w, limited, _direct(w, _pks(ALICE2_PK), limited, true), NOT_SIGNED);
    }

    function test_aLimitedLoginAtTheHeadIsHeldToItsRules() public {
        address w = _wallet(1, 1);
        bytes memory calls = _then(_loginX(w, X, ALICE, APP_PK, _hitOnly()));
        _refuses(w, calls, _direct(w, _pks(APP_PK), calls, true), NOT_ALLOWED);
    }

    /// Outside a batch, the wallet's own login included, and after a batch of logins only.
    function test_aLoginAloneSignsFromTheNextSecond() public {
        address w = _wallet(1, 1);
        bytes memory logins = _one(_loginX(w, X, ALICE, APP_PK, _admin()));
        _run(w, logins, _direct(w, _pks(ALICE_PK), logins, false));
        bytes memory payload = _loginPayload(w, w, X, ALICE, _key(NEW_PK), _admin());
        vm.prank(w);
        IWebWallet(w).addSessionByLogin(X, V1, payload, _admin());
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).activeAt, _now(), "not from the next second");
        _refusesBy(w, _one(_hitX()), _pks(NEW_PK), NOT_SIGNED);
        vm.warp(_now() + 1);
        _runsBy(w, _one(_hitX()), _pks(NEW_PK));
    }

    /// After any other call, a writer or not, a login's key cannot sign its batch; at the head it can.
    function test_aLoginAfterAnotherCallCannotSignItsBatch() public {
        address w = _wallet(2, 1);
        bytes32 alice = _identity(X, ALICE);
        _addSession(w, alice, _key(ALICE2_PK), _admin());
        IIdentityAdmin.Policy memory none;
        for (uint256 i; i < 7; ++i) {
            bytes memory call;
            if (i == 0) call = abi.encodeCall(IIdentityAdmin.addSession, (alice, _key(APP_PK), _admin()));
            if (i == 1) {
                bytes memory dave = _linkPayload(w, GITHUB, DAVE, "", none);
                call = abi.encodeCall(IIdentityAdmin.linkIdentity, (GITHUB, V1, dave, none));
            }
            if (i == 2) call = abi.encodeCall(IIdentityAdmin.setAppList, (alice, _apps("client")));
            if (i == 3) call = abi.encodeCall(IIdentityAdmin.revokeSession, (_key(ALICE2_PK)));
            if (i == 4) {
                bytes memory bob = _removePayload(w, w, GITHUB, BOB);
                call = abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (GITHUB, V1, bob, none));
            }
            if (i == 5) call = abi.encodeCall(IIdentityAdmin.queueRoot, (_delay(1 days)));
            Execution memory other = i == 6 ? _hitX() : _x(w, 0, call);
            Execution memory login = _loginX(w, X, ALICE, NEW_PK, _admin());
            uint256 state = vm.snapshotState();
            _refusesBy(w, _three(other, login, _hitX()), _pks(NEW_PK), NOT_SIGNED);
            _runsBy(w, _three(login, other, _hitX()), _pks(NEW_PK));
            vm.revertToState(state);
        }
    }

    /// The head ends at a link, so the new identity's login keeps the next-second rule.
    function test_aLinkThenItsLoginCannotSignTheBatch() public {
        address w = _wallet(1, 1);
        IIdentityAdmin.Policy memory none;
        Execution memory link = _linkWith(w, GITHUB, _linkPayload(w, GITHUB, DAVE, "", none), none);
        bytes memory calls = _three(link, _loginX(w, GITHUB, DAVE, NEW_PK, _admin()), _hitX());
        _refusesBy(w, calls, _pks(NEW_PK), NOT_SIGNED);
        assertFalse(IWebWallet(w).isLinked(_identity(GITHUB, DAVE)), "the link stayed");
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, bytes32(0), "the session stayed");
        _runsBy(w, calls, _pks(ALICE_PK));
    }

    function test_aLoginAtTheHeadReadsTheAppList() public {
        address w = _wallet(1, 1);
        _setApps(w, _apps("client"));
        bytes memory payload = _loginPayload(w, w, X, ALICE, _key(NEW_PK), _admin());
        bytes memory calls =
            _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, OTHER_APP, payload, _admin()))));
        _refusesBy(w, calls, _pks(NEW_PK), IWebWallet.AppNotListed.selector);
    }

    function test_aKeyedRemovalAtTheHeadSignsFromTheNextSecond() public {
        address w = _wallet(2, 1);
        bytes memory payload = _payload(GITHUB, BOB, REMOVE, _txData(w, w, _key(NEW_PK), _ph(_admin())));
        bytes memory calls =
            _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (GITHUB, V1, payload, _admin()))));
        _refusesBy(w, calls, _pks(NEW_PK), NOT_SIGNED);
        _runsBy(w, calls, _pks(ALICE_PK));
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).activeAt, _now(), "not from the next second");
    }

    /// A login a verifier submits while it checks a head login is not the wallet's own.
    function test_aLoginAVerifierSubmitsCannotSignTheBatch() public {
        address w = _wallet(1, 1);
        uint16 callback = 3;
        CallbackVerifier cb = new CallbackVerifier(xStub);
        vm.prank(owner);
        proofVerifier.setVerifier(X, callback, cb);
        bytes memory inner = _loginPayload(w, address(cb), X, ALICE, _key(APP_PK), _admin());
        cb.arm(w, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, inner, _admin())));
        bytes memory outer = _loginPayload(w, w, X, ALICE, _key(NEW_PK), _admin());
        bytes memory calls =
            _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, callback, outer, _admin()))));
        _refusesBy(w, calls, _pks(APP_PK), NOT_SIGNED);
        _runsBy(w, calls, _pks(NEW_PK));
        assertEq(IWebWallet(w).sessionOf(_key(APP_PK)).activeAt, _now(), "the verifier's login started early");
    }

    /// The head login's session queued in the second it signed, so revoking it that second voids the operation.
    function test_aRevokeVoidsWhatAHeadLoginQueuedThatSecond() public {
        address w = _wallet(1, 1);
        bytes memory delay = _delay(1 days);
        Execution memory queue = _x(w, 0, abi.encodeCall(IIdentityAdmin.queueRoot, (delay)));
        _runsBy(w, _three(_loginX(w, X, ALICE, NEW_PK, _admin()), queue, _hitX()), _pks(NEW_PK));
        bytes32 id = keccak256(delay);
        assertGt(IWebWallet(w).rootReadyAt(id), 0, "not queued");
        _revoke(w, _key(NEW_PK));
        assertEq(IWebWallet(w).rootReadyAt(id), 0, "the queued operation survived");
    }

    /// Validation reads the sessions before the calls run.
    function test_aUserOperationCannotBeSignedByTheKeyItAdds() public {
        address w = _wallet(1, 1);
        bytes memory payload = _loginPayload(w, w, X, ALICE, _key(NEW_PK), _admin());
        bytes memory login = _exec(w, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, payload, _admin())));
        _refusedOp(_signed(_op(w, login), _pks(NEW_PK)));
        _handle(_signed(_op(w, login), _pks(ALICE_PK)));
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "control: the login did not run");
    }

    /// The check reads the sessions after the calls: a later call revoking the head login's key, or removing its
    /// identity's sessions, leaves no signer.
    function test_aBatchRevokingOrRemovingItsSignerIsRefused() public {
        address w = _wallet(1, 1);
        bytes memory removal = _removePayload(w, w, X, ALICE);
        bytes[2] memory later = [
            abi.encodeCall(IIdentityAdmin.revokeSession, (_key(NEW_PK))),
            abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (X, V1, removal, _none()))
        ];
        Execution memory login = _loginX(w, X, ALICE, NEW_PK, _admin());
        for (uint256 i; i < later.length; ++i) {
            _refusesBy(w, _three(login, _x(w, 0, later[i]), _hitX()), _pks(NEW_PK), NOT_SIGNED);
        }
    }

    /// A login signs its batch only from the head: after another call it is refused, at the head it lands.
    function test_aLoginAddInTheBatchSignsItOnlyAtTheHead() public {
        address w = _wallet(2, 2);
        Execution memory add = _loginX(w, GITHUB, BOB, NEW_PK, _admin());
        _refusesBy(w, _three(_hitX(), add, _hitX()), _pks(ALICE_PK, NEW_PK), NOT_SIGNED);
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, bytes32(0), "the add stayed");
        _runsBy(w, _then(add), _pks(ALICE_PK, NEW_PK));
    }

    function test_aLoginRemovalInTheBatchDoesNotLowerItsCheck() public {
        address w = _wallet(2, 2);
        bytes memory payload = _removePayload(w, w, GITHUB, BOB);
        bytes memory rm = abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (GITHUB, V1, payload, _none()));
        _refusesBy(w, _then(_x(w, 0, rm)), _pks(ALICE_PK), NOT_SIGNED);
        assertTrue(IWebWallet(w).isLinked(_identity(GITHUB, BOB)), "the removal stayed");

        _loginRemove(w, GITHUB, BOB);
        vm.warp(_now() + 1);
        _runsBy(w, _one(_hitX()), _pks(ALICE_PK));
    }

    /// A batch read at threshold 2 that drops to 1 by its own removal keeps the byProof refusal.
    function test_aBatchDroppingToThresholdOneKeepsTheByProofRefusal() public {
        address w = _wallet(2, 2);
        Remover remover = new Remover();
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = _leaf(address(remover), Remover.run.selector, 0);
        leaves[1] = _hitScope();
        IWalletCore.CallProof[] memory proofs = new IWalletCore.CallProof[](2);
        bytes32 root;
        (root, proofs[0].proof) = _tree(leaves, 0);
        (, proofs[1].proof) = _tree(leaves, 1);
        IIdentityAdmin.Policy memory p = _hitOnly();
        p.rules.scopeRoot = root;
        _loginAdd(w, X, ALICE, APP_PK, p);
        _addSession(w, _identity(X, ALICE), _key(NEW_PK), p);
        vm.warp(_now() + 1);

        bytes memory payload = _removePayload(w, address(remover), GITHUB, BOB);
        bytes memory calls = _then(_x(address(remover), 0, abi.encodeCall(Remover.run, (w, GITHUB, V1, payload))));
        uint256 n = _nonce(w);
        uint48 at = uint48(_now());
        _refuses(w, calls, _directAt(w, _pks(APP_PK), calls, n, at, true, proofs), NOT_SIGNED);
        assertTrue(IWebWallet(w).isLinked(_identity(GITHUB, BOB)), "the removal stayed");

        // Control: the wallet's own session with the same rules runs the same batch.
        uint256 state = vm.snapshotState();
        _runs(w, calls, _directAt(w, _pks(NEW_PK), calls, n, at, true, proofs));
        assertEq(IWebWallet(w).threshold(), 1, "control: threshold");
        vm.revertToState(state);

        vm.prank(relayer);
        remover.run(w, GITHUB, V1, payload);
        vm.warp(_now() + 1);
        bytes memory hit = _one(_hitX());
        IWalletCore.CallProof[] memory one = new IWalletCore.CallProof[](1);
        one[0] = proofs[1];
        _runs(w, hit, _directAt(w, _pks(APP_PK), hit, _nonce(w), uint48(_now()), true, one));
    }

    /// A phished platform revokes the owner's admins and removes a platform by login, in one batch below quorum.
    function test_revokesThenALoginRemovalBelowQuorumFail() public {
        address w = _wallet(2, 2);
        bytes32 bob = _identity(GITHUB, BOB);
        _link(w, GOOGLE, CAROL, _key(CAROL_PK), _admin());
        vm.warp(_now() + 1);
        bytes memory payload = _removePayload(w, w, GITHUB, BOB);
        Execution[] memory x = new Execution[](3);
        x[0] = _x(w, 0, abi.encodeCall(IIdentityAdmin.revokeSession, (_key(BOB_PK))));
        x[1] = _x(w, 0, abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (GITHUB, V1, payload, _none())));
        x[2] = _hitX();
        bytes memory calls = abi.encode(x);
        uint256 n = _nonce(w);
        uint256 state = vm.snapshotState();
        _runsBy(w, calls, _pks(ALICE_PK, CAROL_PK));
        assertFalse(IWebWallet(w).isLinked(bob), "control: Bob stays");
        vm.revertToState(state);
        for (uint256 below; below < 2; ++below) {
            bytes memory auth = _direct(w, _pks(CAROL_PK), calls, below == 1);
            vm.prank(relayer);
            vm.expectRevert(below == 0 ? NOT_SIGNED : NOT_ALLOWED);
            IWebWallet(w).execute(AUTHORIZED_MODE, _data(calls, auth));
        }
        assertEq(_nonce(w), n, "nonce");
        assertTrue(IWebWallet(w).isLinked(bob), "Bob removed");
        assertEq(IWebWallet(w).sessionOf(_key(BOB_PK)).identity, bob, "Bob's admin revoked");
        _runsBy(w, _one(_hitX()), _pks(ALICE_PK, CAROL_PK));
    }

    // ─── Refused logins ─────────────────────────────────────────────

    struct Row {
        string name;
        bytes32 platformId;
        bytes32 idNode;
        bytes32 domain;
        bytes txData;
        bytes err;
    }

    /// Each row, submitted by a stranger, reverts with its error and leaves the wallet and the digest as they were.
    function _rows(address w, Row[] memory rows, bool add) internal {
        for (uint256 i; i < rows.length; ++i) {
            Row memory r = rows[i];
            uint256 state = vm.snapshotState();
            bytes memory payload = _payload(r.platformId, r.idNode, r.domain, r.txData);
            vm.expectRevert(r.err);
            vm.prank(mallory);
            if (add) IWebWallet(w).addSessionByLogin(r.platformId, V1, payload, _admin());
            else IWebWallet(w).removeSessionsByLogin(r.platformId, V1, payload, _none());
            assertTrue(IWebWallet(w).isLinked(_identity(GITHUB, BOB)), r.name);
            assertEq(IWebWallet(w).threshold(), 2, r.name);
            assertFalse(registry.spentDigests(_digestOf(payload)), r.name);
            vm.revertToState(state);
        }
    }

    function test_refusedRemovals() public {
        address w = _wallet(2, 2);
        _enterDave(w);
        bytes memory good = _txData(w, mallory, "", 0);
        bytes4 bad = IWalletRegistry.BadTransactionData.selector;
        bytes4 notLinked = IWebWallet.NotLinked.selector;
        bytes4 domain = IOperationLists.ForeignOperationDomain.selector;
        bytes memory addData = _txData(w, mallory, _key(NEW_PK), _ph(_admin()));
        Row[] memory rows = new Row[](7);
        rows[0] = Row(
            "another chain",
            GITHUB,
            BOB,
            REMOVE,
            abi.encode(block.chainid + 1, w, mallory, bytes(""), bytes32(0)),
            abi.encodeWithSelector(IWalletRegistry.WrongChain.selector, block.chainid + 1)
        );
        rows[1] =
            Row("trailing byte", GITHUB, BOB, REMOVE, bytes.concat(good, hex"00"), abi.encodeWithSelector(bad, 193));
        rows[2] = Row(
            "no key, with a policy hash",
            GITHUB,
            BOB,
            REMOVE,
            _txData(w, mallory, "", _ph(_admin())),
            abi.encodeWithSelector(bad, 192)
        );
        rows[3] = Row(
            "an identity not linked here",
            GITHUB,
            DAVE,
            REMOVE,
            good,
            abi.encodeWithSelector(notLinked, _identity(GITHUB, DAVE))
        );
        rows[4] = Row(
            "Bob's id on another platform",
            X,
            BOB,
            REMOVE,
            good,
            abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, address(0))
        );
        rows[5] = Row("a link proof", GITHUB, BOB, LINK, addData, abi.encodeWithSelector(domain, LINK));
        rows[6] = Row(
            "a list's add-session entry",
            GITHUB,
            BOB,
            OPERATIONS,
            operationList(ADD, addData, BIND, abi.encode(w)),
            abi.encodeWithSelector(IOperationLists.NoOwnOperation.selector)
        );
        _rows(w, rows, false);
    }

    function test_refusedAdds() public {
        address w = _wallet(2, 2);
        _enterDave(w);
        vm.prank(relayer);
        address fresh = factory.createWallet(X, CAROL, 0);
        Row[] memory rows = new Row[](2);
        rows[0] = Row(
            "an identity not linked here",
            GITHUB,
            DAVE,
            ADD,
            _txData(w, mallory, _key(NEW_PK), _ph(_admin())),
            abi.encodeWithSelector(IWebWallet.NotLinked.selector, _identity(GITHUB, DAVE))
        );
        rows[1] = Row(
            "a removal proof",
            GITHUB,
            BOB,
            REMOVE,
            _txData(w, "", 0),
            abi.encodeWithSelector(IOperationLists.ForeignOperationDomain.selector, REMOVE)
        );
        _rows(w, rows, true);
        // A wallet that never had a session takes its first one from its own batch only, and has no entry to remove at.
        bytes memory payload = _loginPayload(fresh, address(this), X, CAROL, _key(NEW_PK), _admin());
        vm.expectRevert(IWebWallet.FirstSessionRefused.selector);
        IWebWallet(fresh).addSessionByLogin(X, V1, payload, _admin());
        payload = _payload(X, CAROL, REMOVE, _txData(fresh, address(this), _key(NEW_PK), _ph(_admin())));
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, address(0)));
        IWebWallet(fresh).removeSessionsByLogin(X, V1, payload, _admin());
    }

    /// A spent removal does not run twice, even while its identity, the genesis, stays linked.
    function test_aRemovalIsSpentOnce() public {
        address w = _wallet(2, 2);
        bytes memory payload = _removePayload(w, address(this), X, ALICE);
        IWebWallet(w).removeSessionsByLogin(X, V1, payload, _none());
        _addSession(w, _identity(X, ALICE), _key(NEW_PK), _admin());
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.DigestSpent.selector, _digestOf(payload)));
        IWebWallet(w).removeSessionsByLogin(X, V1, payload, _none());
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, _identity(X, ALICE), "the replay removed");
    }

    // ─── App lists ──────────────────────────────────────────────────

    /// A listed app adds; an unlisted one reverts `AppNotListed` and spends nothing; the list governs only a
    /// keyed removal's add, and survives a removal.
    function test_aListRefusesOtherAppsAddsAndSurvivesARemoval() public {
        address w = _wallet(1, 1);
        bytes32 alice = _identity(X, ALICE);
        bytes32[] memory apps = _apps("client");
        vm.expectEmit(true, false, false, true, w);
        emit IWebWallet.AppListSet(alice, apps);
        _setApps(w, apps);
        assertEq(abi.encode(IWebWallet(w).appList(alice)), abi.encode(apps), "list");

        IIdentityAdmin.Policy memory p = _admin();
        bytes memory add = _loginPayload(w, address(this), X, ALICE, _key(NEW_PK), p);
        bytes memory notListed = abi.encodeWithSelector(IWebWallet.AppNotListed.selector, keccak256("another-app"));
        vm.expectRevert(notListed);
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, add, p);
        assertFalse(registry.spentDigests(_digestOf(add)), "a refused login spent the digest");
        IWebWallet(w).addSessionByLogin(X, V1, add, p);
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, alice, "the listed app was refused");

        // A keyed removal adds, so the list refuses it and nothing changes.
        bytes memory keyed = _payload(X, ALICE, REMOVE, _txData(w, address(this), _key(APP_PK), _ph(p)));
        vm.expectRevert(notListed);
        IWebWallet(w).removeSessionsByLogin(X, OTHER_APP, keyed, p);
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, alice, "removed");
        assertEq(IWebWallet(w).sessionOf(_key(APP_PK)).identity, bytes32(0), "added");
        assertFalse(registry.spentDigests(_digestOf(keyed)), "a refused removal spent the digest");

        // A removal with no key from any app is accepted, and leaves the list.
        IWebWallet(w).removeSessionsByLogin(X, OTHER_APP, _removePayload(w, address(this), X, ALICE), _none());
        assertEq(IWebWallet(w).sessionOf(_key(NEW_PK)).identity, bytes32(0), "not removed");
        assertEq(abi.encode(IWebWallet(w).appList(alice)), abi.encode(apps), "the removal cleared the list");
    }

    /// Alice's list governs her identity's logins only, not another identity of her platform.
    function test_aListIsTheIdentitysNotThePlatforms() public {
        address w = _wallet(1, 1);
        _link(w, X, MALLORY, "", _admin());
        _setApps(w, _apps("client"));
        assertEq(IWebWallet(w).appList(_identity(X, MALLORY)).length, 0, "the list reached another identity");
        IIdentityAdmin.Policy memory p = _admin();
        bytes memory other = _loginPayload(w, address(this), X, MALLORY, _key(NEW_PK), p);
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, other, p);
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "another identity's login was refused");
        bytes memory own = _loginPayload(w, address(this), X, ALICE, _key(APP_PK), p);
        vm.expectRevert(abi.encodeWithSelector(IWebWallet.AppNotListed.selector, keccak256("another-app")));
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, own, p);
    }

    /// Every entry of a list admits its app, not only the first; an entry of an Operation List is held to it too.
    function test_aListOfTwoAdmitsItsSecondAndRefusesTheRest() public {
        address w = _wallet(1, 1);
        bytes32[] memory apps = new bytes32[](2);
        (apps[0], apps[1]) = (keccak256("a third app"), keccak256("client"));
        _setApps(w, apps);
        IIdentityAdmin.Policy memory p = _admin();
        bytes memory payload = _loginPayload(w, address(this), X, ALICE, _key(NEW_PK), p);
        vm.expectPartialRevert(IWebWallet.AppNotListed.selector);
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, payload, p);
        IWebWallet(w).addSessionByLogin(X, V1, payload, p);
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "the second entry was refused");

        bytes memory add = _txData(w, address(this), _key(APP_PK), _ph(p));
        payload = _payload(X, ALICE, OPERATIONS, operationList(ADD, add, BIND, abi.encode(w)));
        vm.expectPartialRevert(IWebWallet.AppNotListed.selector);
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, payload, p);
        IWebWallet(w).addSessionByLogin(X, V1, payload, p);
        assertTrue(IWebWallet(w).sessionOf(_key(APP_PK)).byProof, "control: the listed app's entry");
    }

    /// Only the wallet writes its list; an empty list admits any app.
    function test_onlyTheWalletWritesItsList() public {
        address w = _wallet(1, 1);
        bytes32 alice = _identity(X, ALICE);
        assertEq(IWebWallet(w).appList(alice).length, 0, "a list by default");
        vm.prank(mallory);
        vm.expectRevert(IWebWallet.OnlySelf.selector);
        IWebWallet(w).setAppList(alice, _apps("mallory's app"));
        assertEq(IWebWallet(w).appList(alice).length, 0, "a stranger wrote the wallet's list");
        bytes memory payload = _loginPayload(w, address(this), X, ALICE, _key(NEW_PK), _admin());
        IWebWallet(w).addSessionByLogin(X, OTHER_APP, payload, _admin());
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).byProof, "an empty list refused another app");
    }

    function test_belowQuorumABatchCannotSetTheList() public {
        address w = _wallet(2, 2);
        bytes32 alice = _identity(X, ALICE);
        bytes memory calls = _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.setAppList, (alice, _apps("client")))));
        _refuses(w, calls, _direct(w, _pks(ALICE_PK), calls, true), NOT_ALLOWED);
        assertEq(IWebWallet(w).appList(alice).length, 0, "set below quorum");
        _runsBy(w, calls, _pks(ALICE_PK, BOB_PK));
        assertEq(IWebWallet(w).appList(alice).length, 1, "control: not set at quorum");
    }

    // ─── Operation Lists ────────────────────────────────────────────

    function _linkData(address w) internal view returns (bytes memory) {
        return _txData(w, "", 0);
    }

    /// The fresh wallet's own link of `payload`.
    function _ownLink(address w, bytes memory payload) internal {
        vm.prank(w);
        IWebWallet(w).linkIdentity(X, V1, payload, _admin());
    }

    function _fresh() internal returns (address w) {
        vm.prank(relayer);
        w = factory.createWallet(X, ALICE, 0);
    }

    /// One proof: the wallet's first session and its binding at IdentityRegistry, each spent once.
    function test_bothConsumersAcceptOneListOnce() public {
        IdentityRegistry identities = IdentityRegistry(
            address(
                new ERC1967Proxy(address(new IdentityRegistry()), abi.encodeCall(IdentityRegistry.initialize, (owner)))
            )
        );
        vm.prank(owner);
        identities.setProofVerifier(IProofVerifier(address(proofVerifier)));
        address w = _fresh();
        bytes memory login = _txData(w, _key(ALICE_PK), _ph(_admin()));
        bytes memory payload = _payload(X, ALICE, OPERATIONS, operationList(BIND, abi.encode(w), ADD, login));
        bytes memory add = abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, payload, _admin()));
        _runsBy(w, _then(_x(w, 0, add)), _pks(ALICE_PK));
        vm.prank(w);
        identities.bindPrivately(X, V1, payload, 0, address(0));
        bytes32 digest = _digestOf(payload);
        assertLe(IWebWallet(w).sessionOf(_key(ALICE_PK)).activeAt, _now(), "no active first session");
        assertEq(identities.resolveId(ALICE), w, "not bound");
        assertTrue(registry.spentDigests(digest) && identities.digestSpent(digest), "not spent at both");
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.DigestSpent.selector, digest));
        IWebWallet(w).addSessionByLogin(X, V1, payload, _admin());
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(IdentityRegistry.DigestAlreadySpent.selector, digest));
        identities.bindPrivately(X, V1, payload, 0, address(0));
    }

    /// The called function picks its own domain's entry: a list with only an add-session entry is no link. A list
    /// with a link and an add-session for one chain, which REQ-COMMON-01L forbids the Application to compose, is
    /// spent once.
    function test_theEntryMustBeTheCalledFunction() public {
        uint256 unclaimed = vm.snapshotState();
        address w = _claim();
        bytes memory add = _txData(w, address(this), _key(ALICE2_PK), _ph(_app()));
        bytes memory payload = _payload(X, ALICE, OPERATIONS, operationList(ADD, add, BIND, hex"ff"));
        vm.expectRevert(IOperationLists.NoOwnOperation.selector);
        vm.prank(w);
        IWebWallet(w).linkIdentity(X, V1, payload, _app());
        IWebWallet(w).addSessionByLogin(X, V1, payload, _app());
        assertEq(IWebWallet(w).sessionOf(_key(ALICE2_PK)).identity, _identity(X, ALICE), "no session");

        vm.revertToState(unclaimed);
        w = _fresh();
        bytes memory link = _linkData(w);
        add = _txData(w, address(this), _key(ALICE2_PK), _ph(_admin()));
        payload = _payload(X, ALICE, OPERATIONS, operationList(LINK, link, ADD, add));
        _ownLink(w, payload);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.DigestSpent.selector, _digestOf(payload)));
        IWebWallet(w).addSessionByLogin(X, V1, payload, _admin());
    }

    /// No own entry, an own entry too short to name a chain though it pads to this one, bytes that are no list, a
    /// trailing byte, another Consumer's single form, an own entry naming only another chain, two naming this chain.
    function test_badListsAreRefused() public {
        vm.chainId(256);
        address w = _fresh();
        bytes memory link = _linkData(w);
        bytes memory elsewhere = abi.encode(block.chainid + 1, w, w, _key(ALICE_PK), _ph(_admin()));
        bytes[7] memory txData = [
            operationList(BIND, abi.encode(w), BIND, hex"ff"),
            operationList(LINK, bytes.concat(new bytes(30), hex"01"), BIND, abi.encode(w)),
            link,
            bytes.concat(operationList(LINK, link, BIND, hex"ff"), hex"00"),
            abi.encode(w),
            operationList(LINK, elsewhere, BIND, hex"ff"),
            operationList(LINK, link, LINK, _txData(w, _key(ALICE2_PK), _ph(_admin())))
        ];
        bytes32[7] memory domains = [OPERATIONS, OPERATIONS, OPERATIONS, OPERATIONS, BIND, OPERATIONS, OPERATIONS];
        bytes[7] memory errs = [
            abi.encodeWithSelector(IOperationLists.NoOwnOperation.selector),
            abi.encodeWithSelector(IOperationLists.NoOwnOperation.selector),
            abi.encodeWithSelector(IOperationLists.NoncanonicalOperationList.selector),
            abi.encodeWithSelector(IOperationLists.NoncanonicalOperationList.selector),
            abi.encodeWithSelector(IOperationLists.ForeignOperationDomain.selector, BIND),
            abi.encodeWithSelector(IOperationLists.NoOwnOperation.selector),
            abi.encodeWithSelector(IOperationLists.SeveralOwnOperations.selector)
        ];
        for (uint256 i; i < errs.length; ++i) {
            bytes memory payload = _payload(X, ALICE, domains[i], txData[i]);
            vm.expectRevert(errs[i]);
            _ownLink(w, payload);
        }
    }

    /// TEST-CHAIN-08: link entries naming chains A and B; each chain takes its own entry.
    function test_entriesForTwoChainsAreAcceptedOnEach() public {
        address w = _fresh();
        (uint256 a, uint256 b) = (vm.getChainId(), vm.getChainId() + 1);
        bytes memory dataA = abi.encode(a, w, w, "", 0);
        bytes memory dataB = abi.encode(b, w, w, "", 0);
        bytes memory payload = _payload(X, ALICE, OPERATIONS, operationList(LINK, dataB, LINK, dataA));
        uint256 fresh = vm.snapshotState();
        _ownLink(w, payload);
        assertTrue(registry.spentDigests(_digestOf(payload)), "not accepted on A");
        vm.revertToState(fresh);
        vm.chainId(b);
        _ownLink(w, payload);
        assertTrue(registry.spentDigests(_digestOf(payload)), "not accepted on B");
    }
}
