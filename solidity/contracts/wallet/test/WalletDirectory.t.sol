// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {Vm} from "forge-std/Vm.sol";

import {IOperationLists} from "../../ceremony/IOperationLists.sol";
import {IWalletRegistry} from "../IWalletRegistry.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWebWallet} from "../IWebWallet.sol";
import {WalletSuite} from "./WalletSuite.sol";

/// No wallet: a contract a link names, which answers `genesisIdentity` to its liking.
contract Stranger {
    enum Answer {
        Nothing,
        Reverts,
        Burns,
        Bombs,
        Lies
    }

    Answer private immutable ANSWER;
    bytes private lie;

    constructor(Answer answer, bytes memory lie_) {
        (ANSWER, lie) = (answer, lie_);
    }

    /// Spends `payload`, which names this contract and `by`, at the registry.
    function spend(IWalletRegistry registry, bytes32 domain, bytes32 platformId, bytes calldata payload, address by)
        external
    {
        registry.check(domain, platformId, 1, payload, by, 0);
    }

    fallback() external {
        if (ANSWER == Answer.Nothing) return;
        if (ANSWER == Answer.Reverts) revert("no wallet");
        if (ANSWER == Answer.Burns) {
            while (true) {}
        }
        if (ANSWER == Answer.Bombs) {
            // About 6M gas to return, and as much for a caller to copy.
            assembly {
                return(0, 1750000)
            }
        }
        bytes memory answer = lie;
        assembly {
            return(add(answer, 0x20), mload(answer))
        }
    }
}

/// @notice One identity, one wallet: the registry's entry, what sets, moves and clears it, and the login that names
///         no wallet and goes to the entry's.
contract WalletDirectoryTest is WalletSuite {
    /// An admin login proof for `pk` naming neither a wallet nor a submitter.
    function _unnamed(bytes32 platformId, bytes32 idNode, uint256 pk) internal returns (bytes memory) {
        return
            _payload(
                platformId, idNode, ADD, abi.encode(vm.getChainId(), address(0), address(0), _key(pk), _ph(_admin()))
            );
    }

    /// An admin login proof for `pk` that `w` submits itself.
    function _named(address w, bytes32 platformId, bytes32 idNode, uint256 pk) internal returns (bytes memory) {
        return _loginPayload(w, w, platformId, idNode, _key(pk), _admin());
    }

    function _loginX(address w, bytes32 platformId, bytes memory payload) internal pure returns (Execution memory) {
        return _x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (platformId, V1, payload, _admin())));
    }

    /// `w`'s batch with the login at its head, signed by the key it adds.
    function _login(address w, bytes32 platformId, bytes memory payload, uint256 pk) internal {
        _runsBy(w, _then(_loginX(w, platformId, payload)), _pks(pk));
    }

    function _loginRefused(address w, bytes32 platformId, bytes memory payload, uint256 pk, bytes memory err) internal {
        bytes memory data = _signed(w, _pks(pk), _one(_loginX(w, platformId, payload)));
        vm.expectRevert(err);
        IWebWallet(w).execute{gas: 20_000_000}(AUTHORIZED_MODE, data);
        assertFalse(registry.spentDigests(_digestOf(payload)), "a refused login spent the digest");
    }

    function _linkRefused(address w, bytes32 platformId, bytes32 idNode, bytes memory err) internal {
        bytes memory payload = _linkPayload(w, platformId, idNode, "");
        vm.prank(w);
        vm.expectRevert(err);
        IWebWallet(w).linkIdentity(platformId, V1, payload);
    }

    /// A removal login of `(platformId, idNode)` at `w` with no key, submitted by this test.
    function _remove(address w, bytes32 platformId, bytes32 idNode) internal {
        IIdentityAdmin.Policy memory none;
        bytes memory payload = _payload(platformId, idNode, REMOVE, _txData(w, address(this), "", 0));
        IWebWallet(w).removeSessionsByLogin(platformId, V1, payload, none);
    }

    function _elsewhere(address wallet) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IWalletRegistry.IdentityElsewhere.selector, wallet);
    }

    // ─── A login that names no wallet ───────────────────────────────

    /// A newcomer's one login: K signs the batch that creates the wallet and adds K.
    function test_oneLoginOnboardsAnUnknownIdentity() public {
        address w = factory.walletAddress(X, ALICE, 0);
        bytes memory calls = _two(_loginX(w, X, _unnamed(X, ALICE, ALICE_PK)), _hitX());
        bytes memory data = _signedAt(w, 1, _pks(ALICE_PK), calls, false);
        vm.prank(relayer);
        factory.createAndExecute(X, ALICE, 0, AUTHORIZED_MODE, data);
        assertEq(target.last(), w, "the batch did not run");
        IIdentityAdmin.Session memory k = IWebWallet(w).sessionOf(_key(ALICE_PK));
        assertTrue(k.admin && !k.byProof && k.identity == _identity(X, ALICE), "K is not the first session");
        assertEq(registry.walletFor(X, ALICE), w, "no entry");
    }

    /// A new device: the login goes to the wallet the identity is linked to, its genesis or not.
    function test_oneLoginReachesTheIdentitysWallet() public {
        address w = _claim();
        _link(w, GITHUB, BOB, "", _admin());
        _login(w, X, _unnamed(X, ALICE, NEW_PK), NEW_PK);
        _login(w, GITHUB, _unnamed(GITHUB, BOB, BOB_PK), BOB_PK);
        assertTrue(IWebWallet(w).sessionOf(_key(BOB_PK)).byProof, "no session by login");
        assertEq(registry.walletFor(GITHUB, BOB), w, "the linked identity's wallet");
        assertEq(registry.walletFor(GOOGLE, CAROL), factory.walletAddress(GOOGLE, CAROL, 0), "an unknown identity's");
    }

    /// Only a login with a key and both address words zero names no wallet, and only its wallet sends it.
    function test_whatNamesNoWalletIsTheWalletsOwnLogin() public {
        address w = _claim();
        address next = factory.createWallet(X, ALICE, 1);
        (uint256 chain, bytes memory k, bytes32 ph) = (vm.getChainId(), _key(NEW_PK), _ph(_admin()));
        address none = address(0);
        bytes memory wrong = abi.encodeWithSelector(IWalletRegistry.WrongWallet.selector, w, none);
        bytes32[6] memory domains = [ADD, ADD, ADD, LINK, REMOVE, ADD];
        bytes[6] memory data = [
            abi.encode(chain, none, w, k, ph),
            abi.encode(chain, w, none, k, ph),
            abi.encode(chain, none, none, "", bytes32(0)),
            abi.encode(chain, none, none, "", bytes32(0)),
            abi.encode(chain, none, none, k, ph),
            abi.encode(chain + 1, none, none, k, ph)
        ];
        bytes[6] memory errs = [
            wrong,
            abi.encodeWithSelector(IWalletRegistry.ZeroSubmitter.selector),
            wrong,
            wrong,
            wrong,
            abi.encodeWithSelector(IWalletRegistry.WrongChain.selector, chain + 1)
        ];
        for (uint256 i; i < data.length; ++i) {
            bytes memory p = _payload(X, ALICE, domains[i], data[i]);
            vm.prank(w);
            vm.expectRevert(errs[i]);
            registry.check(domains[i], X, V1, p, w, ph);
        }

        bytes memory login = _unnamed(X, ALICE, NEW_PK);
        address[2] memory others = [next, mallory];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongWallet.selector, others[i], w));
            registry.check(ADD, X, V1, login, others[i], ph);
        }
        vm.prank(mallory);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongSubmitter.selector, mallory, w));
        IWebWallet(w).addSessionByLogin(X, V1, login, _admin());
        assertFalse(registry.spentDigests(_digestOf(login)), "a refused login spent the digest");
        _login(w, X, login, NEW_PK);
    }

    /// Alone, a login that names no wallet signs its batch only with an admin policy at threshold 1; at threshold 2
    /// it does with an admin key the wallet has on another platform, or with a login there.
    function test_whenOneLoginIsNotEnough() public {
        address w = _claim();
        _link(w, GITHUB, BOB, _key(BOB_PK), _admin());
        bytes memory limited =
            _payload(X, ALICE, ADD, abi.encode(vm.getChainId(), address(0), address(0), _key(APP_PK), _ph(_hitOnly())));
        bytes memory calls =
            _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, limited, _hitOnly()))));
        _refuses(w, calls, _direct(w, _pks(APP_PK), calls, true), IWebWallet.ExecutionNotAllowed.selector);

        _threshold(w, 2);
        Execution memory one = _loginX(w, X, _unnamed(X, ALICE, NEW_PK));
        _refusesBy(w, _then(one), _pks(NEW_PK), IWebWallet.ExecutionNotSigned.selector);
        calls = _then(one);
        _refuses(w, calls, _direct(w, _pks(NEW_PK), calls, true), IWebWallet.ExecutionNotSigned.selector);
        calls = _then(_x(w, 0, abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, limited, _hitOnly()))));
        _refuses(w, calls, _direct(w, _pks(APP_PK), calls, true), IWebWallet.ExecutionNotSigned.selector);
        _runsBy(w, _two(_loginX(w, X, _unnamed(X, ALICE, ALICE2_PK)), _hitX()), _pks(ALICE2_PK, BOB_PK));
        Execution[] memory both = new Execution[](3);
        (both[0], both[1], both[2]) = (one, _loginX(w, GITHUB, _unnamed(GITHUB, BOB, CAROL_PK)), _hitX());
        _runsBy(w, abi.encode(both), _pks(NEW_PK, CAROL_PK));
        assertEq(IWebWallet(w).sessionOf(_key(CAROL_PK)).identity, _identity(GITHUB, BOB), "the second login");
    }

    // ─── One identity, one wallet ───────────────────────────────────

    /// An identity linked at a wallet links nowhere else, starts no wallet of its own and logs in nowhere else.
    function test_anIdentityElsewhereIsRefused() public {
        address alices = _claim();
        address bobs = _claimAs(GITHUB, BOB, 0, BOB_PK);
        _link(alices, GOOGLE, CAROL, "", _admin());
        _linkRefused(bobs, GOOGLE, CAROL, _elsewhere(alices));
        _linkRefused(alices, GITHUB, BOB, _elsewhere(bobs));

        address carols = factory.createWallet(GOOGLE, CAROL, 0);
        _loginRefused(carols, GOOGLE, _named(carols, GOOGLE, CAROL, CAROL_PK), CAROL_PK, _elsewhere(alices));
        _loginRefused(bobs, GOOGLE, _named(bobs, GOOGLE, CAROL, CAROL_PK), CAROL_PK, _elsewhere(alices));
        vm.expectRevert(_elsewhere(alices));
        this.remove(bobs, GOOGLE, CAROL);
        // No entry yet, and the wallet's genesis is another identity.
        _loginRefused(bobs, X, _named(bobs, X, MALLORY, MALLORY_PK), MALLORY_PK, _elsewhere(address(0)));
    }

    function remove(address w, bytes32 platformId, bytes32 idNode) external {
        _remove(w, platformId, idNode);
    }

    /// The way out of a lost wallet: a login at another salt of the same genesis moves the entry, from any salt.
    /// The old wallet then takes no link, removal or older login; only a newer one that names it moves the entry back.
    function test_aLostWalletsIdentityMovesToAnotherSalt() public {
        address lost = _claim();
        address last = _claimAs(X, ALICE, type(uint256).max, MALLORY_PK);
        assertEq(registry.walletFor(X, ALICE), last, "the entry did not move");
        address next = _claimAs(X, ALICE, 1, ALICE2_PK);
        assertEq(registry.walletFor(X, ALICE), next, "the largest salt keeps the entry");
        uint64 moved = xStub.observedAt();

        _linkRefused(lost, X, ALICE, _elsewhere(next));
        vm.expectRevert(_elsewhere(next));
        this.remove(lost, X, ALICE);
        bytes memory unnamed = _unnamed(X, ALICE, NEW_PK);
        _loginRefused(
            lost, X, unnamed, NEW_PK, abi.encodeWithSelector(IWalletRegistry.WrongWallet.selector, lost, next)
        );
        bytes memory login = _named(lost, X, ALICE, NEW_PK);
        for (uint64 at = moved - 1; at <= moved; ++at) {
            xStub.setObservedAt(at);
            _loginRefused(
                lost, X, login, NEW_PK, abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, at, moved)
            );
        }
        xStub.setObservedAt(moved + 1);
        _login(lost, X, login, NEW_PK);
        assertEq(registry.walletFor(X, ALICE), lost, "a newer login naming the wallet");
    }

    /// An unlink, by login or by a root operation, frees the identity for another wallet and a newer login; a keyed
    /// removal and the genesis keep the entry.
    function test_anUnlinkFreesTheIdentity() public {
        address w = _claim();
        address other = _claimAs(GITHUB, BOB, 0, BOB_PK);
        address own = factory.walletAddress(GOOGLE, CAROL, 0);
        _link(w, GOOGLE, CAROL, "", _admin());
        bytes memory keyed = _payload(GOOGLE, CAROL, REMOVE, _txData(w, mallory, _key(CAROL_PK), _ph(_admin())));
        vm.prank(mallory);
        IWebWallet(w).removeSessionsByLogin(GOOGLE, V1, keyed, _admin());
        assertEq(registry.walletFor(GOOGLE, CAROL), w, "a keyed removal cleared the entry");
        _remove(w, X, ALICE);
        assertEq(registry.walletFor(X, ALICE), w, "the genesis left its wallet");

        _remove(w, GOOGLE, CAROL);
        uint64 removed = googleStub.observedAt();
        assertEq(registry.walletFor(GOOGLE, CAROL), own, "the removal kept the entry");
        bytes memory link = _linkPayload(other, GOOGLE, CAROL, "");
        googleStub.setObservedAt(removed);
        vm.prank(other);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, removed, removed));
        IWebWallet(other).linkIdentity(GOOGLE, V1, link);
        googleStub.setObservedAt(removed + 1);
        vm.prank(other);
        IWebWallet(other).linkIdentity(GOOGLE, V1, link);
        assertEq(registry.walletFor(GOOGLE, CAROL), other, "the identity did not move");

        _rootW(other, abi.encodeCall(IIdentityAdmin.unlink, (_identity(GOOGLE, CAROL))));
        assertEq(registry.walletFor(GOOGLE, CAROL), own, "the unlink kept the entry");
    }

    /// Carol's Google login observed at `at`, which `w` submits itself: a link there, a session, or a removal, with
    /// `key` or none. Refused as no newer than `known`, unless that is zero.
    function _carolAt(address w, bytes32 domain, bytes memory key, uint64 at, uint64 known) internal {
        bytes memory payload =
            _payload(GOOGLE, CAROL, domain, _txData(w, key, key.length == 0 ? bytes32(0) : _ph(_admin())));
        googleStub.setObservedAt(at);
        if (known != 0) vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, at, known));
        vm.prank(w);
        if (domain == REMOVE) IWebWallet(w).removeSessionsByLogin(GOOGLE, V1, payload, _admin());
        else if (domain == ADD) IWebWallet(w).addSessionByLogin(GOOGLE, V1, payload, _admin());
        else IWebWallet(w).linkIdentity(GOOGLE, V1, payload);
    }

    /// A removal by login is newer than the login that last changed the entry, and no older login follows it: not a
    /// link left unused, nor another removal. One with a key keeps the entry and takes its place the same way. A
    /// login with no time is refused.
    function test_aRemovalTakesItsPlaceInTheOrder() public {
        address w = _claim();
        address other = _claimAs(GITHUB, BOB, 0, BOB_PK);
        uint64 t = 1_780_000_000;
        bytes memory undated = _linkPayload(w, GOOGLE, CAROL, "");
        googleStub.setObservedAt(0);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, 0, 0));
        IWebWallet(w).linkIdentity(GOOGLE, V1, undated);
        _carolAt(w, LINK, "", t, 0);
        // An older link at the entry's own wallet is accepted and leaves the time.
        _carolAt(w, LINK, "", t - 5, 0);
        _carolAt(w, ADD, _key(CAROL_PK), t, t);
        _carolAt(w, REMOVE, "", t - 1, t);
        _carolAt(w, REMOVE, "", t, t);
        _carolAt(w, REMOVE, "", t + 10, 0);
        _carolAt(other, LINK, "", t + 5, t + 10);

        _carolAt(w, LINK, "", t + 20, 0);
        _carolAt(w, REMOVE, "", t + 15, t + 20);
        _carolAt(w, REMOVE, _key(CAROL_PK), t + 30, 0);
        _carolAt(w, REMOVE, "", t + 25, t + 30);
        assertTrue(IWebWallet(w).isLinked(_identity(GOOGLE, CAROL)), "an older removal unlinked Carol");
    }

    /// Logins on two devices land in either order: at the entry's own wallet only the login that set the entry has to
    /// be older.
    function test_anOlderLoginLandsAfterANewerOne() public {
        address w = _claim();
        uint64 t = 1_780_000_000;
        _carolAt(w, LINK, "", t, 0);
        _carolAt(w, ADD, _key(CAROL_PK), t + 10, 0);
        _carolAt(w, ADD, _key(NEW_PK), t + 5, 0);
        assertTrue(IWebWallet(w).sessionOf(_key(CAROL_PK)).admin, "no session of the newer login");
        assertTrue(IWebWallet(w).sessionOf(_key(NEW_PK)).admin, "no session of the older login");
        _carolAt(w, ADD, _key(APP_PK), t, t);
    }

    /// `forget` clears only the caller's own entry, and never reverts.
    function test_onlyTheEntrysWalletForgets() public {
        address w = _claim();
        vm.prank(mallory);
        registry.forget(_identity(X, ALICE));
        assertEq(registry.walletFor(X, ALICE), w, "a stranger cleared the entry");
        _linkRefused(_claimAs(GITHUB, BOB, 0, BOB_PK), X, ALICE, _elsewhere(w));
        vm.prank(w);
        registry.forget(_identity(GOOGLE, CAROL));
    }

    /// No call of a batch reaches the registry, so a wallet's links and entries part only by an unlink. The try
    /// exec type does not swallow the refusal.
    function test_noCallReachesTheRegistry() public {
        address w = _claim();
        vm.warp(_now() + 1);
        bytes4 refused = IWebWallet.RegistryCallRefused.selector;
        Execution memory x = _x(address(registry), 0, abi.encodeCall(IWalletRegistry.forget, (_identity(X, ALICE))));
        _refusesBy(w, _then(x), _pks(ALICE_PK), refused);
        bytes32 tryBatch = MODE_BATCH | bytes32(uint256(0x01) << 240);
        vm.prank(EP);
        vm.expectRevert(refused);
        IWebWallet(w).execute(tryBatch, _one(x));
        vm.prank(EP);
        vm.expectRevert(refused);
        IWebWallet(w).execute(MODE_SINGLE, abi.encodePacked(x.target, x.value, x.callData));
    }

    // ─── Release ────────────────────────────────────────────────────

    /// A login of Alice's X identity releasing it from `w`, that `by` submits, with `key`.
    function _releasePayload(address w, address by, bytes memory key) internal returns (bytes memory) {
        return _payload(X, ALICE, RELEASE, _txData(w, by, key, 0));
    }

    /// Alice's identity, linked at a contract that is no wallet, is freed by her login whatever the contract answers,
    /// and the contract cannot spend that login first.
    function test_aReleaseFreesTheIdentityFromAStrangersContract() public {
        address own = factory.createWallet(X, ALICE, 0);
        for (uint8 i; i <= uint8(type(Stranger.Answer).max); ++i) {
            Stranger s = new Stranger(Stranger.Answer(i), abi.encode(X, ALICE, uint256(0)));
            s.spend(registry, LINK, X, _linkPayload(address(s), X, ALICE, ""), address(s));
            _loginRefused(own, X, _named(own, X, ALICE, ALICE_PK), ALICE_PK, _elsewhere(address(s)));

            bytes memory payload = _releasePayload(address(s), relayer, "");
            vm.prank(mallory);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongSubmitter.selector, mallory, relayer));
            registry.release(X, V1, payload);
            vm.expectRevert(abi.encodeWithSelector(IOperationLists.ForeignOperationDomain.selector, RELEASE));
            s.spend(registry, REMOVE, X, payload, relayer);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.UnknownOperationDomain.selector, RELEASE));
            s.spend(registry, RELEASE, X, payload, relayer);
            vm.prank(relayer);
            // One that burns its gas, or returns all it can, costs no more than the registry's limit for the answer.
            registry.release{gas: 400_000}(X, V1, payload);
            assertTrue(registry.spentDigests(_digestOf(payload)), "digest unspent");
            assertEq(registry.walletFor(X, ALICE), own, "not released");
        }
        _login(own, X, _unnamed(X, ALICE, ALICE_PK), ALICE_PK);
    }

    /// A factory wallet's entry is not released, its genesis or another identity's: its own removal by
    /// login also kills the sessions. Nor is a missing entry, nor by a login that names another wallet or a key, or
    /// is not newer than the link; and no older link follows the release.
    function test_releaseRefusals() public {
        vm.startPrank(relayer);
        bytes memory payload = _releasePayload(address(0), relayer, "");
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, address(0)));
        registry.release(X, V1, payload);

        Stranger s = new Stranger(Stranger.Answer.Reverts, "");
        s.spend(registry, LINK, X, _linkPayload(address(s), X, ALICE, ""), address(s));
        uint64 linked = xStub.observedAt();
        payload = _releasePayload(mallory, relayer, "");
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongWallet.selector, address(s), mallory));
        registry.release(X, V1, payload);
        payload = _releasePayload(address(s), relayer, _key(NEW_PK));
        vm.expectPartialRevert(IWalletRegistry.BadTransactionData.selector);
        registry.release(X, V1, payload);
        payload = _releasePayload(address(s), relayer, "");
        for (uint64 at = linked - 1; at <= linked; ++at) {
            xStub.setObservedAt(at);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, at, linked));
            registry.release(X, V1, payload);
        }
        xStub.setObservedAt(linked + 1);
        registry.release(X, V1, payload);
        payload = _linkPayload(address(s), X, ALICE, "");
        xStub.setObservedAt(linked);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, linked, linked + 1));
        s.spend(registry, LINK, X, payload, address(s));
        xStub.setObservedAt(linked + 2);
        vm.stopPrank();

        address w = _claim();
        for (uint256 i; i < 2; ++i) {
            (bytes32 platformId, bytes32 idNode) = i == 0 ? (X, ALICE) : (GOOGLE, CAROL);
            _link(w, platformId, idNode, "", _admin());
            payload = _payload(platformId, idNode, RELEASE, _txData(w, relayer, "", 0));
            vm.prank(relayer);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, w));
            registry.release(platformId, V1, payload);
            assertEq(registry.walletFor(platformId, idNode), w, "the entry");
        }
    }

    /// `w` and the contracts it runs, cold.
    function _coolWallet(address w, address impl) internal {
        vm.cool(w);
        vm.cool(impl);
        vm.cool(identityAdmin);
        vm.cool(address(factory));
        vm.cool(address(registry));
    }

    /// No gas limit makes the registry take a factory wallet for another contract, under either release: a release
    /// runs out of gas or is refused, and is refused from some limit on.
    function test_noGasLimitReleasesAFactoryWallet() public {
        address w = _claim();
        _link(w, GOOGLE, CAROL, "", _admin());
        _neverReleased(w, impl1);
        address impl2 = _publish(2);
        _rootW(w, abi.encodeCall(IIdentityAdmin.bump, (2)));
        _neverReleased(w, impl2);
    }

    function _neverReleased(address w, address impl) internal {
        bytes memory refused = abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, w);
        for (uint256 i; i < 2; ++i) {
            (bytes32 platformId, bytes32 idNode) = i == 0 ? (X, ALICE) : (GOOGLE, CAROL);
            bytes memory payload = _payload(platformId, idNode, RELEASE, _txData(w, relayer, "", 0));
            _mockVerify(platformId, payload);
            bytes memory call = abi.encodeCall(registry.release, (platformId, V1, payload));
            uint256 least;
            // In small steps up to the first refusal, in larger ones past the registry's own limit for the answer.
            for (uint256 gas = 20_000; gas < 30_000_000; gas += least == 0 ? 50 : gas < 350_000 ? 1_000 : gas / 2) {
                _coolWallet(w, impl);
                vm.prank(relayer);
                (bool ok, bytes memory err) = address(registry).call{gas: gas}(call);
                assertFalse(ok, "released a factory wallet");
                if (least == 0 && err.length != 0) least = gas;
                if (least != 0) assertEq(err, refused, "another error");
            }
            assertTrue(least != 0 && least < 250_000, "never refused");
        }
    }

    /// The registry gives a factory wallet's answer 200,000 gas. All cold, it needs less than half of that, also at
    /// Monad's prices: 10,100 for an account and 8,100 for a page of slots, against 2,600 and 2,100 for a slot here.
    /// Each slot counts as a page of its own.
    function test_theGenesisAnswerNeedsLittleGas() public {
        address w = _claim();
        bytes memory call = abi.encodeCall(IIdentityAdmin.genesisIdentity, ());
        uint64 limit = 200_000;
        bytes memory payload = _payload(X, ALICE, RELEASE, _txData(w, relayer, "", 0));
        vm.expectCall(w, 0, limit, call);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, w));
        registry.release(X, V1, payload);

        _coolWallet(w, impl1);
        vm.startStateDiffRecording();
        uint256 used = gasleft();
        (bool ok, bytes memory answer) = w.staticcall(call);
        used -= gasleft();
        Vm.AccountAccess[] memory accounts = vm.stopAndReturnStateDiff();
        assertTrue(ok && answer.length == 96, "no answer");
        uint256 slots;
        for (uint256 i; i < accounts.length; ++i) {
            slots += accounts[i].storageAccesses.length;
        }
        assertGt(used, accounts.length * 2_600 + slots * 2_100, "not cold");
        assertLt(used + accounts.length * (10_100 - 2_600) + slots * (8_100 - 2_100), limit / 2, "too dear");
    }

    // ─── Validation ─────────────────────────────────────────────────

    /// Validating a UserOperation whose execution unlinks touches neither the registry nor any slot. Validation runs
    /// only SessionRules by DELEGATECALL and signature checks by STATICCALL, so no unlink is within its reach.
    function test_validationOfAnUnlinkTouchesNothing() public {
        address w = _claim();
        _link(w, GITHUB, BOB, "", _admin());
        vm.warp(_now() + 1);
        bytes memory login = _payload(GITHUB, BOB, REMOVE, _txData(w, "", 0));
        IIdentityAdmin.Policy memory none;
        bytes memory removal = abi.encodeCall(IIdentityAdmin.removeSessionsByLogin, (GITHUB, V1, login, none));
        PackedUserOperation memory op = _signed(_op(w, _exec(w, removal)), _pks(ALICE_PK));
        vm.record();
        vm.startStateDiffRecording();
        assertNotEq(_answer(op), 1, "not validated");
        _assertNoWrites(vm.stopAndReturnStateDiff(), "validation");
        (bytes32[] memory reads,) = vm.accesses(address(registry));
        assertEq(reads.length, 0, "validation read the registry");
        _handle(op);
        assertFalse(IWebWallet(w).isLinked(_identity(GITHUB, BOB)), "control: the execution did not unlink");
    }

    /// The entry moves between a UserOperation's validation and its execution: the old wallet's operation still runs,
    /// since its sessions never depend on the entry, and a login in it is refused as it would be alone.
    function test_theEntryMovesAfterValidation() public {
        address w = _claim();
        vm.warp(_now() + 1);
        bytes memory login = _named(w, X, ALICE, NEW_PK);
        bytes memory add = abi.encodeCall(IIdentityAdmin.addSessionByLogin, (X, V1, login, _admin()));
        PackedUserOperation memory hit = _signed(_op(w, _hitCall()), _pks(ALICE_PK));
        PackedUserOperation memory late = _signed(_opN(w, 1, _exec(w, add)), _pks(ALICE_PK));
        assertNotEq(_answer(hit), 1, "not validated");
        assertNotEq(_answer(late), 1, "not validated");
        address next = _claimAs(X, ALICE, 1, ALICE2_PK);
        uint64 moved = xStub.observedAt();
        vm.startPrank(EP);
        (bool ok,) = w.call(hit.callData);
        assertTrue(ok, "the old wallet's operation");
        assertEq(target.last(), w, "the hit");
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, moved, moved));
        (ok,) = w.call(late.callData);
        vm.stopPrank();
        assertEq(registry.walletFor(X, ALICE), next, "the entry");
    }
}
