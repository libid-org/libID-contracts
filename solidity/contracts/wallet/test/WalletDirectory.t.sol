// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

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

    /// Spends `payload`, which names this contract, at the registry.
    function enter(IWalletRegistry registry, bytes32 domain, bytes32 platformId, bytes calldata payload) external {
        registry.check(domain, platformId, 1, payload, address(this), 0);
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
        bytes memory payload = _linkPayload(w, platformId, idNode, "", _admin());
        vm.prank(w);
        vm.expectRevert(err);
        IWebWallet(w).linkIdentity(platformId, V1, payload, _admin());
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
        uint64 linked = googleStub.observedAt();
        bytes memory keyed = _payload(GOOGLE, CAROL, REMOVE, _txData(w, mallory, _key(CAROL_PK), _ph(_admin())));
        vm.prank(mallory);
        IWebWallet(w).removeSessionsByLogin(GOOGLE, V1, keyed, _admin());
        assertEq(registry.walletFor(GOOGLE, CAROL), w, "a keyed removal cleared the entry");
        _remove(w, X, ALICE);
        assertEq(registry.walletFor(X, ALICE), w, "the genesis left its wallet");

        _remove(w, GOOGLE, CAROL);
        assertEq(registry.walletFor(GOOGLE, CAROL), own, "the removal kept the entry");
        bytes memory link = _linkPayload(other, GOOGLE, CAROL, "", _admin());
        googleStub.setObservedAt(linked);
        vm.prank(other);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, linked, linked));
        IWebWallet(other).linkIdentity(GOOGLE, V1, link, _admin());
        googleStub.setObservedAt(linked + 1);
        vm.prank(other);
        IWebWallet(other).linkIdentity(GOOGLE, V1, link, _admin());
        assertEq(registry.walletFor(GOOGLE, CAROL), other, "the identity did not move");

        _rootW(other, abi.encodeCall(IIdentityAdmin.unlink, (_identity(GOOGLE, CAROL))));
        assertEq(registry.walletFor(GOOGLE, CAROL), own, "the unlink kept the entry");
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

    /// A removal login of Alice's X identity at `w` that `by` submits, with `key`.
    function _releasePayload(address w, address by, bytes memory key) internal returns (bytes memory) {
        return _payload(X, ALICE, REMOVE, _txData(w, by, key, 0));
    }

    /// Alice's identity, linked at a contract that is no wallet, is freed by her login whatever the contract answers.
    function test_aReleaseFreesTheIdentityFromAStrangersContract() public {
        address own = factory.createWallet(X, ALICE, 0);
        for (uint8 i; i <= uint8(type(Stranger.Answer).max); ++i) {
            Stranger s = new Stranger(Stranger.Answer(i), abi.encode(X, ALICE, uint256(0)));
            s.enter(registry, LINK, X, _linkPayload(address(s), X, ALICE, "", _admin()));
            _loginRefused(own, X, _named(own, X, ALICE, ALICE_PK), ALICE_PK, _elsewhere(address(s)));

            bytes memory payload = _releasePayload(address(s), relayer, "");
            vm.prank(mallory);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongSubmitter.selector, mallory, relayer));
            registry.release(X, V1, payload);
            vm.prank(relayer);
            registry.release{gas: 10_000_000}(X, V1, payload);
            assertTrue(registry.spentDigests(_digestOf(payload)), "digest unspent");
            assertEq(registry.walletFor(X, ALICE), own, "not released");
        }
        _login(own, X, _unnamed(X, ALICE, ALICE_PK), ALICE_PK);
    }

    /// A factory wallet's entry is not released, its genesis or another identity's, at any gas: its own removal by
    /// login also kills the sessions. Nor is a missing entry, nor by a login that names another wallet or a key, or
    /// is not newer than the link.
    function test_releaseRefusals() public {
        vm.startPrank(relayer);
        bytes memory payload = _releasePayload(address(0), relayer, "");
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, address(0)));
        registry.release(X, V1, payload);

        Stranger s = new Stranger(Stranger.Answer.Reverts, "");
        s.enter(registry, LINK, X, _linkPayload(address(s), X, ALICE, "", _admin()));
        uint64 linked = xStub.observedAt();
        payload = _releasePayload(mallory, relayer, "");
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongWallet.selector, address(s), mallory));
        registry.release(X, V1, payload);
        payload = _releasePayload(address(s), relayer, _key(NEW_PK));
        vm.expectPartialRevert(IWalletRegistry.BadTransactionData.selector);
        registry.release(X, V1, payload);
        payload = _releasePayload(address(s), relayer, "");
        xStub.setObservedAt(linked);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, linked, linked));
        registry.release(X, V1, payload);
        xStub.setObservedAt(linked + 1);
        registry.release(X, V1, payload);
        vm.stopPrank();

        address w = _claim();
        for (uint256 i; i < 2; ++i) {
            (bytes32 platformId, bytes32 idNode) = i == 0 ? (X, ALICE) : (GOOGLE, CAROL);
            _link(w, platformId, idNode, "", _admin());
            payload = _payload(platformId, idNode, REMOVE, _txData(w, relayer, "", 0));
            vm.prank(relayer);
            vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.ReleaseRefused.selector, w));
            registry.release(platformId, V1, payload);
            for (uint256 gas = 20_000; gas < 600_000; gas += 5_000) {
                vm.prank(relayer);
                (bool ok,) =
                    address(registry).call{gas: gas}(abi.encodeCall(registry.release, (platformId, V1, payload)));
                assertFalse(ok, "released with little gas");
            }
            assertEq(registry.walletFor(platformId, idNode), w, "the entry");
        }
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
}
