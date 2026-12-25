// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {CeremonyProofVerifier} from "../../ceremony/CeremonyProofVerifier.sol";
import {IOperationLists} from "../../ceremony/IOperationLists.sol";
import {IPlatformVerifier} from "../../ceremony/IPlatformVerifier.sol";
import {IProofVerifier} from "../../ceremony/IProofVerifier.sol";
import {StubPlatformVerifier} from "../../identity/test/StubPlatformVerifier.sol";
import {IWalletFactory} from "../IWalletFactory.sol";
import {IWalletRegistry} from "../IWalletRegistry.sol";
import {AUTHORIZED_MODE, IIdentityAdmin, IWebWallet} from "../IWebWallet.sol";
import {WalletBase} from "./WalletBase.sol";

interface IRenounce {
    function renounceOwnership() external;
}

/// @notice The registry's one check, the wallet's self-only link and its public login entry.
contract WalletRegistryCheckTest is WalletBase {
    address internal w;

    function setUp() public override {
        super.setUp();
        w = _claim();
        _setApp("client");
        vm.warp(_now() + 1);
    }

    function _setApp(bytes memory app) internal {
        bytes32[] memory a = new bytes32[](1);
        a[0] = keccak256(app);
        _run(w, _one(_x(w, 0, abi.encodeCall(IIdentityAdmin.setAppList, (_identity(X, ALICE), a)))));
    }

    function _login(bytes memory payload) internal {
        vm.prank(relayer);
        IWebWallet(w).addSessionByLogin(X, V1, payload, _admin());
    }

    /// Acceptance 5: a login session signs from the next second.
    function test_aLoginSessionSignsFromTheNextSecond() public {
        bytes memory payload = _loginPayload(w, relayer, X, ALICE, _key(ALICE2_PK), _admin());
        _login(payload);
        assertTrue(registry.spentDigests(_digestOf(payload)), "digest unspent");
        IIdentityAdmin.Session memory s = IWebWallet(w).sessionOf(_key(ALICE2_PK));
        assertTrue(s.byProof && s.identity == _identity(X, ALICE), "no session by login");

        bytes memory data = _signed(w, _pks(ALICE2_PK), _one(_hitX()));
        vm.expectPartialRevert(IWebWallet.ExecutionNotSigned.selector);
        IWebWallet(w).execute(AUTHORIZED_MODE, data);
        vm.warp(_now() + 1);
        IWebWallet(w).execute(AUTHORIZED_MODE, _signed(w, _pks(ALICE2_PK), _one(_hitX())));
        assertEq(target.calls(), 1, "the login session never signs");
    }

    /// Acceptance 5: an app off the wallet's list is refused, and the proof stays unspent.
    function test_aLoginFromAnUnlistedAppIsRefused() public {
        _setApp("another-app");
        bytes memory payload = _loginPayload(w, relayer, X, ALICE, _key(ALICE2_PK), _admin());
        vm.expectRevert(abi.encodeWithSelector(IWebWallet.AppNotListed.selector, keccak256("client")));
        _login(payload);
        assertFalse(registry.spentDigests(_digestOf(payload)), "a refused login spent the digest");
        assertEq(IWebWallet(w).sessionOf(_key(ALICE2_PK)).identity, bytes32(0), "session added");
    }

    /// A proof serves only the operation, wallet, chain and policy it names, once; a refusal spends nothing.
    function test_aProofServesOnlyWhatItNames() public {
        bytes memory k = _key(ALICE2_PK);
        bytes[5] memory payloads = [
            _payload(X, ALICE, LINK, _txData(w, k, _ph(_admin()))),
            _loginPayload(factory.walletAddress(X, ALICE, 1), relayer, X, ALICE, k, _admin()),
            _payload(X, ALICE, ADD, abi.encode(vm.getChainId() + 1, w, relayer, k, _ph(_admin()))),
            _payload(X, ALICE, ADD, _txData(w, relayer, k, keccak256("another policy"))),
            _loginPayload(w, relayer, X, ALICE, k, _admin())
        ];
        bytes4[5] memory errs = [
            IOperationLists.ForeignOperationDomain.selector,
            IWalletRegistry.WrongWallet.selector,
            IWalletRegistry.WrongChain.selector,
            IWalletRegistry.WrongPolicy.selector,
            IWalletRegistry.DigestSpent.selector
        ];
        _login(payloads[4]);
        for (uint256 i; i < errs.length; ++i) {
            vm.prank(relayer);
            vm.expectPartialRevert(errs[i]);
            IWebWallet(w).addSessionByLogin(X, V1, payloads[i], _admin());
            assertEq(registry.spentDigests(_digestOf(payloads[i])), i == 4, "a refused proof's digest");
        }
        // A login proof used as a link, in Alice's own batch.
        bytes memory login = _loginPayload(w, w, X, ALICE, k, _admin());
        bytes memory data = _signed(w, _pks(ALICE_PK), _one(_linkWith(w, X, login)));
        vm.expectPartialRevert(IOperationLists.ForeignOperationDomain.selector);
        IWebWallet(w).execute(AUTHORIZED_MODE, data);
        assertFalse(registry.spentDigests(_digestOf(login)), "a refused link spent the digest");
    }

    /// Transaction data that is not canonical, a proof naming no id, and a fee off the quote are refused.
    function test_malformedProofsAreRefused() public {
        bytes memory k = _key(ALICE2_PK);
        bytes32 ph = _ph(_admin());
        bytes memory good = _txData(w, relayer, k, ph);
        bytes memory gap = abi.encodePacked(
            block.chainid, uint256(uint160(w)), uint256(uint160(relayer)), uint256(0xc0), ph, bytes32(0)
        );
        bytes memory padding = bytes.concat(good);
        padding[223] = 0x01;
        bytes[2] memory bad = [abi.encodePacked(gap, uint256(20), k, bytes12(0)), padding];
        for (uint256 i; i < bad.length; ++i) {
            bytes memory payload = _payload(X, ALICE, ADD, bad[i]);
            vm.expectPartialRevert(IWalletRegistry.BadTransactionData.selector);
            _login(payload);
        }
        bytes memory head = abi.encodePacked(
            block.chainid, uint256(uint160(w)) | (1 << 200), uint256(uint160(relayer)), uint256(0xa0), ph
        );
        bytes memory dirty = _payload(X, ALICE, ADD, abi.encodePacked(head, uint256(20), k, bytes12(0)));
        // The address word's dirty bits fail ABI decoding, which reverts with no data.
        vm.expectRevert(bytes(""));
        _login(dirty);
        bytes memory noId = _payload(X, bytes32(0), ADD, good);
        vm.expectRevert(IWalletRegistry.NoId.selector);
        _login(noId);

        StubPlatformVerifier paid = new StubPlatformVerifier(X, 5);
        vm.prank(owner);
        proofVerifier.setVerifier(X, 2, IPlatformVerifier(address(paid)));
        assertEq(registry.quote(X, 2), 5, "quote");
        paid.setNodes(ALICE, keccak256("h"));
        paid.setObservedAt(xStub.observedAt() + 1);
        bytes memory fee = abi.encode(
            StubPlatformVerifier.StubPayload({
                ceremonyVersion: 1, operationDomain: ADD, authorizationNonce: keccak256("paid"), transactionData: good
            })
        );
        vm.deal(relayer, 10);
        for (uint256 v = 4; v <= 6; v += 2) {
            vm.prank(relayer);
            vm.expectRevert(abi.encodeWithSelector(CeremonyProofVerifier.WrongValue.selector, 5, v));
            IWebWallet(w).addSessionByLogin{value: v}(X, 2, fee, _admin());
        }
        vm.prank(relayer);
        IWebWallet(w).addSessionByLogin{value: 5}(X, 2, fee, _admin());
        assertEq(address(paid).balance, 5, "the verifier was not paid");
    }

    /// The registry prices a payload as the Proof Verifier does: the full price, then zero once this transaction
    /// verified it. Forge clears transient storage between a test's top-level calls, so the check and the quotes
    /// run in one call.
    function test_quoteForIsZeroOnceTheTransactionVerifiedThePayload() public {
        this.quoteAcrossALogin();
    }

    function quoteAcrossALogin() external {
        StubPlatformVerifier paid = new StubPlatformVerifier(X, 5);
        vm.prank(owner);
        proofVerifier.setVerifier(X, 2, IPlatformVerifier(address(paid)));
        paid.setNodes(ALICE, keccak256("h"));
        paid.setObservedAt(xStub.observedAt() + 1);
        bytes memory payload = abi.encode(
            StubPlatformVerifier.StubPayload({
                ceremonyVersion: 1,
                operationDomain: ADD,
                authorizationNonce: keccak256("quoted"),
                transactionData: _txData(w, relayer, _key(ALICE2_PK), _ph(_admin()))
            })
        );
        assertEq(registry.quoteFor(X, 2, payload), 5, "before the login");
        vm.deal(relayer, 5);
        vm.prank(relayer);
        IWebWallet(w).addSessionByLogin{value: 5}(X, 2, payload, _admin());
        assertEq(registry.quoteFor(X, 2, payload), 0, "after the login");
        assertEq(registry.quote(X, 2), 5, "the payload-free quote");
    }

    /// A domain other than the three wallet operations is refused, and spends nothing.
    function test_anUnknownOperationDomainIsRefused() public {
        bytes memory payload = _payload(X, ALICE, BIND, _txData(w, "", 0));
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.UnknownOperationDomain.selector, BIND));
        registry.check(BIND, X, V1, payload, w, 0);
        assertFalse(registry.spentDigests(_digestOf(payload)), "spent");
    }

    /// Calling the check directly spends only a proof naming the caller; the registry names it the identity's wallet,
    /// and no wallet records it.
    function test_aDirectCheckSpendsOnlyTheCallersOwnProof() public {
        bytes memory forW = _loginPayload(w, mallory, X, ALICE, _key(MALLORY_PK), _admin());
        vm.prank(mallory);
        vm.expectPartialRevert(IWalletRegistry.WrongWallet.selector);
        registry.check(ADD, X, V1, forW, mallory, _ph(_admin()));
        assertFalse(registry.spentDigests(_digestOf(forW)), "a stranger burned the wallet's proof");

        bytes memory own = _linkPayload(mallory, X, MALLORY, _key(MALLORY_PK));
        vm.prank(mallory);
        IWalletRegistry.Checked memory c = registry.check(LINK, X, V1, own, mallory, 0);
        assertEq(
            abi.encode(c.identity, c.key, c.app),
            abi.encode(_identity(X, MALLORY), _key(MALLORY_PK), bytes("client")),
            "Checked"
        );
        assertTrue(registry.spentDigests(_digestOf(own)), "own proof unspent");
        assertEq(registry.walletFor(X, MALLORY), mallory, "no entry");
        assertEq(IWebWallet(w).sessionOf(_key(MALLORY_PK)).identity, bytes32(0), "a wallet recorded it");
    }

    /// G7: the factory's owner, renouncing disabled, upgrades by the owner only.
    function test_theRegistryProxyIsOwnedLikeTheFactory() public {
        assertEq(registry.owner(), factory.owner(), "owner");
        vm.prank(owner);
        vm.expectRevert(IWalletRegistry.RenounceDisabled.selector);
        IRenounce(address(registry)).renounceOwnership();
        address next = deployCode("WalletRegistry.sol:WalletRegistry");
        vm.prank(mallory);
        vm.expectPartialRevert(bytes4(keccak256("OwnableUnauthorizedAccount(address)")));
        UUPSUpgradeable(address(registry)).upgradeToAndCall(next, "");

        // An upgrade keeps the entries, each with its time.
        uint64 entered = xStub.observedAt();
        vm.prank(owner);
        UUPSUpgradeable(address(registry)).upgradeToAndCall(next, "");
        assertEq(registry.walletFor(X, ALICE), w, "the entry");
        address salt1 = factory.createWallet(X, ALICE, 1);
        bytes memory login = _loginPayload(salt1, salt1, X, ALICE, _key(ALICE2_PK), _admin());
        xStub.setObservedAt(entered);
        vm.prank(salt1);
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.StaleProof.selector, entered, entered));
        registry.check(ADD, X, V1, login, salt1, _ph(_admin()));
    }

    /// The owner points the registry at the factory of its wallets, once, and at no other; nobody else can. Until then
    /// an identity's own wallet takes no login, named or not.
    function test_theOwnerSetsTheFactory() public {
        assertEq(address(registry.factory()), address(factory), "the factory");
        vm.prank(mallory);
        vm.expectPartialRevert(bytes4(keccak256("OwnableUnauthorizedAccount(address)")));
        registry.setFactory(factory);
        vm.startPrank(owner);
        vm.expectRevert(IWalletRegistry.FactoryAlreadySet.selector);
        registry.setFactory(factory);
        bytes memory init = abi.encodeCall(IWalletRegistry.initialize, (owner, proofVerifier));
        IWalletRegistry bare =
            IWalletRegistry(address(new ERC1967Proxy(deployCode("WalletRegistry.sol:WalletRegistry"), init)));
        vm.stopPrank();
        address own = factory.createWallet(GITHUB, BOB, 0);
        bytes memory login = _loginPayload(own, own, GITHUB, BOB, _key(BOB_PK), _admin());
        vm.prank(own);
        vm.expectRevert(bytes(""));
        bare.check(ADD, GITHUB, V1, login, own, _ph(_admin()));
        login = _payload(GITHUB, BOB, ADD, abi.encode(vm.getChainId(), 0, 0, _key(BOB_PK), _ph(_admin())));
        vm.prank(own);
        vm.expectRevert(bytes(""));
        bare.check(ADD, GITHUB, V1, login, own, _ph(_admin()));

        IWalletFactory its = IWalletFactory(deployCode("WalletFactory.sol:WalletFactory", abi.encode(bare)));
        vm.startPrank(owner);
        vm.expectRevert(IWalletRegistry.ZeroAddress.selector);
        bare.setFactory(IWalletFactory(address(0)));
        vm.expectRevert(abi.encodeWithSelector(IWalletRegistry.WrongFactory.selector, address(registry)));
        bare.setFactory(factory);
        vm.expectEmit(address(bare));
        emit IWalletRegistry.FactoryConfigured(address(its));
        bare.setFactory(its);
        assertEq(address(bare.factory()), address(its), "its own factory");
    }

    /// The owner points the registry at another Proof Verifier, never at none; nobody else can.
    function test_theOwnerSetsTheProofVerifier() public {
        assertEq(address(registry.proofVerifier()), address(proofVerifier), "the verifier initialize set");
        IProofVerifier next = IProofVerifier(makeAddr("next verifier"));
        vm.prank(mallory);
        vm.expectPartialRevert(bytes4(keccak256("OwnableUnauthorizedAccount(address)")));
        registry.setProofVerifier(next);
        vm.prank(owner);
        vm.expectRevert(IWalletRegistry.ZeroAddress.selector);
        registry.setProofVerifier(IProofVerifier(address(0)));
        vm.prank(owner);
        vm.expectEmit(address(registry));
        emit IWalletRegistry.ProofVerifierConfigured(address(next));
        registry.setProofVerifier(next);
        assertEq(address(registry.proofVerifier()), address(next), "verifier");
    }
}
