// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

import {ICeremony} from "../ceremony/ICeremony.sol";
import {IProofVerifier} from "../ceremony/IProofVerifier.sol";
import {OperationList} from "../ceremony/OperationList.sol";
import {IWalletFactory} from "./IWalletFactory.sol";
import {
    ADD_SESSION_DOMAIN,
    IWalletRegistry,
    LINK_IDENTITY_DOMAIN,
    RELEASE_IDENTITY_DOMAIN,
    REMOVE_SESSIONS_DOMAIN
} from "./IWalletRegistry.sol";
import {IIdentityAdmin} from "./IWebWallet.sol";
import {identityOf} from "./WalletStorage.sol";

/// @title WalletRegistry - the Consumer of the `libid.webwallet.*` operations.
/// @notice Verifies a proof for the wallet that calls it and spends its digest; the wallet applies the result. Keeps
///         the one wallet of each identity on this chain.
/// @dev Behind a UUPS proxy, owned like WalletFactory. The digest is the nullifier (REQ-COMMON-03A).
contract WalletRegistry is IWalletRegistry, UUPSUpgradeable, Ownable2StepUpgradeable {
    /// An identity's wallet, and when the login that last changed it, or removed sessions there, was observed.
    struct Entry {
        address wallet;
        uint64 observedAt;
    }

    /// @custom:storage-location erc7201:libid.storage.WalletRegistry
    struct WalletRegistryStorage {
        mapping(bytes32 digest => bool) spentDigests;
        IProofVerifier proofVerifier;
        IWalletFactory factory;
        mapping(bytes32 identity => Entry) entries;
    }

    // cast index-erc7201 libid.storage.WalletRegistry
    bytes32 private constant WALLET_REGISTRY_STORAGE =
        0x1b521e190b50a237bb32c639281068a3635ba26df4c62304b1a25b9f79aaa000;

    /// The most gas a contract gets to answer `genesisIdentity`. No release of the wallet may need more, all cold, at
    /// any chain's prices.
    uint256 private constant GENESIS_GAS = 200_000;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, IProofVerifier verifier) external initializer {
        __Ownable_init(owner_);
        __Ownable2Step_init();
        _setProofVerifier(verifier);
    }

    function check(
        bytes32 domain,
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        address submitter,
        bytes32 policyHash
    ) external payable returns (Checked memory) {
        if (domain != LINK_IDENTITY_DOMAIN && domain != ADD_SESSION_DOMAIN && domain != REMOVE_SESSIONS_DOMAIN) {
            revert UnknownOperationDomain(domain);
        }
        (ICeremony.VerifiedClaim memory claimed, bytes memory data) =
            _verify(domain, platformId, verifierVersion, payload);
        bytes32 identity = identityOf(platformId, claimed.idNode);
        address wallet = _s().entries[identity].wallet;
        // Only an add-session may name no wallet.
        address unnamed = domain == ADD_SESSION_DOMAIN ? _orFirst(wallet, platformId, claimed.idNode) : address(0);
        bytes memory key = _key(data, msg.sender, unnamed, submitter, policyHash);
        _spend(claimed.sessionId);
        if (wallet != msg.sender) {
            // A link gives an identity its first wallet. A login gives it one of its own factory wallets, at first or
            // in place of another: the way out of a lost one.
            bool enters = domain == LINK_IDENTITY_DOMAIN
                ? wallet == address(0)
                : domain == ADD_SESSION_DOMAIN && _genesisOf(msg.sender) == identity
                    && (wallet == address(0) || _genesisOf(wallet) == identity);
            if (!enters) revert IdentityElsewhere(wallet);
            _enter(identity, msg.sender, claimed.metadataObservedAt);
        } else if (domain == REMOVE_SESSIONS_DOMAIN) {
            // No link, login or removal older than this one follows it.
            _order(identity, claimed.metadataObservedAt);
        } else if (domain == ADD_SESSION_DOMAIN) {
            // Leaves the entry's time, so logins on two devices land in either order.
            _requireNewer(_s().entries[identity], claimed.metadataObservedAt);
        }
        return Checked({identity: identity, key: key, app: claimed.clientIdentifier});
    }

    function walletFor(bytes32 platformId, bytes32 idNode) external view returns (address) {
        return _orFirst(_s().entries[identityOf(platformId, idNode)].wallet, platformId, idNode);
    }

    function forget(bytes32 identity) external {
        Entry storage entry = _s().entries[identity];
        if (entry.wallet != msg.sender) return;
        entry.wallet = address(0);
        emit WalletEntered(identity, address(0));
    }

    function release(bytes32 platformId, uint16 verifierVersion, bytes calldata payload) external payable {
        (ICeremony.VerifiedClaim memory claimed, bytes memory data) =
            _verify(RELEASE_IDENTITY_DOMAIN, platformId, verifierVersion, payload);
        bytes32 identity = identityOf(platformId, claimed.idNode);
        address wallet = _s().entries[identity].wallet;
        if (wallet == address(0) || _genesisOf(wallet) != 0) revert ReleaseRefused(wallet);
        if (_key(data, wallet, address(0), msg.sender, 0).length != 0) revert BadTransactionData(data.length);
        _spend(claimed.sessionId);
        _enter(identity, address(0), claimed.metadataObservedAt);
    }

    function quote(bytes32 platformId, uint16 verifierVersion) external view returns (uint256) {
        return _s().proofVerifier.quote(platformId, verifierVersion);
    }

    function quoteFor(bytes32 platformId, uint16 verifierVersion, bytes calldata payload)
        external
        view
        returns (uint256)
    {
        return _s().proofVerifier.quoteFor(platformId, verifierVersion, payload);
    }

    function proofVerifier() external view returns (IProofVerifier) {
        return _s().proofVerifier;
    }

    function setProofVerifier(IProofVerifier verifier) external onlyOwner {
        _setProofVerifier(verifier);
    }

    function factory() external view returns (IWalletFactory) {
        return _s().factory;
    }

    function setFactory(IWalletFactory factory_) external onlyOwner {
        if (address(factory_) == address(0)) revert ZeroAddress();
        if (address(_s().factory) != address(0)) revert FactoryAlreadySet();
        address registry = factory_.REGISTRY();
        if (registry != address(this)) revert WrongFactory(registry);
        _s().factory = factory_;
        emit FactoryConfigured(address(factory_));
    }

    function spentDigests(bytes32 digest) external view returns (bool) {
        return _s().spentDigests[digest];
    }

    function owner() public view override(IWalletRegistry, OwnableUpgradeable) returns (address) {
        return super.owner();
    }

    /// @dev The upgrade is the only repair lever, so ownership stays.
    function renounceOwnership() public pure override {
        revert RenounceDisabled();
    }

    /// The verified claim, which names an identity, and the data of its operation of `domain`.
    /// @dev The Proof Verifier checks the value.
    function _verify(bytes32 domain, bytes32 platformId, uint16 verifierVersion, bytes calldata payload)
        private
        returns (ICeremony.VerifiedClaim memory claimed, bytes memory data)
    {
        claimed = _s().proofVerifier.verify{value: msg.value}(platformId, verifierVersion, payload);
        data = _own(claimed.operationDomain, claimed.transactionData, domain);
        if (claimed.idNode == bytes32(0)) revert NoId();
    }

    function _spend(bytes32 digest) private {
        WalletRegistryStorage storage $ = _s();
        if ($.spentDigests[digest]) revert DigestSpent(digest);
        $.spentDigests[digest] = true;
    }

    /// Makes `wallet` the identity's, on a login newer than the entry's.
    function _enter(bytes32 identity, address wallet, uint64 observedAt) private {
        _order(identity, observedAt).wallet = wallet;
        emit WalletEntered(identity, wallet);
    }

    /// The identity's entry, `observedAt` its time from now on; refused unless later than the one it had.
    function _order(bytes32 identity, uint64 observedAt) private returns (Entry storage entry) {
        entry = _s().entries[identity];
        _requireNewer(entry, observedAt);
        entry.observedAt = observedAt;
    }

    function _requireNewer(Entry storage entry, uint64 observedAt) private view {
        if (observedAt <= entry.observedAt) revert StaleProof(observedAt, entry.observedAt);
    }

    /// `wallet`, or the identity's own factory wallet at salt 0 when it is zero.
    function _orFirst(address wallet, bytes32 platformId, bytes32 idNode) private view returns (address) {
        return wallet == address(0) ? _s().factory.walletAddress(platformId, idNode, 0) : wallet;
    }

    /// The identity the factory deployed the wallet at `w` for; zero when it deployed none there.
    /// @dev `w` may be any contract, so its gas is limited and an answer of another size is never copied. When too
    ///      little gas stops a wallet's answer, the 64th left here stops this call too.
    function _genesisOf(address w) private view returns (bytes32) {
        bytes memory data = abi.encodeCall(IIdentityAdmin.genesisIdentity, ());
        bool answered;
        assembly ("memory-safe") {
            answered := staticcall(GENESIS_GAS, w, add(data, 0x20), mload(data), 0, 0)
        }
        if (!answered || LowLevelCall.returnDataSize() != 96) return 0;
        (bytes32 platformId, bytes32 idNode, uint256 salt) =
            abi.decode(LowLevelCall.returnData(), (bytes32, bytes32, uint256));
        return _s().factory.walletAddress(platformId, idNode, salt) == w ? identityOf(platformId, idNode) : bytes32(0);
    }

    /// This wallet operation's data in a proof: the transaction data under the single form, or, under an Operation
    /// List, the one entry under `domain` whose data starts with this chain's id, since every wallet domain's data
    /// commits a chain id (REQ-CHAIN-07E).
    function _own(bytes32 operationDomain, bytes memory transactionData, bytes32 domain)
        private
        view
        returns (bytes memory own)
    {
        if (operationDomain == domain) return transactionData;
        if (operationDomain != OperationList.DOMAIN) revert ForeignOperationDomain(operationDomain);
        uint256 count;
        (count, own) = OperationList.ofThisChain(transactionData, domain);
        if (count == 0) revert NoOwnOperation();
        if (count > 1) revert SeveralOwnOperations();
    }

    /// The session key of canonical transaction data naming this chain, `expected` and `submitter`; a key commits
    /// `policyHash`, an empty key none. Data with a key and neither address names `unnamed` as both.
    function _key(bytes memory data, address expected, address unnamed, address submitter, bytes32 policyHash)
        private
        view
        returns (bytes memory key)
    {
        uint256 chainId;
        address wallet;
        address named;
        bytes32 committed;
        (chainId, wallet, named, key, committed) = abi.decode(data, (uint256, address, address, bytes, bytes32));
        // Canonical: re-encoding gives back the same bytes (REQ-COMMON-01F).
        if (keccak256(abi.encode(chainId, wallet, named, key, committed)) != keccak256(data)) {
            revert BadTransactionData(data.length);
        }
        if (chainId != block.chainid) revert WrongChain(chainId);
        if (wallet == address(0) && named == address(0) && key.length != 0) (wallet, named) = (unnamed, unnamed);
        if (wallet != expected) revert WrongWallet(expected, wallet);
        if (named == address(0)) revert ZeroSubmitter();
        if (named != submitter) revert WrongSubmitter(submitter, named);
        if (key.length == 0) {
            if (committed != 0) revert BadTransactionData(data.length);
        } else if (committed != policyHash) {
            revert WrongPolicy(policyHash, committed);
        }
    }

    function _setProofVerifier(IProofVerifier verifier) private {
        if (address(verifier) == address(0)) revert ZeroAddress();
        _s().proofVerifier = verifier;
        emit ProofVerifierConfigured(address(verifier));
    }

    function _s() private pure returns (WalletRegistryStorage storage $) {
        assembly ("memory-safe") {
            $.slot := WALLET_REGISTRY_STORAGE
        }
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}
