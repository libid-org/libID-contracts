// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

import {ICeremony} from "../ceremony/ICeremony.sol";
import {IOperationLists} from "../ceremony/IOperationLists.sol";
import {IProofVerifier} from "../ceremony/IProofVerifier.sol";
import {CeremonyProfile} from "../ceremony/CeremonyProfile.sol";
import {OperationList} from "../ceremony/OperationList.sol";
import {memoryWord} from "../common/MemoryWord.sol";
import {HandleNode} from "../handles/HandleNode.sol";
import {IHandleReveal} from "../handles/IHandleReveal.sol";
import {IWalletRegistry} from "../wallet/IWalletRegistry.sol";
import {IBindFeeReceiver} from "./IBindFeeReceiver.sol";
import {IIdentityRegistry} from "./IIdentityRegistry.sol";
import {IdentityList} from "./IdentityList.sol";

/// @title IdentityRegistry - proof-derived identities for any address.
/// @notice Binds an identity's id node and handle node to the holder its proof names.
/// @dev A proof binds only the caller it names; the owner can neither write nor move a
///      binding, but chooses the Proof Verifier and can upgrade (UUPS). The digest is the
///      nullifier (REQ-COMMON-03A); `observedAt` orders proofs of one node.
contract IdentityRegistry is
    IIdentityRegistry,
    IHandleReveal,
    Initializable,
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    ReentrancyGuard
{
    using IdentityList for IdentityList.Data;

    /// @notice A node's holder, and when the platform stated it.
    /// @dev `observedAt` is the provider's time, less the profile's future allowance.
    struct Binding {
        address holder;
        uint64 observedAt;
    }

    /// @notice One identity a holder proved, as its list reports it.
    /// @dev `handleCurrent` is false once another identity proved `handleNode`.
    struct Identity {
        bytes32 platformId;
        bytes32 idNode;
        bytes32 handleNode;
        bool handleCurrent;
    }

    /// @notice The one handle a holder shows as its name, and the platform it is on.
    struct PrimaryHandle {
        bytes32 platformId;
        string handle;
    }

    // ─── State ──────────────────────────────────────────────────────

    /// @custom:storage-location erc7201:libid.storage.IdentityRegistry
    struct IdentityRegistryStorage {
        /// idNode -> the holder that proved that id. Ids are hashed as sent, never folded.
        mapping(bytes32 => Binding) idBindings;
        /// handleNode -> the holder that last proved that handle.
        mapping(bytes32 => Binding) handleBindings;
        /// holder -> the handle it disclosed as its name, on whichever platform.
        mapping(address => PrimaryHandle) primaryHandles;
        /// idNode -> the handle node that identity last proved, and back.
        /// The reverse map lets a rename retire only a handle still paired with this id.
        mapping(bytes32 => bytes32) handleNodeById;
        mapping(bytes32 => bytes32) idNodeByHandle;
        /// The Proof Verifier, which owns the Supported Version Set.
        IProofVerifier proofVerifier;
        /// Every Authorization Digest this Consumer has accepted (REQ-COMMON-03A).
        mapping(bytes32 => bool) spentDigests;
        /// holder -> its id nodes, on every platform.
        IdentityList.Data holderIdentities;
        /// idNode -> the platform it was proved on.
        mapping(bytes32 => bytes32) platformOfId;
        /// Gives the wallet of an identity whose proof is under WALLET_BIND_DOMAIN; zero, none binds.
        IWalletRegistry walletRegistry;
    }

    // keccak256(abi.encode(uint256(keccak256("libid.storage.IdentityRegistry")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant IDENTITY_REGISTRY_STORAGE =
        0x3e5d6a26bfa3232a8c483e2003eb4b3008d01c0d1cf6c69b6ad133fd72694000;

    /// @dev ERC-7201 storage root. Fields may only be appended on upgrade.
    function _s() private pure returns (IdentityRegistryStorage storage $) {
        assembly {
            $.slot := IDENTITY_REGISTRY_STORAGE
        }
    }

    // ─── Storage reads ──────────────────────────────────────────────

    /// @notice The holder that proved this id node, and when it proved it.
    function idBinding(bytes32 idNode) external view returns (address holder, uint64 observedAt) {
        Binding storage b = _s().idBindings[idNode];
        return (b.holder, b.observedAt);
    }

    /// @notice The holder that last proved this handle node, and when.
    function handleBinding(bytes32 handleNode) external view returns (address holder, uint64 observedAt) {
        Binding storage b = _s().handleBindings[handleNode];
        return (b.holder, b.observedAt);
    }

    function nodeKeyed() external pure returns (bool) {
        return true;
    }

    // ─── Events ─────────────────────────────────────────────────────

    /// @notice An identity was bound. A disclosed handle is in `HandleRevealed`.
    event IdentityBound(
        address indexed holder,
        bytes32 indexed idNode,
        bytes32 indexed handleNode,
        bytes32 platformId,
        uint64 observedAt,
        uint16 ceremonyVersion
    );

    /// @notice What a ceremony carried that a binding does not keep.
    /// @dev `clientIdentifier` is logged so an operator can trace bindings to a client.
    event CeremonyBound(
        bytes32 indexed authorizationDigest, address indexed holder, bytes32 indexed platformId, bytes clientIdentifier
    );

    /// @notice A binding paid the service fee its caller named.
    event BindFeePaid(bytes32 indexed authorizationDigest, address indexed receiver, uint256 amount);

    /// @notice A handle stopped resolving because the identity that had it
    ///         proved a different one. `holder` is the address that held it.
    event HandleRetired(bytes32 indexed platformId, bytes32 indexed handleNode, address indexed holder);

    /// @notice This Consumer was pointed at a Proof Verifier.
    event ProofVerifierConfigured(address verifier);

    /// @notice This Consumer was pointed at a WalletRegistry, or at none.
    event WalletRegistryConfigured(address walletRegistry);

    /// @notice A holder made a handle it holds its name, replacing any name it
    ///         had on any platform. The text is in the `HandleRevealed` before it.
    event HandlePublished(address indexed holder, bytes32 indexed platformId, bytes32 indexed handleNode);

    /// @notice A holder's name was withdrawn.
    event HandleUnpublished(address indexed holder);

    // ─── Errors ─────────────────────────────────────────────────────

    /// @notice The domain of this Consumer's entry in an Operation List (REQ-COMMON-01A, REQ-PLAT-08P).
    bytes32 public constant OPERATION_DOMAIN = keccak256(bytes("libid.bind-identity"));
    /// @notice The domain of a bind to the identity's wallet on one chain: its data is that chain's id and the
    ///         WalletRegistry there, which gives the wallet.
    bytes32 public constant WALLET_BIND_DOMAIN = keccak256(bytes("libid.bind-wallet"));

    error ZeroAddress();
    /// @dev A digest is spendable once here (REQ-COMMON-03A).
    error DigestAlreadySpent(bytes32 digest);
    /// @dev The entry's data is not exactly `abi.encode` of its domain's fields (REQ-COMMON-01F).
    error BadTransactionData(uint256 length);
    /// @dev Less was delivered than the verification path alone costs.
    error WrongBindValue(uint256 required, uint256 provided);
    /// @dev The value above the verification path is not `feeAmount`.
    error WrongFeeValue(uint256 required, uint256 provided);
    /// @dev A free binding is `(0, address(0))` and nothing else.
    error NoncanonicalFee(uint256 amount, address receiver);
    /// @dev The fee receiver refused the value; the binding reverts.
    error FeeTransferFailed(address receiver, uint256 amount);
    /// @dev `bindWithFeeCall` names no fee. A free bind uses `bind`.
    error NoFee();
    /// @dev The fee receiver has no code, reverted without a reason, or did not
    ///      answer `onBindFee` with its selector.
    error FeeCallRefused(address receiver);
    /// The proof names a different address than the caller.
    error NotProofTarget(address proved, address caller);
    /// A proof under WALLET_BIND_DOMAIN is for the chain `chainId`, not this one.
    error WrongChain(uint256 chainId);
    /// A proof under WALLET_BIND_DOMAIN names `named`, not the WalletRegistry set here.
    error WrongWalletRegistry(address expected, address named);
    /// A proof under WALLET_BIND_DOMAIN does not move an ID: `holder` has it.
    error IdentityHeld(address holder);
    /// The proof carries no observation time, so it cannot be ordered.
    error NoObservationTime();
    /// The proof names no id node. A binding is anchored on the id.
    error NoId();
    /// The proof names no handle node.
    error NoHandle();
    /// A newer proof already wrote one of these nodes.
    error StaleProof(uint64 observedAt, uint64 known);
    /// The disclosed handle hashes to a node the caller does not hold.
    error NotYourHandle(bytes32 handleNode);
    /// The handle a bind discloses hashes to `disclosed`, not the node the
    /// proof bound. Disclose the handle the platform shows for this account.
    error HandleNotProved(bytes32 disclosed, bytes32 proved);
    /// A bind asks to make its handle the caller's name but discloses none.
    error PrimaryWithoutHandle();

    // ─── Setup ──────────────────────────────────────────────────────

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) external initializer {
        __Ownable_init(owner_);
        __Ownable2Step_init();
    }

    // ─── Binding ────────────────────────────────────────────────────

    /// @notice Bind an identity from a ceremony. A nonempty `handle` must fold and
    ///         hash to the proved handle node; it is logged in `HandleRevealed`,
    ///         and with `primary` it also becomes the caller's name.
    /// @dev `msg.value` is `quoteBindFor` the same payload plus `feeAmount`,
    ///      which goes to `feeReceiver`. A bind with no service fee passes
    ///      `(0, address(0))`.
    function bind(
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        string calldata handle,
        bool primary,
        uint256 feeAmount,
        address feeReceiver
    ) external payable nonReentrant {
        ICeremony.VerifiedClaim memory claimed =
            _bind(platformId, verifierVersion, payload, handle, primary, feeAmount, feeReceiver);
        _transferFee(claimed.sessionId, feeAmount, feeReceiver);
    }

    /// @notice `bind` disclosing nothing.
    function bindPrivately(
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        uint256 feeAmount,
        address feeReceiver
    ) external payable nonReentrant {
        ICeremony.VerifiedClaim memory claimed =
            _bind(platformId, verifierVersion, payload, "", false, feeAmount, feeReceiver);
        _transferFee(claimed.sessionId, feeAmount, feeReceiver);
    }

    /// @notice `bind`, paying the service fee to a contract that learns what was
    ///         bound: `feeReceiver.onBindFee` gets the fee with the binder, the
    ///         platform, the handle node, the digest and `feeData`. An empty
    ///         `handle` binds unlisted.
    /// @dev The callback runs once the binding is written, under this contract's
    ///      reentrancy guard, and must return its selector. A receiver's revert
    ///      reverts the bind with the receiver's error.
    function bindWithFeeCall(
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        string calldata handle,
        bool primary,
        uint256 feeAmount,
        address feeReceiver,
        bytes calldata feeData
    ) external payable nonReentrant {
        if (feeAmount == 0) revert NoFee();
        ICeremony.VerifiedClaim memory claimed =
            _bind(platformId, verifierVersion, payload, handle, primary, feeAmount, feeReceiver);

        (bool called, bytes32 answer,) = LowLevelCall.callReturn64Bytes(
            feeReceiver,
            feeAmount,
            abi.encodeCall(
                IBindFeeReceiver.onBindFee, (msg.sender, platformId, claimed.handleNode, claimed.sessionId, feeData)
            )
        );
        if (!called && LowLevelCall.returnDataSize() != 0) LowLevelCall.bubbleRevert();
        // `answer` holds the return data only when it is one word. An account
        // without code answers nothing; a contract without the function, or a
        // Safe, reverts without a reason or answers something else.
        if (!called || LowLevelCall.returnDataSize() != 32 || answer != bytes32(IBindFeeReceiver.onBindFee.selector)) {
            revert FeeCallRefused(feeReceiver);
        }
        emit BindFeePaid(claimed.sessionId, feeReceiver, feeAmount);
    }

    function _bind(
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        string memory handle,
        bool primary,
        uint256 feeAmount,
        address feeReceiver
    ) private returns (ICeremony.VerifiedClaim memory claimed) {
        _requireKnown(platformId);
        if (primary && bytes(handle).length == 0) revert PrimaryWithoutHandle();

        IProofVerifier pv = _s().proofVerifier;
        uint256 required = pv.quoteFor(platformId, verifierVersion, payload);
        if (msg.value < required) revert WrongBindValue(required, msg.value);

        claimed = pv.verify{value: required}(platformId, verifierVersion, payload);

        (bool toWallet, bytes memory data) = _own(claimed.operationDomain, claimed.transactionData);

        if (_s().spentDigests[claimed.sessionId]) {
            revert DigestAlreadySpent(claimed.sessionId);
        }
        _s().spentDigests[claimed.sessionId] = true;

        if (data.length != (toWallet ? 64 : 32)) revert BadTransactionData(data.length);
        uint256 word = uint256(memoryWord(data, data.length - 32));
        if (word >> 160 != 0) revert BadTransactionData(data.length);
        // The check above leaves only the low 160 bits set.
        // forge-lint: disable-next-line(unsafe-typecast)
        address target = address(uint160(word));
        if (toWallet) target = _walletOf(platformId, claimed.idNode, uint256(memoryWord(data, 0)), target);
        if (target != msg.sender) revert NotProofTarget(target, msg.sender);

        if ((feeAmount == 0) != (feeReceiver == address(0))) {
            revert NoncanonicalFee(feeAmount, feeReceiver);
        }

        uint256 offered = msg.value - required;
        if (offered != feeAmount) revert WrongFeeValue(feeAmount, offered);

        if (claimed.idNode == bytes32(0)) revert NoId();
        if (claimed.handleNode == bytes32(0)) revert NoHandle();
        if (claimed.metadataObservedAt == 0) revert NoObservationTime();

        // A disclosure folds and hashes as `publish` does, and must name the proved node.
        string memory folded;
        if (bytes(handle).length != 0) {
            bytes32 disclosed;
            (folded, disclosed) = _handleNodeOf(platformId, handle);
            if (disclosed != claimed.handleNode) revert HandleNotProved(disclosed, claimed.handleNode);
        }

        _write(platformId, claimed.idNode, claimed.handleNode, claimed.metadataObservedAt, claimed.ceremonyVersion);
        if (bytes(folded).length != 0) {
            emit HandleRevealed(platformId, claimed.handleNode, folded);
            if (primary) _name(platformId, claimed.handleNode, folded);
        }

        emit CeremonyBound(claimed.sessionId, msg.sender, platformId, claimed.clientIdentifier);
    }

    /// @dev This Consumer's data in a proof, and whether it is under WALLET_BIND_DOMAIN. A list has one entry for it:
    ///      under OPERATION_DOMAIN, or under WALLET_BIND_DOMAIN for this chain. One for another chain is not its own.
    function _own(bytes32 operationDomain, bytes memory transactionData)
        private
        view
        returns (bool toWallet, bytes memory data)
    {
        if (operationDomain == WALLET_BIND_DOMAIN) return (true, transactionData);
        if (operationDomain == OperationList.DOMAIN) {
            uint256 count;
            (count, data) = OperationList.ofThisChain(transactionData, WALLET_BIND_DOMAIN);
            if (count != 0) {
                count += OperationList.find(transactionData, OPERATION_DOMAIN).length;
                if (count > 1) revert IOperationLists.SeveralOwnOperations();
                return (true, data);
            }
        }
        return (false, OperationList.own(operationDomain, transactionData, OPERATION_DOMAIN));
    }

    /// @dev The identity's wallet, given by the registry its proof names, which must be this Consumer's, on this chain.
    function _walletOf(bytes32 platformId, bytes32 idNode, uint256 chainId, address named)
        private
        view
        returns (address)
    {
        if (chainId != block.chainid) revert WrongChain(chainId);
        IWalletRegistry registry = _s().walletRegistry;
        if (named == address(0) || named != address(registry)) revert WrongWalletRegistry(address(registry), named);
        address holder = _s().idBindings[idNode].holder;
        if (holder != address(0) && holder != msg.sender) revert IdentityHeld(holder);
        return registry.walletFor(platformId, idNode);
    }

    /// @dev Pays a nonzero fee to its receiver as a plain transfer.
    function _transferFee(bytes32 sessionId, uint256 feeAmount, address feeReceiver) private {
        if (feeAmount == 0) return;
        (bool paid,) = feeReceiver.call{value: feeAmount}("");
        if (!paid) revert FeeTransferFailed(feeReceiver, feeAmount);
        emit BindFeePaid(sessionId, feeReceiver, feeAmount);
    }

    /// @notice What `bind` costs for this platform and verifier version, before
    ///         any service fee its caller names: the full price, the one to
    ///         show or fund before a payload exists.
    function quoteBind(bytes32 platformId, uint16 verifierVersion) external view returns (uint256) {
        return _s().proofVerifier.quote(platformId, verifierVersion);
    }

    /// @notice What `bind` takes for this payload before any service fee: zero
    ///         when this payload, under this pair's Platform Verifier, is the
    ///         last one the transaction verified through any Platform Verifier
    ///         (`IProofVerifier.verify`), else `quoteBind` for the pair.
    function quoteBindFor(bytes32 platformId, uint16 verifierVersion, bytes calldata payload)
        external
        view
        returns (uint256)
    {
        return _s().proofVerifier.quoteFor(platformId, verifierVersion, payload);
    }

    /// @notice Whether this Consumer has already accepted a digest.
    function digestSpent(bytes32 digest) external view returns (bool) {
        return _s().spentDigests[digest];
    }

    /// @notice The Proof Verifier this Consumer routes every proof through.
    function proofVerifier() external view returns (IProofVerifier) {
        return _s().proofVerifier;
    }

    /// @notice Point this Consumer at a Proof Verifier.
    function setProofVerifier(IProofVerifier verifier) external onlyOwner {
        if (address(verifier) == address(0)) revert ZeroAddress();
        _s().proofVerifier = verifier;
        emit ProofVerifierConfigured(address(verifier));
    }

    /// @notice The WalletRegistry a proof under WALLET_BIND_DOMAIN must name; zero when none binds.
    function walletRegistry() external view returns (address) {
        return address(_s().walletRegistry);
    }

    /// @notice Point this Consumer at a WalletRegistry, or at none with zero.
    function setWalletRegistry(address walletRegistry_) external onlyOwner {
        _s().walletRegistry = IWalletRegistry(walletRegistry_);
        emit WalletRegistryConfigured(walletRegistry_);
    }

    function _write(bytes32 platformId, bytes32 idNode, bytes32 handleNode, uint64 observedAt, uint16 ceremonyVersion)
        private
    {
        IdentityRegistryStorage storage $ = _s();
        Binding memory bound = $.idBindings[idNode];
        Binding memory handleWas = $.handleBindings[handleNode];
        _requireNewer(observedAt, bound.observedAt);
        _requireNewer(observedAt, handleWas.observedAt);

        $.idBindings[idNode] = Binding({holder: msg.sender, observedAt: observedAt});
        $.handleBindings[handleNode] = Binding({holder: msg.sender, observedAt: observedAt});
        if (handleWas.holder != msg.sender) _withdrawName(handleWas.holder, platformId, handleNode);

        _retirePreviousHandle(platformId, idNode, handleNode);
        $.handleNodeById[idNode] = handleNode;
        $.idNodeByHandle[handleNode] = idNode;

        if (bound.holder == address(0)) {
            $.holderIdentities.add(msg.sender, idNode);
            $.platformOfId[idNode] = platformId;
        } else if (bound.holder != msg.sender) {
            $.holderIdentities.remove(bound.holder, idNode);
            $.holderIdentities.add(msg.sender, idNode);
        }

        emit IdentityBound(msg.sender, idNode, handleNode, platformId, observedAt, ceremonyVersion);
    }

    /// @dev Retire the handle node this identity proved before, if no other
    ///      identity has proved it since, and withdraw its holder's name for it.
    function _retirePreviousHandle(bytes32 platformId, bytes32 idNode, bytes32 handleNode) private {
        bytes32 previous = _s().handleNodeById[idNode];
        if (previous == bytes32(0) || previous == handleNode) return;
        if (_s().idNodeByHandle[previous] != idNode) return;

        address holder = _s().handleBindings[previous].holder;
        _s().handleBindings[previous].holder = address(0);
        emit HandleRetired(platformId, previous, holder);
        _withdrawName(holder, platformId, previous);
    }

    /// @dev Withdraw `holder`'s name if it is `handleNode` on this platform,
    ///      which `holder` no longer holds, so a later private proof of it shows no name.
    function _withdrawName(address holder, bytes32 platformId, bytes32 handleNode) private {
        if (holder == address(0)) return;
        PrimaryHandle storage name = _s().primaryHandles[holder];
        if (name.platformId != platformId) return;
        if (HandleNode.node(CeremonyProfile.handleTag(platformId), name.handle) != handleNode) return;
        _unpublish(holder);
    }

    // ─── Names ──────────────────────────────────────────────────────

    /// @notice Disclose the caller's handle on a platform as its name, replacing
    ///         any name it had on any platform.
    /// @dev The folded handle must hash to a node the caller holds.
    function publish(bytes32 platformId, string calldata handle) external {
        (string memory normalized, bytes32 handleNode) = _heldHandle(platformId, handle);
        emit HandleRevealed(platformId, handleNode, normalized);
        _name(platformId, handleNode, normalized);
    }

    /// @notice Show a handle the caller holds in `HandleRevealed`, changing no state.
    /// @dev The folded handle must hash to a node the caller holds.
    function reveal(bytes32 platformId, string calldata handle) external {
        (string memory normalized, bytes32 handleNode) = _heldHandle(platformId, handle);
        emit HandleRevealed(platformId, handleNode, normalized);
    }

    /// @notice Withdraw the caller's name. Logs only a name there was.
    function unpublish() external {
        if (_s().primaryHandles[msg.sender].platformId == bytes32(0)) return;
        _unpublish(msg.sender);
    }

    function _unpublish(address holder) private {
        delete _s().primaryHandles[holder];
        emit HandleUnpublished(holder);
    }

    /// @dev Typed text folded, and its node, which the caller must hold.
    function _heldHandle(bytes32 platformId, string calldata handle)
        private
        view
        returns (string memory folded, bytes32 handleNode)
    {
        (folded, handleNode) = _handleNodeOf(platformId, handle);
        if (_s().handleBindings[handleNode].holder != msg.sender) revert NotYourHandle(handleNode);
    }

    /// @dev Store and log a checked, normalized handle as the caller's name.
    function _name(bytes32 platformId, bytes32 handleNode, string memory handle) private {
        _s().primaryHandles[msg.sender] = PrimaryHandle({platformId: platformId, handle: handle});
        emit HandlePublished(msg.sender, platformId, handleNode);
    }

    // ─── Guards ─────────────────────────────────────────────────────

    /// @dev A platform is known when a ceremony profile names it.
    function _requireKnown(bytes32 platformId) private pure {
        if (!CeremonyProfile.knows(platformId)) revert UnknownPlatform(platformId);
    }

    /// @dev Typed text folded, and its node under the platform's handle tag.
    ///      Reverts `UnknownPlatform` for a platform no profile names.
    function _handleNodeOf(bytes32 platformId, string memory handle)
        private
        pure
        returns (string memory folded, bytes32 handleNode)
    {
        return HandleNode.nodeOf(CeremonyProfile.handleTag(platformId), handle);
    }

    function _requireNewer(uint64 observedAt, uint64 known) private pure {
        if (observedAt <= known) revert StaleProof(observedAt, known);
    }

    // ─── Views ──────────────────────────────────────────────────────

    /// @notice The node a handle as typed is bound under: folded, then hashed
    ///         under the platform's tag.
    function handleNodeOf(bytes32 platformId, string calldata handle) external pure returns (bytes32 handleNode) {
        (, handleNode) = _handleNodeOf(platformId, handle);
    }

    /// @notice Whether a platform can be bound right now. Reverts `UnknownPlatform`
    ///         for a platform no ceremony profile names.
    function acceptsBindings(bytes32 platformId) external view returns (bool) {
        _requireKnown(platformId);
        IProofVerifier pv = _s().proofVerifier;
        return address(pv) != address(0) && pv.verifiesPlatform(platformId);
    }

    /// @notice The holder of an id node, the unsalted `SHA256(user-id tag || id)`.
    ///         The id itself is never stored.
    function resolveId(bytes32 idNode) external view returns (address) {
        return _s().idBindings[idNode].holder;
    }

    /// @notice The holder of a handle as typed, or zero if none. Reverts
    ///         `UnknownPlatform` for a platform no profile names.
    function resolveHandle(bytes32 platformId, string calldata handle) external view returns (address) {
        _requireKnown(platformId);
        (, bytes32 handleNode) = _handleNodeOf(platformId, handle);
        return _s().handleBindings[handleNode].holder;
    }

    /// @notice The name a holder disclosed and the platform it is on, while it
    ///         still holds that handle; zero and empty otherwise.
    function primaryHandleOf(address holder) external view returns (bytes32 platformId, string memory handle) {
        PrimaryHandle memory name = _s().primaryHandles[holder];
        if (name.platformId == bytes32(0)) return (bytes32(0), "");
        bytes32 handleNode = HandleNode.node(CeremonyProfile.handleTag(name.platformId), name.handle);
        if (_s().handleBindings[handleNode].holder != holder) return (bytes32(0), "");
        return (name.platformId, name.handle);
    }

    /// @notice How many identities a holder has proved.
    function identityCount(address holder) external view returns (uint256) {
        return _s().holderIdentities.count(holder);
    }

    /// @notice A page of a holder's identities, on every platform.
    function identitiesOf(address holder, uint256 from, uint256 limit) external view returns (Identity[] memory out) {
        IdentityRegistryStorage storage $ = _s();
        bytes32[] memory nodes = $.holderIdentities.page(holder, from, limit);
        out = new Identity[](nodes.length);
        for (uint256 i = 0; i < nodes.length; i++) {
            bytes32 idNode = nodes[i];
            bytes32 handleNode = $.handleNodeById[idNode];
            out[i] = Identity({
                platformId: $.platformOfId[idNode],
                idNode: idNode,
                handleNode: handleNode,
                handleCurrent: $.idNodeByHandle[handleNode] == idNode
            });
        }
    }

    /// @notice The holder of a handle, and whether `idNode` is the account that
    ///         last proved it. An unknown id or an unheld handle disagrees.
    function resolveHandleAndId(bytes32 platformId, string calldata handle, bytes32 idNode)
        external
        view
        returns (address holder, bool idAgrees)
    {
        _requireKnown(platformId);
        (, bytes32 handleNode) = _handleNodeOf(platformId, handle);
        return _resolveNodeAndId(handleNode, idNode);
    }

    /// @notice `resolveHandleAndId` for a handle node computed off chain, so
    ///         the handle never reaches the RPC. A node of another platform
    ///         resolves as unknown.
    function resolveHandleNodeAndId(bytes32 platformId, bytes32 handleNode, bytes32 idNode)
        external
        view
        returns (address holder, bool idAgrees)
    {
        _requireKnown(platformId);
        if (_s().platformOfId[_s().idNodeByHandle[handleNode]] != platformId) return (address(0), false);
        return _resolveNodeAndId(handleNode, idNode);
    }

    /// @dev The pairing names the account that last proved the handle
    ///      (REQ-PLAT-08I), so a handle passed between two accounts of one
    ///      wallet disagrees with the earlier one.
    function _resolveNodeAndId(bytes32 handleNode, bytes32 idNode)
        private
        view
        returns (address holder, bool idAgrees)
    {
        holder = _s().handleBindings[handleNode].holder;
        idAgrees = holder != address(0) && _s().idNodeByHandle[handleNode] == idNode;
    }

    // ─── Upgrades ───────────────────────────────────────────────────

    function _authorizeUpgrade(address) internal override onlyOwner {}

    function renounceOwnership() public pure override {
        revert("renounce disabled");
    }
}
