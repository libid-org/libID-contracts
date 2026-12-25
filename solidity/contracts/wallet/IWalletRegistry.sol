// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IOperationLists} from "../ceremony/IOperationLists.sol";
import {IProofVerifier} from "../ceremony/IProofVerifier.sol";
import {IWalletFactory} from "./IWalletFactory.sol";

// The wallet operations' domains.
bytes32 constant LINK_IDENTITY_DOMAIN = keccak256("libid.webwallet.link-identity");
bytes32 constant ADD_SESSION_DOMAIN = keccak256("libid.webwallet.add-session");
bytes32 constant REMOVE_SESSIONS_DOMAIN = keccak256("libid.webwallet.remove-sessions");
bytes32 constant RELEASE_IDENTITY_DOMAIN = keccak256("libid.webwallet.release-identity");

/// @title IWalletRegistry
/// @notice Verifies a wallet operation proof for its caller and spends its digest, and names each identity's one wallet
///         on this chain: its entry.
/// @dev `check`'s selector and return layout and `forget`'s selector are frozen: every WebWallet release calls them.
interface IWalletRegistry is IOperationLists {
    /// What a verified operation names: the identity `keccak256(abi.encode(platformId, idNode))`, the session
    /// key (empty for a link only) and the OAuth client the login came from.
    struct Checked {
        bytes32 identity;
        bytes key;
        bytes app;
    }

    /// The registry was pointed at a Proof Verifier.
    event ProofVerifierConfigured(address verifier);
    /// The registry was pointed at the factory of its wallets.
    event FactoryConfigured(address factory);
    /// `wallet` is the identity's from now on; zero, none is.
    event WalletEntered(bytes32 indexed identity, address indexed wallet);

    error WrongWallet(address expected, address actual);
    error WrongChain(uint256 chainId);
    error WrongPolicy(bytes32 expected, bytes32 actual);
    /// The transaction data names another submitter than the wallet's caller.
    error WrongSubmitter(address expected, address actual);
    /// The transaction data names no submitter.
    error ZeroSubmitter();
    error DigestSpent(bytes32 digest);
    /// The identity's entry is `wallet`, not the caller; zero when it has none and the caller cannot start one.
    error IdentityElsewhere(address wallet);
    /// The login is not newer than the one that last changed the identity's entry.
    error StaleProof(uint64 observedAt, uint64 known);
    /// The identity has no entry, or its entry is a factory wallet, which a removal by login clears.
    error ReleaseRefused(address wallet);
    /// The registry has its factory, which stays.
    error FactoryAlreadySet();
    /// The factory's wallets call `registry`, not this one.
    error WrongFactory(address registry);
    /// `domain` is none of the three operations a wallet checks.
    error UnknownOperationDomain(bytes32 domain);
    /// The claim names no identity.
    error NoId();
    /// The transaction data is not the canonical `abi.encode(chainId, wallet, submitter, key, policyHash)`, or an
    /// empty key commits a policy.
    error BadTransactionData(uint256 length);
    /// Ownership cannot be renounced.
    error RenounceDisabled();
    /// A zero Proof Verifier or factory.
    error ZeroAddress();

    function initialize(address owner, IProofVerifier verifier) external;
    function owner() external view returns (address);

    /// The Proof Verifier every proof goes through. One-fee onboarding needs IdentityRegistry to name the same one.
    function proofVerifier() external view returns (IProofVerifier);
    /// Owner only.
    function setProofVerifier(IProofVerifier verifier) external;

    /// The factory of the wallets an identity starts itself. Until the owner sets it, no identity starts one.
    function factory() external view returns (IWalletFactory);
    /// Owner only, once: a factory whose wallets call this registry.
    function setFactory(IWalletFactory factory) external;

    /// The wallet a login of the identity goes to: its entry, else its own factory wallet at salt 0.
    function walletFor(bytes32 platformId, bytes32 idNode) external view returns (address);
    /// Clears the identity's entry when it is the caller; never reverts. A wallet calls it as it unlinks.
    function forget(bytes32 identity) external;
    /// Clears the entry of an identity whose wallet cannot: a contract that is no wallet, or an EIP-7702 account that
    /// was reset. `payload` is a `release-identity` login with no key that names that entry and the caller as its
    /// submitter; the value is `quoteFor`'s. `check` refuses the operation, so the entry cannot spend the login first.
    function release(bytes32 platformId, uint16 verifierVersion, bytes calldata payload) external payable;

    /// Verifies `payload` for an operation of `domain` whose data names this chain, `msg.sender`, `submitter` and
    /// `policyHash`, spends its digest, and returns what it names. The data is the transaction data under `domain`,
    /// or under an Operation List the one entry under `domain` naming this chain. The wallet passes its own caller
    /// as `submitter`, and the value must be `quoteFor(platformId, verifierVersion, payload)`.
    /// An add-session whose data has a key and zero for both addresses names `walletFor` as both.
    /// The caller must be the identity's entry. A link enters it when there is none; an add-session enters the
    /// identity's own factory wallet when there is none or the entry is another of them. A link that enters the caller,
    /// and every add-session and removal, is newer than the last login that entered a wallet or removed sessions.
    function check(
        bytes32 domain,
        bytes32 platformId,
        uint16 verifierVersion,
        bytes calldata payload,
        address submitter,
        bytes32 policyHash
    ) external payable returns (Checked memory);

    /// The full price of a proof under the pair, for a caller that holds no payload yet.
    function quote(bytes32 platformId, uint16 verifierVersion) external view returns (uint256);
    /// The value `check` takes with `payload`: the Proof Verifier's `quoteFor`.
    function quoteFor(bytes32 platformId, uint16 verifierVersion, bytes calldata payload)
        external
        view
        returns (uint256);
    function spentDigests(bytes32 digest) external view returns (bool);
}
