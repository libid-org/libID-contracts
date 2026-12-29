// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Test} from "forge-std/Test.sol";

import {CeremonyAuthorization} from "../CeremonyAuthorization.sol";
import {ICeremony} from "../ICeremony.sol";
import {INotaryService} from "../INotaryService.sol";
import {NotaryService} from "../NotaryService.sol";
import {IHonkVerifier} from "../PlatformVerifierBase.sol";
import {TlsNotaryVerifierBase} from "../TlsNotaryVerifierBase.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";
import {HonkStub} from "./HonkStub.sol";

/// @notice A TLSNotary Platform Verifier behind its proxy, a Notary Service whose key the
///         suite holds, and the parts of a payload the suites share.
/// @dev The circuit's verifier answers yes to every proof: a suite that tests the proof
///      wires the real one first, as `RealTlsNotaryProofTest` does.
abstract contract TlsNotarySuite is Test {
    using AttestationBuilder for AttestationBuilder.Direction;

    address constant OWNER = address(0xA11CE);
    uint256 constant NOTARY_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 constant FEE = 0.001 ether;
    uint64 constant T0 = 1_770_000_000;

    bytes32 constant DOMAIN = keccak256(bytes("libid.bind-identity"));
    bytes32 constant AUTH_NONCE = bytes32(uint256(0x5555555555555555555555555555555555555555555555555555555555555555));
    bytes32 constant TOKEN_COMMITMENT = bytes32(uint256(0x1111));
    bytes32 constant IDENTITY_COMMITMENT = bytes32(uint256(0x2222));
    bytes32 constant ID_COMMITMENT = bytes32(uint256(0x3333));
    bytes32 constant HANDLE_COMMITMENT = bytes32(uint256(0x4444));
    /// Whatever else the response hides: the status, the other members.
    bytes32 constant OTHER = bytes32(uint256(0x5555));

    TlsNotaryVerifierBase verifier;
    NotaryService notary;
    address honk;
    /// Read once in `setUp`: an external call in a `{value:}` argument would consume `expectRevert`.
    uint256 quote;
    /// The digest the verifier rebuilds from the payload, which the fixtures are made for.
    bytes32 digest;

    /// The implementation under test, and the call that initializes its proxy.
    function _implementation(INotaryService notary_, IHonkVerifier honk_)
        internal
        virtual
        returns (address implementation, bytes memory initialization);

    function setUp() public virtual {
        vm.warp(T0 + 10);
        digest = CeremonyAuthorization.digest(DOMAIN, 1, AUTH_NONCE, _txData());
        notary = NotaryService(
            address(
                new ERC1967Proxy(
                    address(new NotaryService()),
                    abi.encodeCall(NotaryService.initialize, (OWNER, vm.addr(NOTARY_KEY), FEE))
                )
            )
        );
        honk = HonkStub.deploy(HonkStub.BEARER_LINK);
        (address implementation, bytes memory initialization) =
            _implementation(INotaryService(address(notary)), IHonkVerifier(honk));
        verifier = TlsNotaryVerifierBase(address(new ERC1967Proxy(implementation, initialization)));
        quote = verifier.quote();
        vm.deal(address(this), 100 ether);
    }

    // ─── Building a payload ─────────────────────────────────────────

    function _txData() internal pure returns (bytes memory) {
        return abi.encode(address(0xBEEF));
    }

    /// A payload without its sessions and nodes, under a proof only the stub accepts.
    function _authorized() internal pure returns (TlsNotaryVerifierBase.TlsNotaryProof memory s) {
        s.ceremonyVersion = 1;
        s.operationDomain = DOMAIN;
        s.authorizationNonce = AUTH_NONCE;
        s.transactionData = _txData();
        s.proof = hex"00";
    }

    /// An attestation of `authority` over these two directions, signed by the
    /// notary the suite trusts.
    function _signed(
        bytes32 authority,
        AttestationBuilder.Direction memory sent,
        AttestationBuilder.Direction memory received
    ) internal pure returns (ICeremony.Attestation memory) {
        return _signed(AttestationBuilder.encode(authority, T0, sent, received));
    }

    function _signed(bytes memory attested) internal pure returns (ICeremony.Attestation memory) {
        return ICeremony.Attestation({attestedData: attested, proof: AttestationBuilder.sign(NOTARY_KEY, attested)});
    }

    /// A request revealed but for `bearer`, which stands committed between `head` and `tail`.
    function _bearerRequest(bytes memory head, bytes memory bearer, bytes memory tail)
        internal
        pure
        returns (AttestationBuilder.Direction memory sent)
    {
        sent.reveal(head).commit(bearer, IDENTITY_COMMITMENT).reveal(tail);
    }

    /// `head`, then the body of a token response: the committed bearer between its revealed
    /// anchors, the rest of the JSON behind another commitment.
    function _framedBearer(AttestationBuilder.Direction memory head)
        internal
        pure
        returns (AttestationBuilder.Direction memory)
    {
        return head.reveal('"access_token":"')
            .commit("BEARERBEARER", TOKEN_COMMITMENT)
            .reveal('"')
            .commit(new bytes(24), bytes32(uint256(0x9999)));
    }

    // ─── Sending it ─────────────────────────────────────────────────

    /// The payload as the bytes the Proof Verifier would forward.
    function run(TlsNotaryVerifierBase.TlsNotaryProof memory s)
        external
        payable
        returns (ICeremony.VerifiedClaim memory)
    {
        return verifier.verify{value: msg.value}(abi.encode(s));
    }

    /// `s` sent to the verifier under test, which must refuse it with `reason`.
    function _refuses(TlsNotaryVerifierBase.TlsNotaryProof memory s, bytes4 reason) internal {
        vm.expectPartialRevert(reason);
        this.run{value: quote}(s);
    }
}
