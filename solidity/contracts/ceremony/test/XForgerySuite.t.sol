// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CeremonyProfile} from "../CeremonyProfile.sol";
import {ICeremony} from "../ICeremony.sol";
import {INotaryService} from "../INotaryService.sol";
import {IHonkVerifier} from "../PlatformVerifierBase.sol";
import {TlsNotaryVerifierBase} from "../TlsNotaryVerifierBase.sol";
import {XPlatformVerifier} from "../XPlatformVerifier.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";
import {TlsNotarySuite} from "./TlsNotarySuite.t.sol";

/// @notice The honest parts of an `x/v1` payload, beside which a suite plants a forged one.
abstract contract XForgerySuite is TlsNotarySuite {
    using AttestationBuilder for AttestationBuilder.Direction;

    function _implementation(INotaryService notary_, IHonkVerifier honk_)
        internal
        override
        returns (address, bytes memory)
    {
        return (address(new XPlatformVerifier()), abi.encodeCall(XPlatformVerifier.initialize, (OWNER, notary_, honk_)));
    }

    /// The payload carrying these two sessions.
    function _payload(ICeremony.Attestation memory token, ICeremony.Attestation memory identity)
        internal
        pure
        returns (TlsNotaryVerifierBase.TlsNotaryProof memory s)
    {
        s = _authorized();
        s.tokenSession = token;
        s.identitySession = identity;
    }

    /// The token session of a request, answered by a framed bearer after 17
    /// bytes that nothing covers.
    function _tokenAnswered(AttestationBuilder.Direction memory sent)
        internal
        pure
        returns (ICeremony.Attestation memory)
    {
        AttestationBuilder.Direction memory received;
        received.length = 17;
        return _signed(CeremonyProfile.AUTHORITY_X_API, sent, _bearerAppended(received));
    }

    /// `received` followed by the framed bearer and the hidden rest of the JSON.
    function _bearerAppended(AttestationBuilder.Direction memory received)
        internal
        pure
        returns (AttestationBuilder.Direction memory)
    {
        return received.reveal('"access_token":"')
            .commit("BEARERBEARER", TOKEN_COMMITMENT)
            .reveal('"')
            .commit(new bytes(24), bytes32(uint256(0x9999)));
    }

    /// The honest identity request, answered by `received`.
    function _identity(AttestationBuilder.Direction memory received)
        internal
        pure
        returns (ICeremony.Attestation memory)
    {
        AttestationBuilder.Direction memory sent = _bearerRequest(
            "GET /2/users/me HTTP/1.1\r\nhost: api.x.com\r\nauthorization: Bearer ", "TOKENTOKENTOKEN", "\r\n\r\n"
        );
        return _signed(CeremonyProfile.AUTHORITY_X_API, sent, received);
    }

    /// Id and handle committed, the anchors around them revealed.
    function _honestIdentity() internal pure returns (ICeremony.Attestation memory) {
        AttestationBuilder.Direction memory received;
        received.commit('{"data":{', OTHER)
            .reveal('"id":"')
            .commit("2244994945", ID_COMMITMENT)
            .reveal('","username":"')
            .commit("alice", HANDLE_COMMITMENT)
            .reveal('"')
            .commit("}}", OTHER);
        return _identity(received);
    }
}
