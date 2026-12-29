// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CeremonyAuthorization} from "../CeremonyAuthorization.sol";
import {ICeremony} from "../ICeremony.sol";
import {TlsNotaryVerifierBase} from "../TlsNotaryVerifierBase.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";
import {XForgerySuite} from "./XForgerySuite.t.sol";

/// @notice A token request whose real body is committed and a decoy body is revealed after it.
contract DecoyBodyTest is XForgerySuite {
    /// head revealed | REAL refresh-grant body COMMITTED | decoy body revealed
    function _decoyToken() private view returns (ICeremony.Attestation memory) {
        bytes memory decoy = abi.encodePacked(
            "grant_type=authorization_code&client_id=trustedApp&code_verifier=",
            CeremonyAuthorization.codeVerifier(digest, AUTH_NONCE)
        );
        // The head's content-length covers the committed body and the decoy.
        bytes memory head = abi.encodePacked(
            "POST /2/oauth2/token HTTP/1.1\r\nhost: api.x.com\r\n",
            "content-type: application/x-www-form-urlencoded\r\naccept: application/json\r\n",
            "connection: close\r\ncontent-length: ",
            vm.toString(90 + decoy.length),
            "\r\n\r\n"
        );
        uint32 h = uint32(head.length);
        uint32 r = h + 90; // the real body x.com actually parsed
        uint32 l = r + uint32(decoy.length);

        AttestationBuilder.Direction memory sent = AttestationBuilder.Direction({
            revealed: AttestationBuilder.two(
                AttestationBuilder.Range({start: 0, value: head}), AttestationBuilder.Range({start: r, value: decoy})
            ),
            commitments: AttestationBuilder.one(
                AttestationBuilder.Commitment({start: h, end: r, value: bytes32(uint256(0xDEC0))})
            ),
            length: l
        });
        return _tokenAnswered(sent);
    }

    /// @dev Coverage tiles, so only the token request layout check refuses it.
    function test_aCommittedBodyWithARevealedDecoyIsRejected() public {
        _refuses(_payload(_decoyToken(), _honestIdentity()), TlsNotaryVerifierBase.WrongTokenRequestLayout.selector);
    }
}
