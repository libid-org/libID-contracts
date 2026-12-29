// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CeremonyAttestation} from "../CeremonyAttestation.sol";
import {CeremonyAuthorization} from "../CeremonyAuthorization.sol";
import {CeremonyProfile} from "../CeremonyProfile.sol";
import {ICeremony} from "../ICeremony.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";
import {XForgerySuite} from "./XForgerySuite.t.sol";

contract LayoutForgeryTest is XForgerySuite {
    using AttestationBuilder for AttestationBuilder.Direction;

    /// Honest token session with one revealed sent range, as `_tokenBody` requires.
    function _honestToken() private view returns (ICeremony.Attestation memory) {
        bytes memory body = abi.encodePacked(
            "grant_type=authorization_code&client_id=attackerapp&code=abc&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=",
            CeremonyAuthorization.codeVerifier(digest, AUTH_NONCE)
        );
        bytes memory request = abi.encodePacked(
            "POST /2/oauth2/token HTTP/1.1\r\nhost: api.x.com\r\n",
            "content-type: application/x-www-form-urlencoded\r\naccept: application/json\r\n",
            "connection: close\r\ncontent-length: ",
            vm.toString(body.length),
            "\r\n\r\n",
            body
        );

        // The head revealed as the clients reveal it, then the framed bearer.
        AttestationBuilder.Direction memory received;
        received.okHead("OK", bytes32(uint256(0x8888)));
        return _signed(CeremonyProfile.AUTHORITY_X_API, AttestationBuilder.whole(request), _bearerAppended(received));
    }

    /// Received side of account 999 whose display name is the victim's id; three
    /// reveals whose concatenation reads as the victim's identity.
    function _seamIdentity() private pure returns (AttestationBuilder.Direction memory received) {
        // {"data":{"id":"999","name":"44196397","username":"attacker"}}
        //  0            12            25          37                 61
        AttestationBuilder.Range[] memory rs = new AttestationBuilder.Range[](3);
        rs[0] = AttestationBuilder.Range({start: 0, value: '{"data":{"id'});
        rs[1] = AttestationBuilder.Range({start: 25, value: '":"44196397"'});
        rs[2] = AttestationBuilder.Range({start: 37, value: ',"username":"attacker"}}'});
        received = AttestationBuilder.Direction({revealed: rs, commitments: AttestationBuilder.none(), length: 61});
    }

    /// A response whose revealed ranges are spliced must not read as a document.
    /// @dev The gap between the fragments fails `requireExactCoverage`.
    function test_aSplicedResponseCannotForgeAnIdentity() public {
        _refuses(_payload(_honestToken(), _identity(_seamIdentity())), CeremonyAttestation.CoverageGap.selector);
    }

    /// Token session whose first revealed range is a planted request line at
    /// offset 400, followed by a planted body.
    function _unanchoredToken() private view returns (ICeremony.Attestation memory) {
        bytes memory v = CeremonyAuthorization.codeVerifier(digest, AUTH_NONCE);
        bytes memory fakeLine = "POST /2/oauth2/token HTTP/1.1";
        bytes memory fakeBody = abi.encodePacked("grant_type=authorization_code&client_id=victimapp&code_verifier=", v);
        uint32 s1 = 400;
        uint32 e1 = s1 + uint32(fakeLine.length);
        uint32 s2 = e1 + 9;
        uint32 e2 = s2 + uint32(fakeBody.length);
        AttestationBuilder.Direction memory sent = AttestationBuilder.Direction({
            revealed: AttestationBuilder.two(
                AttestationBuilder.Range({start: s1, value: fakeLine}),
                AttestationBuilder.Range({start: s2, value: fakeBody})
            ),
            commitments: AttestationBuilder.none(),
            length: e2 + 300
        });
        return _tokenAnswered(sent);
    }

    /// The request line must BEGIN the transcript, not merely be listed first.
    function test_aPlantedRequestLineIsRejected() public {
        // The 400 bytes before the first revealed range are uncovered.
        _refuses(_payload(_unanchoredToken(), _honestIdentity()), CeremonyAttestation.CoverageGap.selector);
    }
}
