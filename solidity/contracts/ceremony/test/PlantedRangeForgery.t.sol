// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CeremonyAttestation} from "../CeremonyAttestation.sol";
import {CeremonyAuthorization} from "../CeremonyAuthorization.sol";
import {ICeremony} from "../ICeremony.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";
import {XForgerySuite} from "./XForgerySuite.t.sol";

contract PlantedRangeForgeryTest is XForgerySuite {
    /// A refresh-token exchange whose request line is revealed at offset 0 and
    /// whose only other revealed range is a planted header value; the body stays hidden.
    function _plantedHeaderToken() private view returns (ICeremony.Attestation memory) {
        bytes memory v = CeremonyAuthorization.codeVerifier(digest, AUTH_NONCE);

        //  0: "POST /2/oauth2/token HTTP/1.1\r\n"          (31 bytes)
        // 31: "x-pad: " (7)                                -> planted value at 38
        bytes memory line = "POST /2/oauth2/token ";
        bytes memory planted = abi.encodePacked("grant_type=authorization_code&client_id=trustedApp&code_verifier=", v);
        uint32 plantedStart = 38;
        uint32 plantedEnd = plantedStart + uint32(planted.length);
        // The remaining headers and the refresh-grant body stay hidden.
        uint32 total = plantedEnd + 200;

        AttestationBuilder.Direction memory sent = AttestationBuilder.Direction({
            revealed: AttestationBuilder.two(
                AttestationBuilder.Range({start: 0, value: line}),
                AttestationBuilder.Range({start: plantedStart, value: planted})
            ),
            commitments: AttestationBuilder.none(),
            length: total
        });

        return _tokenAnswered(sent);
    }

    /// A refresh grant with a planted header value posing as the body is refused.
    function test_aPlantedTokenRequestIsRejected() public {
        _refuses(_payload(_plantedHeaderToken(), _honestIdentity()), CeremonyAttestation.CoverageGap.selector);
    }

    /// Token session that reveals one body field per range.
    function _perFieldToken() private view returns (ICeremony.Attestation memory) {
        bytes memory v = CeremonyAuthorization.codeVerifier(digest, AUTH_NONCE);
        bytes memory line = "POST /2/oauth2/token ";
        bytes memory f1 = "grant_type=authorization_code";
        bytes memory f2 = "client_id=realapp";
        bytes memory f3 = abi.encodePacked("code_verifier=", v);
        uint32 s1 = 100;
        uint32 e1 = s1 + uint32(f1.length);
        uint32 s2 = e1 + 1; // the `&` between them is not a revealed range
        uint32 e2 = s2 + uint32(f2.length);
        uint32 s3 = e2 + 1;
        uint32 e3 = s3 + uint32(f3.length);

        AttestationBuilder.Range[] memory rs = new AttestationBuilder.Range[](4);
        rs[0] = AttestationBuilder.Range({start: 0, value: line});
        rs[1] = AttestationBuilder.Range({start: s1, value: f1});
        rs[2] = AttestationBuilder.Range({start: s2, value: f2});
        rs[3] = AttestationBuilder.Range({start: s3, value: f3});

        AttestationBuilder.Direction memory sent =
            AttestationBuilder.Direction({revealed: rs, commitments: AttestationBuilder.none(), length: e3});
        return _tokenAnswered(sent);
    }

    function test_skeptic2_perFieldLayoutIsRejected() public {
        // The delimiters between the per-field ranges are uncovered.
        _refuses(_payload(_perFieldToken(), _honestIdentity()), CeremonyAttestation.CoverageGap.selector);
    }
}
