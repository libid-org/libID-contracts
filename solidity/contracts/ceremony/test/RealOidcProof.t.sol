// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {OidcPlatformVerifierBase} from "../OidcPlatformVerifierBase.sol";

/// @notice What a platform's real OIDC proof binds, whichever the platform.
abstract contract RealOidcProofTest is Test {
    /// The platform's verifier over its real circuit, with a payload it accepts now.
    function _realProof()
        internal
        virtual
        returns (OidcPlatformVerifierBase real, OidcPlatformVerifierBase.OidcProof memory s);

    /// The real proof fails once any value the verifier builds an input from changes.
    function _refusedByTheRealProof(OidcPlatformVerifierBase real, OidcPlatformVerifierBase.OidcProof memory s)
        internal
    {
        (bool ok,) = address(real).call{gas: 5_000_000}(abi.encodeCall(real.verify, (abi.encode(s))));
        assertFalse(ok);
    }

    /// @dev One changed bit in either node is another account.
    function test_refusesARealProofUnderAnotherNode() public {
        (OidcPlatformVerifierBase real, OidcPlatformVerifierBase.OidcProof memory s) = _realProof();
        s.idNode ^= bytes32(uint256(1));
        _refusedByTheRealProof(real, s);
        (, s) = _realProof();
        s.handleNode ^= bytes32(uint256(1));
        _refusedByTheRealProof(real, s);
    }

    /// @dev REQ-COMMON-02A: the signed `nonce` is the digest of the domain, nonce and transaction.
    function test_refusesARealProofForAnotherDigest() public {
        (OidcPlatformVerifierBase real, OidcPlatformVerifierBase.OidcProof memory s) = _realProof();
        s.authorizationNonce ^= bytes32(uint256(1));
        _refusedByTheRealProof(real, s);
        (, s) = _realProof();
        s.transactionData = abi.encode(address(0xCAFE));
        _refusedByTheRealProof(real, s);
        (, s) = _realProof();
        s.operationDomain = keccak256("libid.other");
        _refusedByTheRealProof(real, s);
    }
}
