// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {IHonkVerifier} from "../../ceremony/PlatformVerifierBase.sol";

/// @notice A vendored Honk verifier and a real proof of its circuit.
/// @dev Fixtures are `bb prove -t evm` proofs of libid-circuits' committed witnesses.
abstract contract HonkFixture is Test {
    IHonkVerifier internal verifier;
    bytes internal proof;
    bytes32[] internal publicInputs;

    /// `<file>.sol:<contract>` of the verifier under test.
    function _artifact() internal pure virtual returns (string memory);

    /// The proof fixture, relative to the Foundry root.
    function _fixture() internal pure virtual returns (string memory);

    /// The gas one `verify` may take. An invalid curve point makes the
    /// precompile consume all the gas the verifier forwards.
    function _gasCap() internal pure virtual returns (uint64);

    function setUp() public {
        verifier = IHonkVerifier(vm.deployCode(_artifact()));
        string memory json = vm.readFile(_fixture());
        proof = vm.parseJsonBytes(json, ".proof");
        publicInputs = vm.parseJsonBytes32Array(json, ".public_inputs");
    }

    /// Whether `verify` says yes; a Honk verifier rejects by reverting.
    function _verifies(bytes memory p, bytes32[] memory inputs) internal view returns (bool) {
        try verifier.verify{gas: _gasCap()}(p, inputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
