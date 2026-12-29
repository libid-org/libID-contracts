// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

import {ICeremony} from "../ICeremony.sol";
import {TlsNotaryVerifierBase} from "../TlsNotaryVerifierBase.sol";

/// @notice Builds platform-ceremonies section 4.1 attested data so a test can vary one field of a session.
/// @dev The inverse of `CeremonyAttestation.decode`. `CeremonyAttestation.t.sol` pins the Rust encoding.
library AttestationBuilder {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @dev A revealed range ends at `start` plus the length of `value`.
    struct Range {
        uint32 start;
        bytes value;
    }

    struct Commitment {
        uint32 start;
        uint32 end;
        bytes32 value;
    }

    struct Direction {
        Range[] revealed;
        Commitment[] commitments;
        uint32 length;
    }

    function encode(bytes32 authorityId, uint64 createdAt, Direction memory sent, Direction memory received)
        internal
        pure
        returns (bytes memory out)
    {
        out = abi.encodePacked(authorityId, createdAt, sent.length, received.length);
        out = abi.encodePacked(out, _direction(sent), _direction(received));
    }

    function _direction(Direction memory d) private pure returns (bytes memory out) {
        out = abi.encodePacked(uint64(d.revealed.length));
        for (uint256 i = 0; i < d.revealed.length; ++i) {
            out = abi.encodePacked(out, d.revealed[i].start, uint64(d.revealed[i].value.length), d.revealed[i].value);
        }
        out = abi.encodePacked(out, uint64(d.commitments.length));
        for (uint256 i = 0; i < d.commitments.length; ++i) {
            out = abi.encodePacked(out, d.commitments[i].start, d.commitments[i].end, d.commitments[i].value);
        }
    }

    function one(Range memory r) internal pure returns (Range[] memory out) {
        out = new Range[](1);
        out[0] = r;
    }

    function two(Range memory a, Range memory b) internal pure returns (Range[] memory out) {
        out = new Range[](2);
        out[0] = a;
        out[1] = b;
    }

    function one(Commitment memory c) internal pure returns (Commitment[] memory out) {
        out = new Commitment[](1);
        out[0] = c;
    }

    function three(Range memory a, Range memory b, Range memory c) internal pure returns (Range[] memory out) {
        out = new Range[](3);
        out[0] = a;
        out[1] = b;
        out[2] = c;
    }

    function three(Commitment memory a, Commitment memory b, Commitment memory c)
        internal
        pure
        returns (Commitment[] memory out)
    {
        out = new Commitment[](3);
        out[0] = a;
        out[1] = b;
        out[2] = c;
    }

    function none() internal pure returns (Commitment[] memory out) {
        out = new Commitment[](0);
    }

    function two(Commitment memory a, Commitment memory b) internal pure returns (Commitment[] memory out) {
        out = new Commitment[](2);
        out[0] = a;
        out[1] = b;
    }

    /// @dev One revealed range over all of `transcript`, nothing committed.
    function whole(bytes memory transcript) internal pure returns (Direction memory) {
        return Direction({
            revealed: one(Range({start: 0, value: transcript})), commitments: none(), length: uint32(transcript.length)
        });
    }

    /// @dev Appends `value` to `d` as a revealed range; returns `d` to chain.
    function reveal(Direction memory d, bytes memory value) internal pure returns (Direction memory) {
        Range[] memory grown = new Range[](d.revealed.length + 1);
        for (uint256 i = 0; i < d.revealed.length; ++i) {
            grown[i] = d.revealed[i];
        }
        grown[d.revealed.length] = Range({start: d.length, value: value});
        d.revealed = grown;
        d.length += uint32(value.length);
        return d;
    }

    /// @dev Appends a 200 response's head to `d` as the clients reveal it:
    ///      `HTTP/1.1 200 ` and the closing blank line revealed, the reason
    ///      phrase and header lines between them (`hidden`) committed.
    function okHead(Direction memory d, bytes memory hidden, bytes32 commitment)
        internal
        pure
        returns (Direction memory)
    {
        return reveal(commit(reveal(d, OK_STATUS), hidden, commitment), HEAD_BOUNDARY);
    }

    /// @dev Appends `value` to `d` as a range committed under `commitment`; only its length is recorded.
    function commit(Direction memory d, bytes memory value, bytes32 commitment)
        internal
        pure
        returns (Direction memory)
    {
        Commitment[] memory grown = new Commitment[](d.commitments.length + 1);
        for (uint256 i = 0; i < d.commitments.length; ++i) {
            grown[i] = d.commitments[i];
        }
        uint32 end = d.length + uint32(value.length);
        grown[d.commitments.length] = Commitment({start: d.length, end: end, value: commitment});
        d.commitments = grown;
        d.length = end;
        return d;
    }

    /// @dev `attested` signed by `key` as the Notary Service checks it: an
    ///      EIP-191 signature over `keccak256(attested)`, as `r || s || v`.
    function sign(uint256 key, bytes memory attested) internal pure returns (bytes memory) {
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256(attested)));
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(key, ethHash);
        return abi.encodePacked(r, s, v);
    }

    /// @dev The key every fixture's notary signs with: anvil's first account.
    uint256 internal constant FIXTURE_NOTARY_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    bytes internal constant OK_STATUS = "HTTP/1.1 200 ";
    bytes internal constant HEAD_BOUNDARY = "\r\n\r\n";

    /// @dev The attestation at `key` (`.token`, `.identity`) of a session
    ///      fixture. A fixture whose response reveals nothing at offset 0 is
    ///      laid out again as the clients now reveal a response (`okLayout`)
    ///      and signed again by the fixture notary; the hidden bytes and every
    ///      commitment value stay as captured.
    function fixtureSession(string memory json, string memory key)
        internal
        pure
        returns (ICeremony.Attestation memory)
    {
        ICeremony.Attestation memory captured = capturedSession(json, key);
        (bytes32 authorityId, uint64 createdAt, Direction memory sent, Direction memory received) =
            decode(captured.attestedData);
        if (received.revealed.length != 0 && received.revealed[0].start == 0) return captured;
        bytes memory attested = encode(authorityId, createdAt, sent, okLayout(received));
        return ICeremony.Attestation({attestedData: attested, proof: sign(FIXTURE_NOTARY_KEY, attested)});
    }

    /// @dev The payload of a session fixture's own authorization, without nodes and proof.
    function fixturePayload(string memory json) internal pure returns (TlsNotaryVerifierBase.TlsNotaryProof memory p) {
        p.ceremonyVersion = uint16(VM.parseJsonUint(json, ".ceremony_version"));
        p.operationDomain = VM.parseJsonBytes32(json, ".operation_domain");
        p.authorizationNonce = VM.parseJsonBytes32(json, ".authorization_nonce");
        p.transactionData = VM.parseJsonBytes(json, ".transaction_data");
        p.tokenSession = fixtureSession(json, ".token");
        p.identitySession = fixtureSession(json, ".identity");
    }

    /// @dev The attestation at `key` of a session fixture, as captured.
    function capturedSession(string memory json, string memory key)
        internal
        pure
        returns (ICeremony.Attestation memory)
    {
        return ICeremony.Attestation({
            attestedData: VM.parseJsonBytes(json, string.concat(key, ".attested_data")),
            proof: VM.parseJsonBytes(json, string.concat(key, ".notary_signature"))
        });
    }

    /// @dev `received` with `HTTP/1.1 200 ` revealed at offset 0 and the head
    ///      boundary revealed one byte before its first revealed range, each
    ///      cut out of the commitment holding it. The verifier reads no hidden
    ///      byte, so the boundary's offset stands for the real one.
    function okLayout(Direction memory received) internal pure returns (Direction memory) {
        uint32 firstRevealed = received.revealed[0].start;
        require(firstRevealed >= OK_STATUS.length + HEAD_BOUNDARY.length + 1, "no room for the head");
        received = revealCommitted(received, 0, OK_STATUS);
        return revealCommitted(received, firstRevealed - uint32(HEAD_BOUNDARY.length) - 1, HEAD_BOUNDARY);
    }

    /// @dev `d` with `value` revealed at `at`, cut out of the one commitment
    ///      holding it; both lists stay in transcript order.
    function revealCommitted(Direction memory d, uint32 at, bytes memory value)
        internal
        pure
        returns (Direction memory)
    {
        uint32 end = at + uint32(value.length);
        uint256 holder = type(uint256).max;
        for (uint256 i = 0; i < d.commitments.length; ++i) {
            if (d.commitments[i].start <= at && end <= d.commitments[i].end) holder = i;
        }
        require(holder != type(uint256).max, "not inside one commitment");
        Commitment memory cut = d.commitments[holder];

        uint256 pieces = (cut.start < at ? 1 : 0) + (end < cut.end ? 1 : 0);
        Commitment[] memory commitments = new Commitment[](d.commitments.length - 1 + pieces);
        uint256 n = 0;
        for (uint256 i = 0; i < d.commitments.length; ++i) {
            if (i != holder) {
                commitments[n++] = d.commitments[i];
                continue;
            }
            if (cut.start < at) commitments[n++] = Commitment({start: cut.start, end: at, value: cut.value});
            if (end < cut.end) commitments[n++] = Commitment({start: end, end: cut.end, value: cut.value});
        }

        Range[] memory revealed = new Range[](d.revealed.length + 1);
        n = 0;
        bool placed = false;
        for (uint256 i = 0; i < d.revealed.length; ++i) {
            if (!placed && at < d.revealed[i].start) {
                revealed[n++] = Range({start: at, value: value});
                placed = true;
            }
            revealed[n++] = d.revealed[i];
        }
        if (!placed) revealed[n] = Range({start: at, value: value});

        d.commitments = commitments;
        d.revealed = revealed;
        return d;
    }

    /// @dev `encode`'s inverse, over memory.
    function decode(bytes memory data)
        internal
        pure
        returns (bytes32 authorityId, uint64 createdAt, Direction memory sent, Direction memory received)
    {
        authorityId = bytes32(_read(data, 0, 32));
        createdAt = uint64(_read(data, 32, 8));
        sent.length = uint32(_read(data, 40, 4));
        received.length = uint32(_read(data, 44, 4));
        uint256 at = 48;
        at = _readDirection(data, at, sent);
        at = _readDirection(data, at, received);
        require(at == data.length, "trailing bytes");
    }

    function _readDirection(bytes memory data, uint256 at, Direction memory d) private pure returns (uint256) {
        d.revealed = new Range[](_read(data, at, 8));
        at += 8;
        for (uint256 i = 0; i < d.revealed.length; ++i) {
            uint32 start = uint32(_read(data, at, 4));
            uint256 size = _read(data, at + 4, 8);
            at += 12;
            bytes memory value = new bytes(size);
            for (uint256 k = 0; k < size; ++k) {
                value[k] = data[at + k];
            }
            at += size;
            d.revealed[i] = Range({start: start, value: value});
        }
        d.commitments = new Commitment[](_read(data, at, 8));
        at += 8;
        for (uint256 i = 0; i < d.commitments.length; ++i) {
            d.commitments[i] = Commitment({
                start: uint32(_read(data, at, 4)),
                end: uint32(_read(data, at + 4, 4)),
                value: bytes32(_read(data, at + 8, 32))
            });
            at += 40;
        }
        return at;
    }

    /// @dev Big-endian read of `width` bytes of `data` at `at`.
    function _read(bytes memory data, uint256 at, uint256 width) private pure returns (uint256 out) {
        require(at + width <= data.length, "truncated");
        for (uint256 i = 0; i < width; ++i) {
            out = (out << 8) | uint8(data[at + i]);
        }
    }

    /// @dev The 32-byte node a circuit writes into its public inputs as two
    ///      16-byte halves, `[high, low]`, at `i` and `i + 1`.
    function nodeAt(bytes32[] memory inputs, uint256 i) internal pure returns (bytes32) {
        return bytes32((uint256(inputs[i]) << 128) | uint256(inputs[i + 1]));
    }

    /// @dev `data` from `from` up to `to`.
    function slice(bytes memory data, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 k = 0; k < out.length; ++k) {
            out[k] = data[from + k];
        }
    }

    /// @dev The offset of the first `needle` in `haystack`, or `max`.
    function indexOf(bytes memory haystack, bytes memory needle) internal pure returns (uint256) {
        if (needle.length > haystack.length) return type(uint256).max;
        for (uint256 i = 0; i + needle.length <= haystack.length; ++i) {
            bool same = true;
            for (uint256 j = 0; j < needle.length && same; ++j) {
                same = haystack[i + j] == needle[j];
            }
            if (same) return i;
        }
        return type(uint256).max;
    }

    function contains(bytes memory haystack, bytes memory needle) internal pure returns (bool) {
        return indexOf(haystack, needle) != type(uint256).max;
    }
}
