// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {AttestationBuilder} from "./AttestationBuilder.sol";
import {CeremonyAttestation} from "../CeremonyAttestation.sol";
import {CeremonyAuthorization} from "../CeremonyAuthorization.sol";
import {CeremonyFields} from "../CeremonyFields.sol";
import {GitHubPlatformVerifier} from "../GitHubPlatformVerifier.sol";
import {XPlatformVerifier} from "../XPlatformVerifier.sol";
import {RefCeremonyAttestation, RefCeremonyFields, RefTranscript} from "./TranscriptReference.sol";

/// @notice `XPlatformVerifier`'s transcript checks, one session per call.
contract XTranscripts is XPlatformVerifier {
    function tokenTranscript(CeremonyAttestation.AttestedData memory data, bytes32 digest, bytes32 nonce)
        external
        pure
        returns (bytes memory, bytes32)
    {
        return _tokenTranscript(data, digest, nonce);
    }

    function identityTranscript(CeremonyAttestation.AttestedData memory data)
        external
        pure
        returns (bytes32, bytes32, bytes32)
    {
        Commitments memory c = _identityTranscript(data);
        return (c.bearer, c.id, c.handle);
    }

    function identityRequest(CeremonyAttestation.AttestedData memory data) external pure returns (bytes32) {
        return _identityRequest(data);
    }
}

/// @notice `GitHubPlatformVerifier`'s, likewise.
contract GitHubTranscripts is GitHubPlatformVerifier {
    function tokenTranscript(CeremonyAttestation.AttestedData memory data, bytes32 digest, bytes32 nonce)
        external
        pure
        returns (bytes memory, bytes32)
    {
        return _tokenTranscript(data, digest, nonce);
    }

    function identityTranscript(CeremonyAttestation.AttestedData memory data)
        external
        pure
        returns (bytes32, bytes32, bytes32)
    {
        Commitments memory c = _identityTranscript(data);
        return (c.bearer, c.id, c.handle);
    }

    function identityRequest(CeremonyAttestation.AttestedData memory data) external pure returns (bytes32) {
        return _identityRequest(data);
    }
}

/// @notice The reference sessions, with the same external shape.
contract RefTranscripts {
    bool private immutable GITHUB;

    constructor(bool github) {
        GITHUB = github;
    }

    function tokenTranscript(CeremonyAttestation.AttestedData memory data, bytes32 digest, bytes32 nonce)
        external
        view
        returns (bytes memory, bytes32)
    {
        return RefTranscript.tokenTranscript(data, CeremonyAuthorization.codeVerifier(digest, nonce), _profile());
    }

    function identityTranscript(CeremonyAttestation.AttestedData memory data)
        external
        view
        returns (bytes32, bytes32, bytes32)
    {
        return RefTranscript.identityTranscript(data, _profile());
    }

    function identityRequest(CeremonyAttestation.AttestedData memory data) external view returns (bytes32) {
        return RefTranscript.identityRequest(data, _profile());
    }

    function _profile() private view returns (RefTranscript.Profile memory) {
        return GITHUB ? RefTranscript.github() : RefTranscript.x();
    }
}

/// @notice The library helpers other contracts and tests call, live.
contract LiveHelpers {
    function requireCrlfLineEndings(bytes memory data) external pure {
        CeremonyAttestation.requireCrlfLineEndings(data);
    }

    function normalizeHeaderBytes(bytes memory data) external pure returns (bytes memory) {
        return CeremonyAttestation.normalizeHeaderBytes(data);
    }

    function concatRevealed(CeremonyAttestation.DirectionBlock memory block_) external pure returns (bytes memory) {
        return CeremonyAttestation.concatRevealed(block_);
    }

    function requireBearerHeaderRequest(CeremonyAttestation.DirectionBlock memory block_, uint32 length)
        external
        pure
        returns (CeremonyAttestation.RangeCommitment memory commitment)
    {
        (commitment,) = CeremonyAttestation.requireBearerHeaderRequest(block_, length);
    }

    function bearerHeaderRequestJoin(CeremonyAttestation.DirectionBlock memory block_, uint32 length)
        external
        pure
        returns (bytes memory revealed)
    {
        (, revealed) = CeremonyAttestation.requireBearerHeaderRequest(block_, length);
    }

    function requireFramedCommitment(
        CeremonyAttestation.DirectionBlock memory block_,
        bytes memory prefix,
        bytes memory suffix
    ) external pure returns (CeremonyAttestation.RangeCommitment memory) {
        return CeremonyAttestation.requireFramedCommitment(CeremonyAttestation.responseBody(block_), prefix, suffix);
    }

    function requireFramedInteger(CeremonyAttestation.DirectionBlock memory block_, bytes memory prefix)
        external
        pure
        returns (CeremonyAttestation.RangeCommitment memory)
    {
        return CeremonyAttestation.requireFramedInteger(
            CeremonyAttestation.framing(CeremonyAttestation.responseBody(block_)), prefix
        );
    }

    function normalizeJsonBytes(bytes memory data) external pure returns (bytes memory) {
        return CeremonyFields.normalizeJsonBytes(data);
    }

    function requireExactForm(bytes memory body, bytes memory names) external pure {
        CeremonyFields.requireExactForm(body, names);
    }

    function exactFormValue(bytes memory body, bytes memory names, string memory name)
        external
        pure
        returns (bytes memory)
    {
        return CeremonyFields.valueOf(CeremonyFields.requireExactForm(body, names), name);
    }

    function isSerializerSafe(bytes memory value) external pure returns (bool) {
        return CeremonyFields.isSerializerSafe(value);
    }

    function occurrences(bytes memory haystack, bytes memory needle) external pure returns (uint256) {
        return CeremonyFields.occurrences(haystack, needle);
    }
}

/// @notice The same helpers, from `TranscriptReference.sol`.
contract RefHelpers {
    function requireCrlfLineEndings(bytes memory data) external pure {
        RefCeremonyAttestation.requireCrlfLineEndings(data);
    }

    function normalizeHeaderBytes(bytes memory data) external pure returns (bytes memory) {
        return RefCeremonyAttestation.normalizeHeaderBytes(data);
    }

    function concatRevealed(CeremonyAttestation.DirectionBlock memory block_) external pure returns (bytes memory) {
        return RefCeremonyAttestation.concatRevealed(block_);
    }

    function requireBearerHeaderRequest(CeremonyAttestation.DirectionBlock memory block_, uint32 length)
        external
        pure
        returns (CeremonyAttestation.RangeCommitment memory)
    {
        return RefCeremonyAttestation.requireBearerHeaderRequest(block_, length);
    }

    function requireFramedCommitment(
        CeremonyAttestation.DirectionBlock memory block_,
        bytes memory prefix,
        bytes memory suffix
    ) external pure returns (CeremonyAttestation.RangeCommitment memory) {
        return RefCeremonyAttestation.requireFramedCommitment(block_, prefix, suffix);
    }

    function requireFramedInteger(CeremonyAttestation.DirectionBlock memory block_, bytes memory prefix)
        external
        pure
        returns (CeremonyAttestation.RangeCommitment memory)
    {
        return RefCeremonyAttestation.requireFramedInteger(block_, prefix);
    }

    function normalizeJsonBytes(bytes memory data) external pure returns (bytes memory) {
        return RefCeremonyFields.normalizeJsonBytes(data);
    }

    function formField(bytes memory data, string memory name) external pure returns (bytes memory) {
        return RefCeremonyFields.formField(data, name);
    }

    function requireExactForm(bytes memory body, bytes memory names) external pure {
        RefCeremonyFields.requireExactForm(body, names);
    }

    function isSerializerSafe(bytes memory value) external pure returns (bool) {
        return RefCeremonyFields.isSerializerSafe(value);
    }

    function occurrences(bytes memory haystack, bytes memory needle) external pure returns (uint256) {
        return RefCeremonyAttestation._occurrences(haystack, needle);
    }
}

/// @notice Seeded transcripts: an honest session of each kind with edits the
///         checks must catch, so an input can pass early checks and fail a later one.
library Gen {
    struct Rng {
        uint256 state;
    }

    function next(Rng memory r) internal pure returns (uint256) {
        r.state = uint256(keccak256(abi.encode(r.state)));
        return r.state;
    }

    function pick(Rng memory r, uint256 n) internal pure returns (uint256) {
        return next(r) % n;
    }

    function chance(Rng memory r, uint256 percent) internal pure returns (bool) {
        return pick(r, 100) < percent;
    }

    function oneOf(Rng memory r, bytes[] memory options) internal pure returns (bytes memory) {
        return options[pick(r, options.length)];
    }

    function list(bytes memory a, bytes memory b) internal pure returns (bytes[] memory out) {
        out = new bytes[](2);
        (out[0], out[1]) = (a, b);
    }

    function list(bytes memory a, bytes memory b, bytes memory c) internal pure returns (bytes[] memory out) {
        out = new bytes[](3);
        (out[0], out[1], out[2]) = (a, b, c);
    }

    function list(bytes memory a, bytes memory b, bytes memory c, bytes memory d)
        internal
        pure
        returns (bytes[] memory out)
    {
        out = new bytes[](4);
        (out[0], out[1], out[2], out[3]) = (a, b, c, d);
    }

    /// @dev Bytes drawn from `alphabet`, up to `max` of them.
    function soup(Rng memory r, bytes memory alphabet, uint256 max) internal pure returns (bytes memory out) {
        out = new bytes(pick(r, max + 1));
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = alphabet[pick(r, alphabet.length)];
        }
    }

    /// @dev `data` with a byte from `alphabet` replaced, inserted or deleted.
    function mutate(Rng memory r, bytes memory data, bytes memory alphabet) internal pure returns (bytes memory) {
        uint256 kind = pick(r, 3);
        uint256 at = data.length == 0 ? 0 : pick(r, data.length);
        bytes1 b = alphabet[pick(r, alphabet.length)];
        if (kind == 0 && data.length != 0) {
            bytes memory copy = bytes.concat(data);
            copy[at] = b;
            return copy;
        }
        if (kind == 1 || data.length == 0) {
            return bytes.concat(
                AttestationBuilder.slice(data, 0, at),
                abi.encodePacked(b),
                AttestationBuilder.slice(data, at, data.length)
            );
        }
        return bytes.concat(AttestationBuilder.slice(data, 0, at), AttestationBuilder.slice(data, at + 1, data.length));
    }

    /// @dev `word` in a random case, `-` sometimes written `_`.
    function respell(Rng memory r, bytes memory word) internal pure returns (bytes memory out) {
        out = bytes.concat(word);
        for (uint256 i = 0; i < out.length; ++i) {
            if (out[i] >= "a" && out[i] <= "z" && chance(r, 30)) out[i] = bytes1(uint8(out[i]) - 32);
            if (out[i] == "-" && chance(r, 20)) out[i] = "_";
        }
    }

    // ─── Response heads ─────────────────────────────────────────────

    /// @dev A status line: mostly a 200, sometimes another code, another
    ///      version, or an interim response before the 200.
    function status(Rng memory r) internal pure returns (bytes memory) {
        if (chance(r, 92)) return "HTTP/1.1 200 OK";
        return
            oneOf(r, list("HTTP/1.1 404 Not Found", "HTTP/1.0 200 OK", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK"));
    }

    /// @dev `block_` over response `t` as the clients lay it out: the first
    ///      13 bytes and the first head boundary revealed, each sometimes left
    ///      as it was.
    function revealHead(Rng memory r, bytes memory t, CeremonyAttestation.DirectionBlock memory block_)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory)
    {
        if (t.length >= 13 && !chance(r, 3)) block_ = revealSpan(t, block_, 0, 13);
        for (uint256 at = 0; at + 4 <= t.length; ++at) {
            if (t[at] == "\r" && t[at + 1] == "\n" && t[at + 2] == "\r" && t[at + 3] == "\n") {
                if (!chance(r, 3)) block_ = revealSpan(t, block_, at, at + 4);
                break;
            }
        }
        return block_;
    }

    /// @dev `block_` over `t` with the committed bytes of `[from, to)` revealed
    ///      as ranges of their own; every other range and gap stays as it was.
    function revealSpan(bytes memory t, CeremonyAttestation.DirectionBlock memory block_, uint256 from, uint256 to)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory out)
    {
        CeremonyAttestation.RangeCommitment[] memory commitments = block_.commitments;
        uint256 cut;
        for (uint256 i = 0; i < commitments.length; ++i) {
            if (commitments[i].start < to && from < commitments[i].end) ++cut;
        }
        out.commitments = new CeremonyAttestation.RangeCommitment[](commitments.length + cut);
        out.revealed = new CeremonyAttestation.RevealedRange[](block_.revealed.length + cut);
        uint256 kept;
        uint256 shown;
        for (uint256 i = 0; i < block_.revealed.length; ++i) {
            out.revealed[shown++] = block_.revealed[i];
        }
        for (uint256 i = 0; i < commitments.length; ++i) {
            CeremonyAttestation.RangeCommitment memory c = commitments[i];
            if (!(c.start < to && from < c.end)) {
                out.commitments[kept++] = c;
                continue;
            }
            // Casting to uint32 is safe: generated transcripts stay far below 2**32 bytes.
            // forge-lint: disable-next-line(unsafe-typecast)
            (uint32 a, uint32 b) = (uint32(from > c.start ? from : c.start), uint32(to < c.end ? to : c.end));
            if (c.start < a) out.commitments[kept++] = _committed(t, c.start, a);
            out.revealed[shown++] =
                CeremonyAttestation.RevealedRange({start: a, end: b, value: AttestationBuilder.slice(t, a, b)});
            if (b < c.end) out.commitments[kept++] = _committed(t, b, c.end);
        }
        CeremonyAttestation.RevealedRange[] memory revealed = out.revealed;
        CeremonyAttestation.RangeCommitment[] memory committed = out.commitments;
        assembly ("memory-safe") {
            mstore(revealed, shown)
            mstore(committed, kept)
        }
        _sortRevealed(revealed);
    }

    function _committed(bytes memory t, uint32 start, uint32 end)
        private
        pure
        returns (CeremonyAttestation.RangeCommitment memory)
    {
        return CeremonyAttestation.RangeCommitment({
            start: start,
            end: end,
            commitment: keccak256(abi.encode(start, end, AttestationBuilder.slice(t, start, end)))
        });
    }

    function _sortRevealed(CeremonyAttestation.RevealedRange[] memory ranges) private pure {
        for (uint256 i = 1; i < ranges.length; ++i) {
            CeremonyAttestation.RevealedRange memory v = ranges[i];
            uint256 j = i;
            while (j > 0 && ranges[j - 1].start > v.start) {
                ranges[j] = ranges[j - 1];
                --j;
            }
            ranges[j] = v;
        }
    }

    // ─── Layouts ────────────────────────────────────────────────────

    uint8 internal constant REVEAL = 0;
    uint8 internal constant COMMIT = 1;
    uint8 internal constant GAP = 2;

    /// @dev A direction over `t`: segments `[cuts[i], cuts[i + 1])`, each revealed,
    ///      committed or uncovered; ascending, nonempty and disjoint, as `decode` returns.
    function layout(bytes memory t, uint256[] memory cuts, uint8[] memory segmentKinds)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory b)
    {
        uint256 reveals;
        uint256 commits;
        for (uint256 i = 0; i + 1 < cuts.length; ++i) {
            if (cuts[i] == cuts[i + 1]) continue;
            if (segmentKinds[i] == REVEAL) ++reveals;
            if (segmentKinds[i] == COMMIT) ++commits;
        }
        b.revealed = new CeremonyAttestation.RevealedRange[](reveals);
        b.commitments = new CeremonyAttestation.RangeCommitment[](commits);
        (reveals, commits) = (0, 0);
        for (uint256 i = 0; i + 1 < cuts.length; ++i) {
            if (cuts[i] == cuts[i + 1]) continue;
            // Casting to uint32 is safe: generated transcripts stay far below 2**32 bytes.
            // forge-lint: disable-next-line(unsafe-typecast)
            (uint32 start, uint32 end) = (uint32(cuts[i]), uint32(cuts[i + 1]));
            if (segmentKinds[i] == REVEAL) {
                b.revealed[reveals++] = CeremonyAttestation.RevealedRange({
                    start: start, end: end, value: AttestationBuilder.slice(t, start, end)
                });
            } else if (segmentKinds[i] == COMMIT) {
                b.commitments[commits++] = CeremonyAttestation.RangeCommitment({
                    start: start,
                    end: end,
                    commitment: keccak256(abi.encode(start, end, AttestationBuilder.slice(t, start, end)))
                });
            }
        }
    }

    /// @dev `t` cut at `bounds`, whose segments take `boundKinds` in order, and at up
    ///      to `extra` random offsets that split a segment; sometimes a segment becomes
    ///      a gap or flips kind.
    function split(Rng memory r, bytes memory t, uint256[] memory bounds, uint8[] memory boundKinds, uint256 extra)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory)
    {
        uint256 n = bounds.length + 2 + extra;
        uint256[] memory cuts = new uint256[](n);
        uint8[] memory segmentKinds = new uint8[](n);
        cuts[0] = 0;
        uint256 count = 1;
        for (uint256 i = 0; i < bounds.length; ++i) {
            cuts[count++] = bounds[i];
        }
        cuts[count++] = t.length;
        for (uint256 i = 0; i < extra; ++i) {
            cuts[count++] = t.length == 0 ? 0 : pick(r, t.length + 1);
        }
        for (uint256 i = 1; i < count; ++i) {
            uint256 v = cuts[i];
            uint256 j = i;
            while (j > 0 && cuts[j - 1] > v) {
                cuts[j] = cuts[j - 1];
                --j;
            }
            cuts[j] = v;
        }
        // Each segment takes the kind of the `bounds` segment it starts in.
        for (uint256 i = 0; i + 1 < count; ++i) {
            uint256 segment = 0;
            for (uint256 m = 0; m < bounds.length; ++m) {
                if (cuts[i] >= bounds[m]) segment = m + 1;
            }
            uint8 kind = segment < boundKinds.length ? boundKinds[segment] : REVEAL;
            if (chance(r, 1)) kind = GAP;
            else if (chance(r, 1)) kind = kind == REVEAL ? COMMIT : REVEAL;
            segmentKinds[i] = kind;
        }
        uint256[] memory trimmed = new uint256[](count);
        for (uint256 i = 0; i < count; ++i) {
            trimmed[i] = cuts[i];
        }
        return layout(t, trimmed, segmentKinds);
    }

    /// @dev The signed length of a direction over `t`: its length, or sometimes 1 to 3 bytes more.
    function length(Rng memory r, bytes memory t) internal pure returns (uint32) {
        uint256 len = t.length;
        if (chance(r, 2)) len += 1 + pick(r, 3);
        // Casting to uint32 is safe: the transcripts here are a few hundred bytes.
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint32(len);
    }

    function marks(uint256 a) internal pure returns (uint256[] memory out) {
        out = new uint256[](1);
        out[0] = a;
    }

    function marks(uint256 a, uint256 b) internal pure returns (uint256[] memory out) {
        out = new uint256[](2);
        (out[0], out[1]) = (a, b);
    }

    function marks(uint256 a, uint256 b, uint256 c, uint256 d) internal pure returns (uint256[] memory out) {
        out = new uint256[](4);
        (out[0], out[1], out[2], out[3]) = (a, b, c, d);
    }

    function kinds(uint8 a) internal pure returns (uint8[] memory out) {
        out = new uint8[](1);
        out[0] = a;
    }

    function kinds(uint8 a, uint8 b) internal pure returns (uint8[] memory out) {
        out = new uint8[](2);
        (out[0], out[1]) = (a, b);
    }

    function kinds(uint8 a, uint8 b, uint8 c) internal pure returns (uint8[] memory out) {
        out = new uint8[](3);
        (out[0], out[1], out[2]) = (a, b, c);
    }

    function kinds(uint8 a, uint8 b, uint8 c, uint8 d, uint8 e) internal pure returns (uint8[] memory out) {
        out = new uint8[](5);
        (out[0], out[1], out[2], out[3], out[4]) = (a, b, c, d, e);
    }

    function kinds6(uint8 a, uint8 b, uint8 c, uint8 d, uint8 e, uint8 f) internal pure returns (uint8[] memory out) {
        out = new uint8[](6);
        (out[0], out[1], out[2], out[3], out[4], out[5]) = (a, b, c, d, e, f);
    }

    function marks(uint256 a, uint256 b, uint256 c, uint256 d, uint256 e) internal pure returns (uint256[] memory out) {
        out = new uint256[](5);
        (out[0], out[1], out[2], out[3], out[4]) = (a, b, c, d, e);
    }

    // ─── Request heads ──────────────────────────────────────────────

    bytes internal constant HEAD_ALPHABET = "aA_-: \t\r\n0z,";

    /// @dev A header name the checks care about, or one they ignore.
    function headerName(Rng memory r) internal pure returns (bytes memory) {
        bytes[] memory forbidden = new bytes[](8);
        forbidden[0] = "authorization";
        forbidden[1] = "content-encoding";
        forbidden[2] = "cookie";
        forbidden[3] = "transfer-encoding";
        forbidden[4] = "x-http-method";
        forbidden[5] = "x-http-method-override";
        forbidden[6] = "x-method-override";
        forbidden[7] = "cook ie";
        if (chance(r, 20)) return respell(r, forbidden[pick(r, forbidden.length)]);
        bytes[] memory names = new bytes[](8);
        names[0] = "host";
        names[1] = "content-type";
        names[2] = "content-length";
        names[3] = "accept";
        names[4] = "connection";
        names[5] = "user-agent";
        names[6] = "x-github-api-version";
        names[7] = "content-lengthx";
        return respell(r, names[pick(r, names.length)]);
    }

    function headerValue(Rng memory r) internal pure returns (bytes memory) {
        bytes[] memory values = new bytes[](10);
        values[0] = "api.x.com";
        values[1] = "github.com";
        values[2] = "api.github.com";
        values[3] = "application/x-www-form-urlencoded";
        values[4] = "application/json";
        values[5] = "close";
        values[6] = "Bearer abc";
        values[7] = "0";
        values[8] = "chunked";
        values[9] = "";
        return values[pick(r, values.length)];
    }

    /// @dev `name: value` in a spelling HTTP reads as the same header, or sometimes one it does not.
    function headerLine(Rng memory r, bytes memory name, bytes memory value) internal pure returns (bytes memory) {
        bytes memory before = chance(r, 15) ? oneOf(r, list(" ", "\t", "  ")) : bytes("");
        bytes memory afterColon = oneOf(r, list(" ", "", "\t", "  "));
        bytes memory trailing = chance(r, 10) ? oneOf(r, list(" ", "\t")) : bytes("");
        bytes memory line = abi.encodePacked(name, before, ":", afterColon, value, trailing);
        if (chance(r, 2)) line = mutate(r, line, HEAD_ALPHABET);
        if (chance(r, 1)) line = soup(r, HEAD_ALPHABET, 12);
        return line;
    }

    /// @dev The line separator: CRLF, or sometimes another line ending a lenient parser accepts.
    function eol(Rng memory r) internal pure returns (bytes memory) {
        if (!chance(r, 2)) return "\r\n";
        return oneOf(r, list("\n", "\r", "\r\n ", "\r\n\t"));
    }

    // ─── Token request ──────────────────────────────────────────────

    bytes internal constant FORM_ALPHABET = "aZ09*._-+%2F3a&=; \r\n";

    /// @dev A form value in the serializer's alphabet, escapes included.
    function formValue(Rng memory r) internal pure returns (bytes memory v) {
        bytes[] memory tokens = new bytes[](8);
        tokens[0] = "a";
        tokens[1] = "Z9";
        tokens[2] = "*._-";
        tokens[3] = "+";
        tokens[4] = "%2F";
        tokens[5] = "%3A";
        tokens[6] = "http";
        tokens[7] = "%26";
        uint256 n = 1 + pick(r, 4);
        for (uint256 i = 0; i < n; ++i) {
            v = bytes.concat(v, tokens[pick(r, tokens.length)]);
        }
    }

    /// @dev The body a profile's field list asks for, `code_verifier` mostly the
    ///      derived one, sometimes edited.
    function tokenBody(Rng memory r, bytes memory names, bytes memory verifier)
        internal
        pure
        returns (bytes memory body)
    {
        uint256 from;
        bool first = true;
        while (from <= names.length) {
            uint256 to = from;
            while (to < names.length && names[to] != "&") {
                ++to;
            }
            bytes memory name = AttestationBuilder.slice(names, from, to);
            bytes memory value;
            if (keccak256(name) == keccak256("code_verifier") && chance(r, 95)) value = verifier;
            else if (keccak256(name) == keccak256("grant_type") && chance(r, 95)) value = "authorization_code";
            else if (keccak256(name) == keccak256("client_id") && chance(r, 90)) value = "myClient-1";
            else value = chance(r, 2) ? bytes("") : formValue(r);
            bytes memory pair = abi.encodePacked(name, "=", value);
            if (chance(r, 1)) pair = mutate(r, pair, FORM_ALPHABET);
            if (!chance(r, 1)) body = bytes.concat(body, first ? bytes("") : bytes("&"), pair);
            if (chance(r, 1)) body = bytes.concat(body, "&", pair);
            first = false;
            from = to + 1;
        }
        if (chance(r, 2)) body = bytes.concat(body, oneOf(r, list("&", "&x=1", ";", "&grant_type=refresh_token")));
        if (chance(r, 2)) body = mutate(r, body, FORM_ALPHABET);
    }

    /// @dev A token request: the pinned request line, a head with the required
    ///      headers among others, a declared length matching the body unless edited, and a body.
    function tokenRequest(Rng memory r, bytes memory requestLine, bytes memory required, bytes memory body)
        internal
        pure
        returns (bytes memory)
    {
        // Without its CRLF: each line below begins with one, or with another end.
        bytes memory start = AttestationBuilder.slice(requestLine, 0, requestLine.length - 2);
        bytes memory head = chance(r, 98) ? start : mutate(r, start, HEAD_ALPHABET);

        // The required lines, in the profile's spelling or another.
        (bytes memory hostLine, bytes memory typeLine) = _requiredLines(required);
        bytes[] memory lines = new bytes[](9);
        uint256 n;
        if (!chance(r, 2)) lines[n++] = chance(r, 70) ? hostLine : _respellLine(r, hostLine);
        if (!chance(r, 2)) lines[n++] = chance(r, 70) ? typeLine : _respellLine(r, typeLine);
        if (!chance(r, 2)) {
            bytes memory declared = bytes(_decimal(body.length));
            if (chance(r, 3)) declared = oneOf(r, list("0", bytes.concat("0", declared), "12a", ""));
            else if (chance(r, 2)) declared = bytes(_decimal(body.length + 1));
            lines[n++] = headerLine(r, respell(r, "content-length"), declared);
        }
        if (chance(r, 50)) lines[n++] = "accept: application/json";
        if (chance(r, 50)) lines[n++] = "connection: close";
        uint256 extra = pick(r, 3);
        for (uint256 i = 0; i < extra && n < lines.length; ++i) {
            lines[n++] = headerLine(r, headerName(r), headerValue(r));
        }
        // Header order is not pinned.
        for (uint256 i = n; i > 1; --i) {
            uint256 j = pick(r, i);
            (lines[i - 1], lines[j]) = (lines[j], lines[i - 1]);
        }
        for (uint256 i = 0; i < n; ++i) {
            head = bytes.concat(head, eol(r), lines[i]);
        }
        bytes memory boundary = chance(r, 98) ? bytes("\r\n\r\n") : oneOf(r, list("\r\n", "\r\n\r\n\r\n", "\n\n"));
        return bytes.concat(head, boundary, body);
    }

    function _requiredLines(bytes memory required) private pure returns (bytes memory, bytes memory) {
        uint256 cut;
        while (!(required[cut] == "\r" && required[cut + 1] == "\n")) {
            ++cut;
        }
        return
            (AttestationBuilder.slice(required, 0, cut), AttestationBuilder.slice(required, cut + 2, required.length));
    }

    function _respellLine(Rng memory r, bytes memory line) private pure returns (bytes memory) {
        uint256 colon;
        while (line[colon] != ":") {
            ++colon;
        }
        bytes memory value = AttestationBuilder.slice(line, colon + 2, line.length);
        if (chance(r, 5)) value = headerValue(r);
        return headerLine(r, respell(r, AttestationBuilder.slice(line, 0, colon)), value);
    }

    function _decimal(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        bytes memory out;
        while (v != 0) {
            // Casting to uint8 is safe: `v % 10` is a single digit.
            // forge-lint: disable-next-line(unsafe-typecast)
            out = bytes.concat(bytes1(uint8(48 + (v % 10))), out);
            v /= 10;
        }
        return string(out);
    }

    // ─── Token response ─────────────────────────────────────────────

    /// @dev A token response revealing only the bearer's anchors, edited with
    ///      whitespace in the delimiter, a second revealed delimiter, a hidden quote or a gap.
    function tokenResponse(Rng memory r) internal pure returns (CeremonyAttestation.DirectionBlock memory, uint32) {
        bytes memory prefix = oneOf(r, list('"access_token":"', '"access_token" : "', '"access_token":\n"'));
        bytes memory head = bytes.concat(status(r), "\r\ncontent-type: application/json\r\n\r\n{");
        bytes memory decoy = chance(r, 10) ? bytes('"refresh_token":"R","access_token":"D",') : bytes("");
        bytes memory bearer = "gho_BEARER0123";
        bytes memory tail = chance(r, 90) ? bytes('","token_type":"bearer"}') : oneOf(r, list('"}', ' ","scope":""}'));
        bytes memory t = bytes.concat(head, decoy, prefix, bearer, tail);
        uint256 a = head.length + decoy.length;
        uint256 b = a + prefix.length;
        uint256 c = b + bearer.length;
        // A revealed decoy delimiter makes the framing ambiguous.
        uint8 decoyKind = chance(r, 50) ? REVEAL : COMMIT;
        CeremonyAttestation.DirectionBlock memory block_ = split(
            r,
            t,
            marks(head.length, a, b, c, c + 1),
            kinds6(COMMIT, decoyKind, REVEAL, COMMIT, REVEAL, COMMIT),
            chance(r, 20) ? 2 : 0
        );
        return (revealHead(r, t, block_), length(r, t));
    }

    // ─── Identity request ───────────────────────────────────────────

    /// @dev An identity request: the pinned request line and headers in any order,
    ///      one `authorization: Bearer` line with its value committed, the rest revealed.
    function identityRequest(Rng memory r, bytes memory requestLine, bytes memory hostLine)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory, uint32)
    {
        // Without its CRLF: each line below begins with one, or with another end.
        bytes memory start = AttestationBuilder.slice(requestLine, 0, requestLine.length - 2);
        bytes memory head = chance(r, 98) ? start : mutate(r, start, HEAD_ALPHABET);
        bytes memory tail = "";
        bool authorizationPlaced;
        uint256 n = 1 + pick(r, 5);
        uint256 hostAt = chance(r, 97) ? pick(r, n) : n;
        for (uint256 i = 0; i < n; ++i) {
            bytes memory line;
            if (i == hostAt) {
                line = chance(r, 80) ? hostLine : _respellLine(r, hostLine);
            } else if (chance(r, 4)) {
                line = headerLine(r, respell(r, "authorization"), oneOf(r, list("Bearer x", "Basic y")));
            } else if (chance(r, 75)) {
                line = headerLine(r, "accept", "application/json");
            } else {
                line = headerLine(r, headerName(r), headerValue(r));
            }
            if (!authorizationPlaced && (chance(r, 35) || i + 1 == n)) {
                authorizationPlaced = true;
                head = bytes.concat(
                    head,
                    eol(r),
                    chance(r, 96)
                        ? bytes("authorization: Bearer ")
                        : oneOf(r, list("authorization: bearer ", "Authorization: Bearer ", "authorization:Bearer "))
                );
                tail = bytes.concat(eol(r), line);
            } else if (authorizationPlaced) {
                tail = bytes.concat(tail, eol(r), line);
            } else {
                head = bytes.concat(head, eol(r), line);
            }
        }
        // Otherwise no head end, a second one, bytes after it, or a second
        // request after it.
        bytes memory end = chance(r, 92)
            ? bytes("\r\n\r\n")
            : oneOf(
                r,
                list(
                    "\r\n",
                    "\r\n\r\ncookie: a",
                    "\n\n",
                    "\r\n\r\nGET /2/users/me HTTP/1.1\r\nauthorization: Bearer y\r\n\r\n"
                )
            );
        tail = bytes.concat(tail, end);
        bytes memory bearer = chance(r, 98) ? bytes("TOKENTOKENTOKEN") : bytes("TOK\r\nEN");
        bytes memory t = bytes.concat(head, bearer, tail);
        uint256 s = head.length;
        uint256 e = s + bearer.length;
        CeremonyAttestation.DirectionBlock memory block_ =
            split(r, t, marks(s, e), kinds(REVEAL, COMMIT, REVEAL), chance(r, 30) ? 1 + pick(r, 3) : 0);
        return (block_, length(r, t));
    }

    // ─── Identity response ──────────────────────────────────────────

    /// @dev One identity member as libid-rs reveals it: the anchor, the value, and
    ///      its closing quote, or the `,` or `}` ending a bare integer.
    struct Member {
        bytes anchor;
        bytes value;
        bytes close;
    }

    /// @dev An anchor-only JSON response with two members, edited: whitespace,
    ///      decoys, quoting, moved value boundaries, cut anchors.
    function identityResponse(Rng memory r, bool integerId, bytes memory handleField)
        internal
        pure
        returns (CeremonyAttestation.DirectionBlock memory, uint32)
    {
        bytes memory ws = oneOf(r, list("", " ", "\n  ", "\t"));
        bool idFirst = chance(r, 50);
        Member memory id = idMember(r, integerId, ws, idFirst);
        Member memory handle = Member({
            anchor: abi.encodePacked('"', handleField, '"', ws, ":", ws, '"'),
            value: oneOf(r, list("alice", "Bob_1", "", "a b")),
            close: '"'
        });
        bytes memory decoy = chance(r, 10)
            ? oneOf(r, list('"name":"\\"id\\":\\"1\\"",', abi.encodePacked('"', handleField, '":"x",'), '"id":5,'))
            : bytes("");
        // A leading integer id closes on its own comma; anything else is followed by one.
        bytes memory sep = idFirst && integerId
            ? oneOf(r, list("", " ", "\n  "))
            : (chance(r, 85) ? oneOf(r, list(",", ", ", ",\n  ")) : oneOf(r, list(ws, "}", " ")));
        bytes memory tail = !idFirst && integerId ? bytes("}") : bytes.concat(ws, "}}");
        return members(
            r,
            bytes.concat(status(r), '\r\n\r\n{"data":{'),
            decoy,
            idFirst ? id : handle,
            sep,
            idFirst ? handle : id,
            tail,
            chance(r, 25) ? 1 + pick(r, 2) : 0
        );
    }

    /// @dev The id member: a JSON string for X, a bare integer for GitHub, or
    ///      sometimes the other platform's shape.
    function idMember(Rng memory r, bool integerId, bytes memory ws, bool first)
        internal
        pure
        returns (Member memory m)
    {
        bool quoted = integerId ? chance(r, 5) : !chance(r, 5);
        m.anchor = abi.encodePacked('"id"', ws, ":", ws, quoted ? bytes('"') : bytes(""));
        m.value = integerId
            ? (chance(r, 80) ? bytes("293919812") : oneOf(r, list("0", "007", "12 3")))
            : (chance(r, 80) ? bytes("1051915704843333634") : oneOf(r, list("", "7", "1 2")));
        if (quoted) m.close = '"';
        else m.close = first ? oneOf(r, list(",", " ,", ";")) : oneOf(r, list("}", "\n}", "]"));
    }

    /// @dev `head ‖ decoy ‖ first ‖ sep ‖ second ‖ tail`, laid out anchor-only,
    ///      sometimes mutated; `extra` cuts split a segment.
    function members(
        Rng memory r,
        bytes memory head,
        bytes memory decoy,
        Member memory first,
        bytes memory sep,
        Member memory second,
        bytes memory tail,
        uint256 extra
    ) internal pure returns (CeremonyAttestation.DirectionBlock memory, uint32) {
        bytes memory t = bytes.concat(
            head, decoy, first.anchor, first.value, first.close, sep, second.anchor, second.value, second.close, tail
        );
        uint256[] memory bounds = new uint256[](9);
        bounds[0] = head.length;
        bounds[1] = bounds[0] + decoy.length;
        bounds[2] = bounds[1] + first.anchor.length;
        bounds[3] = bounds[2] + first.value.length;
        bounds[4] = bounds[3] + first.close.length;
        bounds[5] = bounds[4] + sep.length;
        bounds[6] = bounds[5] + second.anchor.length;
        bounds[7] = bounds[6] + second.value.length;
        bounds[8] = bounds[7] + second.close.length;
        // A value that takes its closing byte, or leaves its last behind.
        if (chance(r, 5)) bounds[3] = chance(r, 50) ? bounds[3] + 1 : (bounds[3] == 0 ? 0 : bounds[3] - 1);
        if (chance(r, 5)) bounds[7] = chance(r, 50) ? bounds[7] + 1 : bounds[7] - 1;
        if (chance(r, 3)) t = mutate(r, t, '"{}:, \n0a');
        for (uint256 i = 0; i < bounds.length; ++i) {
            if (bounds[i] > t.length) bounds[i] = t.length;
            if (i > 0 && bounds[i] < bounds[i - 1]) bounds[i] = bounds[i - 1];
        }
        uint8[] memory segmentKinds = new uint8[](10);
        segmentKinds[0] = COMMIT;
        segmentKinds[1] = chance(r, 50) ? REVEAL : COMMIT;
        segmentKinds[2] = REVEAL;
        segmentKinds[3] = COMMIT;
        segmentKinds[4] = REVEAL;
        segmentKinds[5] = chance(r, 50) ? COMMIT : REVEAL;
        segmentKinds[6] = REVEAL;
        segmentKinds[7] = COMMIT;
        segmentKinds[8] = REVEAL;
        segmentKinds[9] = COMMIT;
        return (revealHead(r, t, split(r, t, bounds, segmentKinds, extra)), length(r, t));
    }
}

/// @notice The transcript checks beside their reference, for both notarized platforms.
abstract contract TranscriptTest is Test {
    XTranscripts internal x;
    GitHubTranscripts internal github;
    RefTranscripts internal refX;
    RefTranscripts internal refGitHub;
    LiveHelpers internal live;
    RefHelpers internal ref;

    bytes32 internal constant DIGEST = keccak256("digest");
    bytes32 internal constant NONCE = keccak256("nonce");

    function setUp() public {
        x = new XTranscripts();
        github = new GitHubTranscripts();
        refX = new RefTranscripts(false);
        refGitHub = new RefTranscripts(true);
        live = new LiveHelpers();
        ref = new RefHelpers();
    }

    /// @dev Both calls succeed with equal return data or revert with equal revert data.
    function _same(address a, bytes memory callA, address b, bytes memory callB) internal view returns (bool) {
        (bool okA, bytes memory retA) = a.staticcall(callA);
        (bool okB, bytes memory retB) = b.staticcall(callB);
        assertEq(okA, okB, "one implementation accepts what the other refuses");
        assertEq(retA, retB, "the implementations answer differently");
        return okA;
    }

    function _same(address a, address b, bytes memory call) internal view returns (bool) {
        return _same(a, call, b, call);
    }

    /// @dev Both accept the request, with the join of its revealed ranges, or refuse it alike.
    function _sameBearerHeaderRequest(CeremonyAttestation.DirectionBlock memory block_, uint32 len) internal view {
        if (!_same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireBearerHeaderRequest, (block_, len))))
        {
            return;
        }
        _same(
            address(live),
            abi.encodeCall(LiveHelpers.bearerHeaderRequestJoin, (block_, len)),
            address(ref),
            abi.encodeCall(RefHelpers.concatRevealed, (block_))
        );
    }
}

/// @notice Every transcript check the verifiers run, against its copy in
///         `TranscriptReference.sol`: equal results and equal revert data.
/// @dev Whole sessions per stage and profile also compare the order of checks;
///      each library helper is compared on its own.
contract TranscriptEquivalenceTest is TranscriptTest {
    using Gen for Gen.Rng;

    // ─── Whole sessions ─────────────────────────────────────────────

    function _tokenSession(Gen.Rng memory r, bool isGitHub)
        private
        pure
        returns (CeremonyAttestation.AttestedData memory data)
    {
        RefTranscript.Profile memory p = isGitHub ? RefTranscript.github() : RefTranscript.x();
        bytes memory body = r.tokenBody(p.tokenFields, CeremonyAuthorization.codeVerifier(DIGEST, NONCE));
        bytes memory request = r.tokenRequest(p.tokenRequestLine, p.tokenRequiredHeaders, body);
        if (r.chance(90)) {
            data.sent = Gen.layout(request, Gen.marks(0, request.length), Gen.kinds(Gen.REVEAL, Gen.REVEAL));
            // Casting to uint32 is safe: a generated request is a few hundred bytes.
            // forge-lint: disable-next-line(unsafe-typecast)
            data.sentTranscriptLength = r.chance(97) ? uint32(request.length) : r.length(request);
        } else {
            data.sent = r.split(request, new uint256[](0), Gen.kinds(Gen.REVEAL), 1 + r.pick(3));
            data.sentTranscriptLength = r.length(request);
        }
        (data.received, data.recvTranscriptLength) = r.tokenResponse();
    }

    function _identitySession(Gen.Rng memory r, bool isGitHub)
        private
        pure
        returns (CeremonyAttestation.AttestedData memory data)
    {
        RefTranscript.Profile memory p = isGitHub ? RefTranscript.github() : RefTranscript.x();
        (data.sent, data.sentTranscriptLength) = r.identityRequest(p.identityRequestLine, p.identityRequiredHeaders);
        (data.received, data.recvTranscriptLength) = r.identityResponse(p.idIsInteger, bytes(p.handleField));
    }

    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_xTokenSessionMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory call = abi.encodeCall(XTranscripts.tokenTranscript, (_tokenSession(r, false), DIGEST, NONCE));
        _same(address(x), address(refX), call);
    }

    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_gitHubTokenSessionMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory call = abi.encodeCall(XTranscripts.tokenTranscript, (_tokenSession(r, true), DIGEST, NONCE));
        _same(address(github), address(refGitHub), call);
    }

    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_xIdentitySessionMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory call = abi.encodeCall(XTranscripts.identityTranscript, (_identitySession(r, false)));
        _same(address(x), address(refX), call);
    }

    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_gitHubIdentitySessionMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory call = abi.encodeCall(XTranscripts.identityTranscript, (_identitySession(r, true)));
        _same(address(github), address(refGitHub), call);
    }

    // ─── Library helpers ────────────────────────────────────────────

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_crlfLineEndingsMatchReference(uint256 seed, bytes memory raw) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory data = r.chance(50) ? raw : r.soup("\r\n \ta:", 40);
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireCrlfLineEndings, (data)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_headerNormalizationMatchesReference(uint256 seed, bytes memory raw) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory data = r.chance(50) ? raw : r.soup("AZaz@[`{ \t\r\n:", 70);
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.normalizeHeaderBytes, (data)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_jsonNormalizationMatchesReference(uint256 seed, bytes memory raw) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory data = r.chance(30) ? raw : r.soup(' \t\r\n:,{}[]"a1', 70);
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.normalizeJsonBytes, (data)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_formReadsMatchReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory names = r.oneOf(
            Gen.list(
                bytes("grant_type&client_id&code&redirect_uri&code_verifier"),
                "client_id&code&redirect_uri&code_verifier&client_secret",
                r.soup("ab_&", 8),
                "a&a"
            )
        );
        bytes memory body =
            r.chance(60) ? r.tokenBody(names, "5teBDl6cz4U77aFweV5PbMhBJ_lEFv6LLNKzqnDI5lo") : r.soup("ab_=&%2F+;", 30);
        string memory name = string(r.oneOf(Gen.list("client_id", "code_verifier", "grant_type", r.soup("ab_", 3))));
        bool exact = _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireExactForm, (body, names)));
        // On an exact body, `valueOf` matches the reference's `formField`, errors included.
        if (exact) {
            _same(
                address(live),
                abi.encodeCall(LiveHelpers.exactFormValue, (body, names, name)),
                address(ref),
                abi.encodeCall(RefHelpers.formField, (body, name))
            );
        }
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_occurrencesMatchReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory haystack = r.soup('ab"', 90);
        bytes memory needle = r.soup('ab"', 40);
        if (r.chance(50) && haystack.length != 0) {
            // A needle cut from the haystack, so it is found at least once.
            uint256 from = r.pick(haystack.length);
            needle = AttestationBuilder.slice(haystack, from, from + r.pick(haystack.length - from + 1));
        }
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.occurrences, (haystack, needle)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_serializerSafetyMatchesReference(uint256 seed, bytes memory raw) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory value = r.chance(50) ? raw : r.soup("Az09*._-+%/ ", 20);
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.isSerializerSafe, (value)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_revealedJoinMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bytes memory t = r.soup("abc\r\n", 60);
        CeremonyAttestation.DirectionBlock memory block_ =
            r.split(t, new uint256[](0), Gen.kinds(Gen.REVEAL), r.pick(6));
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.concatRevealed, (block_)));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_bearerHeaderRequestMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        (CeremonyAttestation.DirectionBlock memory block_, uint32 len) =
            r.identityRequest("GET /2/users/me ", "host: api.x.com");
        _sameBearerHeaderRequest(block_, len);
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_framedCommitmentMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        (CeremonyAttestation.DirectionBlock memory block_,) = r.tokenResponse();
        _same(
            address(live),
            address(ref),
            abi.encodeCall(LiveHelpers.requireFramedCommitment, (block_, '"access_token":"', '"'))
        );
    }

    /// @dev The id's integer framing, on GitHub-shaped responses.
    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_framedIntegerMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        (CeremonyAttestation.DirectionBlock memory block_,) = r.identityResponse(true, "login");
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireFramedInteger, (block_, '"id":')));
    }

    /// @dev The string framing on the same responses' handle, and on X's.
    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_framedValueMatchesReference(uint256 seed) public view {
        Gen.Rng memory r = Gen.Rng(seed);
        bool integerId = r.chance(50);
        bytes memory handleField = integerId ? bytes("login") : bytes("username");
        (CeremonyAttestation.DirectionBlock memory block_,) = r.identityResponse(integerId, handleField);
        bytes memory prefix = abi.encodePacked('"', handleField, '":"');
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireFramedCommitment, (block_, prefix, '"')));
        _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireFramedCommitment, (block_, '"id":"', '"')));
    }

    /// @dev The generators produce framings both sides accept.
    function test_theFramingGeneratorsAcceptOften() public {
        uint256 runs = 300;
        uint256[5] memory accepted;
        for (uint256 seed = 0; seed < runs; ++seed) {
            // One call per seed, so each seed's memory is released with its frame.
            bool[5] memory outcome = this.framingOutcomes(seed);
            for (uint256 i = 0; i < 5; ++i) {
                if (outcome[i]) ++accepted[i];
            }
        }
        string[5] memory names = [
            "framed commitment accepted, of 300",
            "framed integer accepted, of 300",
            "framed handle accepted, of 300",
            "X identity session accepted, of 300",
            "GitHub identity session accepted, of 300"
        ];
        for (uint256 i = 0; i < 5; ++i) {
            emit log_named_uint(names[i], accepted[i]);
            assertGt(accepted[i], i < 3 ? runs / 5 : runs / 10, names[i]);
        }
    }

    /// @dev Which framings and identity sessions one seed's transcripts pass, both
    ///      implementations agreeing.
    function framingOutcomes(uint256 seed) external view returns (bool[5] memory outcome) {
        Gen.Rng memory r = Gen.Rng(seed);
        (CeremonyAttestation.DirectionBlock memory token,) = r.tokenResponse();
        outcome[0] = _same(
            address(live),
            address(ref),
            abi.encodeCall(LiveHelpers.requireFramedCommitment, (token, '"access_token":"', '"'))
        );
        (CeremonyAttestation.DirectionBlock memory gh,) = r.identityResponse(true, "login");
        outcome[1] = _same(address(live), address(ref), abi.encodeCall(LiveHelpers.requireFramedInteger, (gh, '"id":')));
        outcome[2] = _same(
            address(live), address(ref), abi.encodeCall(LiveHelpers.requireFramedCommitment, (gh, '"login":"', '"'))
        );
        outcome[3] = _same(
            address(x), address(refX), abi.encodeCall(XTranscripts.identityTranscript, (_identitySession(r, false)))
        );
        outcome[4] = _same(
            address(github),
            address(refGitHub),
            abi.encodeCall(XTranscripts.identityTranscript, (_identitySession(r, true)))
        );
    }

    // ─── The byte search ────────────────────────────────────────────

    /// @dev The bounded `indexOfByte` against a byte loop over `[from, end)`.
    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_boundedIndexOfByteMatchesAByteLoop(uint256 seed, bytes memory data, uint256 from, uint256 end)
        public
        pure
    {
        Gen.Rng memory r = Gen.Rng(seed);
        if (r.chance(50)) data = r.soup("ab\r\n\x00\xff", 100);
        end = bound(end, 0, data.length);
        from = bound(from, 0, end + 40);
        bytes1 b = data.length != 0 && r.chance(70) ? data[r.pick(data.length)] : bytes1(uint8(r.pick(256)));
        uint256 expected = end;
        for (uint256 i = from; i < end; ++i) {
            if (data[i] == b) {
                expected = i;
                break;
            }
        }
        assertEq(CeremonyFields.indexOfByte(data, from, end, b), expected);
    }

    /// @dev A byte at or past `end` is never found, even inside the array.
    /// forge-config: default.fuzz.runs = 3000
    function testFuzz_boundedIndexOfByteStopsAtEnd(uint256 seed, uint256 length, uint256 end) public pure {
        Gen.Rng memory r = Gen.Rng(seed);
        length = bound(length, 0, 100);
        end = bound(end, 0, length);
        bytes1 b = bytes1(uint8(r.pick(256)));
        bytes memory data = new bytes(length);
        for (uint256 i = 0; i < length; ++i) {
            data[i] = i < end ? bytes1(uint8(b) ^ 0x01) : b;
        }
        assertEq(CeremonyFields.indexOfByte(data, 0, end, b), end);
    }

    /// @dev Lines without a colon each cost the same, however many follow.
    function test_colonlessHeaderLinesCostLinearGas() public {
        uint256 few = _identityHeadGas(200);
        uint256 many = _identityHeadGas(800);
        assertLt(many, few * 5, "four times the lines must cost under five times the gas");
    }

    function _identityHeadGas(uint256 lines) private returns (uint256 used) {
        Gen.Rng memory r = Gen.Rng(uint256(keccak256("colonless")));
        RefTranscript.Profile memory p = RefTranscript.x();
        bytes memory head = p.identityRequestLine;
        for (uint256 i = 0; i < lines; ++i) {
            head = bytes.concat(head, "x\r\n");
        }
        head = bytes.concat(head, "authorization: Bearer ");
        bytes memory t = bytes.concat(head, "TOKENTOKENTOKEN", "\r\naccept: application/json\r\n\r\n");
        CeremonyAttestation.AttestedData memory data;
        data.sent =
            r.split(t, Gen.marks(head.length, head.length + 15), Gen.kinds(Gen.REVEAL, Gen.COMMIT, Gen.REVEAL), 0);
        data.sentTranscriptLength = uint32(t.length);
        (data.received, data.recvTranscriptLength) = r.identityResponse(p.idIsInteger, bytes(p.handleField));
        bytes memory call = abi.encodeCall(XTranscripts.identityTranscript, (data));
        uint256 before = gasleft();
        (bool ok,) = address(x).call{gas: 30_000_000}(call);
        used = before - gasleft();
        ok;
    }

    /// @dev `indexOfByte` against a byte loop, at every alignment.
    /// forge-config: default.fuzz.runs = 5000
    function testFuzz_indexOfByteMatchesAByteLoop(uint256 seed, bytes memory data, uint256 from) public pure {
        Gen.Rng memory r = Gen.Rng(seed);
        if (r.chance(50)) data = r.soup("ab\r\n\x00\xff", 100);
        from = bound(from, 0, data.length + 40);
        bytes1 b = data.length != 0 && r.chance(70) ? data[r.pick(data.length)] : bytes1(uint8(r.pick(256)));
        uint256 expected = data.length;
        for (uint256 i = from; i < data.length; ++i) {
            if (data[i] == b) {
                expected = i;
                break;
            }
        }
        assertEq(CeremonyFields.indexOfByte(data, from, b), expected);
    }

    /// @dev A byte equal to `b` just past the end, in the word the search reads, is not found.
    /// forge-config: default.fuzz.runs = 5000
    function testFuzz_indexOfByteIgnoresBytesPastTheEnd(uint256 seed, uint256 length, uint256 from) public pure {
        Gen.Rng memory r = Gen.Rng(seed);
        length = bound(length, 0, 70);
        from = bound(from, 0, length + 1);
        bytes1 b = bytes1(uint8(r.pick(256)));
        bytes memory data = new bytes(length + 40);
        for (uint256 i = 0; i < data.length; ++i) {
            data[i] = i < length && r.chance(90) ? bytes1(uint8(b) ^ 0x01) : b;
        }
        assembly ("memory-safe") {
            mstore(data, length)
        }
        uint256 expected = length;
        for (uint256 i = from; i < length; ++i) {
            if (data[i] == b) {
                expected = i;
                break;
            }
        }
        assertEq(CeremonyFields.indexOfByte(data, from, b), expected);
    }

    // ─── The form alphabet, a word at a time ────────────────────────

    function _passesThrough(uint256 b) private pure returns (bool) {
        return (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || b == 0x2a
            || b == 0x2d || b == 0x2e || b == 0x5f;
    }

    /// @dev What `serializerUnsafeBytes` should mark in `word`: 0x80 in
    ///      each byte outside the set, byte by byte.
    function _escapedBytes(uint256 word) private pure returns (uint256 marked) {
        for (uint256 k = 0; k < 32; ++k) {
            if (!_passesThrough(uint8(bytes32(word)[k]))) marked |= uint256(0x80) << (8 * (31 - k));
        }
    }

    /// @dev Every byte value in every position, beside neighbours in and outside the
    ///      set: no byte's answer leaks into the next.
    function test_serializerUnsafeBytesMarksExactlyTheBytesOutsideTheSet() public pure {
        uint8[4] memory fillers = [0x61, 0x3b, 0x00, 0xff];
        for (uint256 f = 0; f < fillers.length; ++f) {
            uint256 filler = uint256(fillers[f]) * (type(uint256).max / 0xff);
            for (uint256 v = 0; v < 256; ++v) {
                for (uint256 k = 0; k < 32; ++k) {
                    uint256 shift = 8 * (31 - k);
                    uint256 word = (filler & ~(uint256(0xff) << shift)) | (v << shift);
                    assertEq(CeremonyFields.serializerUnsafeBytes(word), _escapedBytes(word));
                }
            }
        }
    }

    /// forge-config: default.fuzz.runs = 5000
    function testFuzz_serializerUnsafeBytesMatchesAByteTest(uint256 word) public pure {
        assertEq(CeremonyFields.serializerUnsafeBytes(word), _escapedBytes(word));
    }

    // ─── The real sessions ──────────────────────────────────────────

    /// @dev The session records libid-rs produces, stage by stage.
    function test_theLibidRsSessionsMatchReference() public view {
        _real("contracts/ceremony/test/fixtures/x-ceremony-session.json", address(x), address(refX));
        _real("contracts/ceremony/test/fixtures/github-ceremony-session.json", address(github), address(refGitHub));
    }

    /// @dev The token session and identity request of the two captured ceremonies.
    function test_theRealSessionsMatchReference() public view {
        _realRequests("contracts/ceremony/test/fixtures/x-ceremony-real.json", address(x), address(refX));
        _realRequests("contracts/ceremony/test/fixtures/github-ceremony-real.json", address(github), address(refGitHub));
    }

    /// @dev The captured ceremonies' identity responses, anchors revealed.
    function test_theRealIdentityResponsesMatchReference() public view {
        _real("contracts/ceremony/test/fixtures/x-ceremony-real.json", address(x), address(refX));
        _real("contracts/ceremony/test/fixtures/github-ceremony-real.json", address(github), address(refGitHub));
    }

    function _real(string memory path, address live_, address ref_) private view {
        string memory json = vm.readFile(path);
        _realRequests(path, live_, ref_);
        CeremonyAttestation.AttestedData memory identity =
            this.decode(AttestationBuilder.fixtureSession(json, ".identity").attestedData);
        assertTrue(_same(live_, ref_, abi.encodeCall(XTranscripts.identityTranscript, (identity))));
    }

    /// @dev Both implementations accept the token session and identity request and return the same.
    function _realRequests(string memory path, address live_, address ref_) private view {
        string memory json = vm.readFile(path);
        CeremonyAttestation.AttestedData memory token =
            this.decode(AttestationBuilder.fixtureSession(json, ".token").attestedData);
        CeremonyAttestation.AttestedData memory identity =
            this.decode(AttestationBuilder.fixtureSession(json, ".identity").attestedData);
        bytes32 digest = vm.parseJsonBytes32(json, ".authorization_digest");
        bytes32 nonce = vm.parseJsonBytes32(json, ".authorization_nonce");
        assertTrue(
            _same(live_, ref_, abi.encodeCall(XTranscripts.tokenTranscript, (token, digest, nonce))),
            "the token session is refused"
        );
        assertTrue(
            _same(live_, ref_, abi.encodeCall(XTranscripts.identityRequest, (identity))),
            "the identity request is refused"
        );
    }

    function decode(bytes calldata data) external pure returns (CeremonyAttestation.AttestedData memory) {
        return CeremonyAttestation.decode(data);
    }
}
