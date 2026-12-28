// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {CeremonyAttestation} from "../CeremonyAttestation.sol";
import {AttestationBuilder} from "./AttestationBuilder.sol";

/// @notice Every integer the record decoder reads: a 4- or 8-byte big-endian
///         field at any value, in any shape of record, and on the real
///         captured sessions.
contract CeremonyAttestationIntegersTest is Test {
    string constant GITHUB_REAL = "contracts/ceremony/test/fixtures/github-ceremony-real.json";
    string constant X_REAL = "contracts/ceremony/test/fixtures/x-ceremony-real.json";

    /// Decoding the real GitHub session's token record stays under this: 16,028
    /// gas reading one word per integer, 35,994 reading one byte per loop turn.
    uint256 constant REAL_TOKEN_DECODE_GAS = 20_000;

    function decode(bytes calldata data) external pure returns (CeremonyAttestation.AttestedData memory) {
        return CeremonyAttestation.decode(data);
    }

    /// The gas `decode` spends on `data`, inside this frame.
    function decodeGas(bytes calldata data) external view returns (uint256 used, uint64 createdAt) {
        uint256 left = gasleft();
        createdAt = CeremonyAttestation.decode(data).createdAt;
        used = left - gasleft();
    }

    /// Every field at any value, with up to four revealed ranges and four
    /// commitments per direction: the format's widths and offsets in every
    /// count the records take.
    function testFuzz_readsEveryFieldAtAnyValue(
        bytes32 authorityId,
        uint64 createdAt,
        uint32 base,
        uint8 revealed,
        uint8 committed,
        uint32 received
    ) public view {
        revealed = uint8(bound(revealed, 0, 4));
        committed = uint8(bound(committed, 0, 4));
        // Each span takes at most 3 bytes; the last ends at most 24 past `base`.
        base = uint32(bound(base, 0, type(uint32).max - 24));

        AttestationBuilder.Direction memory sent = _spans(base, revealed, committed);
        AttestationBuilder.Direction memory recv;
        recv.revealed = new AttestationBuilder.Range[](0);
        recv.commitments = new AttestationBuilder.Commitment[](0);
        recv.length = received;

        bytes memory record = AttestationBuilder.encode(authorityId, createdAt, sent, recv);
        CeremonyAttestation.AttestedData memory a = this.decode(record);

        assertEq(a.authorityId, authorityId);
        assertEq(a.createdAt, createdAt);
        assertEq(a.sentTranscriptLength, sent.length);
        assertEq(a.recvTranscriptLength, received);
        assertEq(keccak256(_encoded(a)), keccak256(record), "the decoded record encodes back to its bytes");
    }

    /// The last integer of a record whose final field is a count reads none of
    /// the calldata after the record.
    function test_readsNoByteAfterTheRecord() public view {
        AttestationBuilder.Direction memory sent = _spans(type(uint32).max - 24, 2, 2);
        AttestationBuilder.Direction memory recv;
        recv.revealed = new AttestationBuilder.Range[](0);
        recv.commitments = new AttestationBuilder.Commitment[](0);
        bytes memory record = AttestationBuilder.encode(bytes32(0), type(uint64).max, sent, recv);

        // `decode(record)` followed by 32 bytes of 0xff where ABI padding sits.
        bytes memory call = abi.encodePacked(
            this.decode.selector, uint256(0x20), uint256(record.length), record, bytes32(type(uint256).max)
        );
        (bool ok, bytes memory out) = address(this).staticcall(call);
        assertTrue(ok, "the record decodes");
        CeremonyAttestation.AttestedData memory a = abi.decode(out, (CeremonyAttestation.AttestedData));
        assertEq(a.received.commitments.length, 0, "the closing count is zero, not the bytes after it");
        assertEq(keccak256(_encoded(a)), keccak256(record));
    }

    /// A record cut inside its closing count is truncated: the integer read
    /// refuses a field that ends past the record, whatever calldata follows.
    function test_refusesARecordCutInsideAnInteger() public {
        AttestationBuilder.Direction memory sent = _spans(0, 1, 1);
        AttestationBuilder.Direction memory recv;
        recv.revealed = new AttestationBuilder.Range[](0);
        recv.commitments = new AttestationBuilder.Commitment[](0);
        bytes memory record = AttestationBuilder.encode(bytes32(0), 0, sent, recv);

        bytes memory cut = new bytes(record.length - 1);
        for (uint256 i = 0; i < cut.length; ++i) {
            cut[i] = record[i];
        }
        vm.expectRevert(CeremonyAttestation.Truncated.selector);
        this.decode(cut);
    }

    /// A revealed count larger than the bytes after it can hold is truncated,
    /// refused for less gas than decoding a real record.
    function test_refusesARevealedCountItsBytesCannotHold() public {
        vm.expectRevert(CeremonyAttestation.Truncated.selector);
        this.decode{gas: REAL_TOKEN_DECODE_GAS}(_counts(uint64(1) << 32, 0));
    }

    /// A commitment count larger than the bytes after it can hold is
    /// truncated, refused for less gas than decoding a real record.
    function test_refusesACommitmentCountItsBytesCannotHold() public {
        vm.expectRevert(CeremonyAttestation.Truncated.selector);
        this.decode{gas: REAL_TOKEN_DECODE_GAS}(_counts(0, uint64(1) << 32));
    }

    /// A count whose entries fit but leave one byte too few for what follows
    /// them is truncated, refused for less gas than decoding a real record.
    ///
    /// Breaks: drop `COUNT_LEN +` at the revealed count, pass 0 at the
    /// commitment count, or pass 0 for the sent direction.
    function test_refusesACountThatLeavesNoRoomForWhatFollows() public {
        bytes memory head = abi.encodePacked(bytes32(0), uint64(0), uint32(0), uint32(0));
        uint64 entries = 128;
        bytes[3] memory records = [
            // The sent ranges: their direction's second count and the received direction's two follow.
            abi.encodePacked(head, entries, new bytes(entries * 12 + 23)),
            // The sent commitments: the received direction's two counts follow.
            abi.encodePacked(head, uint64(0), entries, new bytes(entries * 40 + 15)),
            // The received ranges: their direction's second count follows.
            abi.encodePacked(head, uint64(0), uint64(0), entries, new bytes(entries * 12 + 7))
        ];
        for (uint256 i = 0; i < records.length; ++i) {
            vm.expectRevert(CeremonyAttestation.Truncated.selector);
            this.decode{gas: REAL_TOKEN_DECODE_GAS}(records[i]);
        }
    }

    /// Both directions of both records of each real session decode to fields
    /// that encode back to the signed bytes.
    function test_realSessionsEncodeBackToTheirBytes() public view {
        string[2] memory sessions = [GITHUB_REAL, X_REAL];
        string[2] memory records = [".token.attested_data", ".identity.attested_data"];
        for (uint256 s = 0; s < sessions.length; ++s) {
            string memory json = vm.readFile(sessions[s]);
            for (uint256 r = 0; r < records.length; ++r) {
                bytes memory record = vm.parseJsonBytes(json, records[r]);
                assertEq(keccak256(_encoded(this.decode(record))), keccak256(record), records[r]);
            }
        }
    }

    function test_decodesARealTokenRecordUnderItsGasBound() public view {
        bytes memory record = vm.parseJsonBytes(vm.readFile(GITHUB_REAL), ".token.attested_data");
        (uint256 used,) = this.decodeGas(record);
        assertLe(used, REAL_TOKEN_DECODE_GAS);
    }

    /// `revealed` one-byte ranges then `committed` two-byte commitments from
    /// `base`, one byte apart, so starts and ends carry `base`'s high bytes.
    function _spans(uint32 base, uint8 revealed, uint8 committed)
        private
        pure
        returns (AttestationBuilder.Direction memory d)
    {
        d.revealed = new AttestationBuilder.Range[](revealed);
        d.commitments = new AttestationBuilder.Commitment[](committed);
        uint32 at = base;
        for (uint256 i = 0; i < revealed; ++i) {
            d.revealed[i] = AttestationBuilder.Range({start: at, value: abi.encodePacked(bytes1(uint8(0xa0 + i)))});
            at += 2;
        }
        for (uint256 i = 0; i < committed; ++i) {
            d.commitments[i] =
                AttestationBuilder.Commitment({start: at, end: at + 2, value: keccak256(abi.encodePacked(at))});
            at += 3;
        }
        d.length = at;
    }

    /// A record whose sent direction declares `revealed` ranges and
    /// `committed` commitments and holds none, then an empty received
    /// direction.
    function _counts(uint64 revealed, uint64 committed) private pure returns (bytes memory) {
        return abi.encodePacked(bytes32(0), uint64(0), uint32(0), uint32(0), revealed, committed, uint64(0), uint64(0));
    }

    /// `a` through the encoder the notary's format follows.
    function _encoded(CeremonyAttestation.AttestedData memory a) private pure returns (bytes memory) {
        return AttestationBuilder.encode(
            a.authorityId,
            a.createdAt,
            _direction(a.sent, a.sentTranscriptLength),
            _direction(a.received, a.recvTranscriptLength)
        );
    }

    function _direction(CeremonyAttestation.DirectionBlock memory b, uint32 length)
        private
        pure
        returns (AttestationBuilder.Direction memory d)
    {
        d.length = length;
        d.revealed = new AttestationBuilder.Range[](b.revealed.length);
        for (uint256 i = 0; i < b.revealed.length; ++i) {
            d.revealed[i] = AttestationBuilder.Range({start: b.revealed[i].start, value: b.revealed[i].value});
        }
        d.commitments = new AttestationBuilder.Commitment[](b.commitments.length);
        for (uint256 i = 0; i < b.commitments.length; ++i) {
            d.commitments[i] = AttestationBuilder.Commitment({
                start: b.commitments[i].start, end: b.commitments[i].end, value: b.commitments[i].commitment
            });
        }
    }
}
