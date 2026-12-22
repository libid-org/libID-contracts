// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice `HandleEscrow`'s `Deposited` and `Forwarded` before they logged a `source`, which
///         proxies upgraded from that code still hold. A log reader decodes these beside
///         `HandleEscrow`'s own.
interface IHandleEscrowLegacyEvents {
    /// @notice `sender` escrowed value for a node nobody holds, under `round`.
    ///         `amount` is what arrived; `sender`'s whole contribution is
    ///         refundable from `refundableAt` until the round's claim.
    event Deposited(
        bytes32 indexed handleNode,
        address indexed token,
        address indexed sender,
        uint256 round,
        uint256 amount,
        uint64 refundableAt
    );

    /// @notice `sender`'s deposit for a held node was paid straight to `holder`.
    ///         `amount` was asked for; `received` is what the holder gained.
    event Forwarded(
        bytes32 indexed handleNode,
        address indexed token,
        address indexed sender,
        address holder,
        uint256 amount,
        uint256 received
    );
}
