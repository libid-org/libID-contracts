// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";

import {HandleEscrow, NATIVE_TOKEN} from "../escrow/HandleEscrow.sol";
import {IBindFeeReceiver} from "../identity/IBindFeeReceiver.sol";
import {IIdentityRegistry} from "../identity/IIdentityRegistry.sol";

/// @title ReferralSplitterV2 - a bind's service fee, shared with the handle that referred it.
/// @notice The registry's `bindWithFeeCall` pays here either `fee` or `WAIVED`;
///         any other amount reverts the bind. At `fee`, with a referral in
///         `feeData`, `shareBps` of the fee goes to the referrer's handle node
///         through the escrow: to its holder, or held until somebody binds it.
///         The rest, a waived fee, and any share that cannot be delivered go to
///         `treasury`. Every bind through it logs one `BindFee`.
/// @dev UUPS behind an ERC-1967 proxy; the owner upgrades. Holds no balance
///      between transactions. Its escrow contributions are the shares of nodes
///      nobody held yet, held until each node's holder claims them.
contract ReferralSplitterV2 is IBindFeeReceiver, Initializable, UUPSUpgradeable, Ownable2StepUpgradeable {
    /// @notice What a bind's fee did for its referrer.
    enum Outcome {
        /// Deposited with the escrow, which logs `Forwarded` or `Deposited` with this contract as `sender`;
        /// a zero `shareBps` delivers a share of 0.
        Paid,
        /// The binder holds the referrer's node; the treasury took the share.
        SelfReferral,
        /// The deposit reverted: the escrow or the holder refused the share, or the holder used up the gas; the
        /// treasury took the share.
        Refused,
        /// The bind paid `WAIVED`, which carries no share; the treasury took it.
        Waived,
        /// `feeData` named no referrer; the treasury took the fee.
        NoReferral
    }

    /// @notice The amount a bind pays when its link fee is waived: the registry refuses a fee of 0.
    uint256 public constant WAIVED = 1;

    uint16 private constant WHOLE = 10_000;

    /// @notice The registry whose binds pay here. Only it may call `onBindFee`.
    /// @custom:oz-upgrades-unsafe-allow state-variable-immutable
    IIdentityRegistry public immutable REGISTRY;

    /// @notice The escrow that holds a share for a node nobody holds.
    /// @custom:oz-upgrades-unsafe-allow state-variable-immutable
    HandleEscrow public immutable ESCROW;

    /// @custom:storage-location erc7201:libid.storage.ReferralSplitter
    struct ReferralSplitterStorage {
        /// Where every part of a fee that is not a delivered share goes.
        address treasury;
        /// The referrer's part of a fee, in basis points.
        uint16 shareBps;
        /// What a bind through the splitter pays when its fee is not waived.
        uint256 fee;
    }

    // keccak256(abi.encode(uint256(keccak256("libid.storage.ReferralSplitter")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant REFERRAL_SPLITTER_STORAGE =
        0x4305b6e959ed5973d3f92ace9a91173f788f78f595c7d3412f10b9034a155e00;

    /// @dev Fields may only be appended on upgrade.
    function _s() private pure returns (ReferralSplitterStorage storage $) {
        assembly {
            $.slot := REFERRAL_SPLITTER_STORAGE
        }
    }

    // ─── Events ─────────────────────────────────────────────────────

    /// @notice A bind paid through the splitter. `paid` is what it sent and `fee`
    ///         the list fee at this block; `share` is what the referrer was due,
    ///         and `outcome` what became of it. With no referrer the node and
    ///         platform of the referrer are zero.
    event BindFee(
        bytes32 indexed referrerNode,
        address indexed binder,
        bytes32 indexed sessionId,
        bytes32 referrerPlatformId,
        bytes32 platformId,
        bytes32 handleNode,
        uint256 paid,
        uint256 fee,
        uint256 share,
        Outcome outcome
    );

    event ShareSet(uint16 shareBps);
    event TreasurySet(address treasury);
    event FeeSet(uint256 fee);

    // ─── Errors ─────────────────────────────────────────────────────

    error ZeroAddress();
    /// The escrow resolves nodes through another registry.
    error EscrowOfAnotherRegistry(address escrowRegistry);
    /// `onBindFee` came from somebody other than the registry.
    error NotRegistry(address caller);
    /// `onBindFee` carried a value other than `fee` or `WAIVED`.
    error WrongBindFee(uint256 required, uint256 provided);
    /// `feeData` is neither empty nor `abi.encode(bytes32 referrerPlatformId, bytes32 referrerNode)`.
    error BadFeeData(uint256 length);
    /// The treasury refused its part, which reverts the bind.
    error TreasuryRefused(address treasury, uint256 amount);
    error BadTreasury(address treasury);
    error ShareAboveWhole(uint16 shareBps);
    /// A fee at or below `WAIVED` could not be told from a waived one.
    error FeeNotAboveWaived(uint256 fee);
    error RenounceDisabled();

    // ─── Setup ──────────────────────────────────────────────────────

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(IIdentityRegistry registry, HandleEscrow escrow) {
        if (address(registry) == address(0) || address(escrow) == address(0)) revert ZeroAddress();
        if (address(escrow.registry()) != address(registry)) {
            revert EscrowOfAnotherRegistry(address(escrow.registry()));
        }
        REGISTRY = registry;
        ESCROW = escrow;
        _disableInitializers();
    }

    /// @dev The owner is an argument, so a deploy through a factory names it.
    function initialize(address owner_, address treasury_, uint16 shareBps_, uint256 fee_) external initializer {
        __Ownable_init(owner_);
        __Ownable2Step_init();
        _setTreasury(treasury_);
        _setShare(shareBps_);
        _setFee(fee_);
    }

    // ─── Settings ───────────────────────────────────────────────────

    /// @notice Where every part of a fee that is not a delivered share goes.
    function treasury() external view returns (address) {
        return _s().treasury;
    }

    /// @notice The referrer's part of a fee, in basis points.
    function shareBps() external view returns (uint16) {
        return _s().shareBps;
    }

    /// @notice What a bind through the splitter pays when its fee is not waived.
    function fee() external view returns (uint256) {
        return _s().fee;
    }

    function setTreasury(address treasury_) external onlyOwner {
        _setTreasury(treasury_);
    }

    /// @notice Up to 10,000, the whole fee.
    function setShare(uint16 shareBps_) external onlyOwner {
        _setShare(shareBps_);
    }

    /// @notice Above `WAIVED`.
    function setFee(uint256 fee_) external onlyOwner {
        _setFee(fee_);
    }

    function _setTreasury(address treasury_) private {
        if (treasury_ == address(0) || treasury_ == address(this)) revert BadTreasury(treasury_);
        _s().treasury = treasury_;
        emit TreasurySet(treasury_);
    }

    function _setShare(uint16 shareBps_) private {
        if (shareBps_ > WHOLE) revert ShareAboveWhole(shareBps_);
        _s().shareBps = shareBps_;
        emit ShareSet(shareBps_);
    }

    function _setFee(uint256 fee_) private {
        if (fee_ <= WAIVED) revert FeeNotAboveWaived(fee_);
        _s().fee = fee_;
        emit FeeSet(fee_);
    }

    // ─── Splitting ──────────────────────────────────────────────────

    /// @inheritdoc IBindFeeReceiver
    /// @dev `feeData` is empty for no referral, or `abi.encode(referrerPlatformId,
    ///      referrerNode)`. A waived fee names its referrer like a paid one and
    ///      carries no share.
    function onBindFee(
        address binder,
        bytes32 platformId,
        bytes32 handleNode,
        bytes32 sessionId,
        bytes calldata feeData
    ) external payable returns (bytes4) {
        if (msg.sender != address(REGISTRY)) revert NotRegistry(msg.sender);
        uint256 listed = _s().fee;
        if (msg.value != listed && msg.value != WAIVED) revert WrongBindFee(listed, msg.value);
        if (feeData.length != 0 && feeData.length != 64) revert BadFeeData(feeData.length);

        (bytes32 referrerPlatformId, bytes32 referrerNode) =
            feeData.length == 0 ? (bytes32(0), bytes32(0)) : abi.decode(feeData, (bytes32, bytes32));
        uint256 share;
        Outcome outcome;
        if (msg.value == WAIVED) {
            outcome = Outcome.Waived;
        } else if (feeData.length == 0) {
            outcome = Outcome.NoReferral;
        } else {
            share = msg.value * _s().shareBps / WHOLE;
            outcome = _deliver(binder, referrerPlatformId, referrerNode, share);
        }
        emit BindFee(
            referrerNode,
            binder,
            sessionId,
            referrerPlatformId,
            platformId,
            handleNode,
            msg.value,
            listed,
            share,
            outcome
        );
        _payTreasury(outcome == Outcome.Paid ? msg.value - share : msg.value);
        return IBindFeeReceiver.onBindFee.selector;
    }

    /// @dev Deposits the share unless the binder holds the referrer's node or the
    ///      share is zero. A reverted deposit loses the share to the treasury and
    ///      the bind goes on.
    ///      The deposit gets all the gas left but 1/64, and that 1/64 must pay for
    ///      the log and the treasury, or the bind reverts. At the lowest gas limit
    ///      a bind succeeds at, which a dry run returns, a holder that accepts the
    ///      share within the gas it got is paid, and one that needs more ends
    ///      `Refused`.
    function _deliver(address binder, bytes32 referrerPlatformId, bytes32 referrerNode, uint256 share)
        private
        returns (Outcome)
    {
        (address holder,) = REGISTRY.handleBinding(referrerNode);
        if (holder == binder) return Outcome.SelfReferral;
        if (share == 0) return Outcome.Paid;

        try ESCROW.deposit{value: share}(referrerPlatformId, referrerNode, NATIVE_TOKEN, share) {
            return Outcome.Paid;
        } catch {
            return Outcome.Refused;
        }
    }

    function _payTreasury(uint256 amount) private {
        if (amount == 0) return;
        address to = _s().treasury;
        (bool paid,) = to.call{value: amount}("");
        if (!paid) revert TreasuryRefused(to, amount);
    }

    // ─── Upgrade ────────────────────────────────────────────────────

    function _authorizeUpgrade(address) internal override onlyOwner {}

    /// @dev The treasury, the settings and the upgrade stay changeable.
    function renounceOwnership() public pure override {
        revert RenounceDisabled();
    }
}
