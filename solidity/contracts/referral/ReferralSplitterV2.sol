// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";

import {HandleEscrow, NATIVE_TOKEN} from "../escrow/HandleEscrow.sol";
import {IBindFeeReceiver} from "../identity/IBindFeeReceiver.sol";
import {IIdentityRegistry} from "../identity/IIdentityRegistry.sol";

/// @title ReferralSplitterV2 - a bind's service fee, shared with the handle that referred it.
/// @notice The registry's `bindWithFeeCall` pays here `fee`, `WAIVED`, or the
///         price of a discount the owner allows; any other amount reverts the
///         bind. At `fee` or a discount's price, with a referral in
///         `feeData`, `shareBps` of what it paid goes to the referrer's handle node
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
        /// a zero `shareBps` delivers a share of 0 at the full fee, and a discount whose share rounds to 0 reverts.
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

    /// @notice The most discounts the owner may allow at once, which bounds a bind's search for its price.
    uint256 public constant MAX_DISCOUNTS = 8;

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
        /// What a bind through the splitter pays when it is neither waived nor discounted.
        uint256 fee;
        /// The discounts a bind may pay, each in basis points of `fee`, at most `MAX_DISCOUNTS`.
        uint16[] discounts;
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

    /// @notice A bind paid the price of the discount `bps`, beside its `BindFee`.
    event DiscountedBind(bytes32 indexed sessionId, uint16 bps);

    event ShareSet(uint16 shareBps);
    event TreasurySet(address treasury);
    event FeeSet(uint256 fee);
    event DiscountAllowed(uint16 bps);
    event DiscountDisallowed(uint16 bps);

    // ─── Errors ─────────────────────────────────────────────────────

    error ZeroAddress();
    /// The escrow resolves nodes through another registry.
    error EscrowOfAnotherRegistry(address escrowRegistry);
    /// `onBindFee` came from somebody other than the registry.
    error NotRegistry(address caller);
    /// `onBindFee` carried a value other than `fee`, `WAIVED` or an allowed discount's price.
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
    /// A discount is from 1 to 9,999 basis points of the fee.
    error DiscountOutOfRange(uint16 bps);
    error DiscountAlreadyAllowed(uint16 bps);
    error DiscountNotAllowed(uint16 bps);
    /// `MAX_DISCOUNTS` are allowed already.
    error TooManyDiscounts();
    /// At the current fee the discount's price could not be told from a waived fee.
    error DiscountPriceNotAboveWaived(uint16 bps, uint256 price);
    /// At the current fee the discount's price, rounded up, is the whole fee.
    error DiscountPriceNotBelowFee(uint16 bps, uint256 price);
    /// At the current fee and share the discount's price would pay the referrer nothing: `allowDiscount` refuses
    /// it, and a bind paying it reverts, with or without a referrer.
    error DiscountShareIsZero(uint16 bps, uint256 price);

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

    /// @notice What a bind through the splitter pays when it is neither waived nor discounted.
    function fee() external view returns (uint256) {
        return _s().fee;
    }

    /// @notice The discounts a bind may pay, each in basis points of `fee`, in no set order.
    function discounts() external view returns (uint16[] memory) {
        return _s().discounts;
    }

    /// @notice What a bind pays for the allowed discount `bps` at the current fee and share: `fee * bps / 10_000`,
    ///         rounded up. Reverts `DiscountNotAllowed` for any other `bps`, and with `allowDiscount`'s errors when
    ///         a later fee or share change left a price no bind accepts.
    function priceOf(uint16 bps) external view returns (uint256) {
        ReferralSplitterStorage storage $ = _s();
        if (!_isAllowed($.discounts, bps)) revert DiscountNotAllowed(bps);
        return _validPrice($, bps);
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

    /// @notice Lets any binder pay `fee * bps / 10_000`, rounded up, from 1 to 9,999 basis points. At the current
    ///         fee and share the price must be above `WAIVED`, below `fee`, and its share above zero.
    function allowDiscount(uint16 bps) external onlyOwner {
        if (bps == 0 || bps >= WHOLE) revert DiscountOutOfRange(bps);
        ReferralSplitterStorage storage $ = _s();
        if (_isAllowed($.discounts, bps)) revert DiscountAlreadyAllowed(bps);
        if ($.discounts.length == MAX_DISCOUNTS) revert TooManyDiscounts();
        _validPrice($, bps);
        $.discounts.push(bps);
        emit DiscountAllowed(bps);
    }

    /// @notice Stops binds paying the discount `bps`.
    function disallowDiscount(uint16 bps) external onlyOwner {
        uint16[] storage list = _s().discounts;
        uint256 last = list.length;
        for (uint256 i = 0; i < last; ++i) {
            if (list[i] == bps) {
                list[i] = list[last - 1];
                list.pop();
                emit DiscountDisallowed(bps);
                return;
            }
        }
        revert DiscountNotAllowed(bps);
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
        uint16 discount;
        if (msg.value != listed && msg.value != WAIVED) {
            discount = _discountPricedAt(listed, msg.value);
            if (discount == 0) revert WrongBindFee(listed, msg.value);
            _validPrice(_s(), discount);
        }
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
        if (discount != 0) emit DiscountedBind(sessionId, discount);
        _payTreasury(outcome == Outcome.Paid ? msg.value - share : msg.value);
        return IBindFeeReceiver.onBindFee.selector;
    }

    /// @dev The allowed discount whose price at `listed` is `paid`, or 0 for none. Reads at most `MAX_DISCOUNTS`.
    function _discountPricedAt(uint256 listed, uint256 paid) private view returns (uint16) {
        uint16[] memory list = _s().discounts;
        for (uint256 i = 0; i < list.length; ++i) {
            if (_priceOf(listed, list[i]) == paid) return list[i];
        }
        return 0;
    }

    function _isAllowed(uint16[] storage list, uint16 bps) private view returns (bool) {
        for (uint256 i = 0; i < list.length; ++i) {
            if (list[i] == bps) return true;
        }
        return false;
    }

    /// @dev The price of `bps` at the current fee, reverting where a bind could not pay it: at or below `WAIVED`,
    ///      at or above `fee`, or with a share that rounds to zero. `allowDiscount`, `priceOf` and `onBindFee` all
    ///      call it, so the view never quotes a price the bind refuses.
    function _validPrice(ReferralSplitterStorage storage $, uint16 bps) private view returns (uint256 price) {
        price = _priceOf($.fee, bps);
        if (price <= WAIVED) revert DiscountPriceNotAboveWaived(bps, price);
        if (price >= $.fee) revert DiscountPriceNotBelowFee(bps, price);
        if (price * $.shareBps / WHOLE == 0) revert DiscountShareIsZero(bps, price);
    }

    /// @dev The one price formula, under `_validPrice` and the bind's match.
    function _priceOf(uint256 listed, uint16 bps) private pure returns (uint256) {
        return Math.mulDiv(listed, bps, WHOLE, Math.Rounding.Ceil);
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
