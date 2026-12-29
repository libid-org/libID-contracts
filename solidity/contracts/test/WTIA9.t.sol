// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {WTIA9} from "../WTIA9.sol";

/// @notice What WTIA9 refuses. This contract holds a balance and has no `receive`,
///         so native value sent to it is refused.
contract WTIA9Test is Test {
    WTIA9 wtia;
    address spender = makeAddr("spender");

    function setUp() public {
        wtia = new WTIA9();
        vm.deal(address(this), 1 ether);
        wtia.deposit{value: 1 ether}();
    }

    function test_refusesToWithdrawMoreThanTheBalance() public {
        vm.expectRevert(WTIA9.InsufficientBalance.selector);
        wtia.withdraw(1 ether + 1);
    }

    function test_refusesToTransferMoreThanTheBalance() public {
        vm.expectRevert(WTIA9.InsufficientBalance.selector);
        wtia.transfer(spender, 1 ether + 1);
    }

    function test_refusesToSpendMoreThanWasAllowed() public {
        wtia.approve(spender, 0.5 ether);
        vm.prank(spender);
        vm.expectRevert(WTIA9.InsufficientAllowance.selector);
        wtia.transferFrom(address(this), spender, 0.5 ether + 1);
    }

    /// @dev The balance stays wrapped: the refused payment undoes the burn.
    function test_aWithdrawalToAReceiverThatRefusesValueFails() public {
        vm.expectRevert(WTIA9.TransferFailed.selector);
        wtia.withdraw(1 ether);
        assertEq(wtia.balanceOf(address(this)), 1 ether);
        assertEq(wtia.totalSupply(), 1 ether);
    }
}
