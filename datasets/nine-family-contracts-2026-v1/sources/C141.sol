                               
pragma solidity ^0.8.0;

contract UncheckedLowLevel {
    mapping(address => bool) public paid;

    function pay(address recipient, uint256 amount) external {
        paid[recipient] = false;
        recipient.call{value: amount}("");                  
        paid[recipient] = true;
    }

    receive() external payable {}
}