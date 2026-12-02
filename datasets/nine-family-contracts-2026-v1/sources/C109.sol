                               
pragma solidity ^0.8.0;

contract UncheckedCall {
    mapping(address => uint256) public balances;

    function refund(address payable to, uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;

                                                                      
                                                                         
        to.call{value: amount}("");
    }
}
