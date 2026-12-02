                               
pragma solidity ^0.7.0;

                                                                          
                                                                          
contract OverflowToken {
    mapping(address => uint256) public balances;

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    function mint(address to, uint256 amount) external {
        balances[to] = balances[to] + amount;
    }
}
