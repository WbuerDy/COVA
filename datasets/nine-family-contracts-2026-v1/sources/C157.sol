                               
pragma solidity ^0.8.24;

                         
                                                                         
                                                                         
                                                                      
                                                                         
                                                                   
contract VulnerableBank {
    mapping(address => uint256) public balances;

    event Deposit(address indexed user, uint256 amount);
    event Withdraw(address indexed user, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

                                                                                  
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");

                                                                            
                                                                          
                                     
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "transfer failed");

                                   
        balances[msg.sender] = 0;

        emit Withdraw(msg.sender, amount);
    }

    function balanceOf(address user) external view returns (uint256) {
        return balances[user];
    }

    receive() external payable {}
}
