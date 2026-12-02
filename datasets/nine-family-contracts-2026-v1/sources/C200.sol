                               
pragma solidity ^0.8.20;

                          
                                                           
                                                                        
                                                                           
                                                                            
                                                   
contract IntegerOverflow {
    mapping(address => uint256) public balances;

    function transfer(address to, uint256 amount) external {
        unchecked {
                                                                        
                                                                       
                                                                    
            require(balances[msg.sender] - amount >= 0, "insufficient");
            balances[msg.sender] -= amount;
            balances[to] += amount;
        }
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
