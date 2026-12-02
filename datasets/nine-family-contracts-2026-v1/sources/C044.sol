                               
pragma solidity ^0.8.24;

                          
                                                                      
                                                                        
                                                                      
                                                                         
                                                                        
                                                                      
                                                                        
                         
contract VulnerableToken {
    string public constant name = "VulnerableToken";
    string public constant symbol = "VULN";
    uint8 public constant decimals = 18;

    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor(uint256 initialSupply) {
        totalSupply = initialSupply;
        balanceOf[msg.sender] = initialSupply;
    }

                                                                        
                                                                         
                                                                         
    function transfer(address to, uint256 value) external returns (bool) {
        unchecked {
            balanceOf[msg.sender] -= value;                                 
            balanceOf[to] += value;
        }
        emit Transfer(msg.sender, to, value);
        return true;
    }

                                                                  
                                                                        
                                                                     
                                                                      
    function batchTransfer(address[] calldata receivers, uint256 value) external returns (bool) {
        uint256 amount;
        unchecked {
            amount = value * receivers.length;                              
        }
        require(balanceOf[msg.sender] >= amount, "insufficient balance");

        unchecked {
            balanceOf[msg.sender] -= amount;
            for (uint256 i = 0; i < receivers.length; i++) {
                balanceOf[receivers[i]] += value;
                emit Transfer(msg.sender, receivers[i], value);
            }
        }
        return true;
    }
}
