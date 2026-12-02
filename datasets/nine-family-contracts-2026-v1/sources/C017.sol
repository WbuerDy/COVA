                               
pragma solidity ^0.7.6;

                                                           
                                                    
                                                                    
                                                                       
                                                                      
                                
   
                   
                               
                                              
                                                                  
                                                               
   
                                                                      
                                                
contract VulnerableToken {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    constructor(uint256 _supply) {
        totalSupply = _supply;
        balances[msg.sender] = _supply;
    }

                                                              
    function transfer(address to, uint256 amount) external {
                                                                       
        balances[msg.sender] = balances[msg.sender] - amount;
        balances[to] = balances[to] + amount;
    }

                                                                          
    function batchTransfer(address[] calldata recipients, uint256 amount) external {
                                                                          
                                                                       
        uint256 total = recipients.length * amount;
        require(balances[msg.sender] >= total, "insufficient");
        balances[msg.sender] -= total;
        for (uint256 i = 0; i < recipients.length; i++) {
            balances[recipients[i]] += amount;
        }
    }
}
