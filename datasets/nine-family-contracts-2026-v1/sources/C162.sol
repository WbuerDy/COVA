                               
  
             
                                       
                                                                  
                                                                              
                           
                                                                                 
                                                
  
                                      
                                
                                                                                    
                                               
                                                                                  
                                                                             
                                  
                                                                                 
                                                                                  
                                                                                  
                                                                                
                                                                                 
                                                                                 
                                                                                  
                                                                             
                                                                                  
                                          
   
pragma solidity ^0.8.24;

contract ShortAddressExample {
    mapping(address => uint256) balances;

    event Transfer(address indexed _from, address indexed _to, uint256 _value);

    constructor() {
        balances[tx.origin] = 10000;
    }

                                     
    function sendCoin() public returns (bool sufficient) {
                                                                                      
        address to;
        uint256 amount;
        assembly {
            to := calldataload(4)
            amount := calldataload(36)
        }
                                                                    
        if (balances[msg.sender] < amount) return false;
        balances[msg.sender] -= amount;
        balances[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function getBalance(address addr) public view returns (uint256) {
        return balances[addr];
    }
}
