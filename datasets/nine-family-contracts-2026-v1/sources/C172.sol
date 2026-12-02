                                    
  
                                            
                               
                       
                                
                                                                         
                    
                      
                    
   
pragma solidity ^0.8.24;

                        
                                                                     
                                                                      
                                                     
                                                                          
contract UncheckedCall {
    error TransferFailed();

    mapping(address => uint256) public balances;

                                                               
                                                                     
                                                  
    function withdrawUnchecked(uint256 amount) external {
        balances[msg.sender] -= amount;
        payable(msg.sender).call{value: amount}("");
                                                  
    }

                                                       
    function withdrawChecked(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        balances[msg.sender] -= amount;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
