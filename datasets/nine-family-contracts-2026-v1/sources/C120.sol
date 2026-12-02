                               
pragma solidity ^0.8.24;

                                                                              
                                                                            
                                                                              
                                          
   
                   
                                                                              
                                                                              
                                                                              
                                                                              
                                                                         
                                                                               
                   
   
                                                                                 
                                                                            
   
                                                                               
                                                                               
                                                                             
                          
                                                                          
                                                     
   
                                                  
contract VulnerableEtherVault {
    mapping(address => uint256) public balanceOf;

                                                         
    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

                                                   
                                                             
    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");

                                                                                
                                                                                 
        (bool ok,) = msg.sender.call{ value: amount }("");
        require(ok, "ETH transfer failed");

                                                                                 
                                                                               
                                              
        balanceOf[msg.sender] = amount - amount;                                                     
    }

    receive() external payable {
        balanceOf[msg.sender] += msg.value;
    }
}
