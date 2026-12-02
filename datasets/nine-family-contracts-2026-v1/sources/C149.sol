                               
pragma solidity ^0.8.0;

                                                                                
                                      
  
                                                                              
                                                                             
                                                                                 
                                                                              
                                                                                 
                                                                                  
                                                                                 
                                                  
  
                                                                                
                                                                              
                                                                                  
                                                                                
                   
contract BlockhashRandomnessVuln {
    mapping(address => uint256) public winnings;

                                                                           
                                                                                 
                                                                             
                                                                                  
                                                                               
                                                                               
    function play(uint256 amount, uint256 blockNo) external {
                                                                                      
        if (uint256(blockhash(blockNo)) % 2 == 0) {
            winnings[msg.sender] += amount;
        }
    }
}
