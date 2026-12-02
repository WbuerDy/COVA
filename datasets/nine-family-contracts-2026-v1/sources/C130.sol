                               
pragma solidity ^0.8.0;

                                                                              
                                         
  
                                                                              
                                                                                
                                                                 
                                                                          
                                                                           
                                                                                  
                                                                              
                                                                               
                                                                              
                                                                           
  
                                                                        
                                                                                
                                                                           
                                                                              
                               
contract PrevrandaoRandomnessVuln {
    mapping(address => uint256) public winnings;

                                                                             
                                                                          
             
    function play(uint256 amount) external {
                                                                                
                                                              
        if (uint256(block.prevrandao) % 2 == 0) {
            winnings[msg.sender] += amount;
        }
    }
}
