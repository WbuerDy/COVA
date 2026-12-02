                                    
  
                                              
                               
                       
                                
                                                                              
                    
                      
                    
   
pragma solidity ^0.8.24;

                         
                                                                          
                                                                   
                                                                           
                                                                     
                     
contract BlockTimestamp {
    event WinnerPicked(address indexed winner);

    mapping(uint256 => address) public winners;

                                                                                
    function pickWinner(address[] calldata candidates) external {
        uint256 index = block.timestamp % candidates.length;
        winners[block.number] = candidates[index];
        emit WinnerPicked(candidates[index]);
    }
}
