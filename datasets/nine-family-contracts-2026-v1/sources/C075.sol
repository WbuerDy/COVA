                                    
  
                                      
                               
                       
                                
                                                                          
                    
                      
                    
   
pragma solidity ^0.8.24;

                     
                                                                      
                                                                          
                                                                              
                                                                      
contract Randomness {
    event WinnerPicked(address indexed winner, uint256 seed);

    address[] public participants;

                                  
    function enter() external {
        participants.push(msg.sender);
    }

                                                                          
    function pickWinner() external returns (address winner) {
        uint256 seed = uint256(blockhash(block.number - 1));
        uint256 index = seed % participants.length;
        winner = participants[index];
        emit WinnerPicked(winner, seed);
    }

    function participantCount() external view returns (uint256) {
        return participants.length;
    }
}
