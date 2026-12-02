                               
pragma solidity ^0.8.20;

                                                             
                                                    
                                                                     
                                                                    
                                                                    
                                   
   
                                           
                                                                     
                    
                                                                     
                                                                 
                                                  
                                                                      
   
                                                                     
                                                           
contract VulnerableAuction {
    bytes32 private immutable secretHash;
    address public winner;
    uint256 public bounty;

    constructor(bytes32 _secretHash) payable {
        secretHash = _secretHash;
        bounty = msg.value;
    }

                                                                          
    function claim(string calldata secret) external {
        require(winner == address(0), "already claimed");
                                                                  
        require(keccak256(bytes(secret)) == secretHash, "wrong secret");
        winner = msg.sender;
        (bool ok, ) = msg.sender.call{value: bounty}("");
        require(ok, "payout failed");
    }
}
