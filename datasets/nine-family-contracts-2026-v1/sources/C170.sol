                               
pragma solidity ^0.8.24;

                             
                                                                   
                                                                  
                                                                    
                                                                    
                                                                     
                                                                         
                                                                      
                                             
contract VulnerableFindHash {
    bytes32 public targetHash;
    uint256 public reward;
    bool public solved;

    event Solved(address indexed solver, uint256 reward);

    constructor(bytes32 _targetHash) payable {
        targetHash = _targetHash;
        reward = msg.value;
    }

                                                                        
                                                                     
                                                                         
                                                               
    function solve(string calldata solution) external {
        require(!solved, "already solved");
        require(keccak256(abi.encodePacked(solution)) == targetHash, "wrong solution");

        solved = true;
        (bool ok, ) = msg.sender.call{value: reward}("");
        require(ok, "payout failed");
        emit Solved(msg.sender, reward);
    }
}
