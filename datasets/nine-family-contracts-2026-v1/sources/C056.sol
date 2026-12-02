                               
pragma solidity ^0.8.20;

                                                      
                                                                     
contract VulnerableRandomness {
    mapping(address => uint256) public wins;

                                                                      
    function guess(uint256 prediction) external payable returns (bool) {
        require(msg.value > 0, "Bet required");
        uint256 random = _badRandom();
        if (random == prediction) {
            wins[msg.sender]++;
            payable(msg.sender).transfer(msg.value * 2);
            return true;
        }
        return false;
    }

                                                              
                                             
                                                 
    function _badRandom() internal view returns (uint256) {
        return uint256(
            keccak256(
            abi.encodePacked(
            block.timestamp, block.prevrandao, blockhash(block.number - 1), block.number, msg.sender
        )
        )
        ) % 100;
    }

                                                          
    function claimPrize(address winner) external {
        wins[winner] = 0;
    }

    receive() external payable {}
}
