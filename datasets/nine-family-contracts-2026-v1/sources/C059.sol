                               
pragma solidity ^0.8.19;

                                                                       
                                                   

contract LootBox {
    mapping(address => uint256) public itemsOwned;

                                                                                
                                                                         
    function openLootBox() external {
        uint256 rand = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.difficulty, msg.sender))
        ) % 100;

        if (rand < 50) {
            itemsOwned[msg.sender] += 1;               
        } else if (rand < 90) {
            itemsOwned[msg.sender] += 2;             
        } else {
            itemsOwned[msg.sender] += 3;                  
        }
    }
}
