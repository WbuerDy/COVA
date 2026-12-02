pragma solidity ^0.8.0;

contract VulnerableLottery {
    uint256 public jackpot;
    uint256 public lastDrawTime;

    function enter() external payable {
        require(msg.value == 0.1 ether);
        jackpot += msg.value;
    }

    function draw() external {
        require(block.timestamp > lastDrawTime + 1 days);

                                                                             
        uint256 random = uint256(keccak256(abi.encodePacked(
            block.timestamp,
            block.difficulty,
            msg.sender
        )));

        if (random % 10 == 0) {
            payable(msg.sender).transfer(jackpot);
            jackpot = 0;
        }

        lastDrawTime = block.timestamp;
    }
}