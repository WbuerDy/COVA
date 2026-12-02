                               
pragma solidity ^0.8.0;

contract TimestampLottery {
    uint256 public jackpot;
    uint256 public lastPlayed;

    constructor() payable { jackpot = msg.value; }

    function play() external payable {
        require(msg.value >= 0.01 ether);
        jackpot += msg.value;
        if (block.timestamp % 10 == 0) {                    
            payable(msg.sender).transfer(jackpot);
            jackpot = 0;
        }
        lastPlayed = block.timestamp;
    }
}