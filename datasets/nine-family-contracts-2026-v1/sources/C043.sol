                               
pragma solidity ^0.8.0;

contract FrontRunCommitRevealMissing {
    uint256 public jackpot;
    uint256 public target;

    constructor() payable { jackpot = msg.value; target = uint256(blockhash(block.number - 1)) % 100; }

    function guess(uint256 number) external payable {
        require(msg.value >= 0.01 ether);
        if (number == target) {
            payable(msg.sender).transfer(jackpot);
            jackpot = 0;
        }
    }
}