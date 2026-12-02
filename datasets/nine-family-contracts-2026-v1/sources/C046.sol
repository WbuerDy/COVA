                               
pragma solidity ^0.8.20;

contract TimestampLottery {
    address payable[] public players;

    function enter() external payable {
        require(msg.value > 0, "Entry required");
        players.push(payable(msg.sender));
    }

    function draw() external {
        require(players.length > 1, "Not enough players");
        uint256 winnerIndex = block.timestamp % players.length;
        address payable winner = players[winnerIndex];
        delete players;

        (bool success, ) = winner.call{value: address(this).balance}("");
        require(success, "Transfer failed");
    }
}
