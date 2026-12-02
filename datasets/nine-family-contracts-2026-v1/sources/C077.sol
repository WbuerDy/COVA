                               
pragma solidity ^0.8.0;

                       
                                                 
contract NaiveLottery {
    address[] public players;

    function enter() external payable {
        require(msg.value == 0.1 ether, "wrong amount");
        players.push(msg.sender);
    }

                                                                           
                                                                 
    function pickWinner() external returns (address) {
        uint256 idx = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.prevrandao))
        ) % players.length;
        address winner = players[idx];
        return winner;
    }
}
