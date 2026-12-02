pragma solidity ^0.8.0;

contract Lottery {
    address[] public participants;

    function pickWinner() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.prevrandao, block.timestamp))) % participants.length;
    }
}
