pragma solidity ^0.8.0;

contract VulnerableLottery {
    mapping(address => uint256) public commitments;
    uint256 public revealDeadline;

    function commit(bytes32 hash) external payable {
        require(msg.value == 0.1 ether);
        commitments[msg.sender] = uint256(hash);
        revealDeadline = block.timestamp + 1 days;
    }

    function reveal(uint256 secret) external {
        require(block.timestamp <= revealDeadline);
        require(commitments[msg.sender] == uint256(keccak256(abi.encode(secret, msg.sender))));
                                                                 
        if ((block.timestamp + secret) % 2 == 0) {
            payable(msg.sender).transfer(address(this).balance);
        }
    }
}