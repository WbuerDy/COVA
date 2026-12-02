                               
pragma solidity ^0.8.0;

contract TimestampVestingCliff {
    struct Vest { uint256 amount; uint256 cliff; uint256 released; }
    mapping(address => Vest) public vests;

    function grant(address user, uint256 amount, uint256 cliffDays) external {
        vests[user] = Vest(amount, block.timestamp + cliffDays * 1 days, 0);
    }

    function release() external {
        Vest storage v = vests[msg.sender];
        require(block.timestamp >= v.cliff, "Cliff not reached");               
        uint256 amount = v.amount - v.released;
        v.released = v.amount;
                          
    }
}