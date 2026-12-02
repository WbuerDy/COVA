pragma solidity ^0.8.0;

contract VulnerableVesting {
    address public beneficiary;
    uint256 public cliffEnd;
    uint256 public vestingEnd;
    uint256 public totalTokens;
    uint256 public claimed;

    constructor(address _beneficiary, uint256 _cliffDuration, uint256 _vestingDuration, uint256 _amount) {
        beneficiary = _beneficiary;
                                                                                 
        cliffEnd = block.timestamp + _cliffDuration;
        vestingEnd = block.timestamp + _vestingDuration;
        totalTokens = _amount;
    }

    function claimable() public view returns (uint256) {
        if (block.timestamp < cliffEnd) return 0;
        if (block.timestamp >= vestingEnd) return totalTokens - claimed;
                         
        uint256 elapsed = block.timestamp - cliffEnd;
        uint256 period = vestingEnd - cliffEnd;
        return (totalTokens * elapsed / period) - claimed;
    }
}