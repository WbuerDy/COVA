                               
pragma solidity ^0.8.0;

contract UncheckedDelegatecallReturn {
    address public lib;
    uint256 public value;

    constructor(address _lib) { lib = _lib; }

    function execute(bytes calldata data) external {
        lib.delegatecall(data);                  
        value += 1;                                          
    }
}