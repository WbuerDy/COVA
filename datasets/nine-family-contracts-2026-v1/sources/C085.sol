                               
pragma solidity ^0.8.20;

contract UncheckedExternalCall {
    function execute(address target, bytes calldata data) external {
        target.call(data);
    }
}
