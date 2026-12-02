pragma solidity ^0.8.0;

contract VulnerableBeacon {
    address public implementation;
    address public owner;

                                                                   
    function initialize(address _impl) external {
        require(owner == address(0), 'Already initialized');
        owner = msg.sender;
        implementation = _impl;
    }

    function upgrade(address newImpl) external {
        require(msg.sender == owner);
        implementation = newImpl;
    }
}