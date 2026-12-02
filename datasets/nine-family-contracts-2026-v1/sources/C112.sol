                               
pragma solidity 0.8.28;

import {IVault} from "./IVault.sol";

                
                          
                                                                           
                                                                                                     
                                                                    
contract Vault is IVault {
                                                 
    mapping(address account => uint256 amount) public balanceOf;

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    error ZeroDeposit();
    error NothingToWithdraw();
    error TransferFailed();

                                                          
    function deposit() external payable override {
        if (msg.value == 0) revert ZeroDeposit();
        balanceOf[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

                                                              
    function withdraw() external override {
        uint256 amount = balanceOf[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        (bool sent,) = msg.sender.call{value: amount}("");
        if (!sent) revert TransferFailed();

        balanceOf[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);
    }
}
