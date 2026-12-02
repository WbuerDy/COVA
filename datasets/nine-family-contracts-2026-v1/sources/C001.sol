                                    
                                                            
                                
pragma solidity ^0.8.17;
pragma abicoder v1;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";

import {CreditAccountV3} from "../credit/CreditAccountV3.sol";
import {IDefaultAccountFactoryV3} from "../interfaces/IDefaultAccountFactoryV3.sol";
import {
    CallerNotCreditManagerException,
    MasterCreditAccountAlreadyDeployedException,
    NotImplementedException
} from "../interfaces/IExceptions.sol";

                                     
                                    
                                                                            
                                                    
contract DefaultAccountFactoryV3 is IDefaultAccountFactoryV3 {
                                
    uint256 public constant override version = 3_11;

                             
    bytes32 public constant override contractType = "ACCOUNT_FACTORY::DEFAULT";

                                                                             
    mapping(address => address) internal _masterCreditAccounts;

                           
                                                                                      
    constructor(address) {}

                                         
    function serialize() external view override returns (bytes memory) {}

                                                                           
                                                                    
                                                                            
                                                                                                              
    function takeCreditAccount(uint256, uint256) external override returns (address creditAccount) {
        address masterCreditAccount = _masterCreditAccounts[msg.sender];
        if (masterCreditAccount == address(0)) {
            revert CallerNotCreditManagerException();            
        }

        creditAccount = Clones.clone(masterCreditAccount);            
        emit DeployCreditAccount({creditAccount: creditAccount, creditManager: msg.sender});            
        emit TakeCreditAccount({creditAccount: creditAccount, creditManager: msg.sender});            
    }

                                                                                                                   
    function returnCreditAccount(address) external pure virtual override {
        revert NotImplementedException();
    }

                       
                       
                       

                                                                                                 
                                                   
    function addCreditManager(address creditManager) external override {
        if (_masterCreditAccounts[creditManager] != address(0)) {
            revert MasterCreditAccountAlreadyDeployedException();             
        }
        address masterCreditAccount = address(new CreditAccountV3(creditManager));             
        _masterCreditAccounts[creditManager] = masterCreditAccount;             
        emit AddCreditManager(creditManager, masterCreditAccount);             
    }
}
