                                   
pragma solidity ^0.8.28;

import {
    IERC7579Execution,
    IERC7579Module,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

import { IERC734 } from "../../interface/IERC734.sol";
import { IERC735 } from "../../interface/IERC735.sol";
import { Errors } from "../../libraries/Errors.sol";
import { hashAddress } from "../../libraries/Hashing.sol";
import { KeyPurposes } from "../../libraries/KeyPurposes.sol";

                                                                                              
                                                                         
interface IIdentityAccount {

    function identityFactory() external view returns (address);

}

   
                           
                                                                                         
                                                               
  
                                                                                              
                                                                                              
                                                                                       
  
                                                                                           
                                                                                  
                                                                                        
                                                                                        
                                                                                   
  
                                                               
                                  
                                           
                                                                   
                                                  
   
contract KeyApprovalModule is IERC7579Module {

                                                                       
    struct AccountState {
        uint256 executionNonce;
        mapping(uint256 => Execution) executions;
    }

                                                                   
    struct Execution {
        address to;
        uint256 value;
        bytes data;
        bool approved;
        bool executed;
    }

                                                                                     
    mapping(address => AccountState) private _state;

                                                                        
    event ExecutionRequested(
        address indexed account, uint256 indexed executionId, address indexed to, uint256 value, bytes data
    );

                                                                               
    event Approved(address indexed account, uint256 indexed executionId, bool approved);

                                                                                            
    event Executed(address indexed account, uint256 indexed executionId, address indexed to, uint256 value, bytes data);

                                                                           
    event ExecutionFailed(
        address indexed account, uint256 indexed executionId, address indexed to, uint256 value, bytes data
    );

                                  
    function isModuleType(uint256 moduleTypeId) public pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_EXECUTOR || moduleTypeId == MODULE_TYPE_FALLBACK;
    }

                                  
    function onInstall(bytes calldata) external pure { }

                                  
    function onUninstall(bytes calldata) external pure { }

                                                                                          
                                                                     
                                                                                           
                                                                             
                                                                                        
    function execute(address _to, uint256 _value, bytes calldata _data) external payable returns (uint256 executionId) {
        address account = msg.sender;
        address proposer = _msgSender();
        bytes32 callerKeyHash = hashAddress(proposer);

                                                                                          
                                                                                    
                                                        
        require(_canPropose(account, callerKeyHash), Errors.SenderCannotPropose(proposer));

                                                                                    
        if (msg.value > 0) {
            (bool returned,) = account.call{ value: msg.value }("");
            require(returned, Errors.ReturnToAccountFailed());
        }

                                                                     
        AccountState storage state = _state[account];
        executionId = state.executionNonce++;
        state.executions[executionId] =
            Execution({ to: _to, value: _value, data: _data, approved: false, executed: false });

        emit ExecutionRequested(account, executionId, _to, _value, _data);

                                                                                             
        if (_canAutoApprove(account, callerKeyHash, _to, _data)) {
            _runApproved(account, executionId);
        }
    }

                                                                                               
                                                
    function approve(uint256 _id, bool _shouldApprove) external returns (bool success) {
                                                                          
        address account = msg.sender;
        bytes32 callerKeyHash = hashAddress(_msgSender());
        AccountState storage state = _state[account];
        Execution storage execution = state.executions[_id];

                                                                             
        require(_id < state.executionNonce, Errors.InvalidRequestId());
        require(!execution.executed, Errors.RequestAlreadyExecuted());

                                                                                           
                                                                                              
                                                                                            
        address executionTo = execution.to == address(0) ? account : execution.to;
        if (executionTo == account) {
            require(
                IERC734(account).keyHasPurpose(callerKeyHash, KeyPurposes.MANAGEMENT),
                Errors.SenderDoesNotHaveManagementKey()
            );
        } else {
            require(
                IERC734(account).keyHasPurpose(callerKeyHash, KeyPurposes.ACTION), Errors.SenderDoesNotHaveActionKey()
            );
        }

        emit Approved(account, _id, _shouldApprove);

                                                                            
        if (_shouldApprove) {
            return _runApproved(account, _id);
        }
        execution.executed = true;
        execution.approved = false;
        return false;
    }

                                                                 
    function getCurrentNonce() external view returns (uint256) {
        return _state[msg.sender].executionNonce;
    }

                                                                          
    function getExecutionData(address account, uint256 executionId) external view returns (Execution memory) {
        return _state[account].executions[executionId];
    }

                                                                                              
                                                                                                
                                                                                                  
    function _canAutoApprove(address account, bytes32 keyHash, address to, bytes calldata data)
        internal
        view
        returns (bool)
    {
                                                                                       
        if (to == address(0)) to = account;

                                          
        if (IERC734(account).keyHasPurpose(keyHash, KeyPurposes.MANAGEMENT)) {
            return true;
        }

                                                                                         
        if (to == account && data.length >= 4) {
            bytes4 selector = bytes4(data);
            bool isAddClaim = selector == IERC735.addClaim.selector;
            bool isRemoveClaim = selector == IERC735.removeClaim.selector;

            if (IERC734(account).keyHasPurpose(keyHash, KeyPurposes.CLAIM_SIGNER) && (isAddClaim || isRemoveClaim)) {
                return true;
            }
            if (IERC734(account).keyHasPurpose(keyHash, KeyPurposes.CLAIM_ADDER) && isAddClaim) {
                return true;
            }
            return false;
        }

                                                                                                 
                                                                                                   
                                                                                           
                                                      
        if (to == IIdentityAccount(account).identityFactory()) return false;

                                                              
        if (to != account && IERC734(account).keyHasPurpose(keyHash, KeyPurposes.ACTION)) return true;

        return false;
    }

                                                                                         
                                                                                           
                                                                                                
    function _canPropose(address account, bytes32 keyHash) internal view returns (bool) {
        IERC734 acct = IERC734(account);
        return acct.keyHasPurpose(keyHash, KeyPurposes.PROPOSER) || acct.keyHasPurpose(keyHash, KeyPurposes.ACTION)
            || acct.keyHasPurpose(keyHash, KeyPurposes.CLAIM_SIGNER)
            || acct.keyHasPurpose(keyHash, KeyPurposes.CLAIM_ADDER);
    }

                                                                                          
                                                                                       
                                  
    function _runApproved(address account, uint256 executionId) internal returns (bool success) {
        Execution storage execution = _state[account].executions[executionId];

        execution.executed = true;
        execution.approved = true;

        address to = execution.to;
        uint256 value = execution.value;
        bytes memory data = execution.data;

                                                                  
        bytes32 mode = bytes32(0);
        bytes memory executionCalldata = abi.encodePacked(to, value, data);

        try IERC7579Execution(account).executeFromExecutor(mode, executionCalldata) returns (bytes[] memory) {
            emit Executed(account, executionId, to, value, data);
            return true;
        } catch {
            emit ExecutionFailed(account, executionId, to, value, data);
            return false;
        }
    }

                                                                                                   
                                                                                       
                                                                                                   
                                                                                 
    function _msgSender() internal view returns (address sender) {
        if (msg.data.length >= 20) {
                                                           
            assembly {
                sender := shr(96, calldataload(sub(calldatasize(), 20)))
            }
        } else {
            sender = msg.sender;
        }
    }

}
