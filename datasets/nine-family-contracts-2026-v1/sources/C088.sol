                               
pragma solidity ^0.8.20;

import {x402BasePermit2Proxy} from "./x402BasePermit2Proxy.sol";
import {ISignatureTransfer} from "./interfaces/ISignatureTransfer.sol";

   
                              
                                                                                         
  
                                                                           
                                                                                        
                                                       
  
                                                                                     
                                                                                     
                                                           
  
                        
   
contract x402UptoPermit2Proxy is x402BasePermit2Proxy {
                                                                     
    error AmountExceedsPermitted();

       
                                                          
                                                                                       
                                                       
                                                                                
                                           
                                                                                 
                                                                         
       
    function settle(
        ISignatureTransfer.PermitTransferFrom calldata permit,
        uint256 amount,
        address owner,
        Witness calldata witness,
        bytes calldata signature
    ) external nonReentrant {
        if (amount > permit.permitted.amount) revert AmountExceedsPermitted();
        _settle(permit, amount, owner, witness, signature);
        emit Settled();
    }

       
                                                                                 
                                                                      
                                                                               
                                                       
                                                       
                                                                                
                                           
                                                                                 
                                                                         
      
                                                                         
                                                          
       
    function settleWithPermit(
        EIP2612Permit calldata permit2612,
        ISignatureTransfer.PermitTransferFrom calldata permit,
        uint256 amount,
        address owner,
        Witness calldata witness,
        bytes calldata signature
    ) external nonReentrant {
        if (amount > permit.permitted.amount) revert AmountExceedsPermitted();
        _executePermit(permit.permitted.token, owner, permit2612, permit.permitted.amount);
        _settle(permit, amount, owner, witness, signature);
        emit SettledWithPermit();
    }
}
