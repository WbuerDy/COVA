                                    
pragma solidity ^0.8.24;

import { VM } from "./weiroll/VM.sol";
import { IExecutor } from "src/interfaces/IExecutor.sol";

   
                        
                                                                                   
                                                                                      
                                                                                    
                                                                                 
                                                                                     
                                                                                    
                                                                                  
                                                   
  
                                                                             
                                                                           
                                                           
   
contract ExecutionProxy is VM, IExecutor {
                                                                                     
                                                                
                                                                             
                                                                                  
                                                                             
    address constant NATIVE_ETH_SENTINEL = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

                             
    function executePath(bytes32[] calldata commands, bytes[] calldata state) external payable override {
        _execute(commands, state);
    }

                                                                                           
    receive() external payable { }

                                                                                          
    fallback() external payable { }
}
