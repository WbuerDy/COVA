                               
pragma solidity ^0.8.30;

import {VerifyBridgedData} from "./VerifyBridgedData.sol";

                                        
                                                 
                                         
error IncorrectDataLength(uint256 expected, uint256 provided);

                                          
                                         
                            
error WrongSelector(bytes4 functionSig, uint256 chainId);

                                                                                                          
                                                                
                                                        
                                                                    
contract ProcessBridgedDataArbitrum is VerifyBridgedData {
                                                                 
    bytes4 public constant CREATE_TICKET_UNSAFE = bytes4(keccak256(bytes("unsafeCreateRetryableTicket(address,uint256,uint256,address,address,uint256,uint256,bytes)")));
                                                           
    bytes4 public constant CREATE_TICKET = bytes4(keccak256(bytes("createRetryableTicket(address,uint256,uint256,address,address,uint256,uint256,bytes)")));
                                                                                                                    
    uint256 public constant MIN_ARBITRUM_PAYLOAD_LENGTH = 324;

                                                                                
                                                    
                                   
    function processBridgeData(
        bytes memory data,
        address,
        uint256 chainId
    ) external override
    {
                                        
        bytes4 functionSig = bytes4(data);
        if (functionSig != CREATE_TICKET_UNSAFE && functionSig != CREATE_TICKET) {
            revert WrongSelector(functionSig, chainId);
        }

                                                                                                           
        if (data.length < MIN_ARBITRUM_PAYLOAD_LENGTH) {
            revert IncorrectDataLength(data.length, MIN_ARBITRUM_PAYLOAD_LENGTH);
        }

                                             
        bytes memory payload = new bytes(data.length - SELECTOR_DATA_LENGTH);
        for (uint256 i = 0; i < payload.length; ++i) {
            payload[i] = data[i + 4];
        }

                                                       
        (address targetAddress, , , , , , , bytes memory targetPayload) =
            abi.decode(payload, (address, uint256, uint256, address, address, uint256, uint256, bytes));

                                       
        _verifyData(targetAddress, targetPayload, chainId);
    }
}