                                
pragma solidity ^0.8.26;

import { IAttester } from "../../../interfaces/IAttester.sol";
import { LibAddress } from "../../../libs/LibAddress.sol";
import { MessageEncodingLib } from "../../../libs/MessageEncodingLib.sol";
import { BaseInputOracle } from "../../../oracles/BaseInputOracle.sol";

import { MailboxClient } from "./external/hyperlane/MailboxClient.sol";

import { IMessageRecipient } from "./external/hyperlane/interfaces/IMessageRecipient.sol";
import { IPostDispatchHook } from "./external/hyperlane/interfaces/hooks/IPostDispatchHook.sol";
import { StandardHookMetadata } from "./external/hyperlane/libs/StandardHookMetadata.sol";

   
                            
                                                                                                                      
                                          
   
contract HyperlaneOracle is BaseInputOracle, MailboxClient, IMessageRecipient {
    using LibAddress for address;

    error NotAllPayloadsValid();

       
                                                                                                                   
                                                                                                        
                                                                    
                                                        
                                                        
       
    constructor(
        address mailbox,
        address customHook,
        address ism
    ) MailboxClient(mailbox, customHook, ism) { }

       
                                                          
                                                   
                                    
       
    function _getChainId(
        uint256 chainIdentifier
    ) internal view virtual returns (uint256 chainId) {
        return chainIdentifier;
    }

       
                                                   
                                                                         
                                                                                       
                                                                 
       
    function handle(
        uint32 messageOrigin,
        bytes32 messageSender,
        bytes calldata message
    ) external payable virtual override onlyMailbox {
        (bytes32 application, bytes32[] memory payloadHashes) = MessageEncodingLib.getHashesOfEncodedPayloads(message);

        uint256 numPayloads = payloadHashes.length;
        for (uint256 i; i < numPayloads; ++i) {
            bytes32 payloadHash = payloadHashes[i];
            uint256 remoteChainId = _getChainId(uint256(messageOrigin));
            _attestations[remoteChainId][messageSender][application][payloadHash] = true;

            emit OutputProven(remoteChainId, messageSender, application, payloadHash);
        }
    }

       
                                                                                                                     
                 
                                                                        
                                                                                  
                                                 
                                                                                          
                                                                            
                                                     
       
    function submit(
        uint32 destinationDomain,
        address recipientOracle,
        uint256 gasLimit,
        bytes calldata customMetadata,
        address source,
        bytes[] calldata payloads
    ) public payable {
        _submit(
            destinationDomain,
            recipientOracle,
            StandardHookMetadata.formatMetadata(0, gasLimit, msg.sender, customMetadata),
            hook(),
            source,
            payloads
        );
    }

       
                                                                                                                     
                 
                                                                        
                                                                                  
                                                 
                                                                                          
                                                                                                     
                                                                            
                                                     
       
    function submit(
        uint32 destinationDomain,
        address recipientOracle,
        uint256 gasLimit,
        bytes calldata customMetadata,
        IPostDispatchHook customHook,
        address source,
        bytes[] calldata payloads
    ) public payable {
        _submit(
            destinationDomain,
            recipientOracle,
            StandardHookMetadata.formatMetadata(0, gasLimit, msg.sender, customMetadata),
            customHook,
            source,
            payloads
        );
    }

       
                                                                                                   
                                                                        
                                                                                  
                                                 
                                                                                          
                                                                            
                                                     
                                                                                     
       
    function quoteGasPayment(
        uint32 destinationDomain,
        address recipientOracle,
        uint256 gasLimit,
        bytes calldata customMetadata,
        address source,
        bytes[] calldata payloads
    ) public view returns (uint256) {
        return _quoteGasPayment(
            destinationDomain,
            recipientOracle,
            StandardHookMetadata.formatMetadata(0, gasLimit, msg.sender, customMetadata),
            hook(),
            source,
            payloads
        );
    }

       
                                                                                                   
                                                                        
                                                                                  
                                                 
                                                                                          
                                                                                                     
                                                                            
                                                     
                                                                                     
       
    function quoteGasPayment(
        uint32 destinationDomain,
        address recipientOracle,
        uint256 gasLimit,
        bytes calldata customMetadata,
        IPostDispatchHook customHook,
        address source,
        bytes[] calldata payloads
    ) public view returns (uint256) {
        return _quoteGasPayment(
            destinationDomain,
            recipientOracle,
            StandardHookMetadata.formatMetadata(0, gasLimit, msg.sender, customMetadata),
            customHook,
            source,
            payloads
        );
    }

    function _quoteGasPayment(
        uint32 destinationDomain,
        address recipientOracle,
        bytes memory hookMetadata,
        IPostDispatchHook customHook,
        address source,
        bytes[] calldata payloads
    ) internal view returns (uint256) {
        bytes memory message = MessageEncodingLib.encodeMessage(source.toIdentifier(), payloads);

        return
            MAILBOX.quoteDispatch(destinationDomain, recipientOracle.toIdentifier(), message, hookMetadata, customHook);
    }

    function _submit(
        uint32 destinationDomain,
        address recipientOracle,
        bytes memory hookMetadata,
        IPostDispatchHook customHook,
        address source,
        bytes[] calldata payloads
    ) internal {
        if (!IAttester(source).hasAttested(payloads)) revert NotAllPayloadsValid();

        bytes memory message = MessageEncodingLib.encodeMessage(source.toIdentifier(), payloads);

        MAILBOX.dispatch{ value: msg.value }(
            destinationDomain, recipientOracle.toIdentifier(), message, hookMetadata, customHook
        );
    }
}
