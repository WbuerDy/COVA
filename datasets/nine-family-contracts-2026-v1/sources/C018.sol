                               
pragma solidity 0.8.30;

import {BlockHashArrayBuilder} from "../BlockHashArrayBuilder.sol";
import {IBuffer} from "../interfaces/IBuffer.sol";
import {IPusher} from "../interfaces/IPusher.sol";
import {IMessageService} from "@linea-contracts/messaging/interfaces/IMessageService.sol";

                      
                                                                           
                                                                                                
                                                                                             
                                         
contract LineaPusher is BlockHashArrayBuilder, IPusher {
                                                            
    address private immutable _lineaRollup;

                                                                                 
                                                                           
    struct LineaL2Transaction {
        uint256 _fee;
    }

    constructor(address rollup_) {
        _lineaRollup = rollup_;
    }

                           
    function pushHashes(address buffer, uint256 firstBlockNumber, uint256 batchSize, bytes calldata l2TransactionData)
        external
        payable
    {
        if (buffer == address(0)) {
            revert InvalidBuffer(buffer);
        }

        bytes32[] memory blockHashes = _buildBlockHashArray(firstBlockNumber, batchSize);
        bytes memory l2Calldata = abi.encodeCall(IBuffer.receiveHashes, (firstBlockNumber, blockHashes));

        LineaL2Transaction memory l2Transaction = abi.decode(l2TransactionData, (LineaL2Transaction));

        IMessageService(lineaRollup()).sendMessage{value: msg.value}(buffer, l2Transaction._fee, l2Calldata);

        emit BlockHashesPushed(firstBlockNumber, firstBlockNumber + batchSize - 1);
    }

                                                               
                                                               
    function lineaRollup() public view returns (address) {
        return _lineaRollup;
    }
}
