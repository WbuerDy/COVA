                                    
pragma solidity 0.8.28;

import {EventVerifierBase} from "src/adapters/EventVerifierBase.sol";

import {MerkleTrie} from "optimism/libraries/trie/MerkleTrie.sol";
import {RLPReader} from "src/libraries/rlp/RLPReader.sol";

   
                               
                       
   
contract TransferEventVerifier is EventVerifierBase {
                                          
                                                  
    bytes32 public constant TRANSFER_TOPIC = keccak256("Transfer(address,address,uint256)");

                                       

       
                                                                       
       
    event Verified(
        address indexed token,
        address indexed from,
        address indexed to,
        uint256 amount,
        bytes32 blockHash,
        bytes32 logHash
    );

                                        

       
                                                                  
       
    struct OnchainArgs {
        address token;
        address sender;
    }

       
                                                                
                                                                  
                                                                  
                                                                             
                                                               
                                             
                                        
       
    struct Vars {
        bytes32 blockHash;
        bytes32 receiptsRoot;
        bytes32 logHash;
        RLPReader.RLPItem[] logs;
        RLPReader.RLPItem[] log;
        RLPReader.RLPItem[] topics;
        address from;
        address to;
    }

                                            

       
                                                             
                                                                               
       
    constructor(address registry_) EventVerifierBase(registry_) {}

                                                   

       
                                                                                  
                                                                                        
                                                                                           
                                                     
                                                                     
                                                               
       
    function verifyEvent(OffchainArgs calldata fargs, OnchainArgs calldata nargs) external returns (uint256) {
        require(whitelist[msg.sender], NotWhitelisted());

        Vars memory vars;

                                                                
        vars.blockHash = keccak256(fargs.headerRlp);

                                                                         
        if (_getBlockHash(fargs.blockNumber) != vars.blockHash) revert BadHeader();

                                                                                          
        vars.receiptsRoot = bytes32(RLPReader.readBytes(RLPReader.readList(fargs.headerRlp)[5]));

                                                                          
                                                                                 
                                                        
        vars.logs = RLPReader.readList(
            RLPReader.readList(_stripTypedPrefix(MerkleTrie.get(fargs.txIndex, fargs.proof, vars.receiptsRoot)))[3]
        );

        vars.log = RLPReader.readList(vars.logs[fargs.logIndex]);

                                                                         
        require(address(bytes20(RLPReader.readBytes(vars.log[0]))) == nargs.token, NoEvent());

                                                                   
        vars.topics = RLPReader.readList(vars.log[1]);
        require(bytes32(RLPReader.readBytes(vars.topics[0])) == TRANSFER_TOPIC, NoEvent());
                                
        vars.from = address(uint160(uint256(bytes32(RLPReader.readBytes(vars.topics[1])))));
        vars.to = address(uint160(uint256(bytes32(RLPReader.readBytes(vars.topics[2])))));

                                                                                                      
        require(vars.from == nargs.sender, NoEvent());
                                               
        require(vars.to == msg.sender, NoEvent());

                                                       
        (uint256 amount) = abi.decode(RLPReader.readBytes(vars.log[2]), (uint256));

                                                              
        vars.logHash = _hashLog(vars.blockHash, nargs.token, fargs.txIndex, fargs.logIndex);
        require(usedLogs[vars.logHash] == false, LogAlreadyUsed());
        usedLogs[vars.logHash] = true;

                                                          
        emit Verified(nargs.token, vars.from, vars.to, amount, vars.blockHash, vars.logHash);

        return amount;
    }

                                                   

       
                                                                                 
                                                                
                                        
                                                                       
                                                                          
                                                                
       
    function _hashLog(bytes32 blockHash, address token, bytes memory txIndexPath, uint256 logIndex)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(blockHash, token, txIndexPath, logIndex));
    }
}
