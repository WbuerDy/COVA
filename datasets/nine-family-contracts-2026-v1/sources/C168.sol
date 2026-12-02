                                        
pragma solidity ^0.8.20;

import {AccountMetadata, Drips, StreamReceiver, IERC20, SplitsReceiver} from "./Drips.sol";
import {DriverTransferUtils} from "./DriverTransferUtils.sol";
import {Managed} from "./Managed.sol";
import {StorageSlot} from "openzeppelin-contracts/utils/StorageSlot.sol";
import {ECDSA} from "openzeppelin-contracts/utils/cryptography/ECDSA.sol";

                                                                                        
                                                                                               
                                                                                
                                                       
                                                                                   
                                                                                             
contract RepoDriver is DriverTransferUtils, Managed {
                                                      
    Drips public immutable drips;
                                                                        
    uint32 public immutable driverId;
                                                                     
                                                                                 
    bytes32 public immutable chain;

                                                  
                                         
    function _accountOwner(uint256 accountId)
        internal
        view
        returns (AccountOwner storage accountOwner)
    {
        RepoDriverStorage storage repoDriverStorage;
        bytes32 slot = _repoDriverStorageSlot;
                                             
        assembly {
            repoDriverStorage.slot := slot
        }
        return repoDriverStorage.accountOwners[accountId];
    }

                                                                                         
                                                                                            
                                                                                            
    bytes32 private immutable _repoDriverStorageSlot = _erc1967Slot("eip1967.repoDriver.storage");

                                                            
                                                 
    function _litOracle()
        internal
        view
        returns (StorageSlot.AddressSlot storage litOracleAddressSlot)
    {
        return StorageSlot.getAddressSlot(_litOracleAddressSlot);
    }

                                                                         
                                                                                            
                                                                                         
    bytes32 private immutable _litOracleAddressSlot = _erc1967Slot("eip1967.repoDriver.lit.oracle");

                                                              
                                               
                                                     
    event OwnerUpdated(uint256 indexed accountId, address owner);

                                                             
                                               
                                                                                   
                                                                     
    event AccountIdSeen(uint256 indexed accountId, uint8 sourceId, bytes name);

    struct RepoDriverStorage {
                                               
        mapping(uint256 accountId => AccountOwner) accountOwners;
    }

    struct AccountOwner {
                                                     
        address owner;
                                                                                  
        uint32 timestamp;
    }

    modifier onlyOwner(uint256 accountId) {
        require(_msgSender() == ownerOf(accountId), "Caller is not the account owner");
        _;
    }

                                                
                                                                                  
                                                                 
                                                                           
                                                                                 
    constructor(Drips drips_, address forwarder, uint32 driverId_, bytes32 chain_)
        DriverTransferUtils(forwarder)
    {
        drips = drips_;
        driverId = driverId_;
        chain = chain_;
    }

                                                                                      
    function _drips() internal view override returns (Drips) {
        return drips;
    }

                                          
                                                                           
                                                                                           
                                                           
                                                           
                                                          
                                                                      
                                                                                   
                                                                     
                                         
    function calcAccountId(uint8 sourceId, bytes calldata name)
        public
        view
        returns (uint256 accountId)
    {
        require(sourceId >> 7 == 0, "Source ID too high");
        bool isHash = name.length > 27;
                                                                                                  
        uint216 nameEncoded = isHash ? uint216(uint256(keccak256(name))) : uint216(bytes27(name));
                                                  
                                                  
        accountId = driverId;
                                                    
                                                                   
                                                   
                                                                      
        accountId = (accountId << 7) | sourceId;
                                                    
                                                                                      
                                                   
                                                                                       
        accountId = (accountId << 1) | (isHash ? 1 : 0);
                                                    
                                                                                       
                                                   
                                                                                             
        accountId = (accountId << 216) | nameEncoded;
    }

                                                    
                                                                                              
                                                                                   
                                                                     
                                         
    function emitAccountId(uint8 sourceId, bytes calldata name) public returns (uint256 accountId) {
        accountId = calcAccountId(sourceId, name);
        emit AccountIdSeen(accountId, sourceId, name);
    }

                                       
                                               
                                               
    function ownerOf(uint256 accountId) public view returns (address owner) {
        return _accountOwner(accountId).owner;
    }

                                                                                        
                                                     
    function updateLitOracle(address litOracle_) public onlyAdminOrConstructor {
        _litOracle().value = litOracle_;
    }

                                               
                                                  
    function litOracle() public view returns (address litOracle_) {
        return _litOracle().value;
    }

                                          
                                                                                                 
                                                                               
                                                                                            
                                                                                   
                                                                     
                                                  
                                                                                       
                                                                                              
                                                                               
                                                                                 
                                                                         
    function updateOwnerByLit(
        uint8 sourceId,
        bytes calldata name,
        address owner,
        uint32 timestamp,
        bytes32 r,
        bytes32 vs
    ) public whenNotPaused returns (uint256 accountId) {
                                              
        require(timestamp <= block.timestamp, "Payload timestamp in the future");
        accountId = calcAccountId(sourceId, name);
        AccountOwner storage accountOwner = _accountOwner(accountId);

        uint32 lastTimestamp = accountOwner.timestamp;
        require(timestamp > lastTimestamp, "Payload obsolete");

        bytes32 sigHash = keccak256(
            "DripsOwnership(bytes32 chain,uint8 sourceId,bytes name,address owner,uint32 timestamp)"
        );
        bytes32 structHash =
            keccak256(abi.encode(sigHash, chain, sourceId, keccak256(name), owner, timestamp));
        address signer = ECDSA.recover(ECDSA.toTypedDataHash(_domainSeparator, structHash), r, vs);
        require(signer == litOracle(), "Invalid Lit oracle signature");

        accountOwner.owner = owner;
        accountOwner.timestamp = timestamp;
        if (lastTimestamp == 0) emit AccountIdSeen(accountId, sourceId, name);
        emit OwnerUpdated(accountId, owner);
    }

                                                                                            
                                                                                               
    bytes32 private immutable _domainSeparator = keccak256(
        abi.encode(
            keccak256("EIP712Domain(string name,string version)"),
            keccak256("DripsOwnership"),
            keccak256("1")
        )
    );

                                                                   
                                                     
                                                          
                                                    
                                           
                                                                               
                                                                                      
                                                                              
                                                                                       
                                                                           
                                                                
                                        
    function collect(uint256 accountId, IERC20 erc20, address transferTo)
        public
        whenNotPaused
        onlyOwner(accountId)
        returns (uint128 amt)
    {
        amt = drips.collect(accountId, erc20);
        if (amt > 0) drips.withdraw(erc20, transferTo, amt);
    }

                                                             
                                                            
                                                                                               
                                                                                                   
                                                
                                           
                                                                               
                                                                                      
                                                                              
                                                                                       
                                                                           
                                   
    function give(uint256 accountId, uint256 receiver, IERC20 erc20, uint128 amt)
        public
        whenNotPaused
        onlyOwner(accountId)
    {
        _giveAndTransfer(accountId, receiver, erc20, amt);
    }

                                                         
                                                                                  
                                                    
                                                          
                                                    
                                           
                                                                               
                                                                                      
                                                                              
                                                                                       
                                                                           
                                                                
                                                                                           
                                                         
                                                                     
                                                                              
                                                                                      
                                                                                          
                                                                                                  
                                                                                          
                                                                                       
                                                                                                    
                                                                                            
                                                                                         
                                                           
                                                                                  
                                                                               
                                                                                              
                                                                                                  
                                                                              
                                                                                           
                                                                                                  
                                                                           
                                                                            
                                                                                              
                                                                        
                                                                                            
                                                                                
                                                                         
                                                                                                  
                                                                                                  
                                                                                    
                                                                             
    function setStreams(
        uint256 accountId,
        IERC20 erc20,
        StreamReceiver[] calldata currReceivers,
        int128 balanceDelta,
        StreamReceiver[] calldata newReceivers,
        uint32 maxEndHint1,
        uint32 maxEndHint2,
        address transferTo
    ) public whenNotPaused onlyOwner(accountId) returns (int128 realBalanceDelta) {
        return _setStreamsAndTransfer(
            accountId,
            erc20,
            currReceivers,
            balanceDelta,
            newReceivers,
            maxEndHint1,
            maxEndHint2,
            transferTo
        );
    }

                                                      
                                                          
                                                                                  
                                                                                
                                                                                          
                                                                                                
                                                          
                                                    
                                                                              
                                                                                              
                                                                           
                                                    
                                                                                   
                                                                                    
                                                                                     
                                                                                                 
                                                                   
                                                                                      
                                                                                                
    function setSplits(uint256 accountId, SplitsReceiver[] calldata receivers)
        public
        whenNotPaused
        onlyOwner(accountId)
    {
        drips.setSplits(accountId, receivers);
    }

                                             
                                                                                          
                                                                                       
                                                        
                                                    
                                                            
    function emitAccountMetadata(uint256 accountId, AccountMetadata[] calldata accountMetadata)
        public
        whenNotPaused
        onlyOwner(accountId)
    {
        if (accountMetadata.length == 0) return;
        drips.emitAccountMetadata(accountId, accountMetadata);
    }
}
