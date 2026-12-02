                                   
pragma solidity ^0.8.27;

import { AccessManaged } from "@openzeppelin/contracts/access/manager/AccessManaged.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";

import { IIdentityFactory } from "../../factory/IIdentityFactory.sol";
import { IClaimIssuer } from "../../interface/IClaimIssuer.sol";
import { IIdentity } from "../../interface/IIdentity.sol";
import { Errors } from "../../libraries/Errors.sol";
import { Structs } from "../../storage/Structs.sol";
import { Attestation, IEAS } from "../../vendor/eas/IEAS.sol";

   
                        
                                                                                      
                                                                                     
  
                                                                              
                                                                                   
                                                                                    
                                                           
  
                                                                                  
                                                                                    
                                                                                  
                                              
  
                                                                                     
                                                                                 
                                                                                    
                                                                               
                                                                                      
                                                      
  
                                                                                    
                                                                                   
                       
  
                                                                                  
                                                                                     
                                                                  
   
contract EASClaimIssuer is IClaimIssuer, AccessManaged {

                                                                                         
                                                                                 
                               
    IEAS private immutable _EAS;

                                                                                    
                                                                            
                                   
    IIdentityFactory private immutable _FACTORY;

                                                                                      
                                                                                      
                                                                                       
                                                                                     
                                                                                       
                                                                                        
                                                                                     
    mapping(uint256 topic => bytes32 schema) private _schemaOf;

                                                                                     
                                                                                       
                                                                                       
                                             
    mapping(address attester => bool allowed) private _isAttesterAllowed;

                                                                                  
                                                                                  
    event AdapterInitialized(address indexed eas, address indexed factory);

                                                                               
    event SchemaForTopicSet(uint256 indexed topic, bytes32 indexed schema);

                                                                                     
                               
    event AttesterSet(address indexed attester, bool allowed);

       
                                                                             
                                                       
                                                             
       
    constructor(address authority_, IEAS eas_, IIdentityFactory factory_) AccessManaged(authority_) {
        require(address(eas_) != address(0), Errors.ZeroAddress());
        require(address(factory_) != address(0), Errors.ZeroAddress());
        _EAS = eas_;
        _FACTORY = factory_;
        emit AdapterInitialized(address(eas_), address(factory_));
    }

                                                                                        
                                                                           
    function setSchemaForTopic(uint256 topic, bytes32 schema) external restricted {
        _schemaOf[topic] = schema;
        emit SchemaForTopicSet(topic, schema);
    }

                                                                                        
                                                                                          
                                                                                      
                                                                                     
    function setAttester(address attester, bool allowed) external restricted {
        require(attester != address(0), Errors.ZeroAddress());
        _isAttesterAllowed[attester] = allowed;
        emit AttesterSet(attester, allowed);
    }

                                                          
    function getEAS() public view returns (IEAS) {
        return _EAS;
    }

                                                                                        
    function getFactory() public view returns (IIdentityFactory) {
        return _FACTORY;
    }

                                                                            
    function getSchemaForTopic(uint256 topic) public view returns (bytes32) {
        return _schemaOf[topic];
    }

                                                          
    function getIsAttesterAllowed(address attester) public view returns (bool) {
        return _isAttesterAllowed[attester];
    }

                                                                                   
                                                                           
                                                                                 
                                                                                         
                                                                                    
                                                                                       
                                                                
    function getAttestationData(bytes calldata sig) external view returns (bytes memory) {
        if (sig.length != 32) return "";
        bytes32 uid = bytes32(sig);
        return getEAS().getAttestation(uid).data;
    }

                                
                                                                                   
                                                                
    function isClaimValid(IIdentity _identity, uint256 claimTopic, bytes calldata sig, Structs.ClaimData calldata data)
        external
        view
        returns (bool)
    {
        return _resolve(_identity, claimTopic, sig, data) == ClaimStatus.Valid;
    }

                                
    function getClaimStatus(
        IIdentity _identity,
        uint256 claimTopic,
        bytes calldata sig,
        Structs.ClaimData calldata data
    ) external view returns (ClaimStatus status) {
        return _resolve(_identity, claimTopic, sig, data);
    }

                                
                                                                                  
                                                                                
                                                                                     
                                                                              
                                                                                 
    function isDigestRevoked(bytes32) external pure returns (bool) {
        return false;
    }

                                                                                       
                                                                               
                                                                                      
                                                                                       
                                                                                      
                                 
    function _resolve(
        IIdentity _identity,
        uint256 topic,
        bytes calldata sig,
        Structs.ClaimData calldata         
    )
        internal
        view
        returns (ClaimStatus)
    {
        bytes32 schema = getSchemaForTopic(topic);
        if (schema == bytes32(0)) return ClaimStatus.NotIssued;

        if (sig.length != 32) return ClaimStatus.BadSignature;
        bytes32 uid = bytes32(sig);
        if (uid == bytes32(0)) return ClaimStatus.BadSignature;

        Attestation memory attestation = getEAS().getAttestation(uid);
        if (
            attestation.uid == bytes32(0) || attestation.schema != schema || !getIsAttesterAllowed(attestation.attester)
        ) {
            return ClaimStatus.NotIssued;
        }

        if (attestation.revocationTime != 0) return ClaimStatus.Revoked;
        if (attestation.expirationTime != 0 && block.timestamp > attestation.expirationTime) {
            return ClaimStatus.Expired;
        }

                                                                                           
                                      
        if (attestation.recipient == address(_identity)) {
            return getFactory().isFactoryIdentity(address(_identity)) ? ClaimStatus.Valid : ClaimStatus.NotIssued;
        }

                                                                                     
                                                                                      
                                                                                       
        bytes memory envelope = InteroperableAddress.formatEvmV1(block.chainid, attestation.recipient);
        (address linked,) = getFactory().getIdentityIncludingRevoked(envelope);
        if (linked == address(_identity)) return ClaimStatus.Valid;
        return ClaimStatus.NotIssued;
    }

                                                                          

                                
    function revokeClaimByDigest(bytes32) external pure {
        revert Errors.EASNotSupported();
    }

                                
    function addClaimTo(uint256, uint256, bytes calldata, Structs.ClaimData calldata, string calldata, IIdentity)
        external
        pure
    {
        revert Errors.EASNotSupported();
    }

                             
    function getClaimHash(address, uint256, Structs.ClaimData memory) external pure returns (bytes32) {
        revert Errors.EASNotSupported();
    }

                             
    function getIdentityType() external pure returns (uint256) {
        revert Errors.EASNotSupported();
    }

                                                                                      

    function addKey(bytes32, uint256, uint256) external pure returns (bool) {
        revert Errors.EASNotSupported();
    }

    function removeKey(bytes32, uint256) external pure returns (bool) {
        revert Errors.EASNotSupported();
    }

    function getKey(bytes32) external pure returns (uint256[] memory, uint256, bytes32) {
        revert Errors.EASNotSupported();
    }

    function getKeyPurposes(bytes32) external pure returns (uint256[] memory) {
        revert Errors.EASNotSupported();
    }

    function getKeysByPurpose(uint256) external pure returns (bytes32[] memory) {
        revert Errors.EASNotSupported();
    }

    function keyHasPurpose(bytes32, uint256) external pure returns (bool) {
        revert Errors.EASNotSupported();
    }

                                                                                     

    function addClaim(uint256, uint256, address, bytes calldata, Structs.ClaimData calldata, string calldata)
        external
        pure
        returns (bytes32)
    {
        revert Errors.EASNotSupported();
    }

    function removeClaim(bytes32) external pure returns (bool) {
        revert Errors.EASNotSupported();
    }

    function getClaim(bytes32)
        external
        pure
        returns (uint256, uint256, address, bytes memory, Structs.ClaimData memory, string memory)
    {
        revert Errors.EASNotSupported();
    }

    function getClaimIdsByTopic(uint256) external pure returns (bytes32[] memory) {
        revert Errors.EASNotSupported();
    }

}
