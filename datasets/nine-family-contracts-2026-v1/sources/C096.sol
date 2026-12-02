                                   
  
                                                                     
                                                                       
                                                                         
                                                                           
                                                                             
                                                                              
                                                                                
                                                                                  
                                                                                    
                                                                                      
                                                                                       
                                                                                         
                                                                                           
                                                                                             
                                                                                               
                                                                                                
                                                                                                
                                                                                             
                                                                                         
                                                                                      
                                                                                   
                                                                                
                                                                             
                                                                          
                                                                       
                                                                    
                                                                 
                                                               
                                                            
                                                          
                                                        
                                                     
                                                   
                                                 
                                               
  
   
             
  
                                                                                 
                                                                                    
                                                                                 
                                                                                     
  
                                        
  
                                                                           
                                                                           
                                                                        
                                          
  
                                                                      
                                                                     
                                                                    
                                                   
  
                                                                        
                                                                             
   

pragma solidity 0.8.30;

import { IIdentity } from "@onchain-id/solidity/contracts/interface/IIdentity.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";

import { IERC3643IdentityRegistryStorage } from "../../ERC-3643/IERC3643IdentityRegistryStorage.sol";
import { ERC3643IdentityRegistryStorage } from "../../ERC-3643/base/ERC3643IdentityRegistryStorage.sol";
import { ErrorsLib } from "../../libraries/ErrorsLib.sol";
import { EventsLib } from "../../libraries/EventsLib.sol";
import { AccessManagedOwnableUpgradeable } from "../../utils/AccessManagedOwnableUpgradeable.sol";
import { IIdentityRegistryStorage } from "../interface/IIdentityRegistryStorage.sol";
import { ITREXRegistry } from "../interface/ITREXRegistry.sol";

                                  
                                                                                                     
                                                                                                         
                                                                                                         
                                                                                        
                                                                                                     
                                                                                                          
                                                                                                        
                                
contract IdentityRegistryStorage is
    IIdentityRegistryStorage,
    ERC3643IdentityRegistryStorage,
    AccessManagedOwnableUpgradeable
{

                                                                                                   
                                                                                                          
                                                
    function MAX_BOUND_REGISTRIES() external pure returns (uint256) {
        return MAX_IDENTITY_REGISTRIES;
    }

    constructor() {
        _disableInitializers();
    }

    function init(address accessManagerAddress, address initialIRAddress) external initializer {
        require(accessManagerAddress != address(0), ErrorsLib.ZeroAddress());
        __AccessManaged_init(accessManagerAddress);

        if (initialIRAddress != address(0)) {
            _bindIdentityRegistry(initialIRAddress);
        }
    }

                                                   
                                                                                                        
                                                                                       
    function modifyStoredIdentity(address _userAddress, IIdentity _identity)
        external
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
    {
        _authorizeIdentityWrite();
        IIdentity oldIdentity = _storedIdentity(_userAddress);
        _modifyStoredIdentity(_userAddress, _identity);
        emit EventsLib.InvestorIdentityChanged(_userAddress);
        _signalOverrideChange(_userAddress, oldIdentity, _identity);
    }

                                                   
                                                                                                   
                                                                                       
    function modifyStoredInvestorCountry(address, uint16)
        external
        pure
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
    {
        revert ErrorsLib.Deprecated();
    }

                                                   
                                                                                                
    function bindIdentityRegistry(address identityRegistry)
        external
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
        restricted
        onlySharedAuthority(identityRegistry)
    {
        _bindIdentityRegistry(identityRegistry);
    }

                                                   
    function unbindIdentityRegistry(address _identityRegistry)
        external
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
        restricted
    {
        _unbindIdentityRegistry(_identityRegistry);
    }

                                                   
                                                                                                    
                                                   
    function storedIdentity(address _userAddress)
        external
        view
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
        returns (IIdentity)
    {
        IIdentity localIdentity = _storedIdentity(_userAddress);
        if (address(localIdentity) != address(0)) {
            return localIdentity;
        }
        return _globalIdentity(_userAddress);
    }

                                                   
                                                                                                   
                                                                 
    function storedInvestorCountry(address)
        external
        pure
        override(ERC3643IdentityRegistryStorage, IERC3643IdentityRegistryStorage)
        returns (uint16)
    {
        return 0;
    }

                                            
    function isLocallyRegistered(address userAddress) external view override returns (bool) {
        return address(_storedIdentity(userAddress)) != address(0);
    }

                                            
    function isIdentityRegistryBound(address identityRegistry) external view override returns (bool) {
        return _isIdentityRegistryBound(identityRegistry);
    }

                                             
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC3643IdentityRegistryStorage).interfaceId || super.supportsInterface(interfaceId);
    }

                                                                                                        
                                                                                                      
                                                                                                          
                                           
    function _addIdentityToStorage(address userAddress, IIdentity userIdentity, uint16) internal override {
        super._addIdentityToStorage(userAddress, userIdentity, 0);

        IIdentity globalIdentity = _globalIdentity(userAddress);
        if (address(globalIdentity) != address(0) && globalIdentity != userIdentity) {
            emit EventsLib.IdentityOverridden(userAddress, globalIdentity, userIdentity);
        }
    }

                                                                                                         
                                                                                                          
                                                                                                    
                                                                                      
    function _signalOverrideChange(address userAddress, IIdentity oldIdentity, IIdentity newIdentity) private {
        IIdentity globalIdentity = _globalIdentity(userAddress);
        if (address(globalIdentity) == address(0)) return;

        if (globalIdentity != newIdentity) {
            emit EventsLib.IdentityOverridden(userAddress, globalIdentity, newIdentity);
        } else if (oldIdentity != newIdentity) {
            emit EventsLib.IdentityOverrideReleased(userAddress, oldIdentity, globalIdentity);
        }
    }

                                                                                                           
                                                                                                
                                                                                                  
    function _removeIdentityFromStorage(address userAddress) internal override {
        IIdentity oldIdentity = _storedIdentity(userAddress);
        super._removeIdentityFromStorage(userAddress);

        IIdentity globalIdentity = _globalIdentity(userAddress);
        if (address(globalIdentity) != address(0) && globalIdentity != oldIdentity) {
            emit EventsLib.IdentityOverrideReleased(userAddress, oldIdentity, globalIdentity);
        }
    }

                                                                                                        
                                                                                          
                                                                                                     
                                      
    function _setStoredInvestorCountry(address, uint16) internal override { }

                                                                                                       
    function _authorizeIdentityWrite() internal override {
        _checkCanCall(_msgSender(), _msgData());
    }

                                                                                                          
                                                                                                           
                                                                                     
    function _authorizeRegistryBinding(address) internal override {
        _checkCanCall(_msgSender(), _msgData());
    }

                                                                                                          
                                                                                                      
                                                                                                              
                                                                                                         
                                                                                                             
                                                                                           
                                                                                                           
                                                                                                           
                                                                                             
    function _globalIdentity(address userAddress) internal view returns (IIdentity identity) {
        bytes memory account = InteroperableAddress.formatEvmV1(block.chainid, userAddress);
        address[] memory registries = _linkedIdentityRegistries();
        for (uint256 i = 0; i < registries.length && address(identity) == address(0); i++) {
            (address resolved,) = ITREXRegistry(registries[i]).identityFactory().getIdentityIncludingRevoked(account);
            identity = IIdentity(resolved);
        }
    }

}
