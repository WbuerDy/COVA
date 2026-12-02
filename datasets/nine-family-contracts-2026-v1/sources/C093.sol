                                   
  
                                                                     
                                                                       
                                                                         
                                                                           
                                                                             
                                                                              
                                                                                
                                                                                  
                                                                                    
                                                                                      
                                                                                       
                                                                                         
                                                                                           
                                                                                             
                                                                                               
                                                                                                
                                                                                                
                                                                                             
                                                                                         
                                                                                      
                                                                                   
                                                                                
                                                                             
                                                                          
                                                                       
                                                                    
                                                                 
                                                               
                                                            
                                                          
                                                        
                                                     
                                                   
                                                 
                                               
  
   
             
  
                                                                                 
                                                                                    
                                                                                 
                                                                                     
  
                                        
  
                                                                           
                                                                           
                                                                        
                                          
  
                                                                      
                                                                     
                                                                    
                                                   
  
                                                                        
                                                                             
   

pragma solidity 0.8.30;

import { AuthorityUtils } from "@openzeppelin/contracts/access/manager/AuthorityUtils.sol";
import { LowLevelCall } from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";
import { EnumerableSet } from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

import { IERC3643Compliance } from "../../ERC-3643/IERC3643Compliance.sol";
import { ERC3643Compliance } from "../../ERC-3643/base/ERC3643Compliance.sol";
import { ISettlementHandler } from "../../interop/ISettlementHandler.sol";
import { ErrorsLib } from "../../libraries/ErrorsLib.sol";
import { EventsLib } from "../../libraries/EventsLib.sol";
import { MessageTypesLib } from "../../libraries/MessageTypesLib.sol";
import { RolesLib } from "../../libraries/RolesLib.sol";
import { WalletKeyLib } from "../../libraries/WalletKeyLib.sol";
import { ITREXRegistry } from "../../registry/interface/ITREXRegistry.sol";
import { IToken } from "../../token/IToken.sol";
import { Token } from "../../token/Token.sol";
import { AccessManagedOwnableUpgradeable } from "../../utils/AccessManagedOwnableUpgradeable.sol";
import { IComplianceLedger } from "./IComplianceLedger.sol";
import { IModularCompliance } from "./IModularCompliance.sol";
import { ITransferValidation } from "./ITransferValidation.sol";
import { TransferContextLib } from "./TransferContextLib.sol";
import { TransferValidation } from "./TransferValidation.sol";
import { IModule } from "./modules/IModule.sol";

                            
                                                                                                             
                                                                                                       
                                                                                             
   
                                                                                                               
                                                                                                             
                                                                                                               
                                                                                                              
                                                                                       
contract ModularCompliance is
    IModularCompliance,
    ISettlementHandler,
    ERC3643Compliance,
    TransferValidation,
    AccessManagedOwnableUpgradeable
{

    using EnumerableSet for EnumerableSet.AddressSet;

                                                                       
                                                                                                          
                                                                                                         
                                                                                                            
                                                             
    struct ModuleSet {
                                                                      
        EnumerableSet.AddressSet modules;
                                                                   
        mapping(IModule.ModuleType moduleType => EnumerableSet.AddressSet) byType;
    }

                                                                                                                 
    bytes32 private constant STORAGE_LOCATION = 0xbd2da5c5fcdced9ef28c358fe4e316978613e6ee5dda1f35de5eca5813787500;

    constructor() {
        _disableInitializers();
    }

    function init(
        address tokenAddress,
        address accessManagerAddress,
        address[] calldata modules,
        bytes[] calldata moduleSettings
    ) external initializer {
        require(tokenAddress != address(0) && accessManagerAddress != address(0), ErrorsLib.ZeroAddress());
        require(modules.length >= moduleSettings.length, ErrorsLib.InvalidCompliancePattern());

        __AccessManaged_init(accessManagerAddress);

        _bindToken(tokenAddress);

        for (uint256 i = 0; i < modules.length; i++) {
            _addModule(modules[i]);
            if (i < moduleSettings.length) {
                _callModuleFunction(moduleSettings[i], modules[i]);
            }
        }
    }

       
                                                   
                                                                                                           
                                                                                                         
                                                                                                            
                                                                                                
                                                               
                                                                
                                    
                                                      
       
    function removeModule(address _module) external restricted {
        _removeModule(_module);
        IModule(_module).unbindCompliance(address(this));
        emit EventsLib.ModuleRemoved(_module);
    }

       
                                                        
                                                                                                     
                                                                                                        
                                                                                                     
                                                                
                                                                                                    
                           
                                                      
       
    function forceRemoveModule(address _module) external restricted {
        _removeModule(_module);
        emit EventsLib.ModuleForceRemoved(_module);
    }

       
                                                        
                                                                                                       
                           
       
    function resyncModuleTypes(address _module) external restricted {
        ModuleSet storage moduleSet = _moduleSet();
        require(moduleSet.modules.contains(_module), ErrorsLib.ModuleNotBound());
        _removeFromItsTypeLists(moduleSet, _module);
        _addToItsTypeLists(moduleSet, _module);
    }

                                      
    function handleSettlement(bytes32 originChainKey, MessageTypesLib.SettlementNotification calldata notification)
        external
        onlyBoundToken
        returns (bool haltToken)
    {
        emit EventsLib.SettlementNotified(
            originChainKey, notification.validationId, notification.from, notification.to, notification.amount
        );
        return _handleSettlement(originChainKey, notification);
    }

       
                                                      
       
    function addAndSetModule(address _module, bytes[] calldata _interactions) external restricted {
        require(_interactions.length <= 5, ErrorsLib.ArraySizeLimited(5));
        _addModule(_module);
        for (uint256 i = 0; i < _interactions.length; i++) {
            _callModuleFunction(_interactions[i], _module);
        }
    }

       
                                                    
       
    function isModuleBound(address _module) external view returns (bool) {
        return _moduleSet().modules.contains(_module);
    }

       
                                                 
       
    function getModules() external view returns (address[] memory) {
        return _moduleSet().modules.values();
    }

       
                                                       
       
    function getModulesByType(IModule.ModuleType moduleType) external view returns (address[] memory) {
        return _moduleSet().byType[moduleType].values();
    }

       
                                                     
                                                                                                           
                                                                   
       
    function canSpenderCall(address _spender, address _from, address _to, uint256 _value) external view returns (bool) {
        if (_moduleSet().byType[IModule.ModuleType.SPENDER].length() == 0) return true;
        return _spenderAllowed(
            _buildNativeContext(_from, _to, _value, InteroperableAddress.formatEvmV1(block.chainid, _spender))
        );
    }

       
                                                
       
    function addModule(address _module) public restricted {
        _addModule(_module);
    }

       
                                                         
       
    function callModuleFunction(bytes calldata callData, address _module) public restricted {
        _callModuleFunction(callData, _module);
    }

                                         

                                       
    function setDefaultValidityWindow(uint64 duration) external restricted {
        _setDefaultValidityWindow(duration);
    }

                                       
    function setReconciliationWindow(bytes32 chainKey, uint64 duration) external restricted {
        _setReconciliationWindow(chainKey, duration);
    }

                                       
    function setIssuancePaused(bytes32 chainKey, bool paused) external restricted {
        _setIssuancePaused(chainKey, paused);
    }

                                       
    function resolveStuckValidation(uint256 validationId) external restricted {
        _resolveStuckValidation(validationId);
    }

                                     
    function fixPosition(address from, address to, uint256 amount) external restricted {
        _fixPosition(from, to, amount);
    }

                                       
    function discardExpiredValidations(uint256[] calldata validationIds) external restricted {
        _discardExpiredValidations(validationIds);
    }

       
                                             
       
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IModularCompliance).interfaceId
            || interfaceId == type(IERC3643Compliance).interfaceId
            || interfaceId == type(ISettlementHandler).interfaceId
            || interfaceId == type(ITransferValidation).interfaceId
            || interfaceId == type(IComplianceLedger).interfaceId || super.supportsInterface(interfaceId);
    }

                                                                                                       
                                                                                         
       
                                                                                                      
                                                                                                            
                                                                                                           
                                                           
    function _authorizeTokenBinding(address token) internal view override {
        require(
            (_getTokenBound() == address(0) && msg.sender == token) || _isOwner(msg.sender),
            ErrorsLib.OnlyOwnerOrTokenCanCall()
        );
        if (token != address(0)) require(IToken(token).totalSupply() == 0, ErrorsLib.TokenCirculating());
    }

                                                                                                
    function _authorizeTokenUnbinding(address token) internal view override {
        require(msg.sender == token || _isOwner(msg.sender), ErrorsLib.OnlyOwnerOrTokenCanCall());
    }

                                                        

                                                                                                      
                                                   
       
                                                                                                               
                                                                                                               
                                                                                                                 
                                                                                                            
                                                                                                           
    function _canTransfer(address from, address to, uint256 value) internal view override returns (bool) {
        if (_moduleSet().byType[IModule.ModuleType.RULE].length() == 0) return true;
        IModule.TransferContext memory ctx = _buildNativeContext(from, to, value);
        if (from != address(0) && ctx.fromIdentity == address(0)) return false;
        if (to != address(0) && ctx.toIdentity == address(0)) return false;
        return value <= _minAllowedAmount(ctx);
    }

                                                                                              
    function _transferred(address from, address to, uint256 value) internal override {
        _applyMovement(from, to, value);
    }

                                                               
    function _created(address to, uint256 value) internal override {
        _applyMovement(address(0), to, value);
    }

                                                                 
    function _destroyed(address from, uint256 value) internal override {
        _applyMovement(from, address(0), value);
    }

                                                                                                                
                                                                     
       
                                                                                                            
                                                                                                                  
                                                                                                                 
                                                                      
    function _applyMovement(address from, address to, uint256 value) private {
        ITREXRegistry registry = _boundRegistry();
        address fromIdentity;
        address toIdentity;
        if (from != address(0)) fromIdentity = _currentOwner(from, address(registry.identity(from)), int256(value));
        if (to != address(0)) toIdentity = _currentOwner(to, address(registry.identity(to)), -int256(value));

        IModule.TransferContext memory ctx =
            TransferContextLib.native(address(this), fromIdentity, toIdentity, from, to, value, "");
        _movePosition(ctx.fromIdentity, ctx.toIdentity, ctx.fromWallet, ctx.toWallet, ctx.amountMax);
        _callAfterTransfer(ctx);
    }

                                                                                                          
                                                                                                     
    function _buildNativeContext(address from, address to, uint256 value)
        private
        view
        returns (IModule.TransferContext memory)
    {
        return _buildNativeContext(from, to, value, "");
    }

    function _buildNativeContext(address from, address to, uint256 value, bytes memory spender)
        private
        view
        returns (IModule.TransferContext memory)
    {
        ITREXRegistry registry = _boundRegistry();
        address fromIdentity;
        address toIdentity;
        if (from != address(0)) fromIdentity = address(registry.identity(from));
        if (to != address(0)) toIdentity = address(registry.identity(to));
        return TransferContextLib.native(address(this), fromIdentity, toIdentity, from, to, value, spender);
    }

                                                     

                                      
    function _boundToken() internal view override returns (IToken) {
        return IToken(_getTokenBound());
    }

                                      
    function _boundRegistry() internal view override returns (ITREXRegistry) {
        return ITREXRegistry(address(_boundToken().identityRegistry()));
    }

                                      
    function _canCallSelector(address caller, bytes4 selector) internal view override returns (bool) {
        (bool immediate,) = AuthorityUtils.canCallWithDelay(authority(), caller, address(this), selector);
        return immediate;
    }

                                      
                                                                                                           
                                                                       
    function _minAllowedAmount(IModule.TransferContext memory ctx) internal view override returns (uint256 allowed) {
        allowed = type(uint256).max;
        EnumerableSet.AddressSet storage rules = _moduleSet().byType[IModule.ModuleType.RULE];
        uint256 length = rules.length();
        for (uint256 i = 0; i < length; i++) {
            uint256 answer = IModule(rules.at(i)).allowedAmount(ctx);
            if (answer < allowed) allowed = answer;
        }
    }

                                      
    function _spenderAllowed(IModule.TransferContext memory ctx) internal view override returns (bool) {
        EnumerableSet.AddressSet storage spenderRules = _moduleSet().byType[IModule.ModuleType.SPENDER];
        uint256 length = spenderRules.length();
        for (uint256 i = 0; i < length; i++) {
            if (!IModule(spenderRules.at(i)).moduleCheckSpender(ctx)) return false;
        }
        return true;
    }

                                      
    function _callAfterTransfer(IModule.TransferContext memory ctx) internal override {
        EnumerableSet.AddressSet storage trackers = _moduleSet().byType[IModule.ModuleType.TRACKER];
        uint256 length = trackers.length();
        for (uint256 i = 0; i < length; i++) {
            IModule(trackers.at(i)).afterTransfer(ctx);
        }
    }

                                      
                                                                                                       
    function _dispatchLeg(bytes32 chainKey, uint256 validationId, bytes memory body) internal override {
        Token(_getTokenBound()).dispatchComplianceValidation(chainKey, validationId, body);
    }

                                      
    function _settleOnToken(bytes memory from, bytes memory to, uint256 amount, uint256 validationId)
        internal
        override
    {
        _boundToken().settleValidation(from, to, amount, validationId);
    }

                                      
    function _holdOnToken(bytes memory from, uint256 amount, uint256 validationId, uint256 reserved) internal override {
        _boundToken().holdInTransit(from, amount, validationId, reserved);
    }

                                      
    function _reserveOnToken(bytes memory wallet, uint256 amount) internal override {
        _boundToken().reserveForValidation(wallet, amount);
    }

                                      
    function _releaseOnToken(bytes memory wallet, uint256 amount) internal override {
        _boundToken().releaseFromValidation(wallet, amount);
    }

                                      
    function _returnHeldOnToken(bytes memory to, uint256 validationId) internal override {
        _boundToken().returnHeldInTransit(to, validationId);
    }

                                      

                                                                                                      
                                                                                                          
                                                                                                         
                                 
    function _addModule(address _module) internal {
        require(_module != address(0), ErrorsLib.ZeroAddress());
        ModuleSet storage moduleSet = _moduleSet();
        require(moduleSet.modules.length() < 25, ErrorsLib.MaxModulesReached(25));
        require(!moduleSet.modules.contains(_module), ErrorsLib.ModuleAlreadyBound());
        IModule module = IModule(_module);
        require(
            module.isPlugAndPlay() || module.canComplianceBind(address(this)),
            ErrorsLib.ComplianceNotSuitableForBindingToModule(_module)
        );

        moduleSet.modules.add(_module);
        _addToItsTypeLists(moduleSet, _module);

        module.bindCompliance(address(this));

        emit EventsLib.ModuleAdded(_module);
    }

                                                                                  
    function _removeModule(address _module) internal {
        require(_module != address(0), ErrorsLib.ZeroAddress());
        ModuleSet storage moduleSet = _moduleSet();
        require(moduleSet.modules.remove(_module), ErrorsLib.ModuleNotBound());
        _removeFromItsTypeLists(moduleSet, _module);
    }

                                                                                                           
                                                                                                             
    function _addToItsTypeLists(ModuleSet storage moduleSet, address _module) private {
        IModule.ModuleType[] memory moduleTypes = IModule(_module).moduleTypes();
        require(moduleTypes.length != 0, ErrorsLib.ModuleHasNoType());

        for (uint256 i = 0; i < moduleTypes.length; i++) {
            IModule.ModuleType moduleType = moduleTypes[i];
            require(moduleSet.byType[moduleType].add(_module), ErrorsLib.DuplicateModuleType(uint8(moduleType)));
        }

        emit EventsLib.ModuleTypesRecorded(_module, moduleTypes);
    }

                                                                                                             
                                                                                                            
                                                        
    function _removeFromItsTypeLists(ModuleSet storage moduleSet, address _module) private {
        for (uint256 i = 0; i <= uint256(type(IModule.ModuleType).max); i++) {
            moduleSet.byType[IModule.ModuleType(i)].remove(_module);
        }
    }

                                                                                                         
                                                                                                                        
    function _callModuleFunction(bytes calldata callData, address _module) internal {
        require(_moduleSet().modules.contains(_module), ErrorsLib.ModuleNotBound());

        if (!LowLevelCall.callNoReturn(_module, callData)) {
            LowLevelCall.bubbleRevert();
        }

        emit EventsLib.ModuleInteraction(_module, callData);
    }

    function _isOwner(address caller) internal view returns (bool) {
        (bool isOwner,) =
            AuthorityUtils.canCallWithDelay(authority(), caller, address(this), RolesLib.BIND_UNBIND_TOKEN);
        return isOwner;
    }

    function _moduleSet() private pure returns (ModuleSet storage moduleSet) {
        assembly ("memory-safe") {
            moduleSet.slot := STORAGE_LOCATION
        }
    }

}
