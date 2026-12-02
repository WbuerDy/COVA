                                      
pragma solidity ^0.8.28;

import { IStrategyTemplate, StrategyType } from "../lib/concrete-earn-v2-bug-bounty/src/interface/IStrategyTemplate.sol";
import { IMachine } from "../lib/makina-core/src/interfaces/IMachine.sol";
import { AccessManaged } from "../lib/openzeppelin-contracts/contracts/access/manager/AccessManaged.sol";
import { IERC4626 } from "../lib/openzeppelin-contracts/contracts/interfaces/IERC4626.sol";
import { IERC20, SafeERC20 } from "../lib/openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol";
import { Pausable } from "../lib/openzeppelin-contracts/contracts/utils/Pausable.sol";
import { Math } from "../lib/openzeppelin-contracts/contracts/utils/math/Math.sol";

   
                                  
                                        
                                                                                                      
                                                                                                                  
   
contract RoycoVaultMakinaStrategy is AccessManaged, Pausable, IStrategyTemplate {
    using SafeERC20 for IERC20;

                                                                    
    address internal immutable ROYCO_VAULT;

                                                                                         
    address internal immutable MAKINA_MACHINE;

                                                                             
    address internal immutable ASSET;

                                                     
    address internal immutable MACHINE_SHARE_TOKEN;

                                                                                    
    StrategyType internal immutable STRATEGY_TYPE;

                                                                                
                                                    
    event AllocateFunds(uint256 amount);

                                                                                       
                                                      
    event DeallocateFunds(uint256 amount);

                                                                   
                                                    
    event StrategyWithdraw(uint256 amount);

                                                                                                                  
    error ONLY_ROYCO_VAULT();

                                                                                      
    error DISPARATE_VAULT_AND_MACHINE_ASSETS();

                                                                                                                   
    error INVALID_ALLOCATION_PARAMS();

                                                                                                                   
    error INVALID_DEALLOCATION_PARAMS();

                                                                           
    error INVALID_TOKEN_TO_RESCUE();

                                                                                     
    modifier onlyRoycoVault() {
        require(msg.sender == ROYCO_VAULT, ONLY_ROYCO_VAULT());
        _;
    }

       
                                                                   
                                                                                            
                                                                     
                                                                                                      
                                                                                                
       
    constructor(address _roycoFactory, address _roycoVault, address _makinaMachine, StrategyType _strategyType) AccessManaged(_roycoFactory) {
                                                                              
        ASSET = IERC4626(_roycoVault).asset();
        require(ASSET == IMachine(_makinaMachine).accountingToken(), DISPARATE_VAULT_AND_MACHINE_ASSETS());

        ROYCO_VAULT = _roycoVault;
        MAKINA_MACHINE = _makinaMachine;
        MACHINE_SHARE_TOKEN = IMachine(_makinaMachine).shareToken();
        STRATEGY_TYPE = _strategyType;

                                                                                          
                                                                                                                                            
        IERC20(ASSET).forceApprove(_makinaMachine, type(uint256).max);
    }

       
                                    
                                                                             
                                                         
       
    function allocateFunds(bytes calldata _allocationParams)
        external
        override(IStrategyTemplate)
        whenNotPaused
        onlyRoycoVault
        returns (uint256 amountAllocated)
    {
                                                                                                                                     
        require(_allocationParams.length == 64, INVALID_ALLOCATION_PARAMS());
        uint256 minSharesOut;
        assembly ("memory-safe") {
            amountAllocated := calldataload(_allocationParams.offset)
            minSharesOut := calldataload(add(_allocationParams.offset, 0x20))
        }

                                                                     
        IERC20(ASSET).safeTransferFrom(ROYCO_VAULT, address(this), amountAllocated);

                                                                                                    
                                                                                    
        IMachine(MAKINA_MACHINE).deposit(amountAllocated, address(this), minSharesOut, bytes32(0));

        emit AllocateFunds(amountAllocated);
    }

       
                                    
                                                                            
                                                         
       
    function deallocateFunds(bytes calldata _deallocationParams)
        external
        override(IStrategyTemplate)
        whenNotPaused
        onlyRoycoVault
        returns (uint256 amountDeallocated)
    {
                                                                                                                                    
        require(_deallocationParams.length == 64, INVALID_DEALLOCATION_PARAMS());
        uint256 sharesToRedeem;
        uint256 minAssetsOut;
        assembly ("memory-safe") {
            sharesToRedeem := calldataload(_deallocationParams.offset)
            minAssetsOut := calldataload(add(_deallocationParams.offset, 0x20))
        }

                                                                                                        
        amountDeallocated = IMachine(MAKINA_MACHINE).redeem(sharesToRedeem, ROYCO_VAULT, minAssetsOut);

        emit DeallocateFunds(amountDeallocated);
    }

       
                                    
                                                                            
                                                         
       
    function onWithdraw(uint256 _amountToWithdraw) external override(IStrategyTemplate) whenNotPaused onlyRoycoVault returns (uint256 amountWithdrawn) {
                                                                                         
                                                                                                                                        
        uint256 sharesToRedeem = IMachine(MAKINA_MACHINE).convertToShares(_amountToWithdraw) + 1;
        sharesToRedeem = Math.min(sharesToRedeem, _getStrategyOwnedShares());
                                                                                                        
        amountWithdrawn = IMachine(MAKINA_MACHINE).redeem(sharesToRedeem, ROYCO_VAULT, _amountToWithdraw);
        emit StrategyWithdraw(amountWithdrawn);
    }

       
                                    
                                                                                    
                                                      
       
    function rescueToken(address _token, uint256 _amount) external override(IStrategyTemplate) restricted {
                                                                                                                 
        require(_token != MACHINE_SHARE_TOKEN, INVALID_TOKEN_TO_RESCUE());

                                                                                   
                                                                                     
        _amount = _amount == 0 ? IERC20(_token).balanceOf(address(this)) : _amount;
        IERC20(_token).safeTransfer(msg.sender, _amount);
    }

                                     
    function totalAllocatedValue() external view override(IStrategyTemplate) returns (uint256) {
        return _getStrategyOwnedAssets();
    }

                                     
                                                                  
    function maxAllocation() external view override(IStrategyTemplate) returns (uint256) {
                                                                
        uint256 maxMintableShares = IMachine(MAKINA_MACHINE).maxMint();
        if (maxMintableShares == type(uint256).max) return type(uint256).max;
        else return IMachine(MAKINA_MACHINE).convertToAssets(maxMintableShares);
    }

                                     
                                                                                                                               
    function maxWithdraw() external view override(IStrategyTemplate) returns (uint256) {
                                                                           
        uint256 maxWithdrawableAssets = IMachine(MAKINA_MACHINE).maxWithdraw();
                                                                                                           
        return Math.min(maxWithdrawableAssets, _getStrategyOwnedAssets());
    }

                                     
    function asset() external view override(IStrategyTemplate) returns (address) {
        return ASSET;
    }

                                     
    function getVault() external view override(IStrategyTemplate) returns (address) {
        return ROYCO_VAULT;
    }

                                                                                                   
    function getMakinaMachine() external view returns (address) {
        return MAKINA_MACHINE;
    }

                                     
    function strategyType() external view override(IStrategyTemplate) returns (StrategyType) {
        return STRATEGY_TYPE;
    }

                                                                                                        
    function _getStrategyOwnedAssets() internal view returns (uint256) {
                                                                                                  
                                                                                                   
        return IMachine(MAKINA_MACHINE).convertToAssets(_getStrategyOwnedShares());
    }

                                                                                             
    function _getStrategyOwnedShares() internal view returns (uint256) {
        return IERC20(MACHINE_SHARE_TOKEN).balanceOf(address(this));
    }

                                                                            
                                                                                     
    function pause() external restricted {
        _pause();
    }

                                                                             
                                                                                     
    function unpause() external restricted {
        _unpause();
    }
}
