                                                               
pragma solidity ^0.8.28;

import { IERC20, SafeERC20 } from "../../lib/openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol";
import { Math } from "../../lib/openzeppelin-contracts/contracts/utils/math/Math.sol";
import { RoycoBase } from "../base/RoycoBase.sol";
import { IOracleClock } from "../interfaces/IOracleClock.sol";
import { IRoycoDayEntryPoint } from "../interfaces/IRoycoDayEntryPoint.sol";
import { IRoycoDayKernel } from "../interfaces/IRoycoDayKernel.sol";
import { IRoycoLiquidityTranche } from "../interfaces/IRoycoLiquidityTranche.sol";
import { IRoycoVaultTranche } from "../interfaces/IRoycoVaultTranche.sol";
import { IRoycoFactory } from "../interfaces/factory/IRoycoFactory.sol";
import { MAX_TRANCHE_UNITS, WAD, ZERO_NAV_UNITS, ZERO_TRANCHE_UNITS } from "../libraries/Constants.sol";
import { AssetClaims, TrancheType } from "../libraries/Types.sol";
import { NAV_UNIT, RoycoUnitsMath, TRANCHE_UNIT, toTrancheUnits, toUint256 } from "../libraries/Units.sol";
import { TrancheClaimsLogic } from "../libraries/logic/TrancheClaimsLogic.sol";

   
                            
                                        
                                                                                                  
                                                                                                          
                                                                                                                   
                                                                                                            
                                                                                                             
                                                                                                                   
                                                                                   
                                                                                                                       
                                                                                                                       
                                                                                           
   
contract RoycoDayEntryPoint is RoycoBase, IRoycoDayEntryPoint {
    using SafeERC20 for IERC20;
    using RoycoUnitsMath for NAV_UNIT;
    using RoycoUnitsMath for TRANCHE_UNIT;
    using RoycoUnitsMath for uint256;

                                                                            
                                                                                                                  
    bytes32 private constant ROYCO_DAY_ENTRY_POINT_STORAGE_SLOT = 0x03bd8d6176ab6e234086d98500389a8f80bf2cd4515f169be97ae2e0d147ef00;

                                       
    address public immutable override(IRoycoDayEntryPoint) ROYCO_FACTORY;

                                                
                                                                                                                               
    constructor(address _roycoFactory) {
                                        
        require(_roycoFactory != address(0), NULL_ADDRESS());
                                  
        ROYCO_FACTORY = _roycoFactory;
    }

       
                                                
                                                                                     
                                                          
       
    function initialize(address[] calldata _tranches, TrancheConfig[] calldata _configs) external initializer {
                                                                                                                   
        __RoycoBase_init(IRoycoFactory(ROYCO_FACTORY).ROYCO_AUTHORITY());
                                                                                                        
        _modifyTrancheConfigs(_tranches, _configs);
    }

                                     
                                     
                                     

                                       
    function requestDeposit(
        address _tranche,
        TRANCHE_UNIT _assets,
        address _receiver,
        uint64 _executorBonusWAD
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (uint256 requestNonce, uint32 executableAtTimestamp)
    {
                                       
        require(_assets != ZERO_TRANCHE_UNITS, MUST_EXECUTE_NON_ZERO_AMOUNT());
        require(_tranche != address(0) && _receiver != address(0), NULL_ADDRESS());
        require(_executorBonusWAD < WAD || _executorBonusWAD == type(uint64).max, INVALID_EXECUTOR_BONUS());

                                                                                                                 
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        EnrichedTrancheConfig memory config = $.trancheToConfig[_tranche];
        require(config.baseConfig.enabled, TRANCHE_NOT_ENABLED());
        _enforceNotBlacklisted(config.kernel, msg.sender, _receiver);

                                                                                                                               
        _pokeOracleClock(_tranche, config.baseConfig.oracleClock);

                                                                 
        DepositRequest storage request = $.userToNonceToDepositRequest[msg.sender][(requestNonce = ++$.lastRequestNonce)];
        request.assets = _assets;
        request.baseRequest = BaseRequest({
            tranche: _tranche,
            queuedAtTimestamp: uint32(block.timestamp),
                                                                                                                          
            navAtRequestTime: _convertAssetsToNAV(config.kernel, config.trancheType, _assets),
            receiver: _receiver,
            executableAtTimestamp: (executableAtTimestamp = uint32(block.timestamp + config.baseConfig.depositDelaySeconds)),
            executorBonusWAD: _executorBonusWAD
        });

                                                                                                    
        IERC20(config.asset).safeTransferFrom(msg.sender, address(this), toUint256(_assets));

                                         
        emit DepositRequested(msg.sender, requestNonce, _tranche, _assets, executableAtTimestamp, _executorBonusWAD);
    }

                                       
    function executeDeposits(
        address[] calldata _users,
        uint256[] calldata _requestNonces,
        TRANCHE_UNIT[] calldata _assetsToDeposit
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (uint256[] memory trancheSharesMinted)
    {
                                                      
        uint256 numRequestsToExecute = _requestNonces.length;
        require(numRequestsToExecute == _users.length && numRequestsToExecute == _assetsToDeposit.length, ARRAY_LENGTH_MISMATCH());
        trancheSharesMinted = new uint256[](numRequestsToExecute);
        for (uint256 i = 0; i < numRequestsToExecute; ++i) {
            trancheSharesMinted[i] = _executeDeposit(_users[i], _requestNonces[i], _assetsToDeposit[i]);
        }
    }

                                       
    function executeDeposit(
        address _user,
        uint256 _requestNonce,
        TRANCHE_UNIT _assetsToDeposit
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (uint256 trancheSharesMinted)
    {
        return _executeDeposit(_user, _requestNonce, _assetsToDeposit);
    }

                                       
    function cancelDepositRequests(uint256[] calldata _requestNonces, address _receiver) external override(IRoycoDayEntryPoint) whenNotPaused restricted {
                                                                   
        uint256 numRequestsToCancel = _requestNonces.length;
        for (uint256 i = 0; i < numRequestsToCancel; ++i) {
            _cancelDepositRequest(_requestNonces[i], _receiver);
        }
    }

                                       
    function cancelDepositRequest(uint256 _requestNonce, address _receiver) external override(IRoycoDayEntryPoint) whenNotPaused restricted {
        _cancelDepositRequest(_requestNonce, _receiver);
    }

                                     
                                        
                                     

                                       
    function requestRedemption(
        address _tranche,
        uint256 _shares,
        address _receiver,
        uint64 _executorBonusWAD
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (uint256 requestNonce, uint32 executableAtTimestamp)
    {
                                          
        require(_shares != 0, MUST_EXECUTE_NON_ZERO_AMOUNT());
        require(_tranche != address(0) && _receiver != address(0), NULL_ADDRESS());
        require(_executorBonusWAD < WAD || _executorBonusWAD == type(uint64).max, INVALID_EXECUTOR_BONUS());

                                                                                                                                                          
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        EnrichedTrancheConfig memory config = $.trancheToConfig[_tranche];
        require(config.baseConfig.enabled, TRANCHE_NOT_ENABLED());
        _enforceNotBlacklisted(config.kernel, _receiver);

                                                                                                                               
        _pokeOracleClock(_tranche, config.baseConfig.oracleClock);

                                                                    
        RedemptionRequest storage request = $.userToNonceToRedemptionRequest[msg.sender][(requestNonce = ++$.lastRequestNonce)];
        request.shares = _shares;
        request.baseRequest = BaseRequest({
            tranche: _tranche,
            queuedAtTimestamp: uint32(block.timestamp),
                                                                                                                          
            navAtRequestTime: IRoycoVaultTranche(_tranche).convertToAssets(_shares).nav,
            receiver: _receiver,
            executableAtTimestamp: (executableAtTimestamp = uint32(block.timestamp + config.baseConfig.redemptionDelaySeconds)),
            executorBonusWAD: _executorBonusWAD
        });

                                                                                                       
        IERC20(_tranche).safeTransferFrom(msg.sender, address(this), _shares);

                                            
        emit RedemptionRequested(msg.sender, requestNonce, _tranche, _shares, executableAtTimestamp, _executorBonusWAD);
    }

                                       
    function executeRedemptions(
        address[] calldata _users,
        uint256[] calldata _requestNonces,
        uint256[] calldata _sharesToRedeem
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (AssetClaims[] memory userClaims, uint256[] memory quoteAssets)
    {
                                                         
        uint256 numRequestsToExecute = _requestNonces.length;
        require(numRequestsToExecute == _users.length && numRequestsToExecute == _sharesToRedeem.length, ARRAY_LENGTH_MISMATCH());
        userClaims = new AssetClaims[](numRequestsToExecute);
        quoteAssets = new uint256[](numRequestsToExecute);
        for (uint256 i = 0; i < numRequestsToExecute; ++i) {
            (userClaims[i], quoteAssets[i]) = _executeRedemption(_users[i], _requestNonces[i], _sharesToRedeem[i]);
        }
    }

                                       
    function executeRedemption(
        address _user,
        uint256 _requestNonce,
        uint256 _sharesToRedeem
    )
        external
        override(IRoycoDayEntryPoint)
        whenNotPaused
        restricted
        returns (AssetClaims memory userClaims, uint256 quoteAssets)
    {
        return _executeRedemption(_user, _requestNonce, _sharesToRedeem);
    }

                                       
    function cancelRedemptionRequests(uint256[] calldata _requestNonces, address _receiver) external override(IRoycoDayEntryPoint) whenNotPaused restricted {
                                                                      
        uint256 numRequestsToCancel = _requestNonces.length;
        for (uint256 i = 0; i < numRequestsToCancel; ++i) {
            _cancelRedemptionRequest(_requestNonces[i], _receiver);
        }
    }

                                       
    function cancelRedemptionRequest(uint256 _requestNonce, address _receiver) external override(IRoycoDayEntryPoint) whenNotPaused restricted {
        _cancelRedemptionRequest(_requestNonce, _receiver);
    }

                                     
                       
                                     

                                       
    function pokeOracleClock(address _tranche) external override(IRoycoDayEntryPoint) whenNotPaused restricted returns (uint32 lastUpdatedAtTimestamp) {
        return _pokeOracleClock(_tranche, _getRoycoDayEntryPointStorage().trancheToConfig[_tranche].baseConfig.oracleClock);
    }

                                       
    function modifyTrancheConfigs(address[] calldata _tranches, TrancheConfig[] calldata _configs) external override(IRoycoDayEntryPoint) restricted {
        _modifyTrancheConfigs(_tranches, _configs);
    }

                                       
    function collectProtocolFees(
        address[] calldata _tranches,
        uint256[] calldata _sharesToClaim,
        address _receiver
    )
        external
        override(IRoycoDayEntryPoint)
        restricted
    {
        require(_receiver != address(0), NULL_ADDRESS());
                                                                                          
        uint256 numTranches = _tranches.length;
        require(numTranches == _sharesToClaim.length, ARRAY_LENGTH_MISMATCH());

                                                                             
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        for (uint256 i = 0; i < numTranches; ++i) {
            address tranche = _tranches[i];
            uint256 sharesToClaim = ((_sharesToClaim[i] == type(uint256).max) ? $.trancheToProtocolFeeShares[tranche] : _sharesToClaim[i]);
            if (sharesToClaim == 0) continue;
            $.trancheToProtocolFeeShares[tranche] -= sharesToClaim;
            IERC20(tranche).safeTransfer(_receiver, sharesToClaim);
            emit ProtocolFeeSharesCollected(tranche, _receiver, sharesToClaim);
        }
    }

                                     
                                
                                     

                                       
    function getLastRequestNonce() external view override(IRoycoDayEntryPoint) returns (uint256 nonce) {
        return _getRoycoDayEntryPointStorage().lastRequestNonce;
    }

                                       
    function getTrancheConfig(address _tranche) external view override(IRoycoDayEntryPoint) returns (EnrichedTrancheConfig memory config) {
        return _getRoycoDayEntryPointStorage().trancheToConfig[_tranche];
    }

                                       
    function getDepositRequest(address _user, uint256 _requestNonce) external view override(IRoycoDayEntryPoint) returns (DepositRequest memory request) {
        return _getRoycoDayEntryPointStorage().userToNonceToDepositRequest[_user][_requestNonce];
    }

                                       
    function getRedemptionRequest(address _user, uint256 _requestNonce) external view override(IRoycoDayEntryPoint) returns (RedemptionRequest memory request) {
        return _getRoycoDayEntryPointStorage().userToNonceToRedemptionRequest[_user][_requestNonce];
    }

                                       
    function getProtocolFeeSharesPendingCollection(address _tranche) external view override(IRoycoDayEntryPoint) returns (uint256 shares) {
        return _getRoycoDayEntryPointStorage().trancheToProtocolFeeShares[_tranche];
    }

                                     
                                  
                                     

       
                                                                        
                                                                                    
                                                                                                              
                                                                     
                                                                       
                                                                                                                      
                                                                                      
       
    function _executeDeposit(address _user, uint256 _requestNonce, TRANCHE_UNIT _assetsToDeposit) internal returns (uint256 trancheSharesMinted) {
        require(_assetsToDeposit != ZERO_TRANCHE_UNITS, MUST_EXECUTE_NON_ZERO_AMOUNT());

                                                                                 
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        DepositRequest memory request = $.userToNonceToDepositRequest[_user][_requestNonce];
        address tranche = request.baseRequest.tranche;
        EnrichedTrancheConfig memory config = $.trancheToConfig[tranche];

                                             
        _validateRequestExecution(_requestNonce, request.baseRequest, config.baseConfig.oracleClock);
        require(config.baseConfig.enabled, TRANCHE_NOT_ENABLED());

                                                                                                                                                                                 
        _enforceNotBlacklisted(config.kernel, msg.sender, _user);

                                                         
        _assetsToDeposit = (_assetsToDeposit == MAX_TRANCHE_UNITS)
            ? toTrancheUnits(Math.min(toUint256(IRoycoVaultTranche(tranche).maxDeposit(request.baseRequest.receiver)), toUint256(request.assets)))
            : _assetsToDeposit;
                                                                                     
        if (_assetsToDeposit == ZERO_TRANCHE_UNITS) return 0;

                                       
        TRANCHE_UNIT assetsLeftToDeposit = request.assets - _assetsToDeposit;
        if (assetsLeftToDeposit == ZERO_TRANCHE_UNITS) {
            delete $.userToNonceToDepositRequest[_user][_requestNonce];
        } else {
            $.userToNonceToDepositRequest[_user][_requestNonce].assets = assetsLeftToDeposit;
                                                                                                 
            NAV_UNIT navOfAssetsLeftToDeposit = request.baseRequest.navAtRequestTime.mulDiv(assetsLeftToDeposit, request.assets, Math.Rounding.Floor);
            $.userToNonceToDepositRequest[_user][_requestNonce].baseRequest.navAtRequestTime = navOfAssetsLeftToDeposit;
            request.baseRequest.navAtRequestTime = request.baseRequest.navAtRequestTime - navOfAssetsLeftToDeposit;
        }

                                                        
        TRANCHE_UNIT bonusAssets;
        uint256 protocolFeeShares;
                                                                                                                                            
        if (_user == msg.sender || request.baseRequest.executorBonusWAD == 0) {
            (trancheSharesMinted, protocolFeeShares) =
                _depositWithYieldForfeiture(tranche, config, _assetsToDeposit, request.baseRequest.navAtRequestTime, request.baseRequest.receiver);
        }
                                                                                                        
        else {
                                                                        
            require(request.baseRequest.executorBonusWAD != type(uint64).max, THIRD_PARTY_EXECUTION_DISABLED());
                                                                
            bonusAssets = _assetsToDeposit.mulDiv(request.baseRequest.executorBonusWAD, WAD, Math.Rounding.Floor);
            if (bonusAssets != ZERO_TRANCHE_UNITS) IERC20(config.asset).safeTransfer(msg.sender, toUint256(bonusAssets));
                                                                                                    
            request.baseRequest.navAtRequestTime =
                request.baseRequest.navAtRequestTime.mulDiv((_assetsToDeposit - bonusAssets), _assetsToDeposit, Math.Rounding.Floor);
                                                                                      
            _assetsToDeposit = _assetsToDeposit - bonusAssets;
            (trancheSharesMinted, protocolFeeShares) =
                _depositWithYieldForfeiture(tranche, config, _assetsToDeposit, request.baseRequest.navAtRequestTime, request.baseRequest.receiver);
        }

                                           
        emit DepositExecuted(_user, _requestNonce, msg.sender, _assetsToDeposit, trancheSharesMinted, protocolFeeShares, bonusAssets);
    }

       
                                                                                                           
                                                                      
                                                                      
       
    function _cancelDepositRequest(uint256 _requestNonce, address _receiver) internal {
                                         
        require(_receiver != address(0), NULL_ADDRESS());
                                                                                  
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        DepositRequest memory request = $.userToNonceToDepositRequest[msg.sender][_requestNonce];
        require(request.assets != ZERO_TRANCHE_UNITS, INVALID_REQUEST(_requestNonce));
                                                                                                                                            
        _enforceNotBlacklisted($.trancheToConfig[request.baseRequest.tranche].kernel, msg.sender, _receiver);

                                        
        delete $.userToNonceToDepositRequest[msg.sender][_requestNonce];

                                                                                 
        address asset = $.trancheToConfig[request.baseRequest.tranche].asset;
        IERC20(asset).safeTransfer(_receiver, toUint256(request.assets));

                                                      
        emit DepositRequestCancelled(msg.sender, _requestNonce, _receiver, request.assets);
    }

       
                                                                           
                                                                                    
                                                                                                             
                                                                                                            
                                                                                                                  
                                                                                                                  
                                       
                                                                        
                                                                          
                                                                                                                   
                                                                                                                      
                                                                                                                              
       
    function _executeRedemption(
        address _user,
        uint256 _requestNonce,
        uint256 _sharesToRedeem
    )
        internal
        returns (AssetClaims memory userClaims, uint256 quoteAssets)
    {
        require(_sharesToRedeem != 0, MUST_EXECUTE_NON_ZERO_AMOUNT());

                                                                                    
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        RedemptionRequest memory request = $.userToNonceToRedemptionRequest[_user][_requestNonce];
        address tranche = request.baseRequest.tranche;
        EnrichedTrancheConfig memory config = $.trancheToConfig[tranche];

                                             
        _validateRequestExecution(_requestNonce, request.baseRequest, config.baseConfig.oracleClock);
        require(config.baseConfig.enabled, TRANCHE_NOT_ENABLED());

                                                                                                                                
        _enforceNotBlacklisted(config.kernel, msg.sender, _user);

                                                                                                                          
        bool isMultiAssetRedemption;
        if (_sharesToRedeem == type(uint256).max) {
                                                                                                                                                                                                    
            if (config.trancheType == TrancheType.LIQUIDITY) {
                                                                               
                uint256 maxRedeemInKind = IRoycoVaultTranche(tranche).maxRedeem(address(this));
                if (maxRedeemInKind >= request.shares) {
                    _sharesToRedeem = request.shares;
                } else {
                                                                                                                                                                                                        
                    (bool multiAssetProbeSucceeded, bytes memory multiAssetProbeReturnData) =
                        tranche.call(abi.encodeCall(IRoycoLiquidityTranche.maxRedeemMultiAsset, (address(this))));
                                                                                                                                                                         
                    uint256 maxRedeemMultiAsset;
                    assembly ("memory-safe") { if multiAssetProbeSucceeded { maxRedeemMultiAsset := mload(add(multiAssetProbeReturnData, 0x20)) } }
                    _sharesToRedeem = Math.min(Math.max(maxRedeemInKind, maxRedeemMultiAsset), request.shares);
                    isMultiAssetRedemption = (maxRedeemMultiAsset > maxRedeemInKind);
                }
            }
                                                                                                                                                 
            else {
                _sharesToRedeem = Math.min(IRoycoVaultTranche(tranche).maxRedeem(address(this)), request.shares);
            }
        }
                                                                                                 
        if (_sharesToRedeem == 0) return (AssetClaims(ZERO_TRANCHE_UNITS, ZERO_TRANCHE_UNITS, ZERO_TRANCHE_UNITS, 0, ZERO_NAV_UNITS), 0);

                                      
        uint256 sharesLeftToRedeem = request.shares - _sharesToRedeem;
        if (sharesLeftToRedeem == 0) {
            delete $.userToNonceToRedemptionRequest[_user][_requestNonce];
        } else {
            $.userToNonceToRedemptionRequest[_user][_requestNonce].shares = sharesLeftToRedeem;
                                                                                                
            NAV_UNIT navOfSharesLeftToRedeem = request.baseRequest.navAtRequestTime.mulDiv(sharesLeftToRedeem, request.shares, Math.Rounding.Floor);
            $.userToNonceToRedemptionRequest[_user][_requestNonce].baseRequest.navAtRequestTime = navOfSharesLeftToRedeem;
            request.baseRequest.navAtRequestTime = request.baseRequest.navAtRequestTime - navOfSharesLeftToRedeem;
        }

                                                                                                                                     
        uint256 userSharesRedeemed;
        uint256 protocolFeeShares;
        AssetClaims memory bonusClaims;
        uint256 bonusQuoteAssets;
        if (_user == msg.sender || request.baseRequest.executorBonusWAD == 0) {
                                                                                                
            (userSharesRedeemed, protocolFeeShares, userClaims, quoteAssets) = _redeemWithYieldForfeiture(
                tranche, _sharesToRedeem, request.baseRequest.navAtRequestTime, request.baseRequest.receiver, isMultiAssetRedemption
            );
        }
                                                                                                                                                  
        else {
                                                                        
            require(request.baseRequest.executorBonusWAD != type(uint64).max, THIRD_PARTY_EXECUTION_DISABLED());
                                                                                                                                                                                                         
            _enforceNotBlacklisted(config.kernel, request.baseRequest.receiver);

                                                                                                              
            (userSharesRedeemed, protocolFeeShares, userClaims, quoteAssets) =
                _redeemWithYieldForfeiture(tranche, _sharesToRedeem, request.baseRequest.navAtRequestTime, address(this), isMultiAssetRedemption);

                                                                                                                        
            (bonusClaims, bonusQuoteAssets) =
                _remitRedemptionAndBonusClaims(config.kernel, userClaims, quoteAssets, request.baseRequest.executorBonusWAD, request.baseRequest.receiver);
            quoteAssets -= bonusQuoteAssets;
        }

                                              
        emit RedemptionExecuted(_user, _requestNonce, msg.sender, userSharesRedeemed, protocolFeeShares, userClaims, quoteAssets, bonusClaims, bonusQuoteAssets);
    }

       
                                                                                                              
                                                                         
                                                                      
       
    function _cancelRedemptionRequest(uint256 _requestNonce, address _receiver) internal {
                                         
        require(_receiver != address(0), NULL_ADDRESS());
                                                                                     
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        RedemptionRequest memory request = $.userToNonceToRedemptionRequest[msg.sender][_requestNonce];
        require(request.shares != 0, INVALID_REQUEST(_requestNonce));
                                                                                                                                                           
        _enforceNotBlacklisted($.trancheToConfig[request.baseRequest.tranche].kernel, msg.sender);

                                        
        delete $.userToNonceToRedemptionRequest[msg.sender][_requestNonce];

                                                                                 
        IERC20(request.baseRequest.tranche).safeTransfer(_receiver, request.shares);

                                                         
        emit RedemptionRequestCancelled(msg.sender, _requestNonce, _receiver, request.shares);
    }

       
                                                                                                                   
                                                                                                                     
                                                                                             
                                                                                                 
                                                                    
                                                                            
                                                                                          
       
    function _validateRequestExecution(uint256 _requestNonce, BaseRequest memory _baseRequest, address _oracleClock) internal {
                                                                                
        require(_baseRequest.executableAtTimestamp != 0 && _baseRequest.executableAtTimestamp <= block.timestamp, INVALID_REQUEST(_requestNonce));
                                                                                                                
        require(
            _oracleClock == address(0) || (_pokeOracleClock(_baseRequest.tranche, _oracleClock) > _baseRequest.queuedAtTimestamp),
            ORACLE_CLOCK_NOT_ADVANCED(_requestNonce)
        );
    }

       
                                            
                                                                    
                                                                                                                     
                                                                                                                                                            
       
    function _pokeOracleClock(address _tranche, address _oracleClock) internal returns (uint32 lastUpdatedAtTimestamp) {
        if (_oracleClock == address(0)) return 0;
                                                                                                                              
        require((lastUpdatedAtTimestamp = IOracleClock(_oracleClock).poke()) <= block.timestamp, ORACLE_CLOCK_IN_THE_FUTURE());
        emit OracleClockTick(_tranche, lastUpdatedAtTimestamp);
    }

       
                                                                                                       
                                                         
                                                        
                                                                      
                                                                                                           
                                                                        
                                                                                                
                                                                                                                                                        
       
    function _depositWithYieldForfeiture(
        address _tranche,
        EnrichedTrancheConfig memory _config,
        TRANCHE_UNIT _assets,
        NAV_UNIT _navAtRequestTime,
        address _receiver
    )
        internal
        returns (uint256 userTrancheShares, uint256 protocolFeeShares)
    {
                                                                 
        IERC20(_config.asset).forceApprove(_tranche, toUint256(_assets));
                                                                          
        NAV_UNIT navAtExecutionTime = _convertAssetsToNAV(_config.kernel, _config.trancheType, _assets);
                                                                                                                               
        if (navAtExecutionTime <= _navAtRequestTime) {
            userTrancheShares = IRoycoVaultTranche(_tranche).deposit(_assets, _receiver);
        } else {
                                                                                                                                           
                                                                                                                                               
            userTrancheShares = IRoycoVaultTranche(_tranche).deposit(_assets, address(this));
            protocolFeeShares = userTrancheShares.mulDiv((navAtExecutionTime - _navAtRequestTime), navAtExecutionTime, Math.Rounding.Floor);
                                                                                                  
            if ((userTrancheShares -= protocolFeeShares) != 0) IERC20(_tranche).safeTransfer(_receiver, userTrancheShares);
                                                           
            if (protocolFeeShares != 0) _getRoycoDayEntryPointStorage().trancheToProtocolFeeShares[_tranche] += protocolFeeShares;
        }
    }

       
                                                                                                      
                                                        
                                                                     
                                                                                                             
                                                                  
                                                                                                                                      
                                                                                                   
                                                                                                                                                        
                                                                                                           
                                                                                                                           
       
    function _redeemWithYieldForfeiture(
        address _tranche,
        uint256 _shares,
        NAV_UNIT _navAtRequestTime,
        address _receiver,
        bool _isMultiAssetRedemption
    )
        internal
        returns (uint256 userSharesRedeemed, uint256 protocolFeeShares, AssetClaims memory userClaims, uint256 quoteAssets)
    {
                                                             
        userSharesRedeemed = _shares;
                                                                                                            
        NAV_UNIT navAtExecutionTime = IRoycoVaultTranche(_tranche).convertToAssets(_shares).nav;
        if (navAtExecutionTime > _navAtRequestTime) {
            protocolFeeShares = _shares.mulDiv((navAtExecutionTime - _navAtRequestTime), navAtExecutionTime, Math.Rounding.Floor);
        }
                                                                                            
                                                                                                                       
        if ((userSharesRedeemed -= protocolFeeShares) != 0) {
            if (_isMultiAssetRedemption) {
                                                                                                                                                       
                (userClaims, quoteAssets) = IRoycoLiquidityTranche(_tranche).redeemMultiAsset(userSharesRedeemed, 0, 0, _receiver, address(this));
            } else {
                userClaims = IRoycoVaultTranche(_tranche).redeem(userSharesRedeemed, _receiver, address(this));
            }
        }
                                                       
        if (protocolFeeShares != 0) _getRoycoDayEntryPointStorage().trancheToProtocolFeeShares[_tranche] += protocolFeeShares;
    }

       
                                                                                                                         
                                                                          
                                                                                 
                                                                                                    
                                                                                         
       
    function _convertAssetsToNAV(address _kernel, TrancheType _trancheType, TRANCHE_UNIT _assets) internal view returns (NAV_UNIT nav) {
        if (_trancheType == TrancheType.SENIOR) return IRoycoDayKernel(_kernel).stConvertTrancheUnitsToNAVUnits(_assets);
        else if (_trancheType == TrancheType.JUNIOR) return IRoycoDayKernel(_kernel).jtConvertTrancheUnitsToNAVUnits(_assets);
        else return IRoycoDayKernel(_kernel).ltConvertTrancheUnitsToNAVUnits(_assets);
    }

       
                                                                                          
                                                                                                                        
                                                                                                             
                                                                                                                           
                                                           
       
    function _enforceNotBlacklisted(address _kernel, address _account) internal view {
        address[] memory accountsToScreen = new address[](1);
        accountsToScreen[0] = _account;
        IRoycoDayKernel(_kernel).enforceNotBlacklisted(accountsToScreen);
    }

       
                                                                                                  
                                                                                                                           
                                                                  
                                                                   
       
    function _enforceNotBlacklisted(address _kernel, address _account0, address _account1) internal view {
        address[] memory accountsToScreen = new address[](2);
        accountsToScreen[0] = _account0;
        accountsToScreen[1] = _account1;
        IRoycoDayKernel(_kernel).enforceNotBlacklisted(accountsToScreen);
    }

       
                                                                                                               
                                                                                                                 
                                                                                                               
                                                                                                   
                                                                                                                     
                                                                                                                    
                                                                                                                          
                                                                                                                        
                                                                
                                                                                 
                                                                               
       
    function _remitRedemptionAndBonusClaims(
        address _kernel,
        AssetClaims memory _userClaims,
        uint256 _quoteAssets,
        uint64 _executorBonusWAD,
        address _receiver
    )
        internal
        returns (AssetClaims memory bonusClaims, uint256 bonusQuoteAssets)
    {
                                                                                          
        bonusClaims = TrancheClaimsLogic._scaleAssetClaims(_userClaims, _executorBonusWAD, WAD);
                                                                    
        _userClaims.stAssets = _userClaims.stAssets - bonusClaims.stAssets;
        _userClaims.jtAssets = _userClaims.jtAssets - bonusClaims.jtAssets;
        _userClaims.ltAssets = _userClaims.ltAssets - bonusClaims.ltAssets;
        _userClaims.stShares = _userClaims.stShares - bonusClaims.stShares;
        _userClaims.nav = _userClaims.nav - bonusClaims.nav;

                                                                                        
        if (_userClaims.stAssets != ZERO_TRANCHE_UNITS || _userClaims.jtAssets != ZERO_TRANCHE_UNITS) {
                                                                                            
            address stAsset = IRoycoDayKernel(_kernel).ST_ASSET();
            address jtAsset = IRoycoDayKernel(_kernel).JT_ASSET();
                                                                                                    
            if (stAsset == jtAsset) {
                TRANCHE_UNIT totalUserAssets = _userClaims.stAssets + _userClaims.jtAssets;
                TRANCHE_UNIT totalBonus = bonusClaims.stAssets + bonusClaims.jtAssets;
                IERC20(stAsset).safeTransfer(_receiver, toUint256(totalUserAssets));
                if (totalBonus != ZERO_TRANCHE_UNITS) IERC20(stAsset).safeTransfer(msg.sender, toUint256(totalBonus));
            } else {
                if (_userClaims.stAssets != ZERO_TRANCHE_UNITS) IERC20(stAsset).safeTransfer(_receiver, toUint256(_userClaims.stAssets));
                if (_userClaims.jtAssets != ZERO_TRANCHE_UNITS) IERC20(jtAsset).safeTransfer(_receiver, toUint256(_userClaims.jtAssets));
                if (bonusClaims.stAssets != ZERO_TRANCHE_UNITS) IERC20(stAsset).safeTransfer(msg.sender, toUint256(bonusClaims.stAssets));
                if (bonusClaims.jtAssets != ZERO_TRANCHE_UNITS) IERC20(jtAsset).safeTransfer(msg.sender, toUint256(bonusClaims.jtAssets));
            }
        }
                                                                                 
        if (_userClaims.ltAssets != ZERO_TRANCHE_UNITS) {
            address ltAsset = IRoycoDayKernel(_kernel).LT_ASSET();
            IERC20(ltAsset).safeTransfer(_receiver, toUint256(_userClaims.ltAssets));
            if (bonusClaims.ltAssets != ZERO_TRANCHE_UNITS) IERC20(ltAsset).safeTransfer(msg.sender, toUint256(bonusClaims.ltAssets));
        }
                                                                                             
        if (_userClaims.stShares != 0) {
            address seniorTranche = IRoycoDayKernel(_kernel).SENIOR_TRANCHE();
            IERC20(seniorTranche).safeTransfer(_receiver, _userClaims.stShares);
            if (bonusClaims.stShares != 0) IERC20(seniorTranche).safeTransfer(msg.sender, bonusClaims.stShares);
        }
                                                                           
        if (_quoteAssets != 0) {
            bonusQuoteAssets = Math.mulDiv(_quoteAssets, _executorBonusWAD, WAD, Math.Rounding.Floor);
            address quoteAsset = IRoycoDayKernel(_kernel).QUOTE_ASSET();
            IERC20(quoteAsset).safeTransfer(_receiver, (_quoteAssets - bonusQuoteAssets));
            if (bonusQuoteAssets != 0) IERC20(quoteAsset).safeTransfer(msg.sender, bonusQuoteAssets);
        }
    }

       
                                                                             
                                                                 
                                                              
       
    function _modifyTrancheConfigs(address[] calldata _tranches, TrancheConfig[] calldata _configs) internal {
                                                          
        uint256 numTranches = _tranches.length;
        require(numTranches == _configs.length, ARRAY_LENGTH_MISMATCH());

                                                                                                     
        RoycoDayEntryPointState storage $ = _getRoycoDayEntryPointStorage();
        for (uint256 i = 0; i < numTranches; ++i) {
                                             
            address tranche = _tranches[i];
            require(tranche != address(0), NULL_ADDRESS());

                                                                                                                                          
            address kernel = IRoycoFactory(ROYCO_FACTORY).trancheToKernel(tranche);
            require(kernel != address(0), INVALID_TRANCHE());

                                                                                    
            _pokeOracleClock(tranche, _configs[i].oracleClock);

                                            
            $.trancheToConfig[tranche] = EnrichedTrancheConfig({
                asset: IRoycoVaultTranche(tranche).asset(), kernel: kernel, trancheType: IRoycoVaultTranche(tranche).TRANCHE_TYPE(), baseConfig: _configs[i]
            });
            emit TrancheConfigUpdated(tranche, _configs[i]);
        }
    }

       
                                                                               
                                                                              
                                                           
       
    function _getRoycoDayEntryPointStorage() internal pure returns (RoycoDayEntryPointState storage $) {
        assembly ("memory-safe") {
            $.slot := ROYCO_DAY_ENTRY_POINT_STORAGE_SLOT
        }
    }
}
