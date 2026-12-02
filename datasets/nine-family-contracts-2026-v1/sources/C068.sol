                                    
pragma solidity ^0.8.22;

import {Initializable} from "lib/solady/src/utils/Initializable.sol";
import {Ownable} from "lib/solady/src/auth/Ownable.sol";
import {FixedPointMathLib} from "lib/solady/src/utils/FixedPointMathLib.sol";
import {SafeTransferLib} from "lib/solady/src/utils/SafeTransferLib.sol";
import {IMorpho, Id, MarketParams, Position, Market} from "lib/morpho-blue/src/interfaces/IMorpho.sol";
import {IOracle} from "lib/morpho-blue/src/interfaces/IOracle.sol";
import {SharesMathLib} from "../libs/borrow/SharesMathLib.sol";
import {MorphoBalancesLib} from "../libs/borrow/MorphoBalancesLib.sol";
import {LibBorrowErrors} from "../libs/borrow/LibBorrowErrors.sol";
import {LibChecks} from "../libs/common/LibChecks.sol";
import {LibCommonErrors} from "../libs/common/LibCommonErrors.sol";
import {ORACLE_PRICE_SCALE} from "lib/morpho-blue/src/libraries/ConstantsLib.sol";
import {IBorrowPosition} from "../interfaces/borrow/IBorrowPosition.sol";
import {UtilsLib} from "lib/morpho-blue/src/libraries/UtilsLib.sol";
import {IMorphoRepayCallback} from "lib/morpho-blue/src/interfaces/IMorphoCallbacks.sol";
import {IPreLiquidationCallback} from "../interfaces/borrow/IPreliquidationCallback.sol";
import {IPositionManager} from "../interfaces/manager/IPositionManager.sol";

                               
                                                                              
                                                                                      
                                                                                                         
                                                                                          
                                                              
                       
contract MorphoBorrowPosition is IBorrowPosition, Initializable, Ownable, IMorphoRepayCallback {
  using SharesMathLib for uint256;
  using FixedPointMathLib for uint256;
  using SafeTransferLib for address;
  using LibChecks for address;
  using LibChecks for uint256;
  using MorphoBalancesLib for IMorpho;

                                                                                                        
                                                                  
                                                                                                       

                                                                                       
                                                                            
                                                                                    
  IMorpho public immutable MORPHO;

                                                                                             
                                                                                                   
                                                                                                
                                                                   
                                                                               
                                                                                                                             
                                                                                                                        
  struct BorrowPositionStorage {
    Id marketId;
    MarketParams marketParams;
    uint128 safeLtv;
    uint128 liquidationLtv;
  }

                                                                                    
                                                                                                                         
                                                                                              
  bytes32 private constant _MAIN_STORAGE_SLOT = 0xe3d52ac7b6434dd627426ef8fa2ba1a2f9cb96afe079ac59af28727292403c00;

                                                                
                                                                                 
                                                                                   
                                                                                         
  function _borrowPositionStorage() internal pure returns (BorrowPositionStorage storage borrowPositionStorage) {
    assembly ("memory-safe") {
      borrowPositionStorage.slot := _MAIN_STORAGE_SLOT
    }
  }

                                                               
  constructor(IMorpho morpho_) {
    address(morpho_).checkContract();
    MORPHO = morpho_;
    _disableInitializers();
  }

                                                                                                        
                                                                  
                                                                                                       

                                                                                         
                                                                                                 
                                                                          
                                                                                              
                                                                                                            
                                                                                                          
                                                                                                                              
                                                                                                                                         
                                                                               
                                                                                                 
                                                                                                    
                                                                                                          
                                                                                                                                              
                                                                                                                                  
                                                                                                                            
  function initialize(Id marketId_, address positionManager_, uint128 safeLtv_, uint128 liquidationLtv_)
    public
    initializer
  {
    if (Id.unwrap(marketId_) == bytes32(0)) revert LibBorrowErrors.InvalidMarketId(marketId_);
    if (MORPHO.market(marketId_).lastUpdate == 0) revert LibBorrowErrors.MarketNotCreated();
    LibChecks.checkValidLtv(liquidationLtv_);
    if (safeLtv_ == 0) revert LibCommonErrors.InvalidLtv();

                                        
    if (safeLtv_ >= liquidationLtv_) {
      revert LibBorrowErrors.SafeLtvNotLessThanLiquidationLtv(safeLtv_, liquidationLtv_);
    }

    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    _storage.marketId = marketId_;
    _storage.marketParams = MORPHO.idToMarketParams(marketId_);

                                                                     
    (address expectedCollateral, address expectedDebt) = IPositionManager(positionManager_).assets();
    if (_storage.marketParams.collateralToken != expectedCollateral) {
      revert LibBorrowErrors.AssetMismatch(expectedCollateral, _storage.marketParams.collateralToken);
    }
    if (_storage.marketParams.loanToken != expectedDebt) {
      revert LibBorrowErrors.AssetMismatch(expectedDebt, _storage.marketParams.loanToken);
    }

                                                          
                                                                               
    if (liquidationLtv_ > _storage.marketParams.lltv) {
      revert LibBorrowErrors.LiquidationLtvExceedsMarketLltv(liquidationLtv_, _storage.marketParams.lltv);
    }

    _storage.safeLtv = safeLtv_;
    _storage.liquidationLtv = liquidationLtv_;

    _initializeOwner(positionManager_);
  }

                                                                                                        
                                                                  
                                                                                                       

                                 
                                                                                                   
                                                           
                                                                                   
                                                                 
  function supplyCollateral(uint256 amount) external override onlyOwner {
    amount.checkNotZero();

    MarketParams memory _marketParams = _borrowPositionStorage().marketParams;

                                                       
    _marketParams.collateralToken.safeTransferFrom(msg.sender, address(this), amount);

                                         
    _marketParams.collateralToken.safeApproveWithRetry(address(MORPHO), amount);

                                                             
    MORPHO.supplyCollateral(_marketParams, amount, address(this), "");
  }

                                 
                                                                               
                                                                                                           
                                                                 
                                                                                                     
  function withdrawCollateral(uint256 amount) external override onlyOwner {
    amount.checkNotZero();

    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    MarketParams memory _marketParams = _storage.marketParams;

                                                                      
                                                              
    MORPHO.withdrawCollateral(_marketParams, amount, address(this), msg.sender);

    if (!_isHealthy(_storage.safeLtv, _marketParams.oracle)) {
      revert LibBorrowErrors.InsufficientCollateral();
    }
  }

                                 
                                                                                        
                                                                                               
                                                                   
                                                                 
                                                                                                    
  function borrow(uint256 amount) external override onlyOwner {
    amount.checkNotZero();

    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    MarketParams memory _marketParams = _storage.marketParams;

                                                                                  
                                                                                        
    MORPHO.borrow(_marketParams, amount, 0, address(this), msg.sender);

    if (!_isHealthy(_storage.safeLtv, _marketParams.oracle)) {
      revert LibBorrowErrors.InsufficientCollateral();
    }
  }

                                 
                                                                                       
                                                                               
                                                                                           
                                                                 
  function repay(uint256 amount) external override onlyOwner {
    amount.checkNotZero();

    MarketParams memory _marketParams = _borrowPositionStorage().marketParams;

                                                        
    _marketParams.loanToken.safeTransferFrom(msg.sender, address(this), amount);

                                          
    _marketParams.loanToken.safeApproveWithRetry(address(MORPHO), amount);

                           
    MORPHO.repay(_marketParams, amount, 0, address(this), "");
  }

                                                                                                        
                                                                                                              
                                                                                                            
                                              
     
                                                                   
     
                                          
                                               
                                       
                      
     
                                                                                                              
                                                                                                   
     
                                                                                                                
                                                                                                                                        
     
                                              
                                                                                                             
                                                                                                            
                                    
                                                                                                               
                                                                                                            
                                                                                                     
                                                                                                         
                                                                                                     
                                                                         
     
                                                                                                         
                                                                                                              
                                                  
     
                                                                                                           
                                                                                                                     
     
                                  
                                                                                                                   
                                                                                                                       
                                                            
     
                                                                                            
                                                                                                       
                                                                                                          
                                                                                                         
                                              
                                               
                                                                                           
                                                                                                                                
                                                                                                                         
  function preLiquidate(address borrower, uint256 seizedAssets, uint256 repaidShares, bytes calldata data)
    external
    returns (uint256, uint256)
  {
    if (borrower != address(this)) revert LibBorrowErrors.InvalidBorrower();
    if (!UtilsLib.exactlyOneZero(seizedAssets, repaidShares)) revert LibBorrowErrors.InconsistentInput();

    BorrowPositionStorage storage _storage = _borrowPositionStorage();

                                                                                     
                                                                                   
                                                                 
    MORPHO.accrueInterest(_storage.marketParams);

    if (_isHealthy(_storage.liquidationLtv, _storage.marketParams.oracle)) revert LibBorrowErrors.PositionHealthy();

    {
      Position memory position = MORPHO.position(_storage.marketId, borrower);
      Market memory market = MORPHO.market(_storage.marketId);
      if (seizedAssets > 0) {
        repaidShares = _computeRepaidShares(position, market, _storage.marketParams, seizedAssets);
      } else {
        seizedAssets = _computeSeizedAssets(position, market, _storage.marketParams, repaidShares);
      }
    }

    uint256 repaidAssets;
    {
      bytes memory callbackData = abi.encode(seizedAssets, borrower, msg.sender, data);
      (repaidAssets,) = MORPHO.repay(_storage.marketParams, 0, repaidShares, borrower, callbackData);
    }

    return (seizedAssets, repaidAssets);
  }

                                                                                            
                                                                                         
                                                                                      
                                                                      
  function _computeRepaidShares(
    Position memory position,
    Market memory market,
    MarketParams memory marketParams,
    uint256 seizedAssets
  ) internal view returns (uint256 repaidShares) {
    uint256 borrowShares = uint256(position.borrowShares);
    uint256 collateral = uint256(position.collateral);

                                                                         
    uint256 proportional = seizedAssets.mulDivUp(borrowShares, collateral);

                                                                                 
    uint256 collateralPrice = IOracle(marketParams.oracle).price();
    uint256 maxRemainingDebt =
      (collateral - seizedAssets).mulDiv(collateralPrice, ORACLE_PRICE_SCALE).mulWad(marketParams.lltv);
    uint256 currentDebt = borrowShares.toAssetsUp(uint256(market.totalBorrowAssets), uint256(market.totalBorrowShares));

    uint256 minShares;
    if (currentDebt > maxRemainingDebt) {
      uint256 minRepaidAssets = currentDebt - maxRemainingDebt;
      minShares = minRepaidAssets.toSharesUp(uint256(market.totalBorrowAssets), uint256(market.totalBorrowShares));
    }

                                                                                          
    repaidShares = proportional.max(minShares).min(borrowShares);
  }

                                                                                      
                                                                                       
                                                                
  function _computeSeizedAssets(
    Position memory position,
    Market memory market,
    MarketParams memory marketParams,
    uint256 repaidShares
  ) internal view returns (uint256 seizedAssets) {
    uint256 borrowShares = uint256(position.borrowShares);
    uint256 collateral = uint256(position.collateral);
    uint256 totalBorrowAssets = uint256(market.totalBorrowAssets);
    uint256 totalBorrowShares = uint256(market.totalBorrowShares);

                                                                           
    uint256 proportional = repaidShares.mulDiv(collateral, borrowShares);

                                                                                 
    uint256 remainingBorrowShares = borrowShares - repaidShares;

    uint256 maxSeized;
    if (remainingBorrowShares == 0) {
      maxSeized = collateral;
    } else {
      uint256 remainingDebt = remainingBorrowShares.toAssetsUp(totalBorrowAssets, totalBorrowShares);
      uint256 collateralPrice = IOracle(marketParams.oracle).price();
      uint256 minCollateralValue = remainingDebt.mulDivUp(1e18, marketParams.lltv);
      uint256 requiredCollateral = minCollateralValue.mulDivUp(ORACLE_PRICE_SCALE, collateralPrice);
      maxSeized = collateral.zeroFloorSub(requiredCollateral);
    }

                                                         
    seizedAssets = proportional.min(maxSeized);
  }

                                                              
                                                                             
                                                                    
                                                            
                                                                  
                                                                       
                                                                             
                                                                                                            
                                                                     
                                                                                             
  function onMorphoRepay(uint256 repaidAssets, bytes calldata callbackData) external {
    if (msg.sender != address(MORPHO)) revert LibBorrowErrors.NotMorpho();

    (uint256 seizedAssets, address borrower, address liquidator, bytes memory data) =
      abi.decode(callbackData, (uint256, address, address, bytes));

    MarketParams memory marketParams = _borrowPositionStorage().marketParams;

    if (seizedAssets > 0) {
      MORPHO.withdrawCollateral(marketParams, seizedAssets, borrower, liquidator);
    }

    if (data.length > 0) {
      IPreLiquidationCallback(liquidator).onPreLiquidate(repaidAssets, data);
    }

    marketParams.loanToken.safeTransferFrom(liquidator, address(this), repaidAssets);
    marketParams.loanToken.safeApproveWithRetry(address(MORPHO), repaidAssets);
  }

                                                                                                        
                                                                  
                                                                                                       

                                 
                                                                            
  function borrowAsset() external view override returns (address) {
    return _borrowPositionStorage().marketParams.loanToken;
  }

                                 
                                                                                  
  function collateralAsset() external view override returns (address) {
    return _borrowPositionStorage().marketParams.collateralToken;
  }

                                                                                                        
                                                                  
                                                                                                       

                                 
                                                                                                      
                                                
                                                                                            
                                                                                           
                                                                                  
                                                                                       
                                                         
  function totalBorrowed() external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    Id _marketId = _storage.marketId;

    Position memory _pos = MORPHO.position(_marketId, address(this));

                                                                               
    (,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _marketId);

                                                                   
    return uint256(_pos.borrowShares).toAssetsDown(_totalBorrowAssets, _totalBorrowShares);
  }

                                 
                                                                           
  function totalCollateral() external view override returns (uint256) {
    return uint256(MORPHO.position(_borrowPositionStorage().marketId, address(this)).collateral);
  }

                                 
                                                                                      
                                   
  function totalCollateralQuoted() external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    return uint256(MORPHO.position(_storage.marketId, address(this)).collateral)
      .mulDiv(IOracle(_storage.marketParams.oracle).price(), ORACLE_PRICE_SCALE);
  }

                                 
  function isHealthy(uint256 _ltv) external view override returns (bool) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    return _isHealthy(_ltv, _storage.marketParams.oracle);
  }

                                 
  function maxBorrow(uint256 _ltv) external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();

                                                                                 
    (uint256 _totalSupplyAssets,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _storage.marketId);

    Position memory _pos = MORPHO.position(_storage.marketId, address(this));

    return _maxBorrow(
      uint256(_pos.collateral),
      uint256(_pos.borrowShares),
      _totalBorrowAssets,
      _totalBorrowShares,
      _totalSupplyAssets - _totalBorrowAssets,
      IOracle(_storage.marketParams.oracle).price(),
      _ltv
    );
  }

                                 
  function availableLiquidity() external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();

                                                                      
                                                                             
    (uint256 _totalSupplyAssets,, uint256 _totalBorrowAssets,) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _storage.marketId);
    return _totalSupplyAssets - _totalBorrowAssets;
  }

                                 
                                                                                                            
                                                                                        
  function availableCollateral(uint256 _ltv) external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    Id _marketId = _storage.marketId;

    Position memory _pos = MORPHO.position(_marketId, address(this));

                                              
    if (_pos.borrowShares == 0) return uint256(_pos.collateral);

                                                                               
    (,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _marketId);

    return uint256(_pos.collateral)
      .zeroFloorSub(
        _requiredCollateral(
                                                                             
          0,
                                        
          uint256(_pos.borrowShares).toAssetsUp(_totalBorrowAssets, _totalBorrowShares),
          IOracle(_storage.marketParams.oracle).price(),
          _ltv
        )
      );
  }

                                 
                                                                                                           
                                                               
                 
                                                                                    
                                                                            
                                                                                                
                                                                           
                                                                                                           
  function collateralForBorrow(uint256 borrowAmount, uint256 ltv) external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();

                                                                        
    (uint256 _totalSupplyAssets,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _storage.marketId);

                                                                             
    if (borrowAmount > _totalSupplyAssets - _totalBorrowAssets) revert LibBorrowErrors.InsufficientLiquidity();

    Position memory _pos = MORPHO.position(_storage.marketId, address(this));

                                                                                    
                                                                                    
                                                                                      
                                                                   
    uint256 newShares = borrowAmount.toSharesUp(_totalBorrowAssets, _totalBorrowShares);
    uint256 postBorrowDebt = (uint256(_pos.borrowShares) + newShares)
    .toAssetsUp(_totalBorrowAssets + borrowAmount, _totalBorrowShares + newShares);

    return
      _requiredCollateral(uint256(_pos.collateral), postBorrowDebt, IOracle(_storage.marketParams.oracle).price(), ltv);
  }

                                 
                                                                                                           
                 
                                                                                                  
                                                                                       
                                                                                
                                                  
                                                                                             
                                                                                           
  function borrowForCollateral(uint256 collateralAmount, uint256 ltv) external view override returns (uint256) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();

                                                                                      
    (uint256 _totalSupplyAssets,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _storage.marketId);

    Position memory _pos = MORPHO.position(_storage.marketId, address(this));

                                                                                 
                                                                            
    return _maxBorrow(
      uint256(_pos.collateral) + collateralAmount,
      uint256(_pos.borrowShares),
      _totalBorrowAssets,
      _totalBorrowShares,
      _totalSupplyAssets - _totalBorrowAssets,
      IOracle(_storage.marketParams.oracle).price(),
      ltv
    );
  }

                                                                                           
                                                                                                           
                                                                                                       
                                                                                                    
                                                                                      
                                                                              
                                                                                                          
                                                                   
                                                                                                      
  function _requiredCollateral(uint256 collateral, uint256 borrowed, uint256 price, uint256 ltv)
    internal
    pure
    returns (uint256)
  {
                                                                              
                                                                            
                                                                                
                                                                                
                                                                                                  
    uint256 minCollateralValue = borrowed.mulDivUp(1e18, ltv);
    return minCollateralValue.mulDivUp(ORACLE_PRICE_SCALE, price).zeroFloorSub(collateral);
  }

                                                                                            
                                                                                                
                                                                                                 
                                                                    
                 
                                                                                       
                                                                                    
                                                                             
                                                                                                      
                                                  
                                                                              
                                                               
                                                                
                                                                
                                                                              
                                                                                                          
                                                                   
                                                                                 
  function _maxBorrow(
    uint256 collateral,
    uint256 borrowShares,
    uint256 totalBorrowAssets,
    uint256 totalBorrowShares,
    uint256 liquidity,
    uint256 price,
    uint256 ltv
  ) internal pure returns (uint256) {
                                                                     
    uint256 maxAllowableDebt = collateral.mulDiv(price, ORACLE_PRICE_SCALE).mulWad(ltv);
                                                                   
    uint256 maxBorrowShares = maxAllowableDebt.toSharesDown(totalBorrowAssets, totalBorrowShares);
                                                      
    uint256 additionalShares = maxBorrowShares.zeroFloorSub(borrowShares);
                                                                                  
    return additionalShares.toAssetsDown(totalBorrowAssets, totalBorrowShares).min(liquidity);
  }

                                                                                                    
                              
                                                                                  
                                                                                                      
                                                                                  
                                                                                         
                                                                                 
                                                            
                                                                     
                                                               
  function _isHealthy(uint256 _ltv, address oracle) internal view returns (bool) {
    BorrowPositionStorage storage _storage = _borrowPositionStorage();
    Id _marketId = _storage.marketId;
    Position memory _pos = MORPHO.position(_marketId, address(this));

                                               
    if (_pos.borrowShares == 0) return true;

                                                                               
    (,, uint256 _totalBorrowAssets, uint256 _totalBorrowShares) =
      MORPHO.expectedMarketBalances(_storage.marketParams, _marketId);

                                       
    uint256 _collateralPrice = IOracle(oracle).price();

                                                               
    uint256 _borrowed = uint256(_pos.borrowShares).toAssetsUp(_totalBorrowAssets, _totalBorrowShares);

                                                                      
    return uint256(_pos.collateral).mulDiv(_collateralPrice, ORACLE_PRICE_SCALE).mulWad(_ltv) >= _borrowed;
  }

                                                                                                        
                                                                  
                                                                                                       

                                                                                
                                                                                               
                                                                             
                                                     
  function marketId() external view returns (Id) {
    return _borrowPositionStorage().marketId;
  }

                                 
                                                                                      
                                                                                         
  function safeLtv() external view override returns (uint128) {
    return _borrowPositionStorage().safeLtv;
  }

                                                                       
                                                                                                           
                                                              
  function liquidationLtv() external view returns (uint128) {
    return _borrowPositionStorage().liquidationLtv;
  }
}
