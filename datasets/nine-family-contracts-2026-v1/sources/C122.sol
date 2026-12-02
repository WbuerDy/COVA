                                    
pragma solidity ^0.8.0;

import {AltoBaseMarket} from "@alto/lending/AltoBaseMarket.sol";
import {AltoConvexCreditLineLib} from "./AltoConvexCreditLineLib.sol";
import {AssetShareConversionMath} from "@alto/lending/libraries/AssetShareConversionMath.sol";
import {Uint128Converter} from "@alto/lending/libraries/Uint128Converter.sol";
import {
    CreditMarketInitParams,
    IAltoConvexCreditLineMarketBase,
    ConvexCreditLineInitParams,
    IAltoConvexCreditLineMarketStaticTypes
} from "@alto/lending/interfaces/IAltoConvexCreditLineMarket.sol";
import {IIrm} from "@alto/lending/interfaces/IIrm.sol";
import {BaseMarketInitParams, IMarketBase, MarketType, Position} from "@alto/lending/interfaces/IMarket.sol";
import {IMintableERC20} from "@alto/lending/interfaces/IMintableERC20.sol";
import {IConvexRewardPool} from "@alto/lending/interfaces/vendor/IConvexRewardPool.sol";

import {PAUSE_TYPE} from "@alto/utils/Constants.sol";
import {FixedPointMath, MATH_PRECISION} from "@alto/utils/FixedPointMath.sol";
import {ILendingOracle, LENDING_ORACLE_PRICE_PRECISION} from "@alto/oracles/interfaces/IOracle.sol";

                                         
               
                                               
                                                                                                
                                                                                                  
                                                                                       
                         
contract AltoConvexCreditLineMarket is AltoBaseMarket, IAltoConvexCreditLineMarketStaticTypes {
    using FixedPointMath for uint256;
    using AssetShareConversionMath for uint256;
    using Uint128Converter for uint256;

                                                   
    address public creditAccount;

                                                   
    uint256 public foreclosureLtv;

                                                   
    uint128 public claimableFeesAssets;

                                                        
    uint256 private _borrowOpeningFee;

                                                   
    address public convexBooster;

                                                   
    uint256 public convexPoolId;

                                                   
    address public convexRewardPool;

                                                   
    address public rewardRecipient;

                                                   
    bool public convexActive;

                                                   
    address[] public rewardToken;

                                                   
    mapping(address => bool) public isRewardToken;

                                                   
    uint256 public badDebtAssets;

                                                    
    constructor() {
        _disableInitializers();
    }

                                                             
                                                                                 
    function initialize(ConvexCreditLineInitParams memory _initParams) external initializer {
        _initializeCreditMarket(_initParams.creditMarketInitParams);
        _initializeConvex(_initParams);
    }

                                  
    function borrowOpeningFee() public view override(AltoBaseMarket, IMarketBase) returns (uint256) {
        return _borrowOpeningFee;
    }

                                                   
    function setCreditAccount(address _newCreditAccount) external onlyOwner {
        _requireNonZeroAddress(_newCreditAccount);

        Position storage creditPosition = position[creditAccount];
        if (creditPosition.borrowShares != 0 || creditPosition.collateralAssets != 0) {
            revert AltoCreditMarketPositionNotEmpty();
        }

        emit SetCreditAccount(creditAccount, _newCreditAccount);
        creditAccount = _newCreditAccount;
    }

                                                   
    function setCreditLimit(uint256 _newCreditLimit) external onlyOwner {
        if (!paused[PAUSE_TYPE]) {
            _accrueInterest();
        }
        if (uint256(totalBorrowed.assets) + badDebtAssets > _newCreditLimit) {
            revert AltoBaseMarketInsufficientMarketLiquidity();
        }

        uint256 oldCreditLimit = totalSupply.assets;
        totalSupply.assets = _newCreditLimit.toUint128();
        emit SetCreditLimit(oldCreditLimit, _newCreditLimit);
    }

                                                   
    function setForeclosureLtv(uint256 _newForeclosureLtv) external onlyOwner {
        if (_newForeclosureLtv <= maxLtv || _newForeclosureLtv > MATH_PRECISION) {
            revert AltoCreditMarketInvalidInput();
        }

        emit SetForeclosureLtv(foreclosureLtv, _newForeclosureLtv);
        foreclosureLtv = _newForeclosureLtv;
    }

                                                   
    function setBorrowOpeningFee(uint256 _newBorrowOpeningFee) external onlyOwner {
        if (_newBorrowOpeningFee > MATH_PRECISION) {
            revert AltoCreditMarketInvalidInput();
        }

        emit SetBorrowOpeningFee(_borrowOpeningFee, _newBorrowOpeningFee);
        _borrowOpeningFee = _newBorrowOpeningFee;
    }

                               
    function setFeeRecipient(address _feeRecipient) external override onlyOwner {
        _requireNonZeroAddress(_feeRecipient);

        emit SetFeeRecipient(feeRecipient, _feeRecipient);
        feeRecipient = _feeRecipient;
    }

                                                   
    function claimInterest(uint256 interest) external whenNotPaused returns (uint256) {
        _requireNonZeroAddress(feeRecipient);
        if (interest > claimableFeesAssets) {
            revert AltoCreditMarketInvalidInput();
        }

        return _claimInterest(interest);
    }

                                                   
    function settleBadDebt(uint256 assets) external onlyOwner {
        if (assets == 0) {
            revert AltoCreditMarketInvalidInput();
        }

        badDebtAssets -= assets;
        _sendBorrowToken(msg.sender, address(this), assets);

        emit BadDebtSettled(assets);
    }

                                  
                                                                                           
                                                                                                             
                                                                                                           
                                                                                                          
    function governanceLiquidate(address borrower, bool skipAccrueInterest)
        external
        override(AltoBaseMarket, IMarketBase)
        nonReentrant
        onlyOwner
        returns (uint256 collateralAmount, uint256 badDebtAmount)
    {
        _requireCreditAccount(borrower);
        if (!paused[PAUSE_TYPE] && !skipAccrueInterest) {
            _accrueInterest();
        }

        if (!_isLiquidatable(borrower)) {
            revert AltoCreditMarketPositionNotForeclosable();
        }

        Position storage borrowerPosition = position[borrower];
        collateralAmount = borrowerPosition.collateralAssets;
        uint128 badDebtShares = borrowerPosition.borrowShares;
        badDebtAmount = totalBorrowed.assets;

        totalBorrowed.assets = 0;
        totalBorrowed.shares = 0;

        badDebtAssets += badDebtAmount;
        emit BadDebtAccrued(badDebtAmount);

        borrowerPosition.borrowShares = 0;
        borrowerPosition.collateralAssets = 0;

        if (collateralAmount != 0) {
            _sendCollateral(msg.sender, collateralAmount);
        }

        emit GovernanceLiquidation(borrower, msg.sender, collateralAmount, badDebtAmount, badDebtShares);
    }

                                                   
    function claimRewards() external nonReentrant returns (uint256[] memory claimedAmounts) {
        return AltoConvexCreditLineLib.claimRewards(convexRewardPool, rewardRecipient, rewardToken);
    }

                                                   
    function setRewardRecipient(address _newRecipient) external {
        _requireCreditAccount(msg.sender);
        _requireNonZeroAddress(_newRecipient);

        emit SetRewardRecipient(rewardRecipient, _newRecipient);
        rewardRecipient = _newRecipient;
    }

                                                   
    function addRewardToken(address _token) external onlyOwner {
        _addRewardToken(_token);
    }

                                                   
    function removeRewardToken(address _token) external onlyOwner {
        AltoConvexCreditLineLib.removeRewardToken(rewardToken, isRewardToken, convexRewardPool, _token);

        emit RewardTokenRemoved(_token);
    }

                                                   
    function emergencyExitConvex() external onlyOwner returns (uint256 assets) {
        if (!paused[PAUSE_TYPE]) {
            revert AltoConvexCreditLineMustBePaused();
        }
        if (!convexActive) {
            revert AltoConvexCreditLineStrategyInactive();
        }

        convexActive = false;
        assets = AltoConvexCreditLineLib.emergencyWithdraw(convexRewardPool);

        emit ConvexEmergencyExit(assets);
    }

                                                                           
    function _initializeCreditMarket(CreditMarketInitParams memory _initParams) internal onlyInitializing {
        BaseMarketInitParams memory baseMarketInitParams = _initParams.baseMarketInitParams;

        _requireNonZeroAddress(_initParams.creditAccount);
        _requireNonZeroAddress(baseMarketInitParams.feeRecipient);
        _requireNonZeroAddress(baseMarketInitParams.irm);
        if (
            _initParams.creditLimit == 0 || _initParams.initialBorrowOpeningFee > MATH_PRECISION
                || baseMarketInitParams.maxLtv >= _initParams.foreclosureLtv
                || _initParams.foreclosureLtv > MATH_PRECISION
        ) {
            revert AltoCreditMarketInvalidInput();
        }

        __UUPSUpgradeable_init();
        __AltoBaseMarket_init(baseMarketInitParams, MarketType.CREDIT_MINT);

        foreclosureLtv = _initParams.foreclosureLtv;
        emit SetForeclosureLtv(0, _initParams.foreclosureLtv);

        creditAccount = _initParams.creditAccount;
        emit SetCreditAccount(address(0), _initParams.creditAccount);

        totalSupply.assets = _initParams.creditLimit.toUint128();
        emit SetCreditLimit(0, _initParams.creditLimit);

        _borrowOpeningFee = _initParams.initialBorrowOpeningFee;
        emit SetBorrowOpeningFee(0, _initParams.initialBorrowOpeningFee);
    }

                                  
                                                              
    function _setIrm(address _irm, bool _skipAccrueInterest) internal override {
        _requireNonZeroAddress(_irm);
        if (_irm == irm) {
            revert AltoCreditMarketInvalidInput();
        }

        super._setIrm(_irm, _skipAccrueInterest);
    }

                                  
    function _setMaxLtv(uint256 _maxLtv) internal override {
        if (_maxLtv >= foreclosureLtv) {
            revert AltoCreditMarketInvalidInput();
        }

        emit SetMaxLtv(maxLtv, _maxLtv);
        maxLtv = _maxLtv;
    }

                                                                                
    function _setLiquidationEngine(address) internal pure override {
        revert AltoCreditMarketUnsupportedOperation();
    }

                                                                                   
    function _setAuthorizedLiquidationPeriphery(address, bool) internal pure override {
        revert AltoCreditMarketUnsupportedOperation();
    }

                                                                                      
    function _setAuthorizedCallback(address, bool) internal pure override {
        revert AltoCreditMarketUnsupportedOperation();
    }

                                                                         
    function _addSupply(uint256, uint256, address) internal pure override returns (uint256, uint256) {
        revert AltoCreditMarketUnsupportedOperation();
    }

                                                                         
    function _removeSupply(uint256, uint256, address, address) internal pure override returns (uint256, uint256) {
        revert AltoCreditMarketUnsupportedOperation();
    }

                                  
                                                                                         
    function _addCollateral(uint256 assets, address onBehalf) internal override nonReentrant returns (uint256) {
        _requireCreditAccount(onBehalf);
        return super._addCollateral(assets, onBehalf);
    }

                                  
    function _receiveCollateral(uint256 assets) internal override {
        if (!convexActive) {
            revert AltoCreditMarketInvalidInput();
        }

        super._receiveCollateral(assets);
        AltoConvexCreditLineLib.depositCollateralToConvex(collateralToken, convexBooster, convexPoolId, assets);
    }

                                  
                                                                                                                    
                                                                                                
    function _removeCollateral(uint256 assets, address onBehalf, address receiver, bytes calldata swapParams)
        internal
        override
        returns (uint256)
    {
        _requireNonZeroAddress(receiver);
        if (swapParams.length != 0) {
            revert AltoCreditMarketCallbacksUnsupported();
        }
        _requireCreditAccount(onBehalf);

        return super._removeCollateral(assets, onBehalf, receiver, swapParams);
    }

                                  
    function _sendCollateral(address receiver, uint256 assets) internal override {
        if (convexActive) {
            AltoConvexCreditLineLib.withdrawAndUnwrapCollateral(convexRewardPool, assets);
            emit CollateralUnstaked(receiver, assets);
        }

        super._sendCollateral(receiver, assets);
    }

                                  
                                                                                                                            
    function _borrow(uint256 assets, uint256 shares, address onBehalf, address receiver, bytes calldata swapParams)
        internal
        override
        returns (uint256, uint256, uint256)
    {
        _requireCreditAccount(onBehalf);
        if (swapParams.length != 0) {
            revert AltoCreditMarketCallbacksUnsupported();
        }

        uint256 openingFeeAssets;
        (assets, shares, openingFeeAssets) = super._borrow(assets, shares, onBehalf, receiver, swapParams);

        if (uint256(totalBorrowed.assets) + badDebtAssets > totalSupply.assets) {
            revert AltoBaseMarketInsufficientMarketLiquidity();
        }

        return (assets, shares, openingFeeAssets);
    }

                                                                                                        
                                                                               
                                                                            
    function _applyBorrowOpeningFee(uint256 openingFeeAssets) internal override returns (uint256) {
        claimableFeesAssets += openingFeeAssets.toUint128();

        return 0;
    }

                                  
                                                                                              
    function _repay(uint256 assets, uint256 shares, address onBehalf) internal override returns (uint256, uint256) {
        _requireCreditAccount(onBehalf);

        _accrueInterest();

        if (claimableFeesAssets > 0) {
            _claimInterest(0);
        }

        return super._repay(assets, shares, onBehalf);
    }

                                                                                    
    function _claimInterest(uint256 interest) internal returns (uint256) {
        if (interest == 0) {
            interest = claimableFeesAssets;
        }

        claimableFeesAssets -= interest.toUint128();
        if (interest != 0) {
            _sendBorrowToken(address(this), feeRecipient, interest);
        }

        emit InterestClaimed(feeRecipient, interest);

        return interest;
    }

                                                                                                           
    function _accrueInterest() internal override {
        (uint256 interest, uint256 borrowRate) = IIrm(irm).updateInterestRate(totalSupply.assets, totalBorrowed.assets);

        if (interest != 0) {
            totalBorrowed.assets += interest.toUint128();
            claimableFeesAssets += interest.toUint128();
        }

        emit AccrueInterest(borrowRate, interest, totalBorrowed.assets, totalSupply.assets);
    }

                                  
                                                                                                                
                                                                                                            
    function _isSolvent(address _user) internal view override returns (bool) {
        if (position[_user].borrowShares == 0) {
            return true;
        }

        uint256 collateralValue = _collateralValue(_user);
        uint256 maxBorrowValue = collateralValue.multiplyWithPrecision(maxLtv);
        return maxBorrowValue >= _borrowValue(_user);
    }

                                                                                  
    function _isLiquidatable(address _user) internal view returns (bool) {
        uint256 collateralValue = _collateralValue(_user);
        uint256 foreclosureBorrowValue = collateralValue.multiplyWithPrecision(foreclosureLtv);
        return _borrowValue(_user) > foreclosureBorrowValue;
    }

                                                                                                        
    function _liquidate(address, bytes calldata, bytes memory)
        internal
        pure
        override
        returns (uint256, uint256, uint256)
    {
        revert AltoCreditMarketNonLiquidatable();
    }

                                  
    function _sendBorrowToken(address from, address to, uint256 amount) internal override {
        if (from == address(this)) {
            IMintableERC20(borrowToken).mint(to, amount);
        } else {
            IMintableERC20(borrowToken).burn(from, amount);
        }
    }

                                                       
    function _requireNonZeroAddress(address account) internal pure {
        if (account == address(0)) {
            revert AltoCreditMarketZeroAddress();
        }
    }

                                                                              
    function _initializeConvex(ConvexCreditLineInitParams memory _initParams) private {
        uint256 tokenCount = _initParams.rewardTokens.length;
        (address depositToken, address rewardPool) = AltoConvexCreditLineLib.validateConvexInitialization(
            _initParams.convexBooster, _initParams.convexPoolId, collateralToken, _initParams.rewardRecipient
        );

        convexBooster = _initParams.convexBooster;
        convexPoolId = _initParams.convexPoolId;
        convexRewardPool = rewardPool;
        rewardRecipient = _initParams.rewardRecipient;
        convexActive = true;

        for (uint256 i = 0; i < tokenCount; ++i) {
            _addRewardToken(_initParams.rewardTokens[i]);
        }

        if (!isRewardToken[IConvexRewardPool(rewardPool).rewardToken()]) {
            revert AltoCreditMarketInvalidInput();
        }

        emit ConvexConfigured(
            _initParams.convexBooster, _initParams.convexPoolId, rewardPool, depositToken, _initParams.rewardRecipient
        );
    }

                                                                  
    function _addRewardToken(address _token) private {
        AltoConvexCreditLineLib.validateRewardTokenAddition(
            rewardToken.length, isRewardToken[_token], _token, collateralToken, borrowToken, convexRewardPool
        );

        isRewardToken[_token] = true;
        rewardToken.push(_token);
        emit RewardTokenAdded(_token);
    }

                                                                             
    function _collateralValue(address _user) private view returns (uint256) {
        uint256 collateralPrice = ILendingOracle(oracle).getPrice();
        if (collateralPrice == 0) {
            revert AltoCreditMarketInvalidOraclePrice();
        }

        uint256 collateralAssets = uint256(position[_user].collateralAssets);
        return collateralAssets.divideWithRounding(collateralPrice, LENDING_ORACLE_PRICE_PRECISION, false);
    }

                                                                         
    function _borrowValue(address _user) private view returns (uint256) {
        uint256 borrowShares = uint256(position[_user].borrowShares);
        return borrowShares.convertToAssetsUp(totalBorrowed.assets, totalBorrowed.shares);
    }

                                                                         
    function _requireCreditAccount(address account) private view {
        if (account != creditAccount) {
            revert AltoCreditMarketUnauthorizedAccount();
        }
    }
}
