                                            
                                        
pragma solidity 0.8.34;

import {IMidnight, Market} from "../../lib/midnight/src/interfaces/IMidnight.sol";
import {
    IBlueBuyCallbackFactory
} from "../../lib/midnight/src/periphery/blue-buy-callback/interfaces/IBlueBuyCallbackFactory.sol";
import {
    IRatifiersV1Common,
    SET_IS_ROOT_RATIFIED_SUCCESS
} from "../../lib/midnight/src/ratifiers/interfaces/IRatifiersV1Common.sol";
import {UtilsLib} from "../../lib/midnight/src/libraries/UtilsLib.sol";
import {IdLib} from "../../lib/midnight/src/libraries/IdLib.sol";
import {SafeTransferLib} from "../../lib/midnight/src/libraries/SafeTransferLib.sol";
import {TakeAmountsLib} from "../../lib/midnight/src/periphery/libraries/TakeAmountsLib.sol";
import {ConsumableUnitsLib} from "../../lib/midnight/src/periphery/libraries/ConsumableUnitsLib.sol";
import {WAD} from "../../lib/midnight/src/libraries/ConstantsLib.sol";
import {IMorpho, MarketParams} from "../../lib/morpho-blue/src/interfaces/IMorpho.sol";
import {TokenLib} from "../libraries/TokenLib.sol";
import {IWNative} from "../libraries/interfaces/IWNative.sol";
import {
    IMidnightBundlesV2,
    GroupCancellation,
    CollateralTransfer,
    OfferFill
} from "./interfaces/IMidnightBundlesV2.sol";

                               
                                                                                                                           
                                                                                               
                                                                            
                                                                                                               
                                                                                                                                                                                          
                                                                                                                                           
                                                                                                
                                                                       
contract MidnightBundlesV2 is IMidnightBundlesV2 {
    using UtilsLib for uint256;

    address public immutable MIDNIGHT;
    address public immutable BLUE;
    address public immutable BLUE_BUY_CALLBACK_FACTORY;
    address public immutable LOG;

    constructor(address _midnight, address _blue, address _blueBuyCallbackFactory, address _log) {
        require(IBlueBuyCallbackFactory(_blueBuyCallbackFactory).MIDNIGHT() == _midnight, InconsistentMidnight());
        require(IBlueBuyCallbackFactory(_blueBuyCallbackFactory).BLUE() == _blue, InconsistentBlue());

        MIDNIGHT = _midnight;
        BLUE = _blue;
        BLUE_BUY_CALLBACK_FACTORY = _blueBuyCallbackFactory;
        LOG = _log;
    }

                                        

                                                                                    
                                                                                                                                                                                             
                                                                      
                                                                                                                                               
                                                                                                                      
                                                                                                                                         
                                                                                                
                                                                                                                                                                                                           
                                                                                                                                                                                                                         
                                                                                                                                                                                                      
                                                                                                                                   
                                                                                                                                                                                             
                                                                                                          
                                                                  
                                                                                                                                                                 
                                                     
                                                                                                                                                                      
                                                                                                                                                         
                                                                                                                                                                                             
    function midnightBundlesV2CancelAndMake(
        MarketParams memory blueMarket,
        uint256 assetsToPark,
        bytes32 callbackSalt,
        Market memory market,
        CollateralTransfer[] memory collateralSupplies,
        address ratifier,
        bytes32 newRoot,
        uint256 signatureHeight,
        uint128 signatureNonce,
        uint256 signatureDeadline,
        uint8 v,
        bytes32 r,
        bytes32 s,
        GroupCancellation[] memory groupsToCancel,
        bytes memory payloadToLog,
        uint256 deadline,
        address wrappedNative
    ) external payable {
        require(block.timestamp <= deadline, DeadlinePassed());
        if (msg.value > 0) wrapNativeToMsgSender(wrappedNative);

        for (uint256 i; i < groupsToCancel.length; i++) {
            GroupCancellation memory cancellation = groupsToCancel[i];
            require(
                IMidnight(MIDNIGHT).consumed(msg.sender, cancellation.group) <= cancellation.maxConsumed,
                ConsumedAboveMax()
            );
            IMidnight(MIDNIGHT).setConsumed(cancellation.group, type(uint128).max, msg.sender);
        }

        for (uint256 i; i < collateralSupplies.length; i++) {
            address collateralToken = market.collateralParams[collateralSupplies[i].collateralIndex].token;
            SafeTransferLib.safeTransferFrom(collateralToken, msg.sender, address(this), collateralSupplies[i].assets);
            TokenLib.forceApproveMax(collateralToken, MIDNIGHT);
            IMidnight(MIDNIGHT)
                .supplyCollateral(
                    market, collateralSupplies[i].collateralIndex, collateralSupplies[i].assets, msg.sender
                );
        }

        if (assetsToPark > 0) {
            address blueBuyCallback =
                IBlueBuyCallbackFactory(BLUE_BUY_CALLBACK_FACTORY).createBlueBuyCallback(msg.sender, callbackSalt);
            SafeTransferLib.safeTransferFrom(blueMarket.loanToken, msg.sender, address(this), assetsToPark);
            TokenLib.forceApproveMax(blueMarket.loanToken, BLUE);
            IMorpho(BLUE).supply(blueMarket, assetsToPark, 0, blueBuyCallback, "");
        }

        if (newRoot != bytes32(0)) {
            IMidnight(MIDNIGHT).setIsAuthorized(ratifier, true, msg.sender);
            if (v == 0 && r == 0 && s == 0) {
                bytes32 res = IRatifiersV1Common(ratifier).setIsRootRatified(msg.sender, newRoot, true);
                require(res == SET_IS_ROOT_RATIFIED_SUCCESS, InvalidRatifierResponse());
            } else {
                bytes32 res = IRatifiersV1Common(ratifier)
                    .setIsRootRatifiedWithSig(
                        msg.sender, newRoot, signatureHeight, true, signatureNonce, signatureDeadline, v, r, s
                    );
                require(res == SET_IS_ROOT_RATIFIED_SUCCESS, InvalidRatifierResponse());
            }

            log(payloadToLog);
        }
    }

                                        

                                                                                                                                                                                            
                                                                    
                                                                                                                                                                        
                                                                                                                                                                            
                                                                                                                          
                                                                                                                                             
                                                                                                                            
                                                                                                                                                                  

                                                                                                                       
                                                        
                                                                                                                  
                                                                                                                                              
                                                                                                                                  
    function midnightBundlesV2BuyWithUnitsTargetAndWithdrawCollateral(
        Market memory market,
        uint256 targetUnits,
        uint256 maxBuyerAssets,
        bool reduceOnly,
        bool repayEnabled,
        OfferFill[] memory offerFills,
        CollateralTransfer[] memory collateralWithdrawals,
        address collateralReceiver,
        uint256 referralFeePct,
        address referralFeeRecipient,
        uint256 maxContinuousFee,
        uint256 deadline,
        address wrappedNative
    ) external payable {
        require(block.timestamp <= deadline, DeadlinePassed());
        if (msg.value > 0) wrapNativeToMsgSender(wrappedNative);
        require(referralFeePct < WAD, PctExceeded());
                                                           
        bytes32 id = IMidnight(MIDNIGHT).touchMarket(market);

        address loanToken = market.loanToken;
        SafeTransferLib.safeTransferFrom(loanToken, msg.sender, address(this), maxBuyerAssets);
        TokenLib.forceApproveMax(loanToken, MIDNIGHT);

        uint256 filledUnits;
        uint256 filledBuyerAssets;
        for (uint256 i; i < offerFills.length && filledUnits < targetUnits; i++) {
            OfferFill memory fill = offerFills[i];
            require(!fill.offer.buy, InconsistentSide());
            require(IdLib.toId(fill.offer.market) == id, InconsistentMarket());
            require(IMidnight(MIDNIGHT).continuousFee(id) <= maxContinuousFee, ContinuousFeeAboveMax());
            uint256 unitsToTake = min(
                targetUnits - filledUnits, fill.units, ConsumableUnitsLib.consumableUnits(MIDNIGHT, id, fill.offer)
            );
            require(!reduceOnly || unitsToTake <= IMidnight(MIDNIGHT).debt(id, msg.sender), NotReduceOnly());
            try IMidnight(MIDNIGHT)
                .take(fill.offer, fill.ratifierData, unitsToTake, msg.sender, address(0), address(0), "") returns (
                uint256 resBuyerAssets, uint256
            ) {
                filledUnits += unitsToTake;
                filledBuyerAssets += resBuyerAssets;
            } catch {}
        }
        if (repayEnabled) {
            uint256 repayUnits = UtilsLib.min(targetUnits - filledUnits, IMidnight(MIDNIGHT).debt(id, msg.sender));
            IMidnight(MIDNIGHT).repay(market, repayUnits, msg.sender, address(0), "");
            filledUnits += repayUnits;
            filledBuyerAssets += repayUnits;
        }

        require(filledUnits == targetUnits, OutOfOffers());

        for (uint256 i; i < collateralWithdrawals.length; i++) {
            IMidnight(MIDNIGHT)
                .withdrawCollateral(
                    market,
                    collateralWithdrawals[i].collateralIndex,
                    collateralWithdrawals[i].assets,
                    msg.sender,
                    collateralReceiver
                );
        }

        uint256 referralFeeAssets = filledBuyerAssets.mulDivDown(referralFeePct, WAD - referralFeePct);
        if (referralFeeAssets > 0) SafeTransferLib.safeTransfer(loanToken, referralFeeRecipient, referralFeeAssets);

        uint256 remainder = maxBuyerAssets - filledBuyerAssets - referralFeeAssets;
        if (remainder > 0) SafeTransferLib.safeTransfer(loanToken, msg.sender, remainder);
    }

                                                                
                                                                                                    
                                                                                                                          
                                                                                                            
    function midnightBundlesV2SupplyCollateralAndSellWithUnitsTarget(
        Market memory market,
        uint256 targetUnits,
        uint256 minSellerAssets,
        bool reduceOnly,
        address receiver,
        CollateralTransfer[] memory collateralSupplies,
        OfferFill[] memory offerFills,
        uint256 referralFeePct,
        address referralFeeRecipient,
        uint256 maxContinuousFee,
        uint256 deadline,
        address wrappedNative
    ) external payable {
        require(block.timestamp <= deadline, DeadlinePassed());
        if (msg.value > 0) wrapNativeToMsgSender(wrappedNative);
        require(referralFeePct < WAD, PctExceeded());
                                                           
        bytes32 id = IMidnight(MIDNIGHT).touchMarket(market);

        for (uint256 i; i < collateralSupplies.length; i++) {
            address collateralToken = market.collateralParams[collateralSupplies[i].collateralIndex].token;
            SafeTransferLib.safeTransferFrom(collateralToken, msg.sender, address(this), collateralSupplies[i].assets);
            TokenLib.forceApproveMax(collateralToken, MIDNIGHT);
            IMidnight(MIDNIGHT)
                .supplyCollateral(
                    market, collateralSupplies[i].collateralIndex, collateralSupplies[i].assets, msg.sender
                );
        }

        (uint128 takerCreditBefore,,) = IMidnight(MIDNIGHT).updatePositionView(market, id, msg.sender);
        uint256 withdrawUnits = min(targetUnits, takerCreditBefore, IMidnight(MIDNIGHT).withdrawable(id));
        IMidnight(MIDNIGHT).withdraw(market, withdrawUnits, msg.sender, address(this));
        uint256 filledUnits = withdrawUnits;
        uint256 filledSellerAssets = withdrawUnits;
        for (uint256 i; i < offerFills.length && filledUnits < targetUnits; i++) {
            OfferFill memory fill = offerFills[i];
            require(fill.offer.buy, InconsistentSide());
            require(IdLib.toId(fill.offer.market) == id, InconsistentMarket());
            require(IMidnight(MIDNIGHT).continuousFee(id) <= maxContinuousFee, ContinuousFeeAboveMax());
            uint256 unitsToTake = min(
                targetUnits - filledUnits, fill.units, ConsumableUnitsLib.consumableUnits(MIDNIGHT, id, fill.offer)
            );
            if (reduceOnly) {
                (uint128 takerCredit,,) = IMidnight(MIDNIGHT).updatePositionView(market, id, msg.sender);
                require(unitsToTake <= takerCredit, NotReduceOnly());
            }
            try IMidnight(MIDNIGHT)
                .take(fill.offer, fill.ratifierData, unitsToTake, msg.sender, address(this), address(0), "") returns (
                uint256, uint256 resSellerAssets
            ) {
                filledUnits += unitsToTake;
                filledSellerAssets += resSellerAssets;
            } catch {}
        }

        require(filledUnits == targetUnits, OutOfOffers());

        uint256 referralFeeAssets = filledSellerAssets.mulDivDown(referralFeePct, WAD);
        require(filledSellerAssets - referralFeeAssets >= minSellerAssets, SellerAssetsTooLow());
        address loanToken = market.loanToken;
        if (referralFeeAssets > 0) SafeTransferLib.safeTransfer(loanToken, referralFeeRecipient, referralFeeAssets);
        SafeTransferLib.safeTransfer(loanToken, receiver, filledSellerAssets - referralFeeAssets);
    }

                                                                                
                                                                                                                  
                                                    
                                                                                                                
                                                                                                                                  
    function midnightBundlesV2BuyWithAssetsTargetAndWithdrawCollateral(
        Market memory market,
        uint256 targetBuyerAssets,
        uint256 minUnits,
        bool reduceOnly,
        bool repayEnabled,
        OfferFill[] memory offerFills,
        CollateralTransfer[] memory collateralWithdrawals,
        address collateralReceiver,
        uint256 referralFeePct,
        address referralFeeRecipient,
        uint256 maxContinuousFee,
        uint256 deadline,
        address wrappedNative
    ) external payable {
        require(block.timestamp <= deadline, DeadlinePassed());
        if (msg.value > 0) wrapNativeToMsgSender(wrappedNative);
        require(referralFeePct < WAD, PctExceeded());
                                                           
        bytes32 id = IMidnight(MIDNIGHT).touchMarket(market);

        address loanToken = market.loanToken;
        SafeTransferLib.safeTransferFrom(loanToken, msg.sender, address(this), targetBuyerAssets);
        TokenLib.forceApproveMax(loanToken, MIDNIGHT);

        uint256 referralFeeAssets = targetBuyerAssets.mulDivDown(referralFeePct, WAD);
        uint256 targetFilledBuyerAssets = targetBuyerAssets - referralFeeAssets;

        uint256 filledUnits;
        uint256 filledBuyerAssets;
        for (uint256 i; i < offerFills.length && filledBuyerAssets < targetFilledBuyerAssets; i++) {
            OfferFill memory fill = offerFills[i];
            require(!fill.offer.buy, InconsistentSide());
            require(IdLib.toId(fill.offer.market) == id, InconsistentMarket());
            require(IMidnight(MIDNIGHT).continuousFee(id) <= maxContinuousFee, ContinuousFeeAboveMax());
            uint256 unitsToTake = min(
                TakeAmountsLib.buyerAssetsToUnits(
                    MIDNIGHT, id, fill.offer, targetFilledBuyerAssets - filledBuyerAssets
                ),
                fill.units,
                ConsumableUnitsLib.consumableUnits(MIDNIGHT, id, fill.offer)
            );
            require(!reduceOnly || unitsToTake <= IMidnight(MIDNIGHT).debt(id, msg.sender), NotReduceOnly());
            try IMidnight(MIDNIGHT)
                .take(fill.offer, fill.ratifierData, unitsToTake, msg.sender, address(0), address(0), "") returns (
                uint256 resBuyerAssets, uint256
            ) {
                filledUnits += unitsToTake;
                filledBuyerAssets += resBuyerAssets;
            } catch {}
        }
        if (repayEnabled) {
            uint256 repayAssets =
                UtilsLib.min(targetFilledBuyerAssets - filledBuyerAssets, IMidnight(MIDNIGHT).debt(id, msg.sender));
            IMidnight(MIDNIGHT).repay(market, repayAssets, msg.sender, address(0), "");
            filledUnits += repayAssets;
            filledBuyerAssets += repayAssets;
        }

        require(filledBuyerAssets == targetFilledBuyerAssets, OutOfOffers());
        require(filledUnits >= minUnits, UnitsTooLow());

        for (uint256 i; i < collateralWithdrawals.length; i++) {
            IMidnight(MIDNIGHT)
                .withdrawCollateral(
                    market,
                    collateralWithdrawals[i].collateralIndex,
                    collateralWithdrawals[i].assets,
                    msg.sender,
                    collateralReceiver
                );
        }

        if (referralFeeAssets > 0) SafeTransferLib.safeTransfer(loanToken, referralFeeRecipient, referralFeeAssets);
    }

                                                                              
                                                                                                    
                                                   
                                                                                                                
                                                                                                            
    function midnightBundlesV2SupplyCollateralAndSellWithAssetsTarget(
        Market memory market,
        uint256 targetSellerAssets,
        uint256 maxUnits,
        bool reduceOnly,
        address receiver,
        CollateralTransfer[] memory collateralSupplies,
        OfferFill[] memory offerFills,
        uint256 referralFeePct,
        address referralFeeRecipient,
        uint256 maxContinuousFee,
        uint256 deadline,
        address wrappedNative
    ) external payable {
        require(block.timestamp <= deadline, DeadlinePassed());
        if (msg.value > 0) wrapNativeToMsgSender(wrappedNative);
        require(referralFeePct < WAD, PctExceeded());
                                                           
        bytes32 id = IMidnight(MIDNIGHT).touchMarket(market);

        for (uint256 i; i < collateralSupplies.length; i++) {
            address collateralToken = market.collateralParams[collateralSupplies[i].collateralIndex].token;
            SafeTransferLib.safeTransferFrom(collateralToken, msg.sender, address(this), collateralSupplies[i].assets);
            TokenLib.forceApproveMax(collateralToken, MIDNIGHT);
            IMidnight(MIDNIGHT)
                .supplyCollateral(
                    market, collateralSupplies[i].collateralIndex, collateralSupplies[i].assets, msg.sender
                );
        }

        uint256 referralFeeAssets = targetSellerAssets.mulDivDown(referralFeePct, WAD - referralFeePct);
        uint256 targetFilledSellerAssets = targetSellerAssets + referralFeeAssets;

        (uint128 takerCreditBefore,,) = IMidnight(MIDNIGHT).updatePositionView(market, id, msg.sender);
        uint256 withdrawUnits = min(targetFilledSellerAssets, takerCreditBefore, IMidnight(MIDNIGHT).withdrawable(id));
        IMidnight(MIDNIGHT).withdraw(market, withdrawUnits, msg.sender, address(this));
        uint256 filledUnits = withdrawUnits;
        uint256 filledSellerAssets = withdrawUnits;
        for (uint256 i; i < offerFills.length && filledSellerAssets < targetFilledSellerAssets; i++) {
            OfferFill memory fill = offerFills[i];
            require(fill.offer.buy, InconsistentSide());
            require(IdLib.toId(fill.offer.market) == id, InconsistentMarket());
            require(IMidnight(MIDNIGHT).continuousFee(id) <= maxContinuousFee, ContinuousFeeAboveMax());
            uint256 unitsToTake = min(
                TakeAmountsLib.sellerAssetsToUnits(
                    MIDNIGHT, id, fill.offer, targetFilledSellerAssets - filledSellerAssets
                ),
                fill.units,
                ConsumableUnitsLib.consumableUnits(MIDNIGHT, id, fill.offer)
            );
            if (reduceOnly) {
                (uint128 takerCredit,,) = IMidnight(MIDNIGHT).updatePositionView(market, id, msg.sender);
                require(unitsToTake <= takerCredit, NotReduceOnly());
            }
            try IMidnight(MIDNIGHT)
                .take(fill.offer, fill.ratifierData, unitsToTake, msg.sender, address(this), address(0), "") returns (
                uint256, uint256 resSellerAssets
            ) {
                filledUnits += unitsToTake;
                filledSellerAssets += resSellerAssets;
            } catch {}
        }

        require(filledSellerAssets == targetFilledSellerAssets, OutOfOffers());
        require(filledUnits <= maxUnits, UnitsTooHigh());

        address loanToken = market.loanToken;
        if (referralFeeAssets > 0) SafeTransferLib.safeTransfer(loanToken, referralFeeRecipient, referralFeeAssets);
        SafeTransferLib.safeTransfer(loanToken, receiver, targetSellerAssets);
    }

                              

                                                                               
                                                                                                                                     
    function wrapNativeToMsgSender(address wrappedNative) internal {
        IWNative(wrappedNative).deposit{value: msg.value}();
        SafeTransferLib.safeTransfer(wrappedNative, msg.sender, msg.value);
    }

                                                                   
    function log(bytes memory payload) internal {
        (bool success, bytes memory returndata) = LOG.call(payload);
        if (!success) {
            assembly ("memory-safe") {
                revert(add(returndata, 0x20), mload(returndata))
            }
        }
    }

                                  
    function min(uint256 x, uint256 y, uint256 z) internal pure returns (uint256) {
        return UtilsLib.min(UtilsLib.min(x, y), z);
    }
}
