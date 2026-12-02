                                    
                                                  
pragma solidity >=0.8.15;

             
import {IPyth} from "src/interfaces/IPyth.sol";

            
import {FullMath} from "src/libraries/FullMath.sol";
import {SafeCast} from "src/libraries/SafeCast.sol";

           
import {Module} from "src/Kernel.sol";
import {PriceSubmodule} from "modules/PRICE/PRICE.v2.sol";
import {Submodule, SubKeycode, toSubKeycode} from "src/Submodules.sol";

                              
                     
                                                                       
contract PythPriceFeeds is PriceSubmodule {
    using FullMath for uint256;

    uint256 internal constant _PRICE_DATA_SIZE = 128;

                                                                                                                             
    uint256 internal constant ONE_FEED_PARAMS_LENGTH = 128;

                                                                                                                                         
    uint256 internal constant TWO_FEED_PARAMS_LENGTH = 256;

                                                                       
       
                                                            
                                                      
                                                                                                      
                                                                                                  
    struct OneFeedParams {
        address pyth;
        bytes32 priceFeedId;
        uint48 updateThreshold;
        uint256 maxConfidence;
    }

                                                                           
       
                                                                           
                                                                     
                                                                                                                     
                                                                                                                 
                                                                            
                                                                      
                                                                                                                      
                                                                                                                  
    struct TwoFeedParams {
        address firstPyth;
        bytes32 firstPriceFeedId;
        uint48 firstUpdateThreshold;
        uint256 firstMaxConfidence;
        address secondPyth;
        bytes32 secondPriceFeedId;
        uint48 secondUpdateThreshold;
        uint256 secondMaxConfidence;
    }

                                      

                                                                   
       
                                                      
    error Pyth_ParamsInvalid(bytes params_);

                                                                                              
       
                                                          
                                                                
    error Pyth_ParamsPythInvalid(uint8 paramsIndex_, address feed_);

                                                                                      
       
                                                          
                                                 
    error Pyth_ParamsPriceFeedIdInvalid(uint8 paramsIndex_, bytes32 priceFeedId_);

                                                                                          
                                                                                  
       
                                                          
                                                    
    error Pyth_ParamsUpdateThresholdInvalid(uint8 paramsIndex_, uint48 updateThreshold_);

                                                                                           
                                                                                    
       
                                                          
                                                                                 
    error Pyth_ParamsMaxConfidenceInvalid(uint8 paramsIndex_, uint256 maxConfidence_);

                                                         
                                                                                    
                                                                                                 
       
                                                                
                                                 
    error Pyth_FeedInvalid(address pyth_, bytes32 priceFeedId_);

                                                                               
                                                      
                                                   
       
                                                                
                                                 
                                                                    
    error Pyth_FeedPriceInvalid(address pyth_, bytes32 priceFeedId_, int64 price_);

                                                                                
                                                          
                                                                                                 
       
                                                                    
                                                     
                                                                      
                                                                     
    error Pyth_FeedPublishTimeStale(
        address pyth_,
        bytes32 priceFeedId_,
        uint256 publishTime_,
        uint256 thresholdTimestamp_
    );

                                                                                       
       
                                                                    
                                                     
                                                                                                                          
                                                                                                               
    error Pyth_FeedConfidenceExcessive(
        address pyth_,
        bytes32 priceFeedId_,
        uint64 confidence_,
        uint64 maxConfidence_
    );

                                                                                                                
                                                                                                        
       
                                                                
                                                 
                                                                               
    error Pyth_ExponentPositive(address pyth_, bytes32 priceFeedId_, int32 expo_);

                                                                                                           
                                                                                                          
       
                                                                
                                                 
                                                                
    error Pyth_ExponentTooLarge(address pyth_, bytes32 priceFeedId_, int32 expo_);

                                                                                                                  
    int32 private constant MAX_NEGATIVE_EXPONENT = -30;

                                           

    constructor(Module parent_) Submodule(parent_) {}

                                                 

                                  
    function SUBKEYCODE() public pure override returns (SubKeycode) {
        return toSubKeycode("PRICE.PYTH");
    }

                                  
    function VERSION() public pure override returns (uint8 major, uint8 minor) {
        return (1, 0);
    }

                                                    

                                                                              
                                                                     
                                                    
                                                                                                           
                                                                                         
       
                                                             
                                                         
                                                                                    
                                                                   
                                                                                                              
                                                                                                                   
    function _validatePriceFeedResult(
        address pyth_,
        bytes32 priceFeedId_,
        IPyth.Price memory priceData,
        uint256 blockTimestamp,
        uint48 paramsUpdateThreshold,
        uint64 paramsMaxConfidence
    ) internal pure {
                                 
        if (priceData.price <= 0)
            revert Pyth_FeedPriceInvalid(pyth_, priceFeedId_, priceData.price);

                                                          
                                                                                       
        if (priceData.publishTime < blockTimestamp - uint256(paramsUpdateThreshold))
            revert Pyth_FeedPublishTimeStale(
                pyth_,
                priceFeedId_,
                priceData.publishTime,
                blockTimestamp - uint256(paramsUpdateThreshold)
            );

        if (priceData.conf > paramsMaxConfidence)
            revert Pyth_FeedConfidenceExcessive(
                pyth_,
                priceFeedId_,
                priceData.conf,
                paramsMaxConfidence
            );
    }

                                                                                                             
                                                                                                                            
       
                                                             
                                                              
                                                                                                              
                                                                                                          
                                                                                     
                                                                                             
    function _getFeedPrice(
        address pyth_,
        bytes32 priceFeedId_,
        uint48 updateThreshold_,
        uint256 maxConfidence_,
        uint8 outputDecimals_
    ) internal view returns (uint256) {
        IPyth.Price memory priceData;
        {
                                                                         
            bytes memory callData = abi.encodeWithSelector(
                IPyth.getPriceNoOlderThan.selector,
                priceFeedId_,
                uint256(updateThreshold_)
            );

                                                            
            (bool success, bytes memory returnData) = pyth_.staticcall(callData);

            if (!success) {
                                                                                                         
                if (returnData.length == 0) {
                    revert Pyth_FeedInvalid(pyth_, priceFeedId_);
                }
                                                                    
                assembly {
                    revert(add(returnData, 0x20), mload(returnData))
                }
            }

                                                                                               
            if (returnData.length != _PRICE_DATA_SIZE) {
                revert Pyth_FeedInvalid(pyth_, priceFeedId_);
            }

                                     
            priceData = abi.decode(returnData, (IPyth.Price));
        }

                                                                                                                     
                                         
        if (priceData.expo > 0) {
            revert Pyth_ExponentPositive(pyth_, priceFeedId_, priceData.expo);
        }

                                                                                                  
        if (priceData.expo < MAX_NEGATIVE_EXPONENT) {
            revert Pyth_ExponentTooLarge(pyth_, priceFeedId_, priceData.expo);
        }

                                                                                        
                                                                                          
                                                               
                                                                                             
        uint64 maxConfidenceInPythScale = SafeCast.encodeUInt64(
            maxConfidence_.mulDiv(
                10 ** uint256(uint32(-priceData.expo)),
                10 ** uint256(outputDecimals_)
            )
        );

                                                  
        _validatePriceFeedResult(
            pyth_,
            priceFeedId_,
            priceData,
            block.timestamp,
            updateThreshold_,
            maxConfidenceInPythScale
        );

        uint256 price = uint256(int256(priceData.price));

                                           
                                                      
        return price.mulDiv(10 ** uint256(outputDecimals_), 10 ** uint256(uint32(-priceData.expo)));
    }

                                                                                                     
                                                             
                                                          
                                                                                      
                                                                      
       
                                                                                                        
                                                                            
                                                                       
    function getOneFeedPrice(
        address,
        uint8 outputDecimals_,
        bytes calldata params_
    ) external view returns (uint256) {
                                 
        if (params_.length != ONE_FEED_PARAMS_LENGTH) revert Pyth_ParamsInvalid(params_);

                        
        OneFeedParams memory params = abi.decode(params_, (OneFeedParams));
        if (params.pyth == address(0)) revert Pyth_ParamsPythInvalid(0, params.pyth);
        if (params.priceFeedId == bytes32(0))
            revert Pyth_ParamsPriceFeedIdInvalid(1, params.priceFeedId);
        if (params.updateThreshold == 0)
            revert Pyth_ParamsUpdateThresholdInvalid(2, params.updateThreshold);
        if (params.maxConfidence == 0)
            revert Pyth_ParamsMaxConfidenceInvalid(3, params.maxConfidence);

        uint256 feedPrice = _getFeedPrice(
            params.pyth,
            params.priceFeedId,
            params.updateThreshold,
            params.maxConfidence,
            outputDecimals_
        );

        return feedPrice;
    }

                                                                                                                               
                                                                                                          
       
                                                             
                                                          
                                                                                      
                                                                             
       
                                                                                                        
                                                                            
                                                                        
    function getTwoFeedPriceDiv(
        address,
        uint8 outputDecimals_,
        bytes calldata params_
    ) external view returns (uint256) {
                                 
        if (params_.length != TWO_FEED_PARAMS_LENGTH) revert Pyth_ParamsInvalid(params_);

                        
        TwoFeedParams memory params = abi.decode(params_, (TwoFeedParams));
        if (params.firstPyth == address(0)) revert Pyth_ParamsPythInvalid(0, params.firstPyth);
        if (params.firstPriceFeedId == bytes32(0))
            revert Pyth_ParamsPriceFeedIdInvalid(1, params.firstPriceFeedId);
        if (params.firstUpdateThreshold == 0)
            revert Pyth_ParamsUpdateThresholdInvalid(2, params.firstUpdateThreshold);
        if (params.firstMaxConfidence == 0)
            revert Pyth_ParamsMaxConfidenceInvalid(3, params.firstMaxConfidence);
        if (params.secondPyth == address(0)) revert Pyth_ParamsPythInvalid(4, params.secondPyth);
        if (params.secondPriceFeedId == bytes32(0))
            revert Pyth_ParamsPriceFeedIdInvalid(5, params.secondPriceFeedId);
        if (params.secondUpdateThreshold == 0)
            revert Pyth_ParamsUpdateThresholdInvalid(6, params.secondUpdateThreshold);
        if (params.secondMaxConfidence == 0)
            revert Pyth_ParamsMaxConfidenceInvalid(7, params.secondMaxConfidence);

                                                                                 
        uint256 numeratorPrice = _getFeedPrice(
            params.firstPyth,
            params.firstPriceFeedId,
            params.firstUpdateThreshold,
            params.firstMaxConfidence,
            outputDecimals_
        );
        uint256 denominatorPrice = _getFeedPrice(
            params.secondPyth,
            params.secondPriceFeedId,
            params.secondUpdateThreshold,
            params.secondMaxConfidence,
            outputDecimals_
        );

                                                        
                                                      
        if (denominatorPrice == 0) return 0;

                                                            
        uint256 priceResult = numeratorPrice.mulDiv(10 ** outputDecimals_, denominatorPrice);

        return priceResult;
    }

                                                                                                                                  
                                                                                                          
       
                                                             
                                                          
                                                                                      
                                                                             
       
                                                                                                        
                                                                            
                                                                        
    function getTwoFeedPriceMul(
        address,
        uint8 outputDecimals_,
        bytes calldata params_
    ) external view returns (uint256) {
                                 
        if (params_.length != TWO_FEED_PARAMS_LENGTH) revert Pyth_ParamsInvalid(params_);

                        
        TwoFeedParams memory params = abi.decode(params_, (TwoFeedParams));
        if (params.firstPyth == address(0)) revert Pyth_ParamsPythInvalid(0, params.firstPyth);
        if (params.firstPriceFeedId == bytes32(0))
            revert Pyth_ParamsPriceFeedIdInvalid(1, params.firstPriceFeedId);
        if (params.firstUpdateThreshold == 0)
            revert Pyth_ParamsUpdateThresholdInvalid(2, params.firstUpdateThreshold);
        if (params.firstMaxConfidence == 0)
            revert Pyth_ParamsMaxConfidenceInvalid(3, params.firstMaxConfidence);
        if (params.secondPyth == address(0)) revert Pyth_ParamsPythInvalid(4, params.secondPyth);
        if (params.secondPriceFeedId == bytes32(0))
            revert Pyth_ParamsPriceFeedIdInvalid(5, params.secondPriceFeedId);
        if (params.secondUpdateThreshold == 0)
            revert Pyth_ParamsUpdateThresholdInvalid(6, params.secondUpdateThreshold);
        if (params.secondMaxConfidence == 0)
            revert Pyth_ParamsMaxConfidenceInvalid(7, params.secondMaxConfidence);

                                                                                 
        uint256 firstPrice = _getFeedPrice(
            params.firstPyth,
            params.firstPriceFeedId,
            params.firstUpdateThreshold,
            params.firstMaxConfidence,
            outputDecimals_
        );
        uint256 secondPrice = _getFeedPrice(
            params.secondPyth,
            params.secondPriceFeedId,
            params.secondUpdateThreshold,
            params.secondMaxConfidence,
            outputDecimals_
        );

                                                     
        uint256 priceResult = firstPrice.mulDiv(secondPrice, 10 ** outputDecimals_);

        return priceResult;
    }
}
                                                
