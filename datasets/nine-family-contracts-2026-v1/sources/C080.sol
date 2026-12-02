                                   
pragma solidity 0.8.34;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IERC165} from "@openzeppelin/contracts/interfaces/IERC165.sol";
import {IValueStore} from "../interfaces/IValueStore.sol";

                                        
                                                                                         
                             
                                                                                                 
contract DIAOracleV3MetaFairValueField is Ownable {
    struct MedianSet {
        uint256 fairValue;
        uint256 usdValue;
        uint256 numerator;
        uint256 denominator;
        uint256 timestamp;
    }

                                                         
    mapping(uint256 => address) public valueStores;
                                                 
    uint256 public numValueStores;
                                                          
    uint256 public threshold;
                                              
    uint256 public timeoutSeconds;
                                                                     
    uint256 public maxValueStores;

    bytes32 private constant _FAIR_VALUE = keccak256("fairValue");
    bytes32 private constant _USD_VALUE = keccak256("usdValue");
    bytes32 private constant _NUMERATOR = keccak256("numerator");
    bytes32 private constant _DENOMINATOR = keccak256("denominator");
    uint256 private constant _MAX_TIMEOUT_SECONDS = 1 days;
    uint256 private constant _DEFAULT_MAX_VALUE_STORES = 100;

    error InvalidThreshold(uint256);
    error InvalidMaxValueStores(uint256);
    error InvalidTimeOut(uint256);
    error TimeoutExceedsLimit(uint256);
    error ThresholdNotMet(uint256, uint256);
    error ZeroAddress();
    error OracleExists();
    error OracleNotFound();
    error MaxValueStoresReached(uint256);
    error InvalidValueStoreInterface(address store);
    error StackOverflow();

                                                       
                                                           
                                                      
    event TimeoutSecondsChanged(uint256 indexed oldTimeoutSeconds, uint256 indexed newTimeoutSeconds);

                                                 
                                                        
                                                   
    event ThresholdChanged(uint256 indexed oldThreshold, uint256 indexed newThreshold);

                                                        
                                                              
                                                         
    event MaxValueStoresChanged(uint256 indexed oldMaxValueStores, uint256 indexed newMaxValueStores);

                                                   
                                                          
                                                      
    event ValueStoreAdded(address indexed storeAddress, uint256 indexed storeIndex);

                                                     
                                                            
                                                        
    event ValueStoreRemoved(address indexed storeAddress, uint256 indexed storeIndex);

                                                                  
                                                                  
    constructor(address initialOwner) Ownable(initialOwner) {
        if (initialOwner == address(0)) revert ZeroAddress();
        maxValueStores = _DEFAULT_MAX_VALUE_STORES;
    }

                                                  
                                                            
                                                                         
    function addValueStore(address newStore) external onlyOwner {
        if (newStore == address(0)) revert ZeroAddress();
        if (numValueStores == maxValueStores) revert MaxValueStoresReached(maxValueStores);
        for (uint256 i = 0; i < numValueStores; ++i) {
            if (valueStores[i] == newStore) revert OracleExists();
        }

                                                                            
        if (!_supportsIValueStore(newStore)) {
            revert InvalidValueStoreInterface(newStore);
        }

        ++numValueStores;
        valueStores[numValueStores - 1] = newStore;
        emit ValueStoreAdded(newStore, numValueStores - 1);
    }

                                                   
                                                                
                                              
    function removeValueStore(address storeAddr) external onlyOwner {
        for (uint256 i = 0; i < numValueStores; ++i) {
            if (valueStores[i] == storeAddr) {
                --numValueStores;
                valueStores[i] = valueStores[numValueStores];
                delete valueStores[numValueStores];
                emit ValueStoreRemoved(storeAddr, i);
                return;
            }
        }
        revert OracleNotFound();
    }

                                                                      
                                         
                                                                        
    function _supportsIValueStore(address store) private view returns (bool) {
                                                                      
        if (store.code.length == 0) {
            return false;
        }

                                                                     
        try IERC165(store).supportsInterface(type(IValueStore).interfaceId) returns (bool supported) {
            return supported;
        } catch {
            return false;
        }
    }

                                                                  
                                                   
                                            
    function setThreshold(uint256 newThreshold) external onlyOwner {
        if (newThreshold == 0) revert InvalidThreshold(newThreshold);
        uint256 oldThreshold = threshold;
        threshold = newThreshold;
        emit ThresholdChanged(oldThreshold, newThreshold);
    }

                                                            
                                                           
                                                                                 
    function setTimeoutSeconds(uint256 newTimeoutSeconds) external onlyOwner {
        if (newTimeoutSeconds == 0) {
            revert InvalidTimeOut(newTimeoutSeconds);
        }
        if (newTimeoutSeconds > _MAX_TIMEOUT_SECONDS) {
            revert TimeoutExceedsLimit(newTimeoutSeconds);
        }
        uint256 oldTimeoutSeconds = timeoutSeconds;
        timeoutSeconds = newTimeoutSeconds;
        emit TimeoutSecondsChanged(oldTimeoutSeconds, newTimeoutSeconds);
    }

                                                                             
                                                             
                                                                            
    function setMaxValueStores(uint256 newMaxValueStores) external onlyOwner {
        if (newMaxValueStores == 0) revert InvalidMaxValueStores(newMaxValueStores);
        if (newMaxValueStores < numValueStores) {
            revert InvalidMaxValueStores(newMaxValueStores);                                  
        }
        uint256 oldMaxValueStores = maxValueStores;
        maxValueStores = newMaxValueStores;
        emit MaxValueStoresChanged(oldMaxValueStores, newMaxValueStores);
    }

                                                                 
                                                    
                                                     
    function getMedianValues(string memory key) public view returns (MedianSet memory median) {
        (
            uint256[] memory fairValues,
            uint256[] memory usdValues,
            uint256[] memory nums,
            uint256[] memory dens,
            uint256[] memory timestamps
        ) = _initializeValueArrays();

        uint256 count = _collectValues(key, fairValues, usdValues, nums, dens, timestamps);

        _ensureThresholdMet(count);

        _sortValues(fairValues, usdValues, nums, dens, timestamps, count);

        return _calculateMedian(fairValues, usdValues, nums, dens, timestamps, count);
    }

                                                                       
                                                     
                                                   
                                              
                                                
                                                    
    function _initializeValueArrays()
        private
        view
        returns (
            uint256[] memory fairValues,
            uint256[] memory usdValues,
            uint256[] memory nums,
            uint256[] memory dens,
            uint256[] memory timestamps
        )
    {
        fairValues = new uint256[](numValueStores);
        usdValues = new uint256[](numValueStores);
        nums = new uint256[](numValueStores);
        dens = new uint256[](numValueStores);
        timestamps = new uint256[](numValueStores);
    }

                                                                                     
                                               
                                                        
                                                      
                                                 
                                                   
                                                       
                                                             
    function _collectValues(
        string memory key,
        uint256[] memory fairValues,
        uint256[] memory usdValues,
        uint256[] memory nums,
        uint256[] memory dens,
        uint256[] memory timestamps
    ) private view returns (uint256 count) {
        uint256 storeCount = numValueStores;
        for (uint256 i = 0; i < storeCount; ++i) {
            IValueStore store = IValueStore(valueStores[i]);
            try store.getValue(key) returns (uint256 fairV, uint256 usdV, uint256 num, uint256 den, uint256 ts) {
                if (ts + timeoutSeconds < block.timestamp) continue;

                fairValues[count] = fairV;
                usdValues[count] = usdV;
                nums[count] = num;
                dens[count] = den;
                timestamps[count] = ts;
                ++count;
            } catch {
                continue;
            }
        }
    }

                                                                          
                                                            
                                                    
    function _ensureThresholdMet(uint256 count) private view {
        if (count < threshold) revert ThresholdNotMet(count, threshold);
    }

                                                                            
                                                         
                                                                 
                                                            
                                                              
                                                                  
                                               
    function _sortValues(
        uint256[] memory fairValues,
        uint256[] memory usdValues,
        uint256[] memory nums,
        uint256[] memory dens,
        uint256[] memory timestamps,
        uint256 count
    ) private pure {
        if (count == 0) return;

        uint256 fairSum = 0;
        for (uint256 i = 0; i < count; ++i) {
            fairSum += fairValues[i];
        }

        if (fairSum != 0) {
            _sortMultipleByReferenceWithTimestamps(fairValues, usdValues, nums, dens, timestamps, count);
        } else {
            _sortMultipleByReferenceWithTimestamps(usdValues, fairValues, nums, dens, timestamps, count);
        }
    }

                                                           
                                                     
                                                   
                                              
                                                
                                                    
                                                   
                                                                       
    function _calculateMedian(
        uint256[] memory fairValues,
        uint256[] memory usdValues,
        uint256[] memory nums,
        uint256[] memory dens,
        uint256[] memory timestamps,
        uint256 count
    ) private pure returns (MedianSet memory) {
        uint256 fairValue;
        uint256 usdValue;
        uint256 numerator;
        uint256 denominator;
        uint256 medianTimestamp;

        if (count % 2 == 1) {
            uint256 mid = count / 2;
            fairValue = fairValues[mid];
            usdValue = usdValues[mid];
            numerator = nums[mid];
            denominator = dens[mid];
            medianTimestamp = timestamps[mid];
        } else {
            uint256 mid1 = (count / 2) - 1;
            uint256 mid2 = count / 2;
                                                                            
                                                               
            uint256 sumFair = fairValues[mid1] + fairValues[mid2];
            fairValue = (sumFair + 1) / 2;

            uint256 sumUsd = usdValues[mid1] + usdValues[mid2];
            usdValue = (sumUsd + 1) / 2;

            uint256 sumNum = nums[mid1] + nums[mid2];
            numerator = (sumNum + 1) / 2;

            uint256 sumDen = dens[mid1] + dens[mid2];
            denominator = (sumDen + 1) / 2;

                                                     
            medianTimestamp = timestamps[mid2];
        }

        return
            MedianSet({
                fairValue: fairValue,
                usdValue: usdValue,
                numerator: numerator,
                denominator: denominator,
                timestamp: medianTimestamp
            });
    }

                                                                                  
                                                                                             
                                                              
                                                          
                                                          
                                                          
                                                          
                                             
    function _sortMultipleByReferenceWithTimestamps(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 len
    ) internal pure {
        if (len < 2) return;

                                                                  
        if (len < 11) {
            _insertionSort(main, a, b, c, d, len);
        } else {
                                                                 
            _quickSortIterative(main, a, b, c, d, 0, len - 1);
        }
    }

                                                                   
                                         
                                                          
                                                          
                                                          
                                                          
                                             
    function _insertionSort(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 len
    ) private pure {
        for (uint256 i = 1; i < len; ++i) {
            uint256 keyMain = main[i];
            uint256 keyA = a[i];
            uint256 keyB = b[i];
            uint256 keyC = c[i];
            uint256 keyD = d[i];
            uint256 j = i;

                                                           
            while (j > 0) {
                uint256 prev = j - 1;
                if (main[prev] < keyMain + 1) break;

                main[j] = main[prev];
                a[j] = a[prev];
                b[j] = b[prev];
                c[j] = c[prev];
                d[j] = d[prev];
                j = prev;
            }

            main[j] = keyMain;
            a[j] = keyA;
            b[j] = keyB;
            c[j] = keyC;
            d[j] = keyD;
        }
    }

                                                                                    
                                                                                         
                                         
                                                          
                                                          
                                                          
                                                          
                                                  
                                                    
    function _quickSortIterative(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 left,
        uint256 right
    ) private pure {
                                                             
        if (right - left < 10) {
            _insertionSortRange(main, a, b, c, d, left, right);
            return;
        }

                                                                   
                                                                         
                                                                                
        uint256[] memory stack = new uint256[](128);                             

        uint256 stackTop = 0;

                             
        stack[stackTop] = left;
        ++stackTop;
        stack[stackTop] = right;
        ++stackTop;

                                              
        while (stackTop > 0) {
                        
            --stackTop;
            right = stack[stackTop];
            --stackTop;
            left = stack[stackTop];

                                                      
            if (right - left < 10) {
                _insertionSortRange(main, a, b, c, d, left, right);
                continue;
            }

                                  
            (uint256 pivotEnd, uint256 pivotStart) = _partition3Way(main, a, b, c, d, left, right);

                                                                
                                   
                                                                   
                                                                               
                                                                      

                                                         
                                                                            
            if (pivotStart < right) {
                if (stackTop + 1 > 127) revert StackOverflow();
                stack[stackTop] = pivotStart;
                ++stackTop;
                stack[stackTop] = right;
                ++stackTop;
            }

                                                        
                                                                         
            if (pivotEnd > left) {
                if (stackTop + 1 > 127) revert StackOverflow();
                stack[stackTop] = left;
                ++stackTop;
                stack[stackTop] = pivotEnd;
                ++stackTop;
            }
        }
    }

                                                                   
                                                                                       
                                              
                                                          
                                                          
                                                          
                                                          
                                                       
                                                         
                                                          
                                                                    
    function _partition3Way(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 left,
        uint256 right
    ) private pure returns (uint256, uint256) {
                                      
        uint256 mid = left + (right - left) / 2;
        uint256 pivot = main[mid];

                              
        uint256 i = left;                      
        uint256 lt = left;                              
        uint256 gt = right;                                  

                                        
        _swap(main, a, b, c, d, mid, right);

        while (i < gt + 1) {
            if (main[i] < pivot) {
                                                                    
                _swap(main, a, b, c, d, lt, i);
                ++lt;
                ++i;
            } else if (main[i] > pivot) {
                                                                        
                _swap(main, a, b, c, d, i, gt);
                --gt;
                                                                          
            } else {
                                                        
                ++i;
            }
        }

                                                    
                                                   
                  
                                                                                       
                                                                                                
        uint256 lessThanEnd = (left < lt) ? lt - 1 : left;
        uint256 greaterThanStart = (gt < right) ? gt + 1 : right;

        return (lessThanEnd, greaterThanStart);
    }

                                                                  
                                 
                                  
                                  
                                  
                                  
                                    
                                     
    function _swap(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 i,
        uint256 j
    ) private pure {
        if (i == j) return;

        uint256 tempMain = main[i];
        uint256 tempA = a[i];
        uint256 tempB = b[i];
        uint256 tempC = c[i];
        uint256 tempD = d[i];

        main[i] = main[j];
        a[i] = a[j];
        b[i] = b[j];
        c[i] = c[j];
        d[i] = d[j];

        main[j] = tempMain;
        a[j] = tempA;
        b[j] = tempB;
        c[j] = tempC;
        d[j] = tempD;
    }

                                                                                   
                                         
                                                          
                                                          
                                                          
                                                          
                                                  
                                                    
    function _insertionSortRange(
        uint256[] memory main,
        uint256[] memory a,
        uint256[] memory b,
        uint256[] memory c,
        uint256[] memory d,
        uint256 left,
        uint256 right
    ) private pure {
        for (uint256 i = left + 1; i < right + 1; ++i) {
            uint256 keyMain = main[i];
            uint256 keyA = a[i];
            uint256 keyB = b[i];
            uint256 keyC = c[i];
            uint256 keyD = d[i];
            uint256 j = i;

            while (j > left) {
                uint256 prev = j - 1;
                if (main[prev] < keyMain + 1) break;

                main[j] = main[prev];
                a[j] = a[prev];
                b[j] = b[prev];
                c[j] = c[prev];
                d[j] = d[prev];
                j = prev;
            }

            main[j] = keyMain;
            a[j] = keyA;
            b[j] = keyB;
            c[j] = keyC;
            d[j] = keyD;
        }
    }

                                                        
                                                                        
                                   
                                                                                                  
                                                                       
    function _parseKey(string memory key) internal pure returns (bytes32 actionHash, string memory assetKey) {
        bytes memory keyBytes = bytes(key);
        uint256 len = keyBytes.length;

        uint256 colonIndex = len;

        for (uint256 i = 0; i < len; ++i) {
            if (keyBytes[i] == bytes1(":")) {
                colonIndex = i;
                break;
            }
        }

        if (colonIndex == len) {
            return (bytes32(0), "");
        }

        bytes memory actionBytes = new bytes(colonIndex);
        for (uint256 i = 0; i < colonIndex; ++i) {
            actionBytes[i] = keyBytes[i];
        }
        actionHash = keccak256(actionBytes);

        uint256 assetLen = len - colonIndex - 1;
        bytes memory assetBytes = new bytes(assetLen);
        for (uint256 i = 0; i < assetLen; ++i) {
            assetBytes[i] = keyBytes[colonIndex + 1 + i];
        }
        assetKey = string(assetBytes);
    }

                                                            
                                                                                                
                                             
                                         
                                                    
    function getValue(string calldata key) external view returns (uint128 value, uint128 timestamp) {
        (bytes32 actionHash, string memory assetKey) = _parseKey(key);

        if (actionHash == bytes32(0)) {
            return (uint128(0), uint128(0));
        }

        MedianSet memory m = getMedianValues(assetKey);

        if (actionHash == _FAIR_VALUE) {
            return (uint128(m.fairValue), uint128(m.timestamp));
        }

        if (actionHash == _USD_VALUE) {
            return (uint128(m.usdValue), uint128(m.timestamp));
        }

        if (actionHash == _NUMERATOR) {
            return (uint128(m.numerator), uint128(m.timestamp));
        }

        if (actionHash == _DENOMINATOR) {
            return (uint128(m.denominator), uint128(m.timestamp));
        }

        return (uint128(m.fairValue), uint128(m.timestamp));
    }

                                                       
                                                                              
                                                    
    function getValueStores() external view returns (address[] memory stores) {
        stores = new address[](numValueStores);
        for (uint256 i = 0; i < numValueStores; ++i) {
            stores[i] = valueStores[i];
        }
    }
}
