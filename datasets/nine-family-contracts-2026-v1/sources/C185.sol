                                                                         
                                             
  
                                                                       
                                                                              
                                                                    
                                      
  
                                                                  
                                                                 
                                                                
                                                      
  
                                                                           
                                                                         

pragma solidity ^0.8.24;

interface BeamStateLike {
    function controllersCBeams(address, address) external view returns (uint256);
    function rateLimitsCBeams(address, address) external view returns (uint256);
    function stopped() external view returns (bool);
    function getHop(address) external view returns (uint256);
    function getMaxChange(address) external view returns (uint256);
    function getInitRateLimits(bytes32, address) external view returns (uint256, uint256);
    function isControllerActionEnabled(bytes32, address) external view returns (bool);
}

interface RateLimitsLike {
    struct RateLimitData {
        uint256 maxAmount;
        uint256 slope;
        uint256 lastAmount;
        uint256 lastUpdated;
    }

    function getRateLimitData(bytes32) external view returns (RateLimitData memory);
    function getCurrentRateLimit(bytes32) external view returns (uint256);
    function setRateLimitData(bytes32, uint256, uint256, uint256, uint256) external;
    function setUnlimitedRateLimitData(bytes32) external;
}

contract Configurator {

                                

    mapping(address rateLimits => mapping(bytes32 key => uint256 timestamp)) public zzz;

                         

    BeamStateLike public immutable beamState;

                        

    uint256 internal constant WAD = 10**18;

                     

    event SetRateLimit(address indexed rateLimits, bytes32 indexed key, uint256 maxAmount, uint256 slope);
    event CallControllerAction(address indexed controller, bytes data);

                        

    modifier notStopped() {
        require(!beamState.stopped(), "Configurator/stopped");
        _;
    }

    modifier authController(address controller) {
        require(beamState.controllersCBeams(controller, msg.sender) == 1, "Configurator/not-authorized-controller-cBeam");
        _;
    }

    modifier authRateLimits(address rateLimits) {
        require(beamState.rateLimitsCBeams(rateLimits, msg.sender) == 1, "Configurator/not-authorized-ratelimits-cBeam");
        _;
    }

                          

    constructor(address beamState_) {
        beamState = BeamStateLike(beamState_);
    }

                                 

    function _max(uint256 x, uint256 y) internal pure returns (uint256 z) {
        z = x > y ? x : y;
    }

    function _min(uint256 x, uint256 y) internal pure returns (uint256 z) {
        z = x < y ? x : y;
    }

                       
   
    function setRateLimit(address rateLimits, bytes32 key, uint256 maxAmount, uint256 slope) external notStopped authRateLimits(rateLimits) {
        (uint256 defMaxAmount, uint256 defSlope) = beamState.getInitRateLimits(key, rateLimits);
        if (defMaxAmount == type(uint256).max && defSlope == 0) {
            require(maxAmount == type(uint256).max && slope == 0, "Configurator/unlimited-incorrect-params");
            RateLimitsLike(rateLimits).setUnlimitedRateLimitData(key);
            emit SetRateLimit(rateLimits, key, type(uint256).max, 0);
        } else {
            RateLimitsLike.RateLimitData memory current = RateLimitsLike(rateLimits).getRateLimitData(key);
            uint256 maxChange = beamState.getMaxChange(rateLimits);

                                                                      
            require(maxAmount <= _max(current.maxAmount * maxChange / WAD, defMaxAmount), "Configurator/exceeds-max-amount");
            require(slope <= _max(current.slope * maxChange / WAD, defSlope), "Configurator/exceeds-max-slope");

                                        
            if (maxAmount > current.maxAmount || slope > current.slope) {
                uint256 hop = beamState.getHop(rateLimits);
                require(hop > 0, "Configurator/hop-not-set");
                require(block.timestamp >= zzz[rateLimits][key] + hop, "Configurator/increment-too-soon");
                zzz[rateLimits][key] = block.timestamp;
            }

                                                                                                               
            uint256 lastAmount = RateLimitsLike(rateLimits).getCurrentRateLimit(key);
            RateLimitsLike(rateLimits).setRateLimitData(key, maxAmount, slope, _min(maxAmount, lastAmount), block.timestamp);
            emit SetRateLimit(rateLimits, key, maxAmount, slope);
        }
    }

    function callControllerAction(address controller, bytes calldata data) external notStopped authController(controller) returns (bytes memory ret) {
        require(beamState.isControllerActionEnabled(keccak256(data), controller), "Configurator/not-valid-data");
        bool ok;
        (ok, ret) = controller.call(data);
        require(ok, "Configurator/call-failed");
        emit CallControllerAction(controller, data);
    }
}
