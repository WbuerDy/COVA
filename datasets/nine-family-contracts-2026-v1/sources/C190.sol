                               
pragma solidity ^0.8.24;

import {IPool} from "./interfaces/IPool.sol";
import {IERC20} from "./interfaces/IERC20.sol";

                   
                                                                                            
                                                                       
contract LPLocker {
                                                                    
                                            
                                                                    

    uint256 private constant NOT_ENTERED = 1;
    uint256 private constant ENTERED = 2;
    uint256 private _reentrancyStatus = NOT_ENTERED;

    modifier nonReentrant() {
        if (_reentrancyStatus == ENTERED) revert ReentrancyGuardReentrantCall();
        _reentrancyStatus = ENTERED;
        _;
        _reentrancyStatus = NOT_ENTERED;
    }

                                                                    
                                       
                                                                    

    error ZeroAddress();
    error ZeroAmount();
    error NotAuthorized();
    error PoolNotFound();
    error AlreadyLocked();
    error TransferFailed();
    error ReentrancyGuardReentrantCall();

                                                                    
                                       
                                                                    

    event LPLocked(
        address indexed votePool,
        address indexed lpToken,
        address admin,
        address projectOwner,
        uint256 amount
    );

    event TradingFeesClaimed(
        address indexed votePool,
        address indexed claimer,
        address token0,
        uint256 amount0,
        address token1,
        uint256 amount1
    );

                                                                    
                                        
                                                                    

                                                    
    struct LockedLP {
        address lpToken;                              
        address aerodromePool;                                           
        address admin;                                
        address projectOwner;                                
        uint256 totalLP;                             
        bool exists;                            
    }

                                                                    
                                      
                                                                    

                                         
    uint256 public constant ADMIN_FEE_BPS = 3000;

                                                 
    uint256 public constant PROJECT_OWNER_FEE_BPS = 7000;

                                        
    uint256 public constant BPS_DENOMINATOR = 10000;

                                                                
    mapping(address => LockedLP) public lockedPools;

                                                      
    address[] public allVotePools;

                                                                    
                                          
                                                                    

                                          
                                                     
                                                                
                                                          
                                                                         
                                                     
    function lockLP(
        address lpToken,
        address aerodromePool,
        address admin,
        address projectOwner,
        uint256 amount
    ) external {
        if (lpToken == address(0) || aerodromePool == address(0)) revert ZeroAddress();
        if (admin == address(0) || projectOwner == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (lockedPools[msg.sender].exists) revert AlreadyLocked();

                                              
        if (!IERC20(lpToken).transferFrom(msg.sender, address(this), amount)) revert TransferFailed();

                               
        lockedPools[msg.sender] = LockedLP({
            lpToken: lpToken,
            aerodromePool: aerodromePool,
            admin: admin,
            projectOwner: projectOwner,
            totalLP: amount,
            exists: true
        });

        allVotePools.push(msg.sender);

        emit LPLocked(msg.sender, lpToken, admin, projectOwner, amount);
    }

                                                                    
                                          
                                                                    

                                                  
                                                                                 
                                             
    function claimTradingFees(address votePool) external nonReentrant {
        LockedLP storage pool = lockedPools[votePool];

        if (!pool.exists) revert PoolNotFound();
        if (msg.sender != pool.admin && msg.sender != pool.projectOwner) {
            revert NotAuthorized();
        }

                              
        address token0 = IPool(pool.aerodromePool).token0();
        address token1 = IPool(pool.aerodromePool).token1();

                                         
                                                                  
                                                         
        (uint256 claimed0, uint256 claimed1) = IPool(pool.aerodromePool).claimFees();

                           
        uint256 adminShare0 = (claimed0 * ADMIN_FEE_BPS) / BPS_DENOMINATOR;
        uint256 adminShare1 = (claimed1 * ADMIN_FEE_BPS) / BPS_DENOMINATOR;
        uint256 projectShare0 = claimed0 - adminShare0;
        uint256 projectShare1 = claimed1 - adminShare1;

                            
        if (adminShare0 > 0) {
            if (!IERC20(token0).transfer(pool.admin, adminShare0)) revert TransferFailed();
        }
        if (adminShare1 > 0) {
            if (!IERC20(token1).transfer(pool.admin, adminShare1)) revert TransferFailed();
        }

                                    
        if (projectShare0 > 0) {
            if (!IERC20(token0).transfer(pool.projectOwner, projectShare0)) revert TransferFailed();
        }
        if (projectShare1 > 0) {
            if (!IERC20(token1).transfer(pool.projectOwner, projectShare1)) revert TransferFailed();
        }

        emit TradingFeesClaimed(votePool, msg.sender, token0, claimed0, token1, claimed1);
    }

                                                                    
                                        
                                                                    

                                                        
                                             
                                              
                                                
                                               
                                                
    function pendingFees(address votePool)
        external
        view
        returns (address token0, uint256 amount0, address token1, uint256 amount1)
    {
        LockedLP storage pool = lockedPools[votePool];

        if (!pool.exists) {
            return (address(0), 0, address(0), 0);
        }

        token0 = IPool(pool.aerodromePool).token0();
        token1 = IPool(pool.aerodromePool).token1();

                                                            
                                                             
        amount0 = IPool(pool.aerodromePool).claimable0(address(this));
        amount1 = IPool(pool.aerodromePool).claimable1(address(this));
    }

                                                          
                                             
                                                   
                                                   
                                                             
                                                             
    function getPendingShares(address votePool)
        external
        view
        returns (uint256 adminShare0, uint256 adminShare1, uint256 projectShare0, uint256 projectShare1)
    {
        LockedLP storage pool = lockedPools[votePool];

        if (!pool.exists) {
            return (0, 0, 0, 0);
        }

        uint256 amount0 = IPool(pool.aerodromePool).claimable0(address(this));
        uint256 amount1 = IPool(pool.aerodromePool).claimable1(address(this));

        adminShare0 = (amount0 * ADMIN_FEE_BPS) / BPS_DENOMINATOR;
        adminShare1 = (amount1 * ADMIN_FEE_BPS) / BPS_DENOMINATOR;
        projectShare0 = amount0 - adminShare0;
        projectShare1 = amount1 - adminShare1;
    }

                                                  
                                             
                                        
    function getLockedLP(address votePool) external view returns (LockedLP memory info) {
        return lockedPools[votePool];
    }

                                                 
                                            
    function getAllVotePools() external view returns (address[] memory) {
        return allVotePools;
    }

                                                          
                         
    function getVotePoolCount() external view returns (uint256) {
        return allVotePools.length;
    }
}

