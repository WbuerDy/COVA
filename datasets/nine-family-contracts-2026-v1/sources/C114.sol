                               
pragma solidity ^0.8.24;

import {KickoffVoteSalePool} from "./KickoffVoteSalePool.sol";
import {LPLocker} from "./LPLocker.sol";
import {IERC20} from "./interfaces/IERC20.sol";

                         
                                                                              
                                                                          
contract KickoffFactory {
                                                                    
                                       
                                                                    

    error ZeroAddress();
    error ZeroAmount();
    error NotOwner();
    error PoolAlreadyExists();
    error TransferFailed();
    error InsufficientTokensReceived();

                                                                    
                                       
                                                                    

    event PoolCreated(
        address indexed pool,
        address indexed projectToken,
        address indexed admin,
        address projectOwner,
        uint256 totalAllocation
    );

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event PendingOwnerSet(address indexed pendingOwner);

                                                                    
                                      
                                                                    

                                                     
    address public owner;

                                                   
    address public pendingOwner;

                                                           
    LPLocker public immutable lpLocker;

                                               
    address public immutable votingEscrow;

                                        
    address public immutable voter;

                                         
    address public immutable router;

                             
    address public immutable weth;

                                          
    address[] public allPools;

                                                          
    mapping(address projectToken => address pool) public poolByToken;

                                                        
    mapping(address => bool) public isPool;

                                                                    
                                         
                                                                    

                                           
                                                                    
                                             
                                               
                                 
    constructor(address _votingEscrow, address _voter, address _router, address _weth) {
        if (_votingEscrow == address(0) || _voter == address(0) || _router == address(0) || _weth == address(0)) {
            revert ZeroAddress();
        }

        owner = msg.sender;
        votingEscrow = _votingEscrow;
        voter = _voter;
        router = _router;
        weth = _weth;

                          
        lpLocker = new LPLocker();

        emit OwnershipTransferred(address(0), msg.sender);
    }

                                                                    
                                         
                                                                    

                                                         
                                                             
                                                                                    
                                                                                             
                                                                                               
                                                    
    function createPool(
        address projectToken,
        address projectOwner,
        uint256 totalAllocation,
        uint256 minVotingPower
    ) external returns (address pool) {
        if (projectToken == address(0) || projectOwner == address(0)) {
            revert ZeroAddress();
        }
        if (totalAllocation == 0) {
            revert ZeroAmount();
        }
        if (poolByToken[projectToken] != address(0)) {
            revert PoolAlreadyExists();
        }

                          
                                                                      
        pool = address(
            new KickoffVoteSalePool(
                projectToken,
                msg.sender,         
                projectOwner,
                totalAllocation,
                minVotingPower,
                address(lpLocker),
                votingEscrow,
                voter,
                router,
                weth
            )
        );

                                                     
                                                                          
        uint256 balanceBefore = IERC20(projectToken).balanceOf(pool);
        bool success = IERC20(projectToken).transferFrom(msg.sender, pool, totalAllocation);
        if (!success) revert TransferFailed();
        uint256 balanceAfter = IERC20(projectToken).balanceOf(pool);
        if (balanceAfter - balanceBefore != totalAllocation) revert InsufficientTokensReceived();

                        
        allPools.push(pool);
        poolByToken[projectToken] = pool;
        isPool[pool] = true;

        emit PoolCreated(pool, projectToken, msg.sender, projectOwner, totalAllocation);
    }

                                                                    
                                            
                                                                    

                                     
                                       
    function getAllPools() external view returns (address[] memory) {
        return allPools;
    }

                                               
                                  
    function poolCount() external view returns (uint256) {
        return allPools.length;
    }

                                                                    
                                           
                                                                    

                                                       
                                                     
    function transferOwnership(address newOwner) external {
        if (msg.sender != owner) revert NotOwner();
        if (newOwner == address(0)) revert ZeroAddress();

        pendingOwner = newOwner;
        emit PendingOwnerSet(newOwner);
    }

                                         
    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotOwner();

        address oldOwner = owner;
        owner = msg.sender;
        pendingOwner = address(0);

        emit OwnershipTransferred(oldOwner, msg.sender);
    }
}

