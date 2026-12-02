                               
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/Ownable2Step.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/interfaces/IERC4626.sol";

                                                           
interface IPool {
    function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
    function withdraw(address asset, uint256 amount, address to) external returns (uint256);
}

                                                                           
interface IMessageTransmitter {
    function receiveMessage(bytes calldata message, bytes calldata attestation) external returns (bool);
}

                                                                       
interface ITokenMessengerV2 {
    function depositForBurn(
        uint256 amount,
        uint32 destinationDomain,
        bytes32 mintRecipient,
        address burnToken,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32 minFinalityThreshold
    ) external returns (bytes32);
}

                                                                                      
                                                           
                                                                   
struct BridgeBurn {
    uint32  destDomain;                                                                 
    bytes32 mintRecipient;                                                                      
    bytes32 destinationCaller;                                                                               
    uint256 amount;                                                          
    uint256 maxFee;                                                                           
    uint32  minFinalityThreshold;                                                                               
}

                        
                                                                                   
                                                                                
                               
                                                                                     
                                                                                      
                                  
                                                                                
                                                                                     
                                                                                     
                                                                                
                                                         
                                                                                             
                                                                                          
                                                                                        
                                                                                        
                                                       
                                                                                        
                                                                                            
                                               
                                                                                         
                                                                           
                                                                                        
                                   
                                                                                  
                                                                                   
                                                                                        
                                                                                         
                    
                                                                                    
                                                                                    
                          
contract QuicknodeEarn is Ownable2Step, ReentrancyGuard {
    using SafeERC20 for IERC20;

                                                                                
            
                                                                                

                                                         
    IERC20  public immutable usdc;

                                                  
                                                                                  
                                                                            
    address public immutable aavePool;

                                                                
                                                                                 
                                                                            
    address public immutable aUsdc;

                                                                                    
                                                                                           
    address public immutable messageTransmitter;

                                                                                         
                                                                                                  
                                                                            
    address public immutable tokenMessenger;

                                                                              
    mapping(address => bool) public approvedVaults;

                                                                          
                                                         
    address[] public vaultList;


                                                                                           
                                                                                  
    address public executor;

                                                                        
                                                                                 
    address public relayer;

                                                                                
             
                                                                                

                                                             
                                                         
                                                    
    event ExecutorUpdated(address indexed oldExecutor, address indexed newExecutor);

                                                            
                                                       
                                                  
    event RelayerUpdated(address indexed oldRelayer, address indexed newRelayer);

                                                               
                                                             
    event VaultAdded(address indexed vault);

                                                                   
                                                                 
    event VaultRemoved(address indexed vault);

                                                                
                                                                              
                                                                         
                                                           
                                                                                      
    event Deposited(
        address indexed user,
        address indexed vault,
        uint256 usdcAmount,
        uint256 sharesReceived
    );

                                                                        
                                                            
                                                            
                                                                        
                                                                    
                                                                                           
    event Rebalanced(
        address indexed user,
        address indexed fromVault,
        address indexed toVault,
        uint256 shares,
        uint256 usdcAmount
    );

                                                                                                  
                                                            
                                                                          
    event StrategyCreated(
        address indexed user,
        uint256 totalUsdc
    );

                                                                         
                                                              
                                                             
                                                                              
                                                      
    event StrategyExited(
        address indexed user,
        address indexed vault,
        uint256 shares,
        uint256 usdcReceived
    );

                                                                                 
                                                 
                                                                            
                                                                                          
                                                                                      
                                                                           
    event PerformanceFeeCollected(
        address indexed user,
        address[] vaults,
        uint256[] amounts
    );

                                                                                      
                                                
                                                               
                                             
    event FeeSwept(
        address indexed token,
        address indexed recipient,
        uint256 amount
    );

                                                                      
                                                                
                                                            
                                                     
                                                                           
                                                     
    event BridgeInitiated(
        address indexed user,
        address indexed vault,
        uint256 shares,
        uint256 usdcBurned,
        uint32  destDomain
    );

                                                                                 
                                                                 
                                                
                                             
                                                                      
    event DepositedFromBridge(
        address indexed user,
        address indexed vault,
        uint256 usdcAmount,
        uint256 sharesReceived
    );

                                                                                                
                                                                                        
                                                                 
                                                                       
                                                  
                                                        
                                                                                        
    event BridgeBurnInitiated(
        address indexed user,
        uint256 amount,
        uint32  destDomain,
        bytes32 mintRecipient
    );

                                                                                
             
                                                                                

                                                                                   
    error UnauthorizedExecutor();

                                                                                
    error UnauthorizedRelayer();

                                                                                      
                                                    
    error VaultNotApproved(address vault);

                                                                                                
    error ZeroAmount();

                                                                                          
    error ZeroAddress();

                                                                                                        
    error InvalidInput();

                                                                                       
    error ArrayLengthMismatch();

                                                                                                   
    error CctpBurnFailed();

                                                                               
    error MessageRelayFailed();

                                                                                
                
                                                                                

                                                                     
    modifier onlyExecutor() {
        if (msg.sender != executor) revert UnauthorizedExecutor();
        _;
    }

                                                                    
    modifier onlyRelayer() {
        if (msg.sender != relayer) revert UnauthorizedRelayer();
        _;
    }

                                                                                
                  
                                                                                

                                     
                                                                                   
                                                                                   
                                                                  
                                                        
                                                      
                                                                                           
                                                                                               
                                                                                           
                                                                                            
                                                                                
                                                                                   
                                                                                      
    constructor(
        address _usdc,
        address _aavePool,
        address _aUsdc,
        address _messageTransmitter,
        address _tokenMessenger,
        address _owner,
        address[] memory _initialVaults
    ) Ownable(_owner) {
        if (_usdc == address(0)) revert ZeroAddress();

        usdc               = IERC20(_usdc);
        aavePool           = _aavePool;
        aUsdc              = _aUsdc;
        messageTransmitter = _messageTransmitter;
        tokenMessenger     = _tokenMessenger;

        for (uint256 i = 0; i < _initialVaults.length; i++) {
            address vault = _initialVaults[i];
            if (vault != address(0) && !approvedVaults[vault]) {
                approvedVaults[vault] = true;
                vaultList.push(vault);
                emit VaultAdded(vault);
            }
        }
    }

                                                                                
                                   
                                                                                

                                                    
                                                                                                      
                                                                              
    function addVault(address vault) external onlyOwner {
        if (vault == address(0)) revert ZeroAddress();
        if (!approvedVaults[vault]) {
            approvedVaults[vault] = true;
            vaultList.push(vault);
            emit VaultAdded(vault);
        }
    }

                                                                        
                                                                                
                                                    
                                                            
    function batchAddVaults(address[] calldata vaults) external onlyOwner {
        for (uint256 i = 0; i < vaults.length; i++) {
            address vault = vaults[i];
            if (vault == address(0)) revert ZeroAddress();
            if (!approvedVaults[vault]) {
                approvedVaults[vault] = true;
                vaultList.push(vault);
                emit VaultAdded(vault);
            }
        }
    }

                                                  
                                                                                         
                                                          
                                                  
    function removeVault(address vault) external onlyOwner {
        if (!approvedVaults[vault]) revert VaultNotApproved(vault);
        approvedVaults[vault] = false;

                                                                              
        uint256 len = vaultList.length;
        for (uint256 i = 0; i < len; i++) {
            if (vaultList[i] == vault) {
                vaultList[i] = vaultList[len - 1];
                vaultList.pop();
                break;
            }
        }

        emit VaultRemoved(vault);
    }

                                                                                
                                  
                                                                                

                                                                                               
                                                                              
    function setExecutor(address _executor) external onlyOwner {
        address old = executor;
        executor = _executor;
        emit ExecutorUpdated(old, _executor);
    }

                                                                            
                                                                            
    function setRelayer(address _relayer) external onlyOwner {
        address old = relayer;
        relayer = _relayer;
        emit RelayerUpdated(old, _relayer);
    }

                                                                                
                                           
                                                                                

                                                                                     
                                                                                        
                                                                                           
                                                                                          
                                                                                            
                                              
                                                                                  
    function _collectFees(
        address user,
        address[] calldata feeVaults,
        uint256[] calldata feeAmounts
    ) internal {
        if (feeVaults.length == 0) return;
        for (uint256 i = 0; i < feeVaults.length; i++) {
            if (!approvedVaults[feeVaults[i]]) revert VaultNotApproved(feeVaults[i]);
            IERC20(feeVaults[i]).safeTransferFrom(user, address(this), feeAmounts[i]);
        }
        emit PerformanceFeeCollected(user, feeVaults, feeAmounts);
    }

                                                                                    
                                                   
    function _depositToVault(address vault, uint256 amount, address user) internal returns (uint256 sharesReceived) {
        if (vault == aavePool) {
            usdc.forceApprove(aavePool, amount);
            IPool(aavePool).supply(address(usdc), amount, user, 0);
            return amount;
        } else {
            usdc.forceApprove(vault, amount);
            return IERC4626(vault).deposit(amount, user);
        }
    }

                                                                                    
                                                                            
    function _withdrawFromVault(address vault, address user, uint256 shares) internal returns (uint256 usdcReceived) {
        if (vault == aavePool) {
            IERC20(aUsdc).safeTransferFrom(user, address(this), shares);
            usdcReceived = IPool(aavePool).withdraw(address(usdc), shares, address(this));
        } else {
            IERC20(vault).safeTransferFrom(user, address(this), shares);
            usdcReceived = IERC4626(vault).redeem(shares, address(this), address(this));
        }
    }

                                                                                      
                                                                                       
                                                                                        
    function _cctpBurn(
        uint256 amount,
        uint32  destDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32  minFinalityThreshold
    ) internal {
        if (tokenMessenger == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (mintRecipient == bytes32(0)) revert ZeroAddress();
        usdc.forceApprove(tokenMessenger, amount);
        (bool success, bytes memory ret) = tokenMessenger.call(
            abi.encodeWithSelector(
                ITokenMessengerV2.depositForBurn.selector,
                amount, destDomain, mintRecipient, address(usdc),
                destinationCaller, maxFee, minFinalityThreshold
            )
        );
        if (!success || ret.length < 32) revert CctpBurnFailed();
    }

                                                                                
                                 
                                                                                

                                                                            
                  
                                                                                    
                                                                  
                                                                            
                                                                                          
                                                                                           
                                                                                                 
                                                                      
                                                                          
                                                                         
                                                                                 
                                                                                       
                                                                                             
                                                                                                
    function rebalance(
        address user,
        address fromVault,
        address toVault,
        uint256 shares,
        address[] calldata feeVaults,
        uint256[] calldata feeAmounts
    ) external onlyExecutor nonReentrant {
        if (!approvedVaults[fromVault]) revert VaultNotApproved(fromVault);
        if (!approvedVaults[toVault])   revert VaultNotApproved(toVault);

                                                                               
        _collectFees(user, feeVaults, feeAmounts);

                                 
        uint256 usdcReceived = _withdrawFromVault(fromVault, user, shares);

                                                                             
        _depositToVault(toVault, usdcReceived, user);

        emit Rebalanced(user, fromVault, toVault, shares, usdcReceived);
    }

                                                                                
                                                 
                                                                                

                                                                                       
                                                                                             
                                                                                         
                                                                                      
                                                                                        
                                                                                      
                                                             
                                                                                           
                                                                                     
                                                                  
                                                                                  
                                                                              
                                                                                     
                                                                                              
                                                                                                  
                                                                                                           
                                                                                              
                                                                                                 
                                                                                             
                                                                                                      
                                                                                               
                                                                                                                 
                                                          
    function withdrawAndBridge(
        address user,
        address vault,
        uint256 shares,
        address[] calldata feeVaults,
        uint256[] calldata feeAmounts,
        uint32  destDomain,
        bytes32 mintRecipient,
        bytes32 destinationCaller,
        uint256 maxFee,
        uint32  minFinalityThreshold
    ) external onlyExecutor nonReentrant returns (uint256 netUsdc) {
        if (!approvedVaults[vault]) revert VaultNotApproved(vault);

                                                                               
        _collectFees(user, feeVaults, feeAmounts);

                             
        netUsdc = _withdrawFromVault(vault, user, shares);

                            
        _cctpBurn(netUsdc, destDomain, mintRecipient, destinationCaller, maxFee, minFinalityThreshold);

        emit BridgeInitiated(user, vault, shares, netUsdc, destDomain);
    }

                                                                                
                                                                
                                                                                

                                                                                       
                                                               
                  
                                                                        
                                                                                          
                                                    
                                                                                       
                                                                                         
                                                                     
                                                            
                                                                                         
                                                                                        
                                                             
                                                                                          
                                                                                              
                                                                              
                                                                             
                                                                                   
                                                                                              
                                                                                                
    function relayAndDeposit(
        bytes calldata message,
        bytes calldata attestation,
        address user,
        address[] calldata vaults,
        uint256[] calldata amounts
    ) external onlyRelayer nonReentrant {
        if (vaults.length == 0) revert InvalidInput();

        for (uint256 i = 0; i < vaults.length; i++) {
            if (!approvedVaults[vaults[i]]) revert VaultNotApproved(vaults[i]);
        }

                                                     
        uint256 before = usdc.balanceOf(address(this));

                                                                          
        bool success = IMessageTransmitter(messageTransmitter).receiveMessage(message, attestation);
        if (!success) revert MessageRelayFailed();

                                                              
        uint256 minted = usdc.balanceOf(address(this)) - before;
        uint256 totalNeeded = 0;
        for (uint256 i = 0; i < amounts.length; i++) {
            totalNeeded += amounts[i];
        }
        if (minted < totalNeeded) revert ZeroAmount();

                                                            
        for (uint256 i = 0; i < vaults.length; i++) {
            uint256 sharesReceived = _depositToVault(vaults[i], amounts[i], user);
            emit DepositedFromBridge(user, vaults[i], amounts[i], sharesReceived);
        }
    }

                                                                                
                                    
                                                                                

                                                                                       
                                                                     
                                                                                
                                                                                 
                                                                            
                                                                       
                                                                       
                                                                                  
                                                                                         
                                                                                           
                                                                                          
                                                                                  
                                                                                                     
                                                              
                                                                                      
                                                                              
                                                              
    function selfBatchDeposit(
        address[] calldata vaults,
        uint256[] calldata amounts,
        BridgeBurn[] calldata burns
    ) external nonReentrant {
        if (vaults.length != amounts.length) revert InvalidInput();
        if (vaults.length == 0 && burns.length == 0) revert InvalidInput();

                                                            
        uint256 total = 0;
        for (uint256 i = 0; i < vaults.length; i++) {
            if (!approvedVaults[vaults[i]]) revert VaultNotApproved(vaults[i]);
            if (amounts[i] == 0) revert ZeroAmount();
            total += amounts[i];
        }
        for (uint256 i = 0; i < burns.length; i++) {
            if (burns[i].amount == 0) revert ZeroAmount();
            total += burns[i].amount;
        }

                                                          
        usdc.safeTransferFrom(msg.sender, address(this), total);

                                        
        for (uint256 i = 0; i < vaults.length; i++) {
            uint256 sharesReceived = _depositToVault(vaults[i], amounts[i], msg.sender);
            emit Deposited(msg.sender, vaults[i], amounts[i], sharesReceived);
        }

                                                      
        for (uint256 i = 0; i < burns.length; i++) {
            _cctpBurn(burns[i].amount, burns[i].destDomain,
                burns[i].mintRecipient, burns[i].destinationCaller, burns[i].maxFee, burns[i].minFinalityThreshold);
            emit BridgeBurnInitiated(msg.sender, burns[i].amount, burns[i].destDomain, burns[i].mintRecipient);
        }

        emit StrategyCreated(msg.sender, total);
    }

                                                                                
                                                         
                                                                                

                                                                      
                                                                           
                                                                            
                                                                              
                                                 
                                                                                  
                                                                                     
                                                                                       
                                                                       
                                                                                        
                                                                                     
                                                                                  
                                                                                       
                                                                                     
                                                                           
                                                                                         
                                                                                    
                                                                    
    function selfBatchWithdraw(
        address[] calldata vaults,
        uint256[] calldata shares,
        uint256[] calldata feeAmounts,
        BridgeBurn[] calldata burns
    ) external nonReentrant {
        if (vaults.length == 0 || shares.length != vaults.length) revert InvalidInput();
        if (feeAmounts.length != vaults.length) revert ArrayLengthMismatch();
                                                                                        
        for (uint256 i = 0; i + 1 < burns.length; i++) {
            if (burns[i].amount == type(uint256).max) revert InvalidInput();
        }

                                                                                   
                                                                                    
        bool hasBurns = burns.length > 0;
        address usdcRecipient = hasBurns ? address(this) : msg.sender;
        uint256 preBalance = hasBurns ? usdc.balanceOf(address(this)) : 0;

        address[] memory feeVaultsEmitted = new address[](vaults.length);
        uint256[] memory feeAmountsEmitted = new uint256[](vaults.length);
        uint256 feeCount = 0;

        for (uint256 i = 0; i < vaults.length; i++) {
            address vault = vaults[i];
            if (!approvedVaults[vault]) revert VaultNotApproved(vault);

            if (vault == aavePool) {
                uint256 amt = shares[i] > 0 ? shares[i] : IERC20(aUsdc).balanceOf(msg.sender);
                if (amt == 0) continue;
                IERC20(aUsdc).safeTransferFrom(msg.sender, address(this), amt);
                uint256 feeAmt = feeAmounts[i];
                if (feeAmt > 0) {
                    if (feeAmt >= amt) revert InvalidInput();
                    amt -= feeAmt;
                    feeVaultsEmitted[feeCount] = aUsdc;
                    feeAmountsEmitted[feeCount] = feeAmt;
                    feeCount++;
                }
                uint256 usdcReceived = IPool(aavePool).withdraw(address(usdc), amt, usdcRecipient);
                emit StrategyExited(msg.sender, vault, amt, usdcReceived);
            } else {
                uint256 amt = shares[i] > 0 ? shares[i] : IERC20(vault).balanceOf(msg.sender);
                if (amt == 0) continue;
                IERC20(vault).safeTransferFrom(msg.sender, address(this), amt);
                uint256 feeAmt = feeAmounts[i];
                if (feeAmt > 0) {
                    if (feeAmt >= amt) revert InvalidInput();
                    amt -= feeAmt;
                    feeVaultsEmitted[feeCount] = vault;
                    feeAmountsEmitted[feeCount] = feeAmt;
                    feeCount++;
                }
                uint256 usdcReceived = IERC4626(vault).redeem(amt, usdcRecipient, address(this));
                emit StrategyExited(msg.sender, vault, amt, usdcReceived);
            }
        }

        if (feeCount > 0) {
            address[] memory fv = new address[](feeCount);
            uint256[] memory fa = new uint256[](feeCount);
            for (uint256 i = 0; i < feeCount; i++) { fv[i] = feeVaultsEmitted[i]; fa[i] = feeAmountsEmitted[i]; }
            emit PerformanceFeeCollected(msg.sender, fv, fa);
        }

                                                         
        if (hasBurns) {
            uint256 netUsdc = usdc.balanceOf(address(this)) - preBalance;

            for (uint256 i = 0; i < burns.length; i++) {
                uint256 burnAmount = burns[i].amount == type(uint256).max ? netUsdc : burns[i].amount;
                if (burnAmount > netUsdc) revert InvalidInput();

                _cctpBurn(burnAmount, burns[i].destDomain,
                    burns[i].mintRecipient, burns[i].destinationCaller, burns[i].maxFee, burns[i].minFinalityThreshold);
                emit BridgeBurnInitiated(msg.sender, burnAmount, burns[i].destDomain, burns[i].mintRecipient);
                netUsdc -= burnAmount;
            }

                                             
            if (netUsdc > 0) {
                usdc.safeTransfer(msg.sender, netUsdc);
            }
        }
    }

                                                                                
                                 
                                                                                

                                                                       
                                                                                   
                                                                  
                                               
                                                          
    function sweep(address token, uint256 amount) external onlyOwner nonReentrant {
        if (amount == 0) revert ZeroAmount();
        IERC20(token).safeTransfer(owner(), amount);
        emit FeeSwept(token, owner(), amount);
    }

                                                                                
                     
                                                                                

                                                                              
                                                                           
    function getApprovedVaults() external view returns (address[] memory) {
        return vaultList;
    }

                                                                                
                                          
                                                               
    function isVaultApproved(address vault) external view returns (bool) {
        return approvedVaults[vault];
    }
}

