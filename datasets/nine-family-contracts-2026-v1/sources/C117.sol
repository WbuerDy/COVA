                               
pragma solidity 0.8.24;

import "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC4626Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/utils/math/Math.sol";
import "./interfaces/IStrategy.sol";
import "./interfaces/IERC7540.sol";

   
                          
                                                                                 
                                                                           
                                                                                 
                                                 
  
                                        
                                                                                                           
                                                                                                                  
                                                                               
  
                                                                
   
contract TulpeaYieldVault is
    ERC4626Upgradeable,
    Ownable2StepUpgradeable,
    ReentrancyGuardUpgradeable,
    PausableUpgradeable,
    UUPSUpgradeable,
    IERC7540Redeem,
    IERC7540Operator
{
    using SafeERC20 for IERC20;

                                                                                                                                                                                        
                      
                                                                                                                                                                                        

                                                                          
    uint256 public depositLimit;

                                                                                                             
    uint256 public totalDebt;

                                                   
    uint256 public constant DEPLOYMENT_DELAY = 24 hours;

                                           
    uint256 public constant MAX_BPS = 10000;

                                                                     
    uint256 public constant MAX_LOSS_BPS = 5000;

                                                                                                                
    uint8 public constant DECIMALS_OFFSET = 6;

                                          
    uint256 public nextDeploymentId;

                                                      
    struct PendingDeployment {
        address strategy;
        uint256 amount;
        uint256 requestedAt;
        bool executed;
        bool cancelled;
    }

    mapping(uint256 => PendingDeployment) public pendingDeployments;

                                                                                                                           
                                                                        
    mapping(address => uint256) public totalWithdrawn;

                                                                                                    
                                                                                   
    mapping(address => uint256) public claimableWithdrawals;

                                                             
    uint256 public totalClaimableWithdrawals;

                                                                                      
                                                                                  
    mapping(address => uint256) public pendingWithdrawalShares;

                                                                               
    mapping(address => uint256) public claimableWithdrawalShares;

                                                                                                                                            
    struct StrategyConfig {
        bool isActive;
        uint256 currentDebt;                                    
        uint256 lastTotalAssets;                                   
    }

    mapping(address => StrategyConfig) public strategies;
    address[] public strategyList;

                                                                                                                    
                                                                      
    mapping(address => mapping(address => bool)) private _isOperator;

                                                                                                             
                                                                      
    mapping(address => address) public pendingWithdrawalOwner;

                                                                                                 
                                                                            
    bool public emergencyShutdown;

                                                                       
    address public keeper;

                                                                                                     
                                                                            
    uint256 public totalEscrowedShares;

                                                                                                      
    uint256 public maxProfitReportBps;

                                                                                                
    uint256 public maxLossReportBps;

                                                                    
    bool public healthCheckEnabled;

                                                     
    uint256[27] private __gap;

                                                                                                                                                                                        
             
                                                                                                                                                                                        

                                                              
    event WithdrawalCancelled(address indexed controller, uint256 shares);
    event RedeemFulfilled(address indexed controller, uint256 assets);
    event RedeemClaimed(address indexed controller, uint256 assets);
    event DepositLimitSet(uint256 oldLimit, uint256 newLimit);
    event DeploymentRequested(
        uint256 indexed deploymentId,
        address indexed strategy,
        uint256 amount,
        uint256 executeAfter
    );
    event DeploymentExecuted(uint256 indexed deploymentId, address indexed strategy, uint256 amount);
    event DeploymentCancelled(uint256 indexed deploymentId);
    event StrategyAdded(address indexed strategy);
    event StrategyRemoved(address indexed strategy);
    event StrategyReported(address indexed strategy, uint256 profit, uint256 loss, uint256 currentAssets);
    event FundsDeployedToStrategy(address indexed strategy, uint256 amount);
    event FundsWithdrawnFromStrategy(address indexed strategy, uint256 amount);
    event EmergencyShutdownTriggered(address indexed strategy, uint256 loss, uint256 previousDebt);
    event EmergencyShutdownResolved();
    event KeeperSet(address indexed oldKeeper, address indexed newKeeper);
    event HealthCheckConfigured(uint256 maxProfitBps, uint256 maxLossBps, bool enabled);

                                                                                                                                                                                        
             
                                                                                                                                                                                        

    error NothingClaimable();
    error ExceedsClaimable(uint256 requested, uint256 available);
    error Unauthorized();
    error ZeroShares();
    error ZeroAssets();
    error NothingPending();
    error WithdrawalAlreadyPending();
    error InsufficientIdleBalance(uint256 required, uint256 available);
    error DepositLimitExceeded(uint256 attempted, uint256 limit);
    error DeploymentNotFound();
    error DeploymentAlreadyExecuted();
    error DeploymentAlreadyCancelled();
    error DeploymentTimelockNotMet(uint256 executeAfter, uint256 currentTime);
    error ZeroAddress();
    error SelfDeployNotAllowed();
    error ZeroAmount();
    error DebtOutstandingNoShares(uint256 totalDebt);
    error StrategyNotFound(address strategy);
    error StrategyAlreadyExists(address strategy);
    error StrategyHasDebt(address strategy, uint256 debt);
    error StrategyTotalAssetsReverted(address strategy);
    error EmergencyShutdownActive();
    error StrategyNotActive(address strategy);
    error StrategyNotInList(address strategy);
    error WithdrawExceedsDebt(uint256 amount, uint256 currentDebt);
    error NotKeeperOrOwner();
    error HealthCheckFailed(uint256 delta, uint256 maxAllowed, bool isLoss);
    error InvalidBpsValue(uint256 value);

                                                                                                                                                                                        
                
                                                                                                                                                                                        

    modifier onlyKeeperOrOwner() {
        if (msg.sender != owner() && msg.sender != keeper) revert NotKeeperOrOwner();
        _;
    }

                                                                                                                                                                                        
                  
                                                                                                                                                                                        

                                                    
    constructor() {
        _disableInitializers();
    }

       
                                   
                                                                
                                          
                                                                  
                                    
                                        
                                                                                     
       
    function initialize(
        IERC20 asset_,
        address owner_,
        uint256 depositLimit_,
        string memory name_,
        string memory symbol_,
        address keeper_
    ) external initializer {
        if (address(asset_) == address(0)) revert ZeroAddress();
        if (owner_ == address(0)) revert ZeroAddress();

        __ERC4626_init(asset_);
        __ERC20_init(name_, symbol_);
        __Ownable_init(owner_);
        __ReentrancyGuard_init();
        __Pausable_init();
        __UUPSUpgradeable_init();

        depositLimit = depositLimit_;
        keeper = keeper_;

        maxProfitReportBps = 10000;                             
        maxLossReportBps = 100;                                             
        healthCheckEnabled = true;
    }

                                                                                                                                                                                        
                        
                                                                                                                                                                                        

       
                                                                                  
                                                                                         
                                                                                      
                                                                                        
       
    function totalAssets() public view override returns (uint256) {
        uint256 total = _vaultBalance() + totalDebt;
        if (totalClaimableWithdrawals >= total) return 0;
        return total - totalClaimableWithdrawals;
    }

       
                                                                                           
                                                                          
       
    function grossTotalAssets() public view returns (uint256) {
        return _vaultBalance() + totalDebt;
    }

                                                                           
    function maxWithdraw(address owner) public view override returns (uint256) {
        return claimableWithdrawals[owner];
    }

                                                                           
    function maxRedeem(address owner) public view override returns (uint256) {
        return claimableWithdrawalShares[owner];
    }

                                                                                
    function withdraw(uint256 assets, address receiver, address owner) public override nonReentrant returns (uint256) {
        if (assets == 0) revert ZeroAssets();
        uint256 claimable = claimableWithdrawals[owner];
        if (claimable == 0) revert NothingClaimable();
        if (assets > claimable) revert ExceedsClaimable(assets, claimable);
                                                                             
        uint256 shares =
            (assets == claimable)
                ? claimableWithdrawalShares[owner]
                : Math.mulDiv(claimableWithdrawalShares[owner], assets, claimable);
        _claimWithdrawal(owner, receiver, assets, shares);
        return shares;
    }

                                                                                
    function redeem(uint256 shares, address receiver, address owner) public override nonReentrant returns (uint256) {
        if (shares == 0) revert ZeroShares();
        uint256 claimable = claimableWithdrawals[owner];
        uint256 claimShares = claimableWithdrawalShares[owner];
        if (claimable == 0) revert NothingClaimable();
        if (shares > claimShares) revert ExceedsClaimable(shares, claimShares);
                                                                             
        uint256 assets = (shares == claimShares) ? claimable : Math.mulDiv(claimable, shares, claimShares);
        if (assets == 0) revert ZeroAssets();
        _claimWithdrawal(owner, receiver, assets, shares);
        return assets;
    }

                                                        
    function maxDeposit(address) public view override returns (uint256) {
        if (paused()) return 0;
        if (emergencyShutdown) return 0;
        if (totalSupply() == 0 && totalDebt > 0) return 0;
        if (depositLimit == 0) return type(uint256).max;
        uint256 currentTotal = totalAssets();
        if (currentTotal >= depositLimit) return 0;
        return depositLimit - currentTotal;
    }

                                                     
    function maxMint(address) public view override returns (uint256) {
        if (paused()) return 0;
        if (emergencyShutdown) return 0;
        if (totalSupply() == 0 && totalDebt > 0) return 0;
        if (depositLimit == 0) return type(uint256).max;
        uint256 currentTotal = totalAssets();
        if (currentTotal >= depositLimit) return 0;
        return convertToShares(depositLimit - currentTotal);
    }

                                                       
    function previewWithdraw(uint256) public pure override returns (uint256) {
        revert("ERC7540: async-flow");
    }

                                                       
    function previewRedeem(uint256) public pure override returns (uint256) {
        revert("ERC7540: async-flow");
    }

                                                    
    function deposit(uint256 assets, address receiver) public override nonReentrant returns (uint256) {
        return super.deposit(assets, receiver);
    }

                                                 
    function mint(uint256 shares, address receiver) public override nonReentrant returns (uint256) {
        return super.mint(shares, receiver);
    }

                                                    
    function _deposit(
        address caller,
        address receiver,
        uint256 assets,
        uint256 shares
    ) internal override whenNotPaused {
        if (totalSupply() == 0 && totalDebt > 0) revert DebtOutstandingNoShares(totalDebt);
        if (depositLimit > 0 && totalAssets() + assets > depositLimit) {
            revert DepositLimitExceeded(totalAssets() + assets, depositLimit);
        }

        super._deposit(caller, receiver, assets, shares);
    }

                                                                                                                                                                                        
                                               
                                                                                                                                                                                        

       
                                                                                      
                                                     
                                                                             
                                                          
                                                                 
       
    function requestRedeem(
        uint256 shares,
        address controller,
        address owner
    ) external nonReentrant whenNotPaused returns (uint256 requestId) {
        if (shares == 0) revert ZeroShares();
        if (controller == address(0)) revert ZeroAddress();
        if (pendingWithdrawalShares[controller] > 0) revert WithdrawalAlreadyPending();

                                                              
        if (msg.sender != owner && !isOperator(owner, msg.sender)) revert Unauthorized();

                                                                      
        uint256 estimatedAssets = _convertToAssetsEffective(shares);
        if (estimatedAssets == 0) revert ZeroAssets();

        _transfer(owner, address(this), shares);

        pendingWithdrawalShares[controller] = shares;
        pendingWithdrawalOwner[controller] = owner;
        totalEscrowedShares += shares;

        emit RedeemRequest(controller, owner, 0, msg.sender, estimatedAssets);
        return 0;
    }

       
                                                                                               
       
    function cancelWithdraw() external nonReentrant whenNotPaused {
        uint256 shares = pendingWithdrawalShares[msg.sender];
        if (shares == 0) revert NothingPending();

        address originalOwner = pendingWithdrawalOwner[msg.sender];

        pendingWithdrawalShares[msg.sender] = 0;
        pendingWithdrawalOwner[msg.sender] = address(0);
        totalEscrowedShares -= shares;

                                                                       
        _transfer(address(this), originalOwner, shares);

        emit WithdrawalCancelled(msg.sender, shares);
    }

                                                                                                                                                                                        
                                                    
                                                                                                                                                                                        

       
                                                                   
                                             
       
    function fulfillRedeem(address user) external onlyOwner nonReentrant {
        uint256 shares = pendingWithdrawalShares[user];
        if (shares == 0) revert NothingPending();

                                                                          
        uint256 assets = _convertPendingSharesToAssets(shares);
        if (assets == 0) revert ZeroAssets();

        uint256 newTotalClaimable = totalClaimableWithdrawals + assets;
        uint256 vaultBal = _vaultBalance();
        if (vaultBal < newTotalClaimable) {
            revert InsufficientIdleBalance(newTotalClaimable, vaultBal);
        }

        pendingWithdrawalShares[user] = 0;
        pendingWithdrawalOwner[user] = address(0);
        totalEscrowedShares -= shares;
        _burn(address(this), shares);
        claimableWithdrawals[user] += assets;
        claimableWithdrawalShares[user] += shares;
        totalClaimableWithdrawals += assets;

        emit RedeemFulfilled(user, assets);
    }

                                                                                                                                                                                        
                      
                                                                                                                                                                                        

       
                                    
                                                        
       
    function setDepositLimit(uint256 newLimit) external onlyOwner {
        uint256 oldLimit = depositLimit;
        depositLimit = newLimit;
        emit DepositLimitSet(oldLimit, newLimit);
    }

                               
    function pause() external onlyOwner {
        _pause();
    }

                                 
    function unpause() external onlyOwner {
        _unpause();
    }

                                                                
    function resolveEmergencyShutdown() external onlyOwner {
        if (!emergencyShutdown) revert EmergencyShutdownActive();
        emergencyShutdown = false;
        emit EmergencyShutdownResolved();
    }

                                                               
                                                                          
    function setKeeper(address newKeeper) external onlyOwner {
        address oldKeeper = keeper;
        keeper = newKeeper;
        emit KeeperSet(oldKeeper, newKeeper);
    }

       
                                                              
                                                                                      
                                                                              
                                                       
       
    function setHealthCheck(uint256 _maxProfitBps, uint256 _maxLossBps, bool _enabled) external onlyOwner {
        if (_maxProfitBps > MAX_BPS) revert InvalidBpsValue(_maxProfitBps);
        if (_maxLossBps > MAX_BPS) revert InvalidBpsValue(_maxLossBps);
        maxProfitReportBps = _maxProfitBps;
        maxLossReportBps = _maxLossBps;
        healthCheckEnabled = _enabled;
        emit HealthCheckConfigured(_maxProfitBps, _maxLossBps, _enabled);
    }

                                                                                                                                                                                        
                        
                                                                                                                                                                                        

       
                                             
                                                                                  
       
    function addStrategy(address strategy) external onlyOwner {
        if (strategy == address(0)) revert ZeroAddress();
        if (strategy == address(this)) revert SelfDeployNotAllowed();
        if (strategies[strategy].isActive) revert StrategyAlreadyExists(strategy);

                                                                          
        try IStrategy(strategy).totalAssets() returns (uint256) {
                             
        } catch {
            revert StrategyTotalAssetsReverted(strategy);
        }

        strategies[strategy] = StrategyConfig({isActive: true, currentDebt: 0, lastTotalAssets: 0});
        strategyList.push(strategy);

        emit StrategyAdded(strategy);
    }

       
                                                  
                                                        
       
    function removeStrategy(address strategy) external onlyOwner {
        if (!strategies[strategy].isActive) revert StrategyNotFound(strategy);
        if (strategies[strategy].currentDebt > 0) revert StrategyHasDebt(strategy, strategies[strategy].currentDebt);

        strategies[strategy].isActive = false;

                                         
        bool found = false;
        for (uint256 i = 0; i < strategyList.length; i++) {
            if (strategyList[i] == strategy) {
                strategyList[i] = strategyList[strategyList.length - 1];
                strategyList.pop();
                found = true;
                break;
            }
        }
        if (!found) revert StrategyNotInList(strategy);

        emit StrategyRemoved(strategy);
    }

                                                                                                                                                                                        
                                            
                                                                                                                                                                                        

       
                                                                         
                                                                                                 
                                                           
       
    function processReport(address strategy) external onlyKeeperOrOwner nonReentrant returns (uint256 profit, uint256 loss) {
        StrategyConfig storage config = strategies[strategy];
        if (!config.isActive) revert StrategyNotActive(strategy);

                                               
        uint256 currentAssets;
        try IStrategy(strategy).totalAssets() returns (uint256 assets) {
            currentAssets = assets;
        } catch {
            revert StrategyTotalAssetsReverted(strategy);
        }

        uint256 previousDebt = config.currentDebt;

                                                                              
        if (healthCheckEnabled && previousDebt > 0) {
            if (currentAssets > previousDebt) {
                uint256 profitDelta = currentAssets - previousDebt;
                uint256 maxAllowed = (previousDebt * maxProfitReportBps) / MAX_BPS;
                if (profitDelta > maxAllowed) revert HealthCheckFailed(profitDelta, maxAllowed, false);
            } else if (currentAssets < previousDebt) {
                uint256 lossDelta = previousDebt - currentAssets;
                uint256 maxAllowed = (previousDebt * maxLossReportBps) / MAX_BPS;
                if (lossDelta > maxAllowed) revert HealthCheckFailed(lossDelta, maxAllowed, true);
            }
        }

        if (currentAssets > previousDebt) {
                                                                   
            profit = currentAssets - previousDebt;
            config.currentDebt = currentAssets;
            config.lastTotalAssets = currentAssets;
            totalDebt += profit;
        } else if (currentAssets < previousDebt) {
                                                                 
            loss = previousDebt - currentAssets;
            config.currentDebt = currentAssets;
            config.lastTotalAssets = currentAssets;
            totalDebt -= loss;

                                                                                 
            if (previousDebt > 0 && (loss * MAX_BPS) / previousDebt >= MAX_LOSS_BPS) {
                emergencyShutdown = true;
                emit EmergencyShutdownTriggered(strategy, loss, previousDebt);
            }
        } else {
                        
            config.lastTotalAssets = currentAssets;
        }

        emit StrategyReported(strategy, profit, loss, currentAssets);
    }

                                                                                                                                                                                        
                                 
                                                                                                                                                                                        

       
                                                                  
                                                                 
                                               
                                                                     
       
    function requestDeploy(
        address strategy,
        uint256 amount
    ) external onlyOwner nonReentrant whenNotPaused returns (uint256 deploymentId) {
        if (amount == 0) revert ZeroAmount();
        if (strategy == address(0)) revert ZeroAddress();
        if (strategy == address(this)) revert SelfDeployNotAllowed();
        if (!strategies[strategy].isActive) revert StrategyNotActive(strategy);

        deploymentId = nextDeploymentId++;
        pendingDeployments[deploymentId] = PendingDeployment({
            strategy: strategy,
            amount: amount,
            requestedAt: block.timestamp,
            executed: false,
            cancelled: false
        });

        emit DeploymentRequested(deploymentId, strategy, amount, block.timestamp + DEPLOYMENT_DELAY);
    }

       
                                                       
                                                               
       
    function executeDeploy(uint256 deploymentId) external onlyOwner nonReentrant whenNotPaused {
        PendingDeployment storage pending = pendingDeployments[deploymentId];

        if (pending.requestedAt == 0) revert DeploymentNotFound();
        if (pending.executed) revert DeploymentAlreadyExecuted();
        if (pending.cancelled) revert DeploymentAlreadyCancelled();
        if (block.timestamp < pending.requestedAt + DEPLOYMENT_DELAY) {
            revert DeploymentTimelockNotMet(pending.requestedAt + DEPLOYMENT_DELAY, block.timestamp);
        }

                                            
        if (!strategies[pending.strategy].isActive) revert StrategyNotActive(pending.strategy);

                                                                                  
        uint256 reserved = _estimatePendingAssets() + totalClaimableWithdrawals;
        uint256 available = _vaultBalance() > reserved ? _vaultBalance() - reserved : 0;
        if (pending.amount > available) revert InsufficientIdleBalance(pending.amount, available);

        pending.executed = true;

                                                                                  
        totalDebt += pending.amount;
        strategies[pending.strategy].currentDebt += pending.amount;

        IERC20(asset()).safeTransfer(pending.strategy, pending.amount);

        emit DeploymentExecuted(deploymentId, pending.strategy, pending.amount);
    }

       
                                                  
                                                              
       
    function cancelDeploy(uint256 deploymentId) external onlyOwner nonReentrant {
        PendingDeployment storage pending = pendingDeployments[deploymentId];

        if (pending.requestedAt == 0) revert DeploymentNotFound();
        if (pending.executed) revert DeploymentAlreadyExecuted();
        if (pending.cancelled) revert DeploymentAlreadyCancelled();

        pending.cancelled = true;

        emit DeploymentCancelled(deploymentId);
    }

                                                                                                                                                                                        
                             
                                                                                                                                                                                        

       
                                                              
                                                                                           
                                                                                 
                                                               
                                                 
       
    function withdrawFromStrategy(address strategy, uint256 amount) external onlyOwner nonReentrant {
        if (amount == 0) revert ZeroAmount();
        StrategyConfig storage config = strategies[strategy];
        if (!config.isActive) revert StrategyNotFound(strategy);
        if (amount > config.currentDebt) revert WithdrawExceedsDebt(amount, config.currentDebt);

        uint256 balanceBefore = IERC20(asset()).balanceOf(address(this));

                                                                 
        IStrategy(strategy).withdraw(amount);

        uint256 balanceAfter = IERC20(asset()).balanceOf(address(this));
        uint256 received = balanceAfter - balanceBefore;

                                                                              
        uint256 actualAmount = received < amount ? received : amount;

        totalDebt -= actualAmount;
        config.currentDebt -= actualAmount;

        emit FundsWithdrawnFromStrategy(strategy, actualAmount);
    }

       
                                                               
       
    function strategyListLength() external view returns (uint256) {
        return strategyList.length;
    }

                                                                                                                                                                                        
                                  
                                                                                                                                                                                        

                                                            
    function setOperator(address operator, bool approved) external returns (bool) {
        _isOperator[msg.sender][operator] = approved;
        emit OperatorSet(msg.sender, operator, approved);
        return true;
    }

                                                                   
    function isOperator(address controller, address operator) public view returns (bool) {
        return _isOperator[controller][operator];
    }

                                                                                                                                                                                        
                                       
                                                                                                                                                                                        

                                                                      
    function pendingRedeemRequest(uint256                , address controller) external view returns (uint256) {
        return pendingWithdrawalShares[controller];
    }

                                                                        
    function claimableRedeemRequest(uint256                , address controller) external view returns (uint256) {
        return claimableWithdrawalShares[controller];
    }

                                                                                                                                                                                        
                     
                                                                                                                                                                                        

                                                                                   
    function totalPendingShares() external view returns (uint256) {
        return totalEscrowedShares;
    }

       
                                                                                         
       
    function idleBalance() external view returns (uint256) {
        uint256 reserved = _estimatePendingAssets() + totalClaimableWithdrawals;
        uint256 bal = _vaultBalance();
        if (bal <= reserved) return 0;
        return bal - reserved;
    }

       
                                             
       
    function getDeploymentDetails(
        uint256 deploymentId
    )
        external
        view
        returns (
            address strategy,
            uint256 amount,
            uint256 requestedAt,
            uint256 executeAfter,
            bool executed,
            bool cancelled
        )
    {
        PendingDeployment storage d = pendingDeployments[deploymentId];
        return (d.strategy, d.amount, d.requestedAt, d.requestedAt + DEPLOYMENT_DELAY, d.executed, d.cancelled);
    }

       
                                                                              
       
    function sharePrice() external view returns (uint256) {
        return _convertToAssetsEffective(10 ** decimals());
    }

       
                                                         
       
    function effectiveAssets() external view returns (uint256) {
        return _effectiveAssets();
    }

                                                                                                                                                                                        
                       
                                                                                                                                                                                        

       
                                                          
       
    function _claimWithdrawal(address owner, address receiver, uint256 assets, uint256 shares) internal {
        if (msg.sender != owner && !isOperator(owner, msg.sender)) revert Unauthorized();

        claimableWithdrawals[owner] -= assets;
        claimableWithdrawalShares[owner] -= shares;
        totalClaimableWithdrawals -= assets;
        totalWithdrawn[owner] += assets;

                                                         
        IERC20(asset()).safeTransfer(receiver, assets);
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
        emit RedeemClaimed(owner, assets);
    }

       
                                                    
       
    function _vaultBalance() internal view returns (uint256) {
        return IERC20(asset()).balanceOf(address(this));
    }

       
                                                               
                                                                                                
       
    function _effectiveAssets() internal view returns (uint256) {
        return totalAssets();
    }

       
                                                                             
       
    function _convertToAssetsEffective(uint256 shares) internal view returns (uint256) {
        return
            Math.mulDiv(shares, _effectiveAssets() + 1, totalSupply() + 10 ** _decimalsOffset(), Math.Rounding.Floor);
    }

       
                                                                       
       
    function _convertPendingSharesToAssets(uint256 shares) internal view returns (uint256) {
        uint256 denom = totalSupply();
        if (denom == 0) return 0;
        return Math.mulDiv(shares, _effectiveAssets(), denom, Math.Rounding.Floor);
    }

       
                                                                      
                                                                                              
       
    function _estimatePendingAssets() internal view returns (uint256) {
        if (totalEscrowedShares == 0) return 0;
        return _convertPendingSharesToAssets(totalEscrowedShares);
    }

                                                                                                                                                                                        
                   
                                                                                                                                                                                        

                                                         
    function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}

                                                                                                                                                                                        
                                   
                                                                                                                                                                                        

       
                                                                               
                                                               
       
    function _decimalsOffset() internal pure override returns (uint8) {
        return DECIMALS_OFFSET;
    }
}
