                                    
pragma solidity 0.8.28;

import {ERC4626Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC4626Upgradeable.sol";
import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Time} from "@openzeppelin/contracts/utils/types/Time.sol";

import {FirelightVaultStorage} from "./FirelightVaultStorage.sol";
import {Checkpoints} from "./lib/Checkpoints.sol";

   
                        
                                                                         
  
                                                                                         
                                                                         
                                                                                           
                                                                       
  
                                                                                                  
                                            
  
                                                                                      
  
                                                            
   
contract FirelightVault is
    FirelightVaultStorage,
    ERC4626Upgradeable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable
{
    using Checkpoints for Checkpoints.Trace256;
    using SafeERC20 for IERC20;
    using Math for uint256;

       
                                                                    
                                                                       
                                                                                            
                                                                                
                                                                       
                                                                                                                 
                                                                          
                                                       
                                                                               
       
    struct InitParams {
        address defaultAdmin;
        address limitUpdater;
        address blocklister;
        address pauser;
        address periodConfigurationUpdater;
        address rescuer;
        uint256 depositLimit;
        uint48 periodConfigurationDuration;
    }

       
                                                                 
                                                                          
       
    event DepositLimitUpdated(uint256 limit);

       
                                                               
                                                                                     
       
    event PeriodConfigurationAdded(PeriodConfiguration periodConfiguration);

       
                                                                      
                                                                     
                                                                                   
                                                                                 
                                                                      
                                                          
                                                                    
       
    event WithdrawRequest(
        address indexed sender,
        address indexed receiver,
        address indexed owner,
        uint256 period,
        uint256 assets,
        uint256 shares
    );

       
                                                                                       
                                                                      
                                                    
                                                                     
       
    event CompleteWithdraw(address indexed receiver, uint256 assets, uint256 period);

       
                                                                                                            
                                           
                                                       
                                                         
       
    event SharesRescuedFromBlocklisted(address from, address to, uint256 rescuedShares);

       
                                                                                                                        
                                           
                                                            
                                                   
                                                                                                 
       
    event WithdrawRescuedFromBlocklisted(address from, address to, uint256[] periods, uint256[] rescuedShares);

                      
    event PayoutExecuted(address indexed to, uint256 requestedAmount, uint256 paidAmount, uint48 captureTimestamp);
    event ActiveIncidentUpdated(uint256 indexed period, bool active);

       
                                                                 
                                              
       
    event AddedToBlocklist(address indexed account);

       
                                                                     
                                                             
       
    event RemovedFromBlocklist(address indexed account);

       
                                                                        
                                              
       
    event AddedToPayoutAllowlist(address indexed account);

       
                                                                            
                                                                    
       
    event RemovedFromPayoutAllowlist(address indexed account);

       
                                                                                                 
                                                                                         
       
    event TotalAssetsCheckpointed(uint256 totalAssets);

    error BlocklistedAddress();
    error NotBlocklistedAddress();
    error DepositLimitExceeded();
    error InvalidDepositLimit();
    error InvalidPeriodConfigurationEpoch();
    error InvalidPeriodConfigurationDuration();
    error InsufficientShares();
    error InvalidAssetAddress();
    error InvalidAdminAddress();
    error InvalidAddress();
    error InvalidAmount();
    error InvalidPeriod();
    error CurrentPeriodConfigurationNotLast();
    error InvalidArrayLength();
    error AlreadyClaimedPeriod(uint256 period);
    error NoWithdrawalAmount(uint256 period);
    error AccountNotAllowlisted();
    error InvalidCapturePeriod();
    error CurrentPeriodHasActiveIncident();

    modifier notBlocklisted(address account) {
        _requireNotBlocklisted(account);
        _;
    }

    function _requireNotBlocklisted(address account) private view {
        if (isBlocklisted[account]) {
            revert BlocklistedAddress();
        }
    }

    modifier onlyBlocklisted(address account) {
        if (!isBlocklisted[account]) {
            revert NotBlocklistedAddress();
        }
        _;
    }

       
                                                                           
       
                                                    
    constructor() {
        _disableInitializers();
    }

       
                                                                            
                                                           
                                                
                                                    
                                             
       
    function initialize(
        IERC20 _asset,
        string memory _name,
        string memory _symbol,
        bytes memory _initParams
    ) public initializer {
        InitParams memory initParams = abi.decode(_initParams, (InitParams));
        __ERC20_init(_name, _symbol);
        __ERC4626_init(_asset);
        __Pausable_init();
        __ReentrancyGuard_init();
        __AccessControl_init();

        if (address(_asset) == address(0)) {
            revert InvalidAssetAddress();
        }

        _updateDepositLimit(initParams.depositLimit);

        if (initParams.periodConfigurationDuration == 0) {
            revert InvalidPeriodConfigurationDuration();
        }

        if (initParams.defaultAdmin == address(0)) {
            revert InvalidAdminAddress();
        }

        _addPeriodConfiguration(Time.timestamp(), initParams.periodConfigurationDuration);
        contractVersion = 2;

        _grantRole(DEFAULT_ADMIN_ROLE, initParams.defaultAdmin);

        if (initParams.limitUpdater != address(0)) {
            _grantRole(DEPOSIT_LIMIT_UPDATE_ROLE, initParams.limitUpdater);
        }

        if (initParams.blocklister != address(0)) {
            _grantRole(BLOCKLIST_ROLE, initParams.blocklister);
        }

        if (initParams.pauser != address(0)) {
            _grantRole(PAUSE_ROLE, initParams.pauser);
        }

        if (initParams.periodConfigurationUpdater != address(0)) {
            _grantRole(PERIOD_CONFIGURATION_UPDATE_ROLE, initParams.periodConfigurationUpdater);
        }

        if (initParams.rescuer != address(0)) {
            _grantRole(RESCUER_ROLE, initParams.rescuer);
        }
    }

       
                                                                                      
       
    function initializeV2() external reinitializer(2) {
        contractVersion = 2;
    }

       
                                                                                   
                                                                                       
                                                                                    
                                                                           
                                                                             
       
    function periodConfigurationAtTimestamp(uint48 timestamp) public view returns (PeriodConfiguration memory) {
        uint256 length = periodConfigurations.length;
        if (length == 0) revert InvalidPeriod();

        PeriodConfiguration memory periodConfiguration;
        for (uint256 i = 0; i < length; i++) {
            if (timestamp < periodConfigurations[i].epoch)
                break;
            periodConfiguration = periodConfigurations[i];
        }
        if (periodConfiguration.epoch == 0) revert InvalidPeriod();
        return periodConfiguration;
    }

       
                                                                                       
                                                                                           
                                                                                    
                                                                                  
                                                                                 
       
    function periodConfigurationAtNumber(uint256 periodNumber) public view returns (PeriodConfiguration memory) {
        uint256 length = periodConfigurations.length;
        if (length == 0) revert InvalidPeriod();

        PeriodConfiguration memory periodConfiguration;
        for (uint256 i = 0; i < length; i++) {
            if (periodNumber < periodConfigurations[i].startingPeriod)
                break;
            periodConfiguration = periodConfigurations[i];
        }
        if (periodConfiguration.epoch == 0) revert InvalidPeriod();
        return periodConfiguration;
    }

       
                                                                 
                                                                                           
                                                                                    
                                                                      
       
    function periodAtTimestamp(uint48 timestamp) public view returns (uint256) {
        PeriodConfiguration memory periodConfiguration = periodConfigurationAtTimestamp(timestamp);
                                                    
        return periodConfiguration.startingPeriod + _timestampSinceEpoch(timestamp, periodConfiguration.epoch) / periodConfiguration.duration;
    }

       
                                                                       
                                                                            
       
    function currentPeriodConfiguration() public view returns (PeriodConfiguration memory) {
        return periodConfigurationAtTimestamp(Time.timestamp());
    }

       
                                                 
                                                                   
       
    function currentPeriod() public view returns (uint256) {
        return periodAtTimestamp(Time.timestamp());
    }

       
                                                                 
                                                     
       
    function currentPeriodStart() external view returns (uint48) {
        PeriodConfiguration memory currentPC = currentPeriodConfiguration();
        return currentPC.epoch + (_nowSinceEpoch(currentPC.epoch) / currentPC.duration) * currentPC.duration;
    }

       
                                                               
                                                   
       
    function currentPeriodEnd() public view returns (uint48) {
        PeriodConfiguration memory currentPC = currentPeriodConfiguration();
        return currentPC.epoch + (_nowSinceEpoch(currentPC.epoch) / currentPC.duration + 1) * currentPC.duration;
    }

       
                                                                                    
                                                
       
    function nextPeriodEnd() public view returns (uint48) {
        uint48 currentEnd = currentPeriodEnd();
        return currentEnd + periodConfigurationAtTimestamp(currentEnd).duration;
    }

       
                                                                                                                        
                              
                                                           
                                                                     
       
    function maxDeposit(address receiver) public view override returns (uint256 amount) {
        uint256 assets = totalAssets();
        if (isBlocklisted[receiver] || paused() || _hasActiveIncident() || assets > depositLimit) {
            return 0;
        } else {
            return depositLimit - assets;
        }
    }

       
                                                                                                                       
                                                        
                                                                  
       
    function maxMint(address receiver) public view override returns (uint256 amount) {
        uint256 shares = totalSupply();
        uint256 sharesLimit = convertToShares(depositLimit);
        if (isBlocklisted[receiver] || paused() || _hasActiveIncident() || shares > sharesLimit) {
            return 0;
        } else {
            return sharesLimit - shares;
        }
    }

       
                                                                                                                     
                                      
                                            
                                                                     
       
    function maxWithdraw(address owner) public view override returns (uint256 amount) {
        if (isBlocklisted[owner] || paused()) {
            return 0;
        } else {
            return _convertToAssets(balanceOf(owner), Math.Rounding.Floor);
        }
    }

       
                                                                                                                   
                             
                                            
                                                                   
       
    function maxRedeem(address owner) public view override returns (uint256 amount) {
        if (isBlocklisted[owner] || paused()) {
            return 0;
        } else {
            return balanceOf(owner);
        }
    }

       
                                                                                           
                                                  
       
    function totalAssets() public view override returns (uint256) {
        return super.totalAssets() - pendingWithdrawAssets;
    }

       
                                                                                          
                                                                       
                                                                                 
                                                                   
       
    function balanceOfAt(address account, uint48 timestamp) external view returns (uint256) {
        return _traceBalanceOf[account].upperLookupRecent(timestamp);
    }

       
                                                                            
                                                                                      
                                                                   
       
    function totalSupplyAt(uint48 timestamp) external view returns (uint256) {
        return _traceTotalSupply.upperLookupRecent(timestamp);
    }

       
                                                                                                                    
                             
                                                                                       
                                                                                   
       
    function totalAssetsAt(uint48 timestamp) public view returns (uint256) {
        return _traceTotalAssets.upperLookupRecent(timestamp);
    }

       
                                                                                                                      
                                            
                                      
                                                          
       
    function withdrawalsOf(uint256 period, address account) external view returns (uint256) {
        return
            _convertToAssetsTotals(
                withdrawSharesOf[period][account],
                withdrawShares[period],
                withdrawAssets[period],
                Math.Rounding.Floor
            );
    }

       
                                                                    
                                           
                                                               
       
    function isPeriodInPayoutWindow(uint256 period) external view returns (bool) {
        return _isPeriodInPayoutWindow(period, currentPeriod());
    }

       
                                                                    
                                                        
       
    function periodConfigurationsLength() public view returns (uint256) {
        return periodConfigurations.length;
    }

       
                                                        
       
    function pause() external onlyRole(PAUSE_ROLE) {
        _pause();
    }

       
                                                          
       
    function unpause() external onlyRole(PAUSE_ROLE) {
        _unpause();
    }

       
                                                                                        
       
    function setActiveIncident(uint256 period, bool active) external onlyRole(INCIDENT_ROLE) {
        hasActiveIncident[period] = active;
        emit ActiveIncidentUpdated(period, active);
    }

       
                                                                                          
                                                                                            
                                                                                              
                                                                                            
                                                                                        
                                                                         
       
    function checkpointTotalAssets() external onlyRole(CHECKPOINT_ROLE) {
        uint256 assets = totalAssets();
        _traceTotalAssets.push(Time.timestamp(), assets);
        emit TotalAssetsCheckpointed(assets);
    }

       
                                                                                                   
                                             
       
    function updateDepositLimit(uint256 newLimit) external onlyRole(DEPOSIT_LIMIT_UPDATE_ROLE) {
        _updateDepositLimit(newLimit);
    }

       
                                                                                      
                                        
                                           
       
    function addPeriodConfiguration(uint48 epoch, uint48 duration) external onlyRole(PERIOD_CONFIGURATION_UPDATE_ROLE) {
        _addPeriodConfiguration(epoch, duration);
    }

       
                                                                         
                                                                                   
       
    function addToBlocklist(address account) external onlyRole(BLOCKLIST_ROLE) notBlocklisted(account) {
        if (account == address(0)) revert InvalidAddress();
        isBlocklisted[account] = true;
        emit AddedToBlocklist(account);
    }

       
                                                                              
                                                                            
       
    function removeFromBlocklist(address account) external onlyRole(BLOCKLIST_ROLE) onlyBlocklisted(account) {
        isBlocklisted[account] = false;
        emit RemovedFromBlocklist(account);
    }

       
                                                                                       
                                                             
       
    function addToPayoutAllowlist(address account) external onlyRole(PAYOUT_ALLOWLIST_ROLE) {
        if (account == address(0)) revert InvalidAddress();
        isPayoutAllowlisted[account] = true;
        emit AddedToPayoutAllowlist(account);
    }

       
                                                                                            
                                        
       
    function removeFromPayoutAllowlist(address account) external onlyRole(PAYOUT_ALLOWLIST_ROLE) {
        isPayoutAllowlisted[account] = false;
        emit RemovedFromPayoutAllowlist(account);
    }

       
                                                                               
                                   
                                                  
                                                   
       
    function transfer(
        address to,
        uint256 shares
    )
        public
        override(ERC20Upgradeable, IERC20)
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(to)
        returns (bool)
    {
        super.transfer(to, shares);

        uint48 ts = Time.timestamp();
        address sender = _msgSender();
        _traceBalanceOf[sender].push(ts, balanceOf(sender));
        _traceBalanceOf[to].push(ts, balanceOf(to));

        return true;
    }

       
                                                                                                             
                                              
                                              
                                                  
                                                   
       
    function transferFrom(
        address from,
        address to,
        uint256 shares
    )
        public
        override(ERC20Upgradeable, IERC20)
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(from)
        notBlocklisted(to)
        returns (bool)
    {
        super.transferFrom(from, to, shares);

        uint48 ts = Time.timestamp();
        _traceBalanceOf[from].push(ts, balanceOf(from));
        _traceBalanceOf[to].push(ts, balanceOf(to));

        return true;
    }

       
                                                                                                  
                                                 
                                                    
                                         
       
    function deposit(
        uint256 assets,
        address receiver
    )
        public
        override
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(receiver)
        nonReentrant
        returns (uint256)
    {
        if (assets == 0) revert InvalidAmount();

        if (_hasActiveIncident()) revert CurrentPeriodHasActiveIncident();

        (uint256 shares, uint256 _totalSupply, uint256 _totalAssets) = _previewTotals(
            assets,
            true,
            Math.Rounding.Floor
        );
                                                                                  
                                                                       
        if (shares == 0) revert InvalidAmount();

        _depositFunds(_msgSender(), receiver, assets, shares, _totalSupply, _totalAssets);

        return shares;
    }

       
                                                                                                                        
                                              
                                                    
                                          
       
    function mint(
        uint256 shares,
        address receiver
    )
        public
        override
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(receiver)
        nonReentrant
        returns (uint256)
    {
        if (shares == 0) revert InvalidAmount();

        if (_hasActiveIncident()) revert CurrentPeriodHasActiveIncident();

        (uint256 assets, uint256 _totalSupply, uint256 _totalAssets) = _previewTotals(
            shares,
            false,
            Math.Rounding.Ceil
        );

        _depositFunds(_msgSender(), receiver, assets, shares, _totalSupply, _totalAssets);

        return assets;
    }

       
                                                                                                             
                                                                                                   
                                                
                                                                        
                                                            
                                                                         
       
    function redeem(
        uint256 shares,
        address receiver,
        address owner
    )
        public
        override
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(owner)
        notBlocklisted(receiver)
        nonReentrant
        returns (uint256)
    {
        if (shares == 0) revert InvalidAmount();

        (uint256 assets, uint256 _totalSupply, uint256 _totalAssets) = _previewTotals(
            shares,
            false,
            Math.Rounding.Floor
        );

        uint256 ownerBalance = _requestWithdraw(assets, shares, receiver, owner);

        _logTrace(owner, ownerBalance, _totalSupply - shares, _totalAssets - assets, true);

        return assets;
    }

       
                                                                                              
                                                                                         
                                        
                                                      
                                                                            
                                                                 
                                                     
       
    function withdraw(
        uint256 assets,
        address receiver,
        address owner
    )
        public
        override
        whenNotPaused
        notBlocklisted(_msgSender())
        notBlocklisted(owner)
        notBlocklisted(receiver)
        nonReentrant
        returns (uint256)
    {
        if (assets == 0) revert InvalidAmount();

        (uint256 shares, uint256 _totalSupply, uint256 _totalAssets) = _previewTotals(assets, true, Math.Rounding.Ceil);

        uint256 ownerBalance = _requestWithdraw(assets, shares, receiver, owner);

        _logTrace(owner, ownerBalance, _totalSupply - shares, _totalAssets - assets, true);

        return shares;
    }

       
                                                              
                                                                               
                                                               
                                                                                                                 
                                                                         
                                                                     
       
    function claimWithdraw(
        uint256 period
    ) external whenNotPaused notBlocklisted(_msgSender()) nonReentrant returns (uint256 assets) {
        if (period >= currentPeriod()) revert InvalidPeriod();

        address sender = _msgSender();
        if (isWithdrawClaimed[period][sender]) revert AlreadyClaimedPeriod(period);

        assets = _convertToAssetsTotals(
            withdrawSharesOf[period][sender],
            withdrawShares[period],
            withdrawAssets[period],
            Math.Rounding.Floor
        );

        if (assets == 0) revert NoWithdrawalAmount(period);

        pendingWithdrawAssets -= assets;
        isWithdrawClaimed[period][sender] = true;

        IERC20(asset()).safeTransfer(sender, assets);

        emit CompleteWithdraw(sender, assets, period);
    }

       
                                                                                
                                           
                                                                             
       
    function rescueSharesFromBlocklisted(
        address from,
        address to
    )
        external
        onlyRole(RESCUER_ROLE)
        onlyBlocklisted(from)
        notBlocklisted(to)
    {
        uint256 rescuedShares = balanceOf(from);
        if( rescuedShares == 0) revert InsufficientShares();

        _transfer(from, to, rescuedShares);

        uint48 ts = Time.timestamp();
        _traceBalanceOf[from].push(ts, 0);
        _traceBalanceOf[to].push(ts, balanceOf(to));

        emit SharesRescuedFromBlocklisted(from, to, rescuedShares);
    }

       
                                                                                            
                                          
                                                                               
                                                   
      
    function rescueWithdrawFromBlocklisted(
        address from,
        address to,
        uint256[] calldata periods
    )
        external
        onlyRole(RESCUER_ROLE)
        onlyBlocklisted(from)
        notBlocklisted(to)
    {
        if (to == address(0)) revert InvalidAddress();

        uint256 len = periods.length;
        if(len == 0 ) revert InvalidArrayLength();

        uint256[] memory rescuedShares = new uint256[](len);
        for (uint256 i = 0; i < len; i++) {
            uint256 _withdrawOf = withdrawSharesOf[periods[i]][from];

            if (isWithdrawClaimed[periods[i]][from]) revert AlreadyClaimedPeriod(periods[i]);
            if (isWithdrawClaimed[periods[i]][to]) revert AlreadyClaimedPeriod(periods[i]);
            if (_withdrawOf == 0) revert NoWithdrawalAmount(periods[i]);

            withdrawSharesOf[periods[i]][to] += _withdrawOf;
            withdrawSharesOf[periods[i]][from] = 0;
            isWithdrawClaimed[periods[i]][from] = true;

            rescuedShares[i] = _withdrawOf;
        }

        emit WithdrawRescuedFromBlocklisted(from, to, periods, rescuedShares);
    }

       
                                                                                                          
                                                    
                                                                                                                 
                                                                                                                  
                                                                                                          
      
                                                                                                                 
                                                               
                                             
                                                                   
                                                                                                     
                                                                                                 
       
    function payout(
        address to,
        uint256 amount,
        uint48 captureTimestamp
    ) external onlyRole(PAYOUT_ROLE) nonReentrant returns (uint256 paidAmount) {
        if (!isPayoutAllowlisted[to]) revert AccountNotAllowlisted();
        if (amount == 0) revert InvalidAmount();

        (uint256 capturePeriod, uint48 capturePeriodStart) = _periodAndStartAt(captureTimestamp);
        uint256 _currentPeriod = currentPeriod();

                                                                                 
                                                                                
        if (!_isPeriodInPayoutWindow(capturePeriod, _currentPeriod)) {
            revert InvalidCapturePeriod();
        }

                                                                                 
                                                                  
        uint256 assetsAtCapturePeriod = totalAssetsAt(capturePeriodStart);
        uint256 currentActiveAssets = totalAssets();

                                                                                            
                                                      
        uint256 capturePeriodWithdrawals = withdrawAssets[capturePeriod + 1];

                                                                                         
                                                                                         
                                                                                      
        uint256 nextPeriodWithdrawals;
        if (_currentPeriod == capturePeriod + 1) {
            nextPeriodWithdrawals = withdrawAssets[capturePeriod + 2];
        }

        uint256 activePayableAmount = currentActiveAssets + capturePeriodWithdrawals + nextPeriodWithdrawals;
        paidAmount = Math.min(amount, Math.min(assetsAtCapturePeriod, activePayableAmount));

                                                                                                
        if (paidAmount > 0) {
            uint256 paidFromActive;
            uint256 paidFromNextWithdrawals;
            uint256 paidFromCaptureWithdrawals;

            if (_currentPeriod == capturePeriod) {
                uint256 payableAmount = currentActiveAssets + capturePeriodWithdrawals;
                paidFromActive = paidAmount.mulDiv(currentActiveAssets, payableAmount);
                paidFromCaptureWithdrawals = paidAmount - paidFromActive;
            } else {
                uint256 payableAmount = currentActiveAssets + capturePeriodWithdrawals + nextPeriodWithdrawals;
                paidFromActive = paidAmount.mulDiv(currentActiveAssets, payableAmount);
                paidFromNextWithdrawals = paidAmount.mulDiv(nextPeriodWithdrawals, payableAmount);
                paidFromCaptureWithdrawals = paidAmount - paidFromActive - paidFromNextWithdrawals;

                if (capturePeriodWithdrawals < paidFromCaptureWithdrawals) {
                    uint256 overflow = paidFromCaptureWithdrawals - capturePeriodWithdrawals;
                    paidFromCaptureWithdrawals = capturePeriodWithdrawals;
                    paidFromNextWithdrawals += overflow;
                }
            }

            _traceTotalAssets.push(Time.timestamp(), currentActiveAssets - paidFromActive);

            withdrawAssets[capturePeriod + 1] = capturePeriodWithdrawals - paidFromCaptureWithdrawals;

            if (paidFromNextWithdrawals > 0) {
                withdrawAssets[capturePeriod + 2] = nextPeriodWithdrawals - paidFromNextWithdrawals;
            }

            pendingWithdrawAssets -= paidFromCaptureWithdrawals + paidFromNextWithdrawals;

            IERC20(asset()).safeTransfer(to, paidAmount);
        }

        emit PayoutExecuted(to, amount, paidAmount, captureTimestamp);
    }

    function _updateDepositLimit(uint256 newLimit) internal {
        if (newLimit == 0) {
            revert InvalidDepositLimit();
        }
        depositLimit = newLimit;
        emit DepositLimitUpdated(newLimit);
    }

    function _depositFunds(
        address caller,
        address receiver,
        uint256 assets,
        uint256 shares,
        uint256 _totalSupply,
        uint256 _totalAssets
    ) private {
        _totalSupply += shares;
        _totalAssets += assets;

        if (_totalAssets > depositLimit) revert DepositLimitExceeded();

        _deposit(caller, receiver, assets, shares);

        _logTrace(receiver, balanceOf(receiver), _totalSupply, _totalAssets, true);
    }

    function _requestWithdraw(
        uint256 assets,
        uint256 shares,
        address receiver,
        address owner
    ) private returns (uint256 ownerBalance) {
        if (receiver == address(0) || owner == address(0)) revert InvalidAddress();

        ownerBalance = balanceOf(owner);
        if (shares > ownerBalance) revert InsufficientShares();
        ownerBalance -= shares;

        address sender = _msgSender();

        uint256 period = currentPeriod() + 1;
        uint256 sharesWithdraw = _convertToSharesTotals(
            assets,
            withdrawShares[period],
            withdrawAssets[period],
            Math.Rounding.Floor
        );
        withdrawAssets[period] += assets;
        withdrawShares[period] += sharesWithdraw;
        withdrawSharesOf[period][receiver] += sharesWithdraw;

        pendingWithdrawAssets += assets;

        if (sender != owner) {
            _spendAllowance(owner, sender, shares);
        }

        _update(owner, address(0), shares);

        emit WithdrawRequest(sender, receiver, owner, period, assets, shares);
    }

    function _previewTotals(
        uint256 assetsOrShares,
        bool isAssets,
        Math.Rounding rounding
    ) private view returns (uint256 amount, uint256 _totalSupply, uint256 _totalAssets) {
        _totalSupply = totalSupply();
        _totalAssets = totalAssets();
        if (isAssets) {
            amount = _convertToSharesTotals(assetsOrShares, _totalSupply, _totalAssets, rounding);
        } else {
            amount = _convertToAssetsTotals(assetsOrShares, _totalSupply, _totalAssets, rounding);
        }
    }

    function _logTrace(
        address owner,
        uint256 balance,
        uint256 _totalSupply,
        uint256 _totalAssets,
        bool isLogAssets
    ) private {
        uint48 ts = Time.timestamp();
        _traceBalanceOf[owner].push(ts, balance);
        _traceTotalSupply.push(ts, _totalSupply);

        if (isLogAssets) _traceTotalAssets.push(ts, _totalAssets);
    }

    function _convertToSharesTotals(
        uint256 assets,
        uint256 totSupply,
        uint256 totAssets,
        Math.Rounding rounding
    ) private view returns (uint256) {
        return assets.mulDiv(totSupply + 10 ** _decimalsOffset(), totAssets + 1, rounding);
    }

    function _convertToAssetsTotals(
        uint256 shares,
        uint256 totSupply,
        uint256 totAssets,
        Math.Rounding rounding
    ) private view returns (uint256) {
        return shares.mulDiv(totAssets + 1, totSupply + 10 ** _decimalsOffset(), rounding);
    }

    function _nowSinceEpoch(uint48 epoch) private view returns (uint48) {
        return _timestampSinceEpoch(Time.timestamp(), epoch);
    }

    function _timestampSinceEpoch(uint48 timestamp, uint48 epoch) private pure returns (uint48) {
        return timestamp - epoch;
    }

    function _addPeriodConfiguration(uint48 newEpoch, uint48 newDuration) private {
        if (newDuration < SMALLEST_PERIOD_DURATION || newDuration % SMALLEST_PERIOD_DURATION != 0)
            revert InvalidPeriodConfigurationDuration();

        uint256 startingPeriod;
        if (periodConfigurations.length > 0) {
            PeriodConfiguration memory currentPC = currentPeriodConfiguration();
            if (currentPC.epoch != periodConfigurations[periodConfigurations.length - 1].epoch)
                revert CurrentPeriodConfigurationNotLast();
            if (newEpoch < nextPeriodEnd() || (newEpoch - currentPC.epoch) % currentPC.duration != 0)
                revert InvalidPeriodConfigurationEpoch();

            startingPeriod = currentPC.startingPeriod + (newEpoch - currentPC.epoch) / currentPC.duration;
        } else {
            if (newEpoch < Time.timestamp()) revert InvalidPeriodConfigurationEpoch();

            startingPeriod = 0;
        }

        PeriodConfiguration memory newPeriod = PeriodConfiguration({
            epoch: newEpoch,
            duration: newDuration,
            startingPeriod: startingPeriod
        });
        periodConfigurations.push(newPeriod);
        emit PeriodConfigurationAdded(newPeriod);
    }

                                                                                                               
                                                                                                                
                                                                                      
    function _hasActiveIncident() internal view returns (bool) {
        uint256 period = currentPeriod();
        return hasActiveIncident[period] || (period > 0 && hasActiveIncident[period - 1]);
    }

                                                                                            
                                                                                          
                                                        
    function _periodAndStartAt(uint48 timestamp) internal view returns (uint256 period, uint48 start) {
        PeriodConfiguration memory pc = periodConfigurationAtTimestamp(timestamp);
        uint48 periodsSinceEpoch = _timestampSinceEpoch(timestamp, pc.epoch) / pc.duration;
        period = pc.startingPeriod + periodsSinceEpoch;
        start = pc.epoch + periodsSinceEpoch * pc.duration;
    }

    function _isPeriodInPayoutWindow(uint256 period, uint256 current) internal pure returns (bool) {
        return current == period || current == period + 1;
    }
}
