                               
pragma solidity 0.8.30;

import {
    AccessControlUpgradeable
} from "openzeppelin-contracts-upgradeable/contracts/access/AccessControlUpgradeable.sol";
import {EnumerableSet} from "openzeppelin-contracts/contracts/utils/structs/EnumerableSet.sol";
import {ICollateralManager} from "./interface/ICollateralManager.sol";
import {IController} from "./interface/IController.sol";
import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IERC4626} from "openzeppelin-contracts/contracts/interfaces/IERC4626.sol";
import {ISwapModule} from "./interface/ISwapModule.sol";
import {Math} from "openzeppelin-contracts/contracts/utils/math/Math.sol";
import {ReentrancyGuardTransient} from "openzeppelin-contracts/contracts/utils/ReentrancyGuardTransient.sol";
import {SafeERC20} from "openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol";
import {UUPSUpgradeable} from "openzeppelin-contracts/contracts/proxy/utils/UUPSUpgradeable.sol";

                             
                                                                                         
                                                                                              
                                                                                                 
                                                                          
                                                                              
   
                                                                                                     
                                                                   
                                                                    
                                                                     
   
                                             
                                              
                                                              
   
                                                                                                                  
                                                                                  
                                                                                       
   
                                                                                    
contract CollateralManager is ICollateralManager, UUPSUpgradeable, AccessControlUpgradeable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;
    using EnumerableSet for EnumerableSet.AddressSet;

                                                                                                   

                                                       
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");

                                                                           
    bytes32 public constant CURATOR_ROLE = keccak256("CURATOR_ROLE");

                                                                             
    bytes32 public constant REBALANCER_ROLE = keccak256("REBALANCER_ROLE");

                                                                   
    bytes32 public constant GATEKEEPER_ROLE = keccak256("GATEKEEPER_ROLE");

                                                                                         
    bytes32 public constant CAP_ADJUSTER_ROLE = keccak256("CAP_ADJUSTER_ROLE");

                                                                                                   

                                                        
    address public controller;

                                                                        
    address public swapModule;

                                                                 
    address public revenueModule;

                                              
    ManagerPauseStatus public pauseStatus;

                                                        
                                                                                 
    mapping(address => IERC4626) public vaults;

                                                      
    mapping(address => uint256) public pendingRevenue;

                                                                             
    mapping(address => uint256) public lastTotalAssets;

                                                                         
    mapping(address => uint256) public rebalanceCap;

                                                                                                 
    mapping(address => uint256) public swapCap;

                                                                         
                                             
                                      
                                             
                                              
    mapping(address => mapping(address => uint256)) public minSwapPrice;

                                                     
    EnumerableSet.AddressSet internal collaterals;

                                                                                                   

                                   
    modifier nonZeroAddress(address addr) {
        if (addr == address(0)) revert NonZeroAddress();
        _;
    }

                                         
    modifier notPaused() {
        if (pauseStatus == ManagerPauseStatus.FMLPause) revert FMLPause();
        _;
    }

                                                   
    modifier onlyRevenueModule() {
        if (msg.sender != revenueModule) revert OnlyRevenueModule();
        _;
    }

                                                             
    constructor() {
        _disableInitializers();
    }

                                          
                                                       
                                                          
    function initialize(address controller_, address owner_) external initializer nonZeroAddress(controller_) {
        controller = controller_;
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, owner_);
    }

                                                                                                   

                                                            
                                                       
                                              
    function addCollateral(address collateral, address vault)
        external
        nonReentrant
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonZeroAddress(collateral)
        nonZeroAddress(vault)
    {
        if (address(vaults[collateral]) != address(0)) revert CollateralAlreadySupported();
        if (IERC4626(vault).asset() != collateral) revert IncompatibleCollateralVault();
        IERC20(collateral).forceApprove(controller, type(uint256).max);
        IERC20(collateral).forceApprove(vault, type(uint256).max);
        vaults[collateral] = IERC4626(vault);
        lastTotalAssets[collateral] = _totalAssets(IERC4626(vault));
        collaterals.add(collateral);
        emit CollateralAdded(collateral, vault);
    }

                                                                 
                                                                          
                                                                                                  
                                              
    function removeCollateral(address collateral) external onlyRole(DEFAULT_ADMIN_ROLE) {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        IERC20(collateral).forceApprove(controller, 0);
        IERC20(collateral).forceApprove(address(vault), 0);
        lastTotalAssets[collateral] = 0;
        collaterals.remove(collateral);
        delete vaults[collateral];
        emit CollateralRemoved(collateral, address(vault));
    }

                                                                 
                                                                       
                                                 
                                               
                                                
    function redeemLegacyShares(IERC4626 vault, uint256 shares) external nonReentrant onlyRole(DEFAULT_ADMIN_ROLE) {
        address collateral = vault.asset();
        if (address(vaults[collateral]) != address(0)) revert CollateralAlreadySupported();
        vault.redeem(shares, address(this), address(this));
        emit LegacySharesRedeemed(address(vault), shares);
    }

                                                                                 
                                                   
    function updateController(address newController)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonZeroAddress(newController)
    {
        IERC20 token;
        address previousController = controller;
        for (uint16 i = 0; i < collaterals.length(); ++i) {
            token = IERC20(collaterals.at(i));
            token.forceApprove(previousController, 0);
            token.forceApprove(newController, type(uint256).max);
        }
        controller = newController;
        emit ControllerUpdated(newController);
    }

                                     
                                            
    function setSwapModule(address newSwapModule) external onlyRole(DEFAULT_ADMIN_ROLE) nonZeroAddress(newSwapModule) {
        swapModule = newSwapModule;
        emit SwapModuleUpdated(newSwapModule);
    }

                                        
                                                  
    function setRevenueModule(address newRevenueModule)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonZeroAddress(newRevenueModule)
    {
        revenueModule = newRevenueModule;
        emit RevenueModuleUpdated(newRevenueModule);
    }

                                                                                                   

                                                 
                                      
    function setPauseStatus(ManagerPauseStatus status) external onlyRole(GATEKEEPER_ROLE) {
        pauseStatus = status;
        emit PauseStatusChanged(status);
    }

                                                                                        
                                                         
                                                            
    function setRebalanceCap(address collateral, uint256 amount) external onlyRole(CAP_ADJUSTER_ROLE) {
        rebalanceCap[collateral] = amount;
        emit RebalanceCapChanged(collateral, amount);
    }

                                                       
                                                             
                                                                                    
                                                              
                                      
    function setSwapCap(address collateral, uint256 newSwapCap) external onlyRole(CAP_ADJUSTER_ROLE) {
        swapCap[collateral] = newSwapCap;
        emit SwapCapUpdated(collateral, newSwapCap);
    }

                                                                                        
                                               
                                                          
                                                          
    function setMinSwapPrice(address srcToken, address dstToken, uint256 minAmount)
        external
        onlyRole(CAP_ADJUSTER_ROLE)
    {
        minSwapPrice[srcToken][dstToken] = minAmount;
        emit MinSwapPriceUpdated(srcToken, dstToken, minAmount);
    }

                                                  
    function rescueEther() external onlyRole(ADMIN_ROLE) {
                                                       
        (bool success,) = msg.sender.call{value: address(this).balance}("");
        if (!success) revert RescueEtherFailed();
    }

                                                                                
                                                                 
                                             
                                                                                            
    function rescueToken(address token, address to) external onlyRole(DEFAULT_ADMIN_ROLE) nonZeroAddress(to) {
                               
        if (address(vaults[token]) != address(0)) revert InvalidRescueToken();
                                 
        IERC4626 vault;
        uint256 length = collaterals.length();
        for (uint16 i = 0; i < length; ++i) {
            vault = vaults[collaterals.at(i)];
            if (address(vault) == token) revert InvalidRescueToken();
        }
        IERC20(token).safeTransfer(to, IERC20(token).balanceOf(address(this)));
    }

                                                                                                   

                                      
    function getRevenue(address collateral) external view returns (uint256 revenue) {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        revenue = _getRevenue(collateral, vault);
    }

                                      
    function getVaultAssets(address collateral) external view returns (uint256 assets) {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        assets = _totalAssets(vault);
    }

                                      
    function deposit(address collateral, uint256 amount, uint256 minShares)
        external
        nonReentrant
        notPaused
        onlyRole(CURATOR_ROLE)
    {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        pendingRevenue[collateral] = _getRevenue(collateral, vault);
                                                      
        uint256 shares = vault.deposit(amount, address(this));
        if (shares < minShares) revert InsufficientSharesReceived();
        lastTotalAssets[collateral] = _totalAssets(vault);
        emit Deposit(collateral, amount);
    }

                                      
    function withdraw(address collateral, uint256 amount, uint256 maxShares)
        external
        nonReentrant
        notPaused
        onlyRole(CURATOR_ROLE)
    {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        pendingRevenue[collateral] = _getRevenue(collateral, vault);
                                                      
        uint256 shares = vault.withdraw(amount, address(this), address(this));
        if (shares > maxShares) revert ExcessiveSharesRedeemed();
        lastTotalAssets[collateral] = _totalAssets(vault);
        emit Withdraw(collateral, amount);
    }

                                      
    function withdrawRevenue(address collateral, uint256 amount) external nonReentrant notPaused onlyRevenueModule {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        uint256 revenue = _getRevenue(collateral, vault);
        if (amount > revenue) revert ExceedsPendingRevenue();
        IERC20(collateral).safeTransfer(msg.sender, amount);
        pendingRevenue[collateral] = revenue - amount;
        lastTotalAssets[collateral] = _totalAssets(vault);
        emit RevenueWithdraw(collateral, amount);
    }

                          
    function convertRevenue(address collateral, uint256 amount) external notPaused onlyRole(REBALANCER_ROLE) {
        IERC4626 vault = vaults[collateral];
        if (address(vault) == address(0)) revert CollateralNotSupported();
        uint256 revenue = _getRevenue(collateral, vault);
        if (revenue < amount) revert ExceedsPendingRevenue();
        pendingRevenue[collateral] = revenue - amount;
        lastTotalAssets[collateral] = _totalAssets(vault);
        emit RevenueConverted(collateral, amount);
    }

                                      
    function rebalance(address collateral, uint256 amount) external notPaused onlyRole(REBALANCER_ROLE) {
        if (amount > rebalanceCap[collateral]) revert ExceedsRebalanceCap();
        rebalanceCap[collateral] -= amount;
        IERC20(collateral).safeTransfer(IController(controller).custodian(), amount);
        emit Rebalance(collateral, amount);
    }

                                      
    function swap(bytes calldata parameters, bytes calldata data)
        external
        nonReentrant
        notPaused
        onlyRole(CURATOR_ROLE)
    {
                                       
        ISwapModule.SwapParameters memory params = abi.decode(parameters, (ISwapModule.SwapParameters));
        if (address(vaults[params.srcToken]) == address(0)) revert CollateralNotSupported();
        if (address(vaults[params.dstToken]) == address(0)) revert CollateralNotSupported();

                            
        uint256 srcTokenCap = swapCap[params.srcToken];
        uint256 dstTokenCap = swapCap[params.dstToken];
        if (params.amount > srcTokenCap) revert SwapCapExceededSrc();
        if (params.minReturnAmount > dstTokenCap) revert SwapCapExceededDst();

                                                        
        uint256 minAmountPerToken = minSwapPrice[params.srcToken][params.dstToken];
        uint256 srcDecimals = 10 ** IERC20Metadata(params.srcToken).decimals();
                                                              
        uint256 minAmountOut = Math.mulDiv(params.amount, minAmountPerToken, srcDecimals);
        if (params.minReturnAmount < minAmountOut) revert InsufficientSwapPrice();

                              
        uint256 balanceBefore = IERC20(params.dstToken).balanceOf(address(this));

                                              
                                                      
        IERC20(params.srcToken).safeTransfer(swapModule, params.amount);
                                                                         
        ISwapModule(swapModule).swap(parameters, data);

                                         
        uint256 balanceAfter = IERC20(params.dstToken).balanceOf(address(this));
        uint256 actualOut = balanceAfter - balanceBefore;
        if (actualOut < params.minReturnAmount) revert InsufficientAmountReceived();
        if (actualOut > dstTokenCap) revert SwapCapExceededDst();

                                          
        swapCap[params.srcToken] = srcTokenCap - params.amount;
        swapCap[params.dstToken] = dstTokenCap - actualOut;
        emit Swap(params.srcToken, params.dstToken, params.amount, actualOut);
    }

                                                                                                   

                                                                                     
                                                        
                                                    
    function _totalAssets(IERC4626 vault) internal view returns (uint256 totalAssets) {
        totalAssets = vault.convertToAssets(vault.balanceOf(address(this)));
    }

                                                           
                                                                                   
                                                       
                                                   
    function _getRevenue(address collateral, IERC4626 vault) internal view returns (uint256 revenue) {
        uint256 previousRevenue = pendingRevenue[collateral];
        uint256 totalAssets = _totalAssets(vault);
        uint256 lastTotal = lastTotalAssets[collateral];
        if (totalAssets > lastTotal) {
            uint256 gain = totalAssets - lastTotal;
            revenue = previousRevenue + gain;
        } else if (totalAssets < lastTotal) {
            uint256 loss = lastTotal - totalAssets;
            revenue = loss >= previousRevenue ? 0 : previousRevenue - loss;
        } else {
            revenue = previousRevenue;
        }
    }

                                                                                        
                                                           
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(DEFAULT_ADMIN_ROLE) {}
}
