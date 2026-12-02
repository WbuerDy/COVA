                               

pragma solidity 0.8.30;

import {AccessControlEnumerableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlEnumerableUpgradeable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

import {IL1ERC20GatewayValidium} from "./IL1ERC20GatewayValidium.sol";
import {IScrollMessengerValidium} from "./IScrollMessengerValidium.sol";

import {IUSX} from "../interfaces/IUSX.sol";
import {PrivateGatewayCloak} from "./PrivateGatewayCloak.sol";

                        
                                                    
contract USXRebalancer is
    AccessControlEnumerableUpgradeable,
    ReentrancyGuardUpgradeable
{
    using EnumerableSet for EnumerableSet.AddressSet;
    using SafeERC20 for IERC20;

               
               
                

               
               
                

                                                      
    error ErrorInsufficientUSDCBalance();

                                                         
    error ErrorSwapRouterNotSupported();

                                        
    error ErrorSwapFailed();

                                                    
    error ErrorInsufficientUSXAmount();

                  
                  
                   

                                                           
    bytes32 public constant REBALANCE_ROLE = keccak256("REBALANCE_ROLE");

                                                       
    uint256 private constant GAS_LIMIT = 1000000;

                            
                            
                             

                                             
    address public immutable USDC;

                                            
    address public immutable USX;

                                                          
    address public immutable erc20Gateway;

                
                
                 

                                                           
                                              
                                                                              
    struct EncryptedReceiver {
        bytes receiver;
        uint256 keyId;
    }

                          
                          
                           

                                                  
    EnumerableSet.AddressSet private supportedSwapRouters;

                                                         
    mapping(address => address) private spenders;

                    
                    
                     

                                                    
                                                                           
                                                  
                                                
                                                                       
    constructor(address _USDC, address _USX, address _erc20Gateway) {
        _disableInitializers();

        USDC = _USDC;
        USX = _USX;
        erc20Gateway = _erc20Gateway;
    }

                                        
                                                            
    function initialize(address initialAdmin) external initializer {
        __Context_init();
        __ERC165_init();
        __AccessControl_init();
        __AccessControlEnumerable_init();
        __ReentrancyGuard_init();

        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
    }

                                        
    receive() external payable {}

                              
                              
                               

                                                  
                                                      
    function getSupportedSwapRouters()
        external
        view
        returns (address[] memory swapRouters)
    {
        swapRouters = new address[](supportedSwapRouters.length());
        for (uint256 i = 0; i < supportedSwapRouters.length(); i++) {
            swapRouters[i] = supportedSwapRouters.at(i);
        }
    }

                                  
                                  
                                   

                                                                
                                                    
    function rebalanceByMinting(
        uint256 amountUSDC,
        EncryptedReceiver memory usxReceiver
    ) external onlyRole(REBALANCE_ROLE) nonReentrant {
        uint256 usdcBalance = IERC20(USDC).balanceOf(address(this));
        if (usdcBalance < amountUSDC) revert ErrorInsufficientUSDCBalance();

                             
        uint256 minted = IUSX(USX).balanceOf(address(this));
        IERC20(USDC).forceApprove(USX, amountUSDC);
        IUSX(USX).mintUSX(address(this), amountUSDC);
        minted = IUSX(USX).balanceOf(address(this)) - minted;

        _transferUSX(minted, usxReceiver);
    }

                                                            
                                                    
                                                        
                                             
                                                                   
    function rebalanceBySwapping(
        uint256 amountUSDC,
        address swapRouter,
        bytes memory swapData,
        EncryptedReceiver memory usxReceiver
    ) external payable nonReentrant {
        uint256 usdcBalance = IERC20(USDC).balanceOf(address(this));
        if (usdcBalance < amountUSDC) revert ErrorInsufficientUSDCBalance();

                                
        uint256 usxBefore = IERC20(USX).balanceOf(address(this));
        IERC20(USDC).forceApprove(spenders[swapRouter], amountUSDC);
        (bool success, ) = swapRouter.call{value: msg.value}(swapData);
        if (!success) revert ErrorSwapFailed();
        uint256 usxAfter = IERC20(USX).balanceOf(address(this));
        uint256 usxAmount = usxAfter - usxBefore;

        if (usxAmount < amountUSDC * 10 ** 12) {
            revert ErrorInsufficientUSXAmount();
        }

        _transferUSX(usxAmount, usxReceiver);
    }

                             
                             
                              

                                                  
                                                                                           
                                                         
                                                      
    function withdrawTokens(
        address token,
        address receiver,
        uint256 amount
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (token == address(0)) {
            Address.sendValue(payable(receiver), amount);
        } else {
            IERC20(token).safeTransfer(receiver, amount);
        }
    }

                                                  
                                                                  
                                                           
                                                               
    function updateSupportedSwapRouter(
        address swapRouter,
        address spender,
        bool isSupported
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (isSupported) {
            supportedSwapRouters.add(swapRouter);
            spenders[swapRouter] = spender;
        } else {
            supportedSwapRouters.remove(swapRouter);
            delete spenders[swapRouter];
        }
    }

                           
                           
                            

                                                                               
                                                      
                                                                   
    function _transferUSX(
        uint256 amountUSX,
        EncryptedReceiver memory usxReceiver
    ) internal {
                                                                   
        IERC20(USX).forceApprove(erc20Gateway, amountUSX);
        IL1ERC20GatewayValidium(erc20Gateway).depositERC20(
            USX,
            usxReceiver.receiver,
            amountUSX,
            GAS_LIMIT,
            usxReceiver.keyId
        );
    }
}
