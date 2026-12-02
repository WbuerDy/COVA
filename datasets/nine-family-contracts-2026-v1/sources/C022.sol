                               
pragma solidity ^0.8.30;

import {BuyBackBurner} from "./BuyBackBurner.sol";

                     
interface IBalancer {
    enum SwapKind {
        GIVEN_IN,
        GIVEN_OUT
    }

    struct SingleSwap {
        bytes32 poolId;
        SwapKind kind;
        address assetIn;
        address assetOut;
        uint256 amount;
        bytes userData;
    }

    struct FundManagement {
        address sender;
        bool fromInternalBalance;
        address payable recipient;
        bool toInternalBalance;
    }

                                      
    function swap(SingleSwap memory singleSwap, FundManagement memory funds, uint256 limit, uint256 deadline)
        external
        payable
        returns (uint256);
}

                              
interface ISwapRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        int24 tickSpacing;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

                                                                                      
                                                                                                            
                                                          
    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

                               
interface ICLFactory {
                                                                                                                         
                                                                                           
                                                                     
                                                             
                                                       
                                     
    function getPool(address tokenA, address tokenB, int24 tickSpacing) external view returns (address pool);
}

                  
interface IERC20 {
                                                                                  
                                                                                                    
                                   
                                                             
    function approve(address spender, uint256 amount) external returns (bool);
}

                      
interface IOracleBalancer {
                                         
    function balancerVault() external view returns (address);

                                   
    function balancerPoolId() external view returns (bytes32);
}

                                                                                                                  
                                                                                   
contract BuyBackBurnerBalancer is BuyBackBurner {
                                                        
    address public balancerVault;
                                                  
    bytes32 public balancerPoolId;

                                               
                                                          
                                                    
                                          
                                                              
    constructor(address _liquidityManager, address _bridge2Burner, address _treasury, address _swapRouter)
        BuyBackBurner(_liquidityManager, _bridge2Burner, _treasury, _swapRouter)
    {}

                                                    
                                                
                                                     
                                              
                                                
    function _performSwap(address secondToken, uint256 secondTokenAmount, address poolOracle) internal virtual override returns (uint256 olasAmount) {
                                     
        address balVault = IOracleBalancer(poolOracle).balancerVault();

                               
        bytes32 balPoolId = IOracleBalancer(poolOracle).balancerPoolId();

                                                     
        IERC20(secondToken).approve(balVault, secondTokenAmount);

                                                              
        IBalancer.SingleSwap memory singleSwap = IBalancer.SingleSwap(
            balPoolId, IBalancer.SwapKind.GIVEN_IN, secondToken, olas, secondTokenAmount, "0x"
        );
        IBalancer.FundManagement memory fundManagement =
            IBalancer.FundManagement(address(this), false, payable(address(this)), false);

                       
        olasAmount = IBalancer(balVault).swap(singleSwap, fundManagement, 0, block.timestamp);
    }

                                                         
                                                
                                                     
                                        
                                                
    function _performSwap(address secondToken, uint256 secondTokenAmount, int24 tickSpacing)
        internal
        virtual
        override
        returns (uint256 olasAmount)
    {
        IERC20(secondToken).approve(swapRouter, secondTokenAmount);

        ISwapRouter.ExactInputSingleParams memory params = ISwapRouter.ExactInputSingleParams({
            tokenIn: secondToken,
            tokenOut: olas,
            tickSpacing: tickSpacing,
            recipient: address(this),
            deadline: block.timestamp,
            amountIn: secondTokenAmount,
            amountOutMinimum: 1,
            sqrtPriceLimitX96: 0
        });

                      
        olasAmount = ISwapRouter(swapRouter).exactInputSingle(params);
    }

                                       
                                           
    function _initialize(bytes memory payload) internal virtual override {
        address[] memory accounts;
        (accounts, balancerPoolId, maxSlippage) = abi.decode(payload, (address[], bytes32, uint256));

        olas = accounts[0];
        nativeToken = accounts[1];
        oracle = accounts[2];
        balancerVault = accounts[3];
    }

                                                                                        
                                       
                                      
                                        
                             
    function getV3Pool(address factory, address[] memory tokens, int24 tickSpacing)
        public
        view
        virtual
        override
        returns (address)
    {
        return ICLFactory(factory).getPool(tokens[0], tokens[1], tickSpacing);
    }
}
