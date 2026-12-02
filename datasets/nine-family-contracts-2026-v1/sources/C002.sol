                               
pragma solidity ^0.8.0;

interface IUniswapV2Router {
    function swapExactTokensForTokens(uint, uint, address[] calldata, address, uint) external returns (uint[] memory);
}

contract FrontRunDEXArbitrage {
    IUniswapV2Router public router;
    address[] public path;

    constructor(address _router, address[] memory _path) {
        router = IUniswapV2Router(_router);
        path = _path;
    }

    function swap(uint256 amountIn) external {
        router.swapExactTokensForTokens(
            amountIn,
            0,                          
            path,
            msg.sender,
            block.timestamp
        );
    }
}