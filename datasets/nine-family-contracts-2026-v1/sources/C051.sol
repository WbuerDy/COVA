                               
pragma solidity ^0.8.25;

                                                             
                                                                 
                              
                                                   
                                                
                                                  
                                                                             
                                                                   
contract VulnerableSwap {
    uint256 public reserveETH;
    uint256 public reserveToken;

    constructor() payable {
        reserveETH = msg.value;
        reserveToken = 1000000e18;
    }

                                                                                          
                                                                                      
                              
    function swapETHForToken() external payable returns (uint256 tokenOut) {
        tokenOut = (msg.value * reserveToken) / (reserveETH + msg.value);
        reserveETH += msg.value;
        reserveToken -= tokenOut;
                                                             
    }

                                                          
    function swapTokenForETH(uint256 tokenIn) external returns (uint256 ethOut) {
        ethOut = (tokenIn * reserveETH) / (reserveToken + tokenIn);
        reserveToken += tokenIn;
        reserveETH -= ethOut;
                                                          
    }
}
