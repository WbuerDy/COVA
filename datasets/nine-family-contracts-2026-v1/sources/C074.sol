                               
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

                                                                 
                                                    
                              
                                                                       
                                                                      
                                                                 
                                                                    
                                                                 
                                                                      
                                           
   
                             
                                                                         
                                                      
                                                                     
                                                            
   
                                                                 
                                         
contract VulnerablePayroll {
    mapping(address => uint256) public paidOut;
    IERC20 public immutable token;

    constructor(address _token) {
        token = IERC20(_token);
    }

    function fund() external payable {}

                                                   
    function sendReward(address to, uint256 amount) external {
                                                                       
        to.call{value: amount}("");
        paidOut[to] += amount;
    }

                                                          
    function payInToken(address to, uint256 amount) external {
                                                                       
                                                                      
        token.transfer(to, amount);
        paidOut[to] += amount;
    }
}
