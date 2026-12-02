                               
pragma solidity ^0.8.0;

                                                             
                                                                 
                                                                
                                          
contract UncheckedCall {
    function sendEth(address payable dest, uint256 amount) public {
        dest.call{value: amount}("");                              
    }

    receive() external payable {}
}
