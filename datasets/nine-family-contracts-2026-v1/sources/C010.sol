                               
pragma solidity ^0.8.25;

                                              
                                                                                        
                                                                                       
                                                                            
                                                                           
                                                                                

                                                                              
contract UncheckedMath {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        unchecked {
                                                                              
            balances[msg.sender] += msg.value;
        }
    }

                                                        
                                                                                
    function withdraw(uint256 _amount) external {
        unchecked {
            balances[msg.sender] -= _amount;                  
        }
    }

                                                                   
    function unsafeCast(uint256 value) external pure returns (uint8) {
        return uint8(value);                                      
    }
}

                                                      
                                                                  
contract OverflowExample {
                                                            
    function overflow() external pure returns (uint256) {
        unchecked {
            uint256 max = type(uint256).max;
            return max + 1;             
        }
    }

                                                       
    function underflow() external pure returns (uint256) {
        unchecked {
            uint256 zero = 0;
            return zero - 1;                             
        }
    }
}
