                                        
pragma solidity 0.8.28;

                          
                                 
                                                                                       
                                                            
                                                                         
contract VulnerableVault {
                                                         
    mapping(address account => uint256 amount) public balances;

                                                   
    event Deposited(address indexed account, uint256 amount);

                                                    
    event Withdrawn(address indexed account, uint256 amount);

                                                                           
    function deposit() external payable {
                                                                                   
        require(msg.value > 0, "Deposit must be greater than zero");

                                                             
        balances[msg.sender] += msg.value;

                                                                      
        emit Deposited(msg.sender, msg.value);
    }

                                                                    
                                                                              
    function withdraw(uint256 amount) external {
                                                                   
        require(amount > 0, "Amount must be greater than zero");

                                                                
                                                                          
                                                                            
        uint256 currentBalance = balances[msg.sender];

                                                                     
        require(currentBalance >= amount, "Insufficient balance");

                        
                                                                                   
                                                                                              
                                                                          
        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Ether transfer failed");

                                                                                   
                                                                             
                                                                                           
        balances[msg.sender] = currentBalance - amount;

                                                                               
        emit Withdrawn(msg.sender, amount);
    }

                                                                   
    function vaultBalance() external view returns (uint256) {
                                                                          
                                                    
        return address(this).balance;
    }
}
