                                        
pragma solidity 0.8.28;

                               
                                 
                                                                                                              
                                                                         
contract UncheckedRewardVault {
                                                                            
    uint256 public constant CREDIT_PER_WEI = 1e18;

                                                                  
    mapping(address account => uint256 amount) public rewardCredits;

                                                                       
    event Deposited(address indexed account, uint256 weiAmount, uint256 mintedCredits);

                                                            
    event Redeemed(address indexed account, uint256 burnedCredits, uint256 weiAmount);

                                                                              
    function deposit() external payable {
        require(msg.value > 0, "Deposit must be greater than zero");

        uint256 mintedCredits = msg.value * CREDIT_PER_WEI;

                                                                             
        rewardCredits[msg.sender] += mintedCredits;

        emit Deposited(msg.sender, msg.value, mintedCredits);
    }

                                          
                                                                                               
                                                                   
    function redeem(uint256 creditAmount) external {
        require(creditAmount > 0, "Credit amount must be greater than zero");

        uint256 weiAmount = creditAmount / CREDIT_PER_WEI;
        require(weiAmount > 0, "Credit amount too small");
        require(address(this).balance >= weiAmount, "Vault lacks Ether");

                        
                                                                         
                                                                               
                                                                                       
                                                         
        unchecked {
            rewardCredits[msg.sender] -= creditAmount;
        }

        (bool success, ) = payable(msg.sender).call{value: weiAmount}("");
        require(success, "Ether transfer failed");

        emit Redeemed(msg.sender, creditAmount, weiAmount);
    }

                                                               
    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }
}
