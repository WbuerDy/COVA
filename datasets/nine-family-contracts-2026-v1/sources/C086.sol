                                        
pragma solidity 0.8.28;

                                 
                                 
                                                                                                     
                                                                         
contract TimestampLastBuyerGame {
                                                                     
    uint256 public constant MIN_BUY_IN = 1 ether;

                                                                       
    address public lastBuyer;

                                                       
    uint256 public lastBuyTimestamp;

                                                                           
    uint256 public immutable cooldownSeconds;

                                                             
    event BuyIn(address indexed buyer, uint256 amount, uint256 timestamp);

                                                
    event PotClaimed(address indexed winner, uint256 amount);

    constructor(uint256 cooldownDurationSeconds) {
        require(cooldownDurationSeconds > 0, "Cooldown must be greater than zero");
        cooldownSeconds = cooldownDurationSeconds;
    }

                                                                                      
    function buyIn() external payable {
        require(msg.value >= MIN_BUY_IN, "Buy-in too small");

        lastBuyer = msg.sender;
        lastBuyTimestamp = block.timestamp;

        emit BuyIn(msg.sender, msg.value, block.timestamp);
    }

                                                                            
                                                                                                   
    function claimPot() external {
        require(msg.sender == lastBuyer, "Only last buyer");

                        
                                                                                
                                                             
                                                                               
                                                                         
        require(
            block.timestamp >= lastBuyTimestamp + cooldownSeconds,
            "Cooldown not finished"
        );

        uint256 amount = address(this).balance;
        require(amount > 0, "Pot is empty");

        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Ether transfer failed");

        emit PotClaimed(msg.sender, amount);
    }

                                                             
    function potBalance() external view returns (uint256) {
        return address(this).balance;
    }
}
