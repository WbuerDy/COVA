                               
pragma solidity ^0.8.20;

import "./IRewardToken.sol";

                          
                                                                                
                                                                            
                                          
                                                                               
                                                                    
                                                                   
                                                                   
contract VulnerableVault {
                                                                            
             
                                                                            
    event Deposited(address indexed staker, uint256 amount);
    event Withdrawn(address indexed staker, uint256 amount);
    event OwnerChanged(address indexed newOwner);
    event RewardPaid(address indexed winner, uint256 amount);

                                                                            
            
                                                                            
    address public owner;

                                                                          
                                                                      
    IRewardToken public rewardToken;

    mapping(address => uint256) public balances;

    uint256 public totalStaked;
    address[] public stakers;

    uint256 public lastRewardTime;
    uint256 public constant REWARD_INTERVAL = 1 days;
    uint256 public constant REWARD_AMOUNT = 100;

                                                                           
    constructor(address _rewardToken) {
        owner = msg.sender;
        rewardToken = IRewardToken(_rewardToken);
        lastRewardTime = block.timestamp;
    }

                                                                       
                                                                          
                                                                        
    modifier onlyOwner() {
        require(tx.origin == owner, "not owner");
        _;
    }

                                           
                                                                          
                                                                         
                                                           
    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        stakers.push(msg.sender);
        balances[msg.sender] += msg.value;
        totalStaked += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

                                                                
                                                                             
                                                                          
                                                                             
                                                                         
                                                                        
                                                                         
                                          
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");

        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "transfer failed");

        unchecked {
            balances[msg.sender] -= amount;
            totalStaked -= amount;
        }

        emit Withdrawn(msg.sender, amount);
    }

                                                             
    receive() external payable {
        stakers.push(msg.sender);
        balances[msg.sender] += msg.value;
        totalStaked += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

                                                                   
                                                                        
                                                                     
                                                                           
                                                                       
                                                        
    function pickWinner() external {
        require(block.timestamp >= lastRewardTime + REWARD_INTERVAL, "too soon");
        require(stakers.length > 0, "no stakers");

        uint256 rand = uint256(
            keccak256(abi.encodePacked(block.timestamp, blockhash(block.number - 1), stakers.length))
        );
        uint256 winnerIndex = rand % stakers.length;
        address winner = stakers[winnerIndex];

        lastRewardTime = block.timestamp;

        rewardToken.transfer(winner, REWARD_AMOUNT);
        emit RewardPaid(winner, REWARD_AMOUNT);
    }

                                          
                                                                           
    function setOwner(address newOwner) external {
        owner = newOwner;
        emit OwnerChanged(newOwner);
    }

                                                                   
                                                                              
                                                                            
    function emergencyWithdraw(address payable to) external {
        uint256 bal = address(this).balance;
        (bool sent, ) = to.call{value: bal}("");
        require(sent, "rescue failed");
    }
}
