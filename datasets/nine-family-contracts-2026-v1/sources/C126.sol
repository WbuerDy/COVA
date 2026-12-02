                                      
pragma solidity ^0.8.30;
                               
          
          
         
                                  
                   
                    
                  
         
            
            
                       
              
                               
                                
           
         
           
          
                        

                           
                         
                                                         
                                         

contract SimpleLottery {
                      
    address payable[] public players;
    address public recentWinner;
    uint256 public entranceFee;
    uint256 public lotteryStartTime;
    uint256 public lotteryDuration;

            
    event playerEntred(address indexed players);
    event winnerPicked(address indexed Winner , uint256 amount);

            
    error NotEnoughETHEntered();
    error NoPlayers();
    error LotteryNotEnded();

                  
    constructor(uint256 _entranceFee , uint256 _duration) {
        entranceFee = _entranceFee;
        lotteryDuration = _duration;
        lotteryStartTime = block.timestamp;
    }

                                    
    function enterLottery() external payable {
        if(msg.value < entranceFee) {
            revert NotEnoughETHEntered();
        }
        players.push(payable(msg.sender));
        emit playerEntred(msg.sender);
    }
                                
    function pickWinner() external {
        if (players.length == 0) {
            revert NoPlayers();
        }

        if (block.timestamp < lotteryStartTime + lotteryDuration) {
            revert LotteryNotEnded();
        }
                                                            
                                                          
          
                                                      
       uint256 randomNumber = uint256(keccak256(abi.encodePacked(
        block.prevrandao,
        block.timestamp,
        players.length
       )));
       uint256 winnerIndex = randomNumber % players.length;
        address payable winner = players[winnerIndex];
        recentWinner = winner;

        uint256 prizeamount = address(this).balance;

                           
        players = new address payable[](0);
        lotteryStartTime = block.timestamp;

                          
        (bool success,) = winner.call{value: prizeamount}("");
        require(success, "transfer failed");

        emit winnerPicked(winner, prizeamount);
    }

                                                  
    function getPlayers() external view returns (address payable[] memory) {
        return players;
    }
    function getPlayerCount() external view returns (uint256) {
        return players.length;
    }

    function getbalance() external view returns (uint256) {
        return address(this).balance;
    }
}   
