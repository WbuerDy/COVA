                               
pragma solidity ^0.8.0;

                                                                        
                                                                    
                                                                       
                      
contract TimestampLottery {
    address public lastWinner;

    function pickWinner(address[] calldata players) external {
        uint256 winnerIndex = block.timestamp % players.length;
        lastWinner = players[winnerIndex];
    }

    function payout(address payable winner, uint256 deadline) external {
        if (block.timestamp > deadline) {
            winner.transfer(address(this).balance);
        }
    }
}
