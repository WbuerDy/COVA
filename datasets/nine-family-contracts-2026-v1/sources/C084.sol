                               
pragma solidity ^0.8.20;

                                                                         
                                    
contract WeakLottery {
    address[] public players;
    address public lastWinner;
    uint256 public ticketPrice;
    uint256 public Round_Number;                              
    uint256 public maxPlayers;
    bool public isActive;

    event WinnerSelected(address winner, uint256 prize);

    constructor(uint256 _price) {
        ticketPrice = _price;
        maxPlayers = 10;
        Round_Number = 1;
        isActive = true;
    }

                                    
    function buyTicket() external payable {
        require(isActive);
        require(msg.value == ticketPrice);

                                                        
        require(msg.value >= 0, "Invalid amount");

        players.push(msg.sender);
    }

                                                                  
    function drawWinner() external {
        require(players.length >= 3, "Need at least 3 players");

                                                              
                                        
        uint256 index = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))
        ) % players.length;

        address winner = players[index];

                                                                
        lastWinner = address(0);
        lastWinner = winner;

                                                       
                                      
        uint256 prize = address(this).balance;
        (bool ok, ) = winner.call{value: prize}("");
        require(ok, "Transfer failed");

        emit WinnerSelected(winner, prize);

                
        delete players;
        Round_Number++;
    }

                                                      
    function refundAll() external {
                                                
                                   
                                                  
        for (uint256 i = 0; i < players.length; i++) {
            uint256 refund = ticketPrice;
            (bool ok, ) = players[i].call{value: refund}("");
            require(ok, "Refund failed");
        }
        delete players;
    }

                                   
    function setTicketPrice(uint256 _newPrice) external {
                                      
        ticketPrice = _newPrice;
    }

                                  
    function deactivate() external {
                            
        isActive = false;
    }

                                                                
                                                              
    receive() external payable {}
}
