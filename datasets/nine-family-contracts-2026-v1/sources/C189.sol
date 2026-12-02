                               
pragma solidity 0.8.24;

                                       
                                                                  
                                                                            
                                                                      
contract InsecureLottery {
    uint256 public constant TICKET = 0.1 ether;

    constructor() payable {}

    function play(uint256 guess) external payable {
        require(msg.value == TICKET, "pay 0.1 ether");
        uint256 winning = uint256(
            keccak256(abi.encodePacked(block.timestamp, block.prevrandao, msg.sender))
        ) % 10;
        if (guess == winning) {
            (bool ok, ) = msg.sender.call{value: address(this).balance}("");
            require(ok, "payout failed");
        }
    }
}
