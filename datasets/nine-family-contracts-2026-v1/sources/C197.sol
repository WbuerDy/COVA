                               
pragma solidity 0.8.28;

import {ILottery} from "./ILottery.sol";

                  
                          
                                                                                                  
                                                                                                    
                                                         
contract Lottery is ILottery {
    uint256 public constant TICKET_PRICE = 0.1 ether;
                                               
    uint256 public constant RANGE = 10;

    event Played(address indexed player, uint256 guess, uint256 winningNumber, uint256 prize);

    error WrongTicketPrice();
    error GuessOutOfRange();
    error TransferFailed();

                                                                         
    constructor() payable {}

                                                                                      
    function play(uint256 guess) external payable override {
        if (msg.value != TICKET_PRICE) revert WrongTicketPrice();
        if (guess >= RANGE) revert GuessOutOfRange();

        uint256 winningNumber = _draw(msg.sender);
        uint256 prize = guess == winningNumber ? address(this).balance : 0;
        emit Played(msg.sender, guess, winningNumber, prize);

        if (prize > 0) {
            (bool sent,) = msg.sender.call{value: prize}("");
            if (!sent) revert TransferFailed();
        }
    }

    function _draw(address player) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(block.prevrandao, block.timestamp, player))) % RANGE;
    }
}
