                               
pragma solidity ^0.8.25;

                                                         
                                                                        
                                                                          
                                                                                    
                                                               
contract UncheckedAuction {
    address public highestBidder;
    uint256 public highestBid;
    bool public ended;

                                                                
                                                               
    function bid() external payable {
        require(!ended, "Auction ended");
        require(msg.value > highestBid, "Bid too low");

        if (highestBidder != address(0)) {
                                                                    
            payable(highestBidder).send(highestBid);
        }

        highestBidder = msg.sender;
        highestBid = msg.value;
    }

    function endAuction() external {
        ended = true;
    }
}
