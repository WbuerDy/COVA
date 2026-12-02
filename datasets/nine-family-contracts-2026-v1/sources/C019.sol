pragma solidity ^0.8.0;

contract VulnerableAuction {
    address public highestBidder;
    uint256 public highestBid;
    uint256 public auctionEnd;

    constructor(uint256 duration) {
        auctionEnd = block.timestamp + duration;
    }

    function bid() external payable {
        require(block.timestamp < auctionEnd, 'Auction ended');
        require(msg.value > highestBid, 'Bid too low');

        if (highestBidder != address(0)) {
            payable(highestBidder).transfer(highestBid);
        }

        highestBidder = msg.sender;
        highestBid = msg.value;
    }

    function finalize() external {
                                                                                   
        require(block.timestamp >= auctionEnd, 'Not ended');
        payable(highestBidder).transfer(address(this).balance);
    }
}