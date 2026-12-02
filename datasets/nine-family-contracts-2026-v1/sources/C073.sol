                               
pragma solidity ^0.8.0;

                  
                                                 
contract Payouts {
    mapping(address => uint256) public credits;

    function credit(address who) external payable {
        credits[who] += msg.value;
    }

                                                                              
                                                          
    function payout(address payable who) external {
        uint256 amount = credits[who];
        credits[who] = 0;
        who.call{value: amount}("");
    }

                                                         
    function refund(address payable who, uint256 amount) external {
        who.send(amount);
    }
}
