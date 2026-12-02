                               
pragma solidity ^0.8.20;

                                                                           
                                                                      
                                                                     
                              
                                              
                                         

contract UncheckedCall {
    mapping(address => uint256) public credits;

    function deposit() external payable {
        credits[msg.sender] += msg.value;
    }

                                                             
                                                                               
    function withdraw(address payable recipient, uint256 amount) external {
        require(credits[msg.sender] >= amount, "insufficient");
        credits[msg.sender] -= amount;
        recipient.call{value: amount}("");
    }

                                                                           
                                                               
    function tip(address payable recipient, uint256 amount) external {
        require(credits[msg.sender] >= amount, "insufficient");
        credits[msg.sender] -= amount;
        recipient.send(amount);
    }
}
