                               
pragma solidity 0.8.24;

                                           
                                                                      
                                                                         
                                                                        
contract UncheckedSendPayout {
    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        payable(msg.sender).send(amount);
    }
}
