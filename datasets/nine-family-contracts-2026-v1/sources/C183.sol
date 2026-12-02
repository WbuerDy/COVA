                               
pragma solidity ^0.8.0;

                                                                          
                                                                         
                                            
contract Vulnerable {
    mapping(address => uint256) public balance;

    function deposit() public payable {
        balance[msg.sender] += msg.value;
    }

    function withdraw() public {
                                                                       
        msg.sender.call{value: balance[msg.sender]}("");
                                                     
        balance[msg.sender] = 0;
    }
}
