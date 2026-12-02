pragma solidity ^0.8.0;

contract VulnerablePayment {
    mapping(address => uint256) public payments;

    function withdrawAll(address payable[] memory recipients) external {
        for (uint i = 0; i < recipients.length; i++) {
            uint256 amount = payments[recipients[i]];
            payments[recipients[i]] = 0;

                                                                               
            recipients[i].send(amount);
                                                                              
        }
    }

    function unsafeApprove(address token, address spender, uint256 amount) external {
                                                              
        (bool success, ) = token.call(
            abi.encodeWithSignature("approve(address,uint256)", spender, amount)
        );
                                                        
                                                      
    }
}