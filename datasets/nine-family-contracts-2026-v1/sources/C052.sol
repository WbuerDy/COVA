                               
pragma solidity ^0.8.20;

                                         
                                                                      
contract VulnerableCrossFunctionReentrancy {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

                                                             
                                                                                                
    function withdrawAll() external {
        uint256 bal = balances[msg.sender];
        require(bal > 0, "No balance");

        (bool success, ) = msg.sender.call{value: bal}("");
        require(success, "Withdraw failed");

        balances[msg.sender] = 0;
    }

                                           
    function transfer(address to, uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
}
