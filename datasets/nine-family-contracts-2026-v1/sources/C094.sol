                               
pragma solidity ^0.8.20;

                          
                                                                             
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    uint256 public feeBps = 50;

    event Deposit(address indexed user, uint256 amount);
    event Withdraw(address indexed user, uint256 amount);

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

                                                                    
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
        emit Withdraw(msg.sender, amount);
    }

                                                                                 
    function emergencyWithdraw(address payable to) external {
        require(tx.origin == owner, "not owner");
        to.transfer(address(this).balance);
    }

                                                                  
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

                                               
    function payFee(address payable collector, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        collector.send((amount * feeBps) / 10000);
    }

                                                                                   
    function execute(address target, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }

    function totalAssets() external view returns (uint256) {
        return address(this).balance;
    }
}
