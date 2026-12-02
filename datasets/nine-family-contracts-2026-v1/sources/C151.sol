                               
pragma solidity 0.8.24;

                                  
                                                                           
                                                                                   
                                                 
                                                                   
                                                                                  
contract BatchToken {
    mapping(address => uint256) public balanceOf;

    constructor() {
        balanceOf[msg.sender] = 1_000_000 ether;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(balanceOf[msg.sender] >= value, "insufficient");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        return true;
    }

    function batchTransfer(address[] calldata receivers, uint256 value) external returns (bool) {
        uint256 cnt = receivers.length;
        uint256 amount;
        unchecked {
            amount = cnt * value;
        }
        require(cnt > 0 && cnt <= 20, "bad count");
        require(value > 0 && balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        for (uint256 i = 0; i < cnt; i++) {
            unchecked {
                balanceOf[receivers[i]] += value;
            }
        }
        return true;
    }
}
