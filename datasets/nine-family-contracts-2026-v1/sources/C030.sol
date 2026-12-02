                               
pragma solidity ^0.8.24;

                                                                                                            
                                                                                                            
                                                                                                            
                                                                                                    
                        
contract NativeYieldVault {
    uint256 public totalShares;
    uint256 public totalAssets;                                                                         
    mapping(address => uint256) public sharesOf;

    function deposit() external payable {
        require(msg.value > 0, "zero");
        uint256 shares = totalShares == 0 ? msg.value : msg.value * totalShares / totalAssets;
        sharesOf[msg.sender] += shares;
        totalShares += shares;
        totalAssets += msg.value;
    }

    function withdraw(uint256 shares) external {
        require(sharesOf[msg.sender] >= shares, "balance");
        uint256 assets = totalShares == 0 ? 0 : shares * totalAssets / totalShares;
                                                                                               
        totalShares -= shares;
        sharesOf[msg.sender] -= shares;
        (bool ok,) = msg.sender.call{value: assets}("");
        require(ok, "pay");
        totalAssets -= assets;                                                                          
    }

    function pricePerShare() external view returns (uint256) {
        return totalShares == 0 ? 1e18 : totalAssets * 1e18 / totalShares;
    }
}

                                                                                                             
                                                                                      
contract SafeNativeYieldVault {
    uint256 public totalShares;
    uint256 public totalAssets;
    mapping(address => uint256) public sharesOf;

    function deposit() external payable {
        require(msg.value > 0, "zero");
        uint256 shares = totalShares == 0 ? msg.value : msg.value * totalShares / totalAssets;
        sharesOf[msg.sender] += shares;
        totalShares += shares;
        totalAssets += msg.value;
    }

    function withdraw(uint256 shares) external {
        require(sharesOf[msg.sender] >= shares, "balance");
        uint256 assets = totalShares == 0 ? 0 : shares * totalAssets / totalShares;
        totalShares -= shares;
        sharesOf[msg.sender] -= shares;
        totalAssets -= assets;
        (bool ok,) = msg.sender.call{value: assets}("");
        require(ok, "pay");
    }

    function pricePerShare() external view returns (uint256) {
        return totalShares == 0 ? 1e18 : totalAssets * 1e18 / totalShares;
    }
}
