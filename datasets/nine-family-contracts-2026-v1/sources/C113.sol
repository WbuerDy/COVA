                               
pragma solidity ^0.8.0;

contract FrontRunNFTMint {
    mapping(uint256 => address) public ownerOf;
    uint256 public nextId;

    function mint() external payable {
        require(msg.value >= 0.1 ether);
        uint256 tokenId = nextId++;               
        ownerOf[tokenId] = msg.sender;
    }

    function getNextId() external view returns (uint256) {
        return nextId;
    }
}