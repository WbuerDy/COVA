                                             
pragma solidity ^0.8;

import {IBorrowing} from "euler-vault-kit/src/EVault/IEVault.sol";
import {IERC20} from "openzeppelin-contracts/contracts/interfaces/IERC20.sol";
import {IERC1271} from "openzeppelin-contracts/contracts/interfaces/IERC1271.sol";
import {SafeERC20} from "openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol";
import {ICowSettlement} from "./CowWrapper.sol";

                                                                                                         
library InboxLibrary {
    bytes32 internal constant DOMAIN_TYPE_HASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant ORDER_TYPE_HASH = keccak256(
        "Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,bytes32 appData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)"
    );

                                                                           
                                                                
                                                             
    function computeDomainSeparator(address creationAddress) internal view returns (bytes32 domainSeparator) {
        return
                                                            
            keccak256(abi.encode(DOMAIN_TYPE_HASH, keccak256("Inbox"), keccak256("1"), block.chainid, creationAddress));
    }
}

                                                                                                                                                            
                                                                                                                                                                                   
                                                                                                                                                                                                                                                                               
                                                                                                                                                                     
                                                                                                 
                                                                                                                                                                             
                                                                                                                                                                                                                
contract Inbox is IERC1271 {
    using SafeERC20 for IERC20;

    error Unauthorized(address);
    error OrderHashMismatch(bytes32 computed, bytes32 provided);
    error InvalidSignatureOrderData(bytes data);

    bytes32 public immutable INBOX_DOMAIN_SEPARATOR;
    bytes32 public immutable SETTLEMENT_DOMAIN_SEPARATOR;

                                                                                                                                                  
    address public immutable OPERATOR;
                                                                                                                                                                              
    address public immutable BENEFICIARY;
                                                                                          
    address public immutable SETTLEMENT;

    constructor(address executor, address beneficiary, address settlement) {
        OPERATOR = executor;
        BENEFICIARY = beneficiary;
        SETTLEMENT = settlement;

        INBOX_DOMAIN_SEPARATOR = InboxLibrary.computeDomainSeparator(address(this));

        SETTLEMENT_DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                InboxLibrary.DOMAIN_TYPE_HASH, keccak256("Gnosis Protocol"), keccak256("v2"), block.chainid, settlement
            )
        );
    }

                                                                                                                                              
                                                                                                                                                                                            
                                                                                                                                                                                                
                                                                                                                                                                                                                                                                                                                                                    
                                                  
    function isValidSignature(bytes32 orderDigest, bytes calldata signatureData)
        external
        view
        returns (bytes4 magicValue)
    {
        bytes32 inboxOrderDigest;
        {
                                                                                                                                       
            require(signatureData.length >= 65 + 384, InvalidSignatureOrderData(signatureData));

            bytes memory orderData = signatureData[65:];
            bytes32 typeHash = InboxLibrary.ORDER_TYPE_HASH;
            bytes32 structHash;

                                                                                 
                                                                                   
                                                                           
                                                                                                      
            assembly {
                mstore(orderData, typeHash)
                structHash := keccak256(orderData, 416)
            }

            bytes32 settlementDomainSeparator = SETTLEMENT_DOMAIN_SEPARATOR;
            bytes32 inboxDomainSeparator = INBOX_DOMAIN_SEPARATOR;
            bytes32 settlementOrderDigest;

            bytes memory message = abi.encodePacked("\x19\x01", inboxDomainSeparator, structHash);

                                                                                                                                                      
            assembly ("memory-safe") {
                inboxOrderDigest := keccak256(add(message, 32), 66)
                                                                                                                  
                                                                                                
                                                         
                mstore(add(message, 34), settlementDomainSeparator)
                settlementOrderDigest := keccak256(add(message, 32), 66)
            }

            if (settlementOrderDigest != orderDigest) {
                revert OrderHashMismatch(settlementOrderDigest, orderDigest);
            }
        }

        bytes calldata signature = signatureData[:65];

        bytes32 r;
        bytes32 s;
        uint8 v;

                                                                   
        assembly ("memory-safe") {
                                           
            r := calldataload(signature.offset)
                                            
            s := calldataload(add(signature.offset, 32))
                                       
            v := shr(248, calldataload(add(signature.offset, 64)))
        }

        address signer = ecrecover(inboxOrderDigest, v, r, s);
        require(signer == BENEFICIARY, Unauthorized(signer));

        return IERC1271.isValidSignature.selector;
    }

                                                                                                                            
                                                    
                                                             
    function setPreSignature(bytes calldata orderUid, bool approved) external {
        require(msg.sender == BENEFICIARY, Unauthorized(msg.sender));

        ICowSettlement(SETTLEMENT).setPreSignature(orderUid, approved);
    }

                                                                              
                                                     
                                                                          
                                                                        
    function callApprove(address token, address spender, uint256 amount) external {
        require(msg.sender == OPERATOR || msg.sender == BENEFICIARY, Unauthorized(msg.sender));
        IERC20(token).forceApprove(spender, amount);
    }

                                                                  
                                                
                                       
                                            
    function callTransfer(address token, address to, uint256 amount) external {
        require(msg.sender == OPERATOR || msg.sender == BENEFICIARY, Unauthorized(msg.sender));
        IERC20(token).safeTransfer(to, amount);
    }

                                                                                                                                         
                                                        
                                         
                                                    
                                                          
    function callVaultRepay(address vault, address asset, uint256 amount, address account) external returns (uint256) {
        require(msg.sender == OPERATOR || msg.sender == BENEFICIARY, Unauthorized(msg.sender));
        IERC20(asset).forceApprove(vault, amount);
        return IBorrowing(vault).repay(amount, account);
    }
}
