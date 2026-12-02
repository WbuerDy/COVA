                               
pragma solidity ^0.8.13;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Inbox} from "../Inbox.sol";
import {Semver} from "../libs/Semver.sol";
import {IProver} from "../interfaces/IProver.sol";
import {ILocalProver} from "../interfaces/ILocalProver.sol";
import {IPortal} from "../interfaces/IPortal.sol";
import {AddressConverter} from "../libs/AddressConverter.sol";
import {Intent, Route, Reward, TokenAmount} from "../types/Intent.sol";

   
                     
                                                                                                
                                                                                                
                                                                                          
                                                                        
   
contract LocalProver is ILocalProver, Semver, ReentrancyGuard {
    using SafeCast for uint256;
    using AddressConverter for bytes32;
    using SafeERC20 for IERC20;

       
                                                                                  
                                                     
       
    IPortal private immutable _PORTAL;

    uint64 private immutable _CHAIN_ID;

       
                                                                     
                                                                                                    
                                                                                    
       
    bytes32 private _flashFulfillInProgress;

    constructor(address portal) {
        _PORTAL = IPortal(portal);

        if (block.chainid > type(uint64).max) {
            revert ChainIdTooLarge(block.chainid);
        }

        _CHAIN_ID = uint64(block.chainid);
    }

       
                                                                      
                                                                                    
                                                                                      
                                                                               
      
                                                                                        
                                                                                      
                                                                                
                                                                                 
                                                                                        
       
    function provenIntents(
        bytes32 intentHash
    ) public view returns (ProofData memory) {
                                                 
                                                                      
        bytes32 portalClaimant = Inbox(address(_PORTAL)).claimants(intentHash);

                                                                                               
                                                                                                 
                                                                                                           
        bytes32 localProverAsBytes32 = bytes32(uint256(uint160(address(this))));
        if (portalClaimant == localProverAsBytes32) {
                                                                                                            
                                                                              
            return ProofData(address(0), 0);
        }

                                                                               
                                                          
        if (portalClaimant != bytes32(0)) {
                                                                                     
            if (!AddressConverter.isValidAddress(portalClaimant)) {
                                                                              
                return ProofData(address(0), 0);
            }
            return ProofData(portalClaimant.toAddress(), _CHAIN_ID);
        }

                                                                   
                                                                                          
        if (_flashFulfillInProgress == intentHash) {
                                                                                    
            return ProofData(address(this), _CHAIN_ID);
        }

                                              
        return ProofData(address(0), 0);
    }

    function getProofType() external pure returns (string memory) {
        return "Same chain";
    }

       
                                                             
                                                                                                                  
                                                                                                          
                                                                                                           
                                                              
       
    function prove(
        address             ,
        uint64                    ,
        bytes calldata                    ,
        bytes calldata           
    ) external payable {
                                               
                                                                            
                                 
                                                                   
    }

       
                                                                                 
                                                                                        
       
    function challengeIntentProof(
        uint64                  ,
        bytes32                ,
        bytes32                 
    ) external pure {
                                               
                                                                              
                                                              
    }

       
                                                                                   
                                                                                                 
                                                                  
                                                                           
      
                 
                                                         
                                                                                      
                                                    
                                                                                   
                                                                                                
                                                             
      
                              
                                                                                    
                                                                                                
                                                             
      
                                                                                                           
                                                                                                      
                                                                                                        
                                                                                       
      
                                                    
                                                  
                                                                                           
                                                         
       
    function flashFulfill(
        Route calldata route,
        Reward calldata reward,
        bytes32 claimant
    ) external payable nonReentrant returns (bytes[] memory results) {
                 
        if (claimant == bytes32(0)) revert InvalidClaimant();
        bytes32 localProverAsBytes32 = bytes32(uint256(uint160(address(this))));
        if (claimant == localProverAsBytes32) revert InvalidClaimant();

                                                      
        bytes32 routeHash = keccak256(abi.encode(route));
        bytes32 rewardHash = keccak256(abi.encode(reward));
        bytes32 intentHash = keccak256(
            abi.encodePacked(_CHAIN_ID, routeHash, rewardHash)
        );

                                                                        
                                                                                               
        _flashFulfillInProgress = intentHash;

                                                 
        _PORTAL.withdraw(_CHAIN_ID, routeHash, reward);

                                               
        uint256 tokensLength = route.tokens.length;
        for (uint256 i = 0; i < tokensLength; ++i) {
            IERC20(route.tokens[i].token).approve(
                address(_PORTAL),
                route.tokens[i].amount
            );
        }

                                            
                                                                                              
                                                                                                  
        results = _PORTAL.fulfill{value: address(this).balance}(
            intentHash,
            route,
            rewardHash,
            claimant
        );

                                                         
        address claimantAddress = claimant.toAddress();

                                             
        uint256 rewardTokensLength = reward.tokens.length;
        for (uint256 i = 0; i < rewardTokensLength; ++i) {
            IERC20 rewardToken = IERC20(reward.tokens[i].token);
            uint256 balance = rewardToken.balanceOf(address(this));
            if (balance > 0) {
                rewardToken.safeTransfer(claimantAddress, balance);
            }
        }

                                    
        uint256 remainingNative = address(this).balance;
        if (remainingNative > 0) {
            (bool success, ) = claimantAddress.call{value: remainingNative}("");
            if (!success) revert NativeTransferFailed();
        }

        emit FlashFulfilled(intentHash, claimant, remainingNative);

        return results;
    }

       
                                                       
                                                                      
       
    receive() external payable {}
}
