                                        
pragma solidity ^0.8.0;

import "../interfaces/SpokePoolMessageHandler.sol";
import "@openzeppelin/contracts-v4/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts-v4/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts-v4/security/ReentrancyGuard.sol";
import { ECDSA } from "@openzeppelin/contracts-v4/utils/cryptography/ECDSA.sol";
import { HyperCoreLib } from "../libraries/HyperCoreLib.sol";
import { Ownable } from "@openzeppelin/contracts-v4/access/Ownable.sol";
import { DonationBox } from "../chain-adapters/DonationBox.sol";

   
                                                                                                          
                
                                                          
                                                                                                                
                                                                   
                                                                                                            
   
contract HyperliquidDepositHandler is AcrossMessageHandler, ReentrancyGuard, Ownable {
    using SafeERC20 for IERC20;
    struct TokenInfo {
                                  
        address evmAddress;
                                 
        uint64 tokenId;
                                                                   
        uint256 activationFeeEvm;
                                                        
        int8 decimalDiff;
    }

                                                                                       
    mapping(address => TokenInfo) public supportedTokens;

                                                                        
    DonationBox public immutable donationBox;

                                                                                                            
                                                                                                                     
    address public signer;

                                                                             
    address public spokePool;

                                                                                                                                                        
                                                                                                                                   
    mapping(address => bool) public accountsActivated;

    error InsufficientEvmAmountForActivation();
    error TokenNotSupported();
    error InvalidSignature();
    error NotSpokePool();
    error AccountAlreadyActivated();
    error CannotActivateAccount();
    error UnknownAccountActivationMode();

    enum AccountActivationMode {
        None,                                                                   
        FromUserFunds,                                                                     
        FromDonationBox                                                               
    }

    event DepositToHypercore(
        address indexed user,
        address indexed token,
        uint64 userCoreAmount,
        uint64 activationFeePaid,
        uint64 activationFeeSponsored
    );
    event AddedSupportedToken(address evmAddress, uint64 tokenId, uint256 activationFeeEvm, int8 decimalDiff);
    event SignerSet(address signer);
    event SpokePoolSet(address spokePool);

       
                           
                                                                       
                                                                                                                           
                                                                                                                     
                                                                                               
       
    constructor(address _signer, address _spokePool) {
        donationBox = new DonationBox();
        signer = _signer;
        spokePool = _spokePool;
    }

    modifier onlySpokePool() {
        if (msg.sender != spokePool) revert NotSpokePool();
        _;
    }

                                                                                                                     
                            
                                                                                                                     

       
                                                                                                               
                                                                                   
                                                        
                                                                 
                                                                       
                                                                                                                        
                                                                                                                                         
                                                                                                                            
                                                                                                                  
       
    function depositToHypercore(address token, uint256 amount, bytes calldata message) external nonReentrant {
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        _decodeMessageAndDepositToHypercore(token, amount, message);
    }

       
                                                                                                                 
                                                                                                 
                                                                                                              
                                                                        
                                                  
                                                                    
                                                                       
                                                                                                                        
                                                                                                                                         
                                                                                                                            
                                                                                                                  
       
    function handleV3AcrossMessage(
        address token,
        uint256 amount,
        address              ,
        bytes calldata message
    ) external nonReentrant onlySpokePool {
        _decodeMessageAndDepositToHypercore(token, amount, message);
    }

    function _decodeMessageAndDepositToHypercore(address token, uint256 amount, bytes calldata message) internal {
        AccountActivationMode mode = AccountActivationMode(uint8(message[0]));

        if (mode == AccountActivationMode.None || mode == AccountActivationMode.FromUserFunds) {
            (address user, uint32 destinationDex) = abi.decode(message[1:], (address, uint32));
            _depositToHypercore(token, amount, user, mode, destinationDex);
        } else if (mode == AccountActivationMode.FromDonationBox) {
            (address user, uint32 destinationDex, bytes memory signature) = abi.decode(
                message[1:],
                (address, uint32, bytes)
            );
            _verifySignature(user, signature);
            _depositToHypercore(token, amount, user, mode, destinationDex);
        } else {
            revert UnknownAccountActivationMode();
        }
    }

                                                                                                                     
                                
                                                                                                                     

       
                                                                                                                 
                                                  
                                                                                                                           
                                                                                                                     
       
    function setSigner(address _signer) external onlyOwner {
        signer = _signer;
        emit SignerSet(signer);
    }

       
                                                                                              
                                                  
                                                                                               
       
    function setSpokePool(address _spokePool) external onlyOwner {
        spokePool = _spokePool;
        emit SpokePoolSet(spokePool);
    }

       
                                                             
                                                  
                                                      
                                                       
                                                               
                                                                                          
       
    function addSupportedToken(
        address evmAddress,
        uint64 tokenId,
        uint256 activationFeeEvm,
        int8 decimalDiff
    ) external onlyOwner {
        supportedTokens[evmAddress] = TokenInfo({
            evmAddress: evmAddress,
            tokenId: tokenId,
            activationFeeEvm: activationFeeEvm,
            decimalDiff: decimalDiff
        });
        emit AddedSupportedToken(evmAddress, tokenId, activationFeeEvm, decimalDiff);
    }

       
                                                                                    
                                                                                                                   
                  
                                     
                                                                   
                                                                
       
    function sweepCoreFundsToUser(address token, uint64 coreAmount, address user) external onlyOwner nonReentrant {
        uint64 tokenIndex = _getTokenInfo(token).tokenId;
        HyperCoreLib.transferERC20SpotToSpot(tokenIndex, user, coreAmount);
    }

       
                                                                                         
                                     
                                                  
                                                                
       
    function sweepDonationBoxFundsToUser(address token, uint256 amount, address user) external onlyOwner nonReentrant {
        donationBox.withdraw(IERC20(token), amount);
        IERC20(token).safeTransfer(user, amount);
    }

       
                                                                                   
                                     
                                                     
                                                                
       
    function sweepERC20ToUser(address token, uint256 evmAmount, address user) external onlyOwner nonReentrant {
        IERC20(token).safeTransfer(user, evmAmount);
    }

                                                                                                                     
                              
                                                                                                                     

    function _depositToHypercore(
        address token,
        uint256 evmAmount,
        address user,
        AccountActivationMode mode,
        uint32 destinationDex
    ) internal {
        TokenInfo memory tokenInfo = _getTokenInfo(token);
        int8 decimalDiff = tokenInfo.decimalDiff;
        uint256 totalEvmAmount = evmAmount;
        uint64 accountActivationFeeCore = 0;
        uint64 sponsoredAmount = 0;

        bool userExists = HyperCoreLib.coreUserExists(user);
        if (!userExists) {
            if (mode == AccountActivationMode.None) revert CannotActivateAccount();
            if (accountsActivated[user]) revert AccountAlreadyActivated();
            accountsActivated[user] = true;
            uint256 activationFee = tokenInfo.activationFeeEvm;

            (, accountActivationFeeCore) = HyperCoreLib.maximumEVMSendAmountToAmounts(activationFee, decimalDiff);

            if (mode == AccountActivationMode.FromDonationBox) {
                donationBox.withdraw(IERC20(token), activationFee);
                totalEvmAmount += activationFee;
                sponsoredAmount = accountActivationFeeCore;
            } else {
                (, uint64 depositCore) = HyperCoreLib.maximumEVMSendAmountToAmounts(evmAmount, decimalDiff);
                if (depositCore <= accountActivationFeeCore) revert InsufficientEvmAmountForActivation();
            }
        }

        (, uint64 userAmount) = HyperCoreLib.transferERC20EVMToCore(
            token,
            tokenInfo.tokenId,
            user,
            totalEvmAmount,
            decimalDiff,
            destinationDex,
            accountActivationFeeCore
        );

        emit DepositToHypercore(user, token, userAmount, accountActivationFeeCore, sponsoredAmount);
    }

    function _verifySignature(address expectedUser, bytes memory signature) internal view returns (bool) {
                                                                                                               
                                                                                             
        bytes32 expectedHash = keccak256(abi.encode(expectedUser));
        if (ECDSA.recover(expectedHash, signature) != signer) revert InvalidSignature();
    }

    function _getTokenInfo(address evmAddress) internal view returns (TokenInfo memory) {
        if (supportedTokens[evmAddress].evmAddress == address(0)) {
            revert TokenNotSupported();
        }
        return supportedTokens[evmAddress];
    }

                                                                                          
}
