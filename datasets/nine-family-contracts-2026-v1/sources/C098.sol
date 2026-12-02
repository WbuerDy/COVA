                                    
                                                            
                                
pragma solidity ^0.8.23;

import {ICreditManagerV3} from "@gearbox-protocol/core-v3/contracts/interfaces/ICreditManagerV3.sol";
import {ICreditFacadeV3} from "@gearbox-protocol/core-v3/contracts/interfaces/ICreditFacadeV3.sol";
import {IDegenNFT} from "@gearbox-protocol/core-v3/contracts/interfaces/base/IDegenNFT.sol";

import {IACL} from "../interfaces/IACL.sol";
import {IContractsRegister} from "../interfaces/IContractsRegister.sol";
import {IMarketConfigurator} from "../interfaces/IMarketConfigurator.sol";
import {ROLE_OPENING_SIGNER} from "../libraries/ContractLiterals.sol";

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

struct OpeningSignature {
    address creditManager;
    address accountOwner;
    uint32 deadline;
    uint32 nonce;
    bytes signature;
}

struct OpeningInfo {
    uint32 deadline;
    uint32 nonce;
}

                              
                                                                                                              
                                                                                                                
                                                           
contract SignatureDegenNFT is EIP712, IDegenNFT {
                                
    uint256 public constant override version = 3_10;

                             
    bytes32 public constant override contractType = "DEGEN_NFT::SIGNATURE";

                                                             
    bytes32 public constant MINT_TYPEHASH =
        keccak256("Mint(address creditManager,address accountOwner,uint32 deadline,uint32 nonce)");

                                   
    address public immutable acl;

                                                              
    address public immutable marketConfigurator;

                                                             
    address public immutable contractsRegister;

                                                                           
    uint16 public immutable minSignaturesRequired;

                                                 
    address public immutable nextDegenNFT;

                                                                                
    mapping(address accountOwner => mapping(address creditManager => OpeningInfo)) public openingDeadlines;

                                                                                                          
    event ApproveOpening(address indexed accountOwner, address indexed creditManager, uint32 deadline);

                                                                                                  
    event Burn(address indexed accountOwner, address indexed creditManager);

                                                                                          
    error NotEnoughSignersException();

                                                                                          
    error OpeningParamsMismatchException();

                                                                                               
    error CallerIsNotCreditFacadeOrEmergencyAdminException(address caller);

                                                                                       
    error CannotOpenException();

                                                                                       
    error InvalidSignatureParamsException();

                                                                                                       
    error IncorrectSignerSortingException();

                                                                              
    error IncorrectNonceException();

                                                                                           
    modifier onlyCreditFacadeOrEmergencyAdmin() {
        _ensureCallerIsCreditFacadeOrEmergencyAdmin();
        _;
    }

                           
                                                              
    constructor(address marketConfigurator_, uint16 _minSignaturesRequired, address _nextDegenNFT)
        EIP712("SignatureDegenNFT", "3_10")
    {
        marketConfigurator = marketConfigurator_;
        contractsRegister = IMarketConfigurator(marketConfigurator_).contractsRegister();
        acl = IMarketConfigurator(marketConfigurator_).acl();
        minSignaturesRequired = _minSignaturesRequired;
        nextDegenNFT = _nextDegenNFT;
    }

                                         
    function serialize() external view override returns (bytes memory) {
        return abi.encode(marketConfigurator, contractsRegister, minSignaturesRequired, nextDegenNFT);
    }

                                                                                
                                                                      
                                                                  
    function burn(address onBehalfOf, uint256) external onlyCreditFacadeOrEmergencyAdmin {
        address creditManager = ICreditFacadeV3(msg.sender).creditManager();
        _burn(onBehalfOf, creditManager);
    }

                                                                                     
                                                                                                                         
                                                                                                          
                                                                                     
    function burn(address onBehalfOf, uint256, bytes calldata openingSignaturesEncoded)
        external
        onlyCreditFacadeOrEmergencyAdmin
    {
        OpeningSignature[] memory openingSignatures = abi.decode(openingSignaturesEncoded, (OpeningSignature[]));

        if (
            openingSignatures[0].accountOwner != onBehalfOf
                || openingSignatures[0].creditManager != ICreditFacadeV3(msg.sender).creditManager()
        ) {
            revert InvalidSignatureParamsException();
        }

        _approveOpening(openingSignatures);
        _burn(onBehalfOf, openingSignatures[0].creditManager);
    }

                                                                                
                                                                   
    function approveOpening(OpeningSignature[] memory openingSignatures) external {
        _approveOpening(openingSignatures);
    }

                                                                                
                                                          
    function _burn(address accountOwner, address creditManager) internal {
        if (block.timestamp > openingDeadlines[accountOwner][creditManager].deadline) revert CannotOpenException();
        openingDeadlines[accountOwner][creditManager].deadline = 0;

        if (nextDegenNFT != address(0)) {
            IDegenNFT(nextDegenNFT).burn(accountOwner, 1);
        }

        emit Burn(accountOwner, creditManager);
    }

                                                                                                                           
    function _approveOpening(OpeningSignature[] memory openingSignatures) internal {
        address creditManager;
        address accountOwner;
        uint32 deadline;
        uint32 nonce;
        bytes32 digest;
        uint16 nSignatures;
        address prevSigner;

        for (uint256 i = 0; i < openingSignatures.length; i++) {
            if (i == 0) {
                creditManager = openingSignatures[i].creditManager;
                accountOwner = openingSignatures[i].accountOwner;
                deadline = openingSignatures[i].deadline;
                nonce = openingSignatures[i].nonce;
                digest = _hashTypedDataV4(
                    keccak256(abi.encode(MINT_TYPEHASH, creditManager, accountOwner, deadline, nonce))
                );

                if (nonce != openingDeadlines[accountOwner][creditManager].nonce + 1) revert IncorrectNonceException();
            } else {
                if (
                    openingSignatures[i].creditManager != creditManager
                        || openingSignatures[i].accountOwner != accountOwner
                        || openingSignatures[i].deadline != deadline || openingSignatures[i].nonce != nonce
                ) revert OpeningParamsMismatchException();
            }

            address signer = ECDSA.recover(digest, openingSignatures[i].signature);
            if (uint160(signer) <= uint160(prevSigner)) revert IncorrectSignerSortingException();
            prevSigner = signer;

            if (IACL(acl).hasRole(ROLE_OPENING_SIGNER, signer)) nSignatures++;
        }

        if (nSignatures < minSignaturesRequired) revert NotEnoughSignersException();

        openingDeadlines[accountOwner][creditManager].deadline = deadline;
        openingDeadlines[accountOwner][creditManager].nonce = nonce;

        emit ApproveOpening(accountOwner, creditManager, deadline);
    }

                                                                                                           
    function _ensureCallerIsCreditFacadeOrEmergencyAdmin() internal view {
        if (msg.sender != IMarketConfigurator(marketConfigurator).emergencyAdmin() && !_callerIsCreditFacade()) {
            revert CallerIsNotCreditFacadeOrEmergencyAdminException(msg.sender);
        }
    }

                                                                                             
    function _callerIsCreditFacade() internal view returns (bool) {
        address creditManager = ICreditFacadeV3(msg.sender).creditManager();
        if (
            ICreditManagerV3(creditManager).creditFacade() != msg.sender
                || !IContractsRegister(contractsRegister).isCreditManager(creditManager)
        ) return false;

        return true;
    }
}
