                                      
pragma solidity 0.8.30;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/ERC721Upgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {
    AccessManagedUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/manager/AccessManagedUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC721Metadata} from "@openzeppelin/contracts/token/ERC721/extensions/IERC721Metadata.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC4906} from "@openzeppelin/contracts/interfaces/IERC4906.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IERC4626} from "forge-std/src/interfaces/IERC4626.sol";

import {IUnlockReceipt} from "./interfaces/IUnlockReceipt.sol";
import {IReceipt, IReceiptClaimableAfter, IReceiptWithFee} from "./interfaces/IReceipt.sol";
import {IERC5192} from "./interfaces/standards/IERC5192.sol";
import {IERC7572} from "./interfaces/standards/IERC7572.sol";
import {FeeCurve, FeeCurveLib} from "./FeeCurve.sol";

                                                                                                   
                                                                             

   
                       
                                                                              
                                                                                               
  
                                                                            
                                                                        
                                                                              
               
  
                                                                                  
                                                                               
                                                                                 
                                                                                
                                                                         
                                                                      
                                                                
  
                                                                             
                                     
   
contract UnlockReceipt is
    Initializable,
    ERC721Upgradeable,
    PausableUpgradeable,
    AccessManagedUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient,
    IUnlockReceipt,
    IERC5192,
    IERC4906,
    IERC7572
{
    using SafeERC20 for IERC20;
    using FeeCurveLib for FeeCurve;

                                            

                                                                                      
    string private constant BASE_TOKEN_URI = "https://api.apyx.fi/v1/unlock/nft/token/";

                            
                                                                                                    
                                                                
    string public constant contractURI = "https://api.apyx.fi/v1/unlock/nft/metadata";

                                          

    struct Position {
        uint208 assets;
        uint48 createdAt;
    }

                                                                   
    struct UnlockReceiptStorage {
        mapping(uint256 tokenId => Position) positions;
        uint256 nextTokenId;
        FeeCurve feeCurve;
        address feeWallet;
        address vault;
        IERC20 asset;
    }

                                                                                                            
                                                                                     
    bytes32 private constant UNLOCK_RECEIPT_STORAGE_LOC =
        0x2541dc55c50b2876f42cd838b607708036734272ff33e37d4be9873d5931e200;

    function _getUnlockReceiptStorage() internal pure returns (UnlockReceiptStorage storage $) {
                                             
        assembly {
            $.slot := UNLOCK_RECEIPT_STORAGE_LOC
        }
    }

                                                                                         
                                                                                         
                                                              
    modifier onlyVault() {
        if (msg.sender != _getUnlockReceiptStorage().vault) revert InvalidCaller();
        _;
    }

                                                                

                                                    
    constructor() {
        _disableInitializers();
    }

       
                                                          
                                                                                        
                                                                     
                                                                                   
                                                                                                    
                                                                                        
       
    function initialize(address initialAuthority, address vault_, FeeCurve calldata feeCurve_, address feeWallet_)
        external
        initializer
    {
        if (initialAuthority == address(0)) revert InvalidAddress("initialAuthority");
        if (vault_ == address(0)) revert InvalidAddress("vault");
        if (feeWallet_ == address(0) || feeWallet_ == address(this)) revert InvalidAddress("feeWallet");
        feeCurve_.requireValid();

        address asset_ = IERC4626(vault_).asset();

                                                                                               
        __ERC721_init("", "");
        __Pausable_init();
        __AccessManaged_init(initialAuthority);
                                                                                 

        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        $.vault = vault_;
        $.asset = IERC20(asset_);
        $.feeCurve = feeCurve_;
        $.feeWallet = feeWallet_;

        emit FeeCurveUpdated(feeCurve_);
        emit FeeWalletUpdated(feeWallet_);
        emit ContractURIUpdated();
    }

    function _authorizeUpgrade(address newImplementation) internal override restricted {}

                                                                

                                  
    function asset() external view returns (IERC20) {
        return _getUnlockReceiptStorage().asset;
    }

                                  
    function vault() external view returns (address) {
        return _getUnlockReceiptStorage().vault;
    }

                                  
    function feeWallet() external view returns (address) {
        return _getUnlockReceiptStorage().feeWallet;
    }

                                  
    function feeCurve() external view returns (FeeCurve memory) {
        return _getUnlockReceiptStorage().feeCurve;
    }

                                                  

                                  
    function mint(address to, uint208 assets) external onlyVault whenNotPaused nonReentrant returns (uint256 tokenId) {
        if (to == address(0)) revert InvalidAddress("to");
        if (assets == 0) revert InvalidAmount("assets", 0);

        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();

        $.asset.safeTransferFrom(msg.sender, address(this), assets);

                                                                              
        unchecked {
            tokenId = ++$.nextTokenId;
        }
                                                                                            
                                                         
        $.positions[tokenId] = Position({assets: assets, createdAt: uint48(block.timestamp)});

        _safeMint(to, tokenId);

        emit Locked(tokenId);
        emit MetadataUpdate(tokenId);
    }

                                        

                                   
    function currentFee(uint256 tokenId) public view returns (uint256 feeInAssets) {
        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        Position memory pos = $.positions[tokenId];
        if (pos.createdAt == 0) revert ERC721NonexistentToken(tokenId);
                                                                                            
                                                         
        uint48 elapsed = uint48(block.timestamp) - pos.createdAt;
        feeInAssets = $.feeCurve.feeOnAssets(pos.assets, elapsed);
    }

                            
    function previewClaim(uint256 tokenId) public view returns (uint256 amount) {
        uint256 feeOnAssets = currentFee(tokenId);
        uint208 escrowed = _getUnlockReceiptStorage().positions[tokenId].assets;
        amount = uint256(escrowed) - feeOnAssets;
    }

                            
    function isClaimable(uint256 tokenId) public view returns (bool) {
        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        Position memory pos = $.positions[tokenId];
        if (pos.createdAt == 0) return false;
        if (paused()) return false;
                                                         
        return uint48(block.timestamp) >= pos.createdAt + $.feeCurve.minDuration;
    }

                                          
    function claimableAfter(uint256 tokenId) external view returns (uint48) {
        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        Position memory pos = $.positions[tokenId];
        if (pos.createdAt == 0) revert ERC721NonexistentToken(tokenId);
        return pos.createdAt + $.feeCurve.minDuration;
    }

       
                           
                                                                                
                                                                          
                                                                        
       
    function claim(uint256 tokenId, address receiver) external whenNotPaused nonReentrant returns (uint256 amount) {
        address owner_ = ownerOf(tokenId);
        if (msg.sender != owner_) revert InvalidCaller();
        if (receiver == address(0)) revert InvalidAddress("receiver");

        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        Position memory pos = $.positions[tokenId];

                                                         
        if (uint48(block.timestamp) < pos.createdAt + $.feeCurve.minDuration) {
            revert NotClaimable(tokenId);
        }

        amount = previewClaim(tokenId);
        uint256 feeAssets = uint256(pos.assets) - amount;

        delete $.positions[tokenId];
        _burn(tokenId);

                                                                             
                                                                                   
        if (feeAssets > 0) {
            $.asset.safeTransfer($.feeWallet, feeAssets);
        }
        $.asset.safeTransfer(receiver, amount);

        emit MetadataUpdate(tokenId);
        emit ReceiptClaimed(owner_, receiver, tokenId, amount);
    }

                                            

                                  
    function getReceipt(uint256 tokenId)
        external
        view
        returns (uint208 assets, uint208 feeInAssets, uint48 createdAt, uint48 claimableAt)
    {
        UnlockReceiptStorage storage $ = _getUnlockReceiptStorage();
        Position memory pos = $.positions[tokenId];
        if (pos.createdAt == 0) revert ERC721NonexistentToken(tokenId);
        assets = pos.assets;
                                                             
                                                                                     
                                                         
        feeInAssets = uint208(currentFee(tokenId));
        createdAt = pos.createdAt;
        claimableAt = pos.createdAt + $.feeCurve.minDuration;
    }

                            
                                                                                                    
                                                                                  
                                                                                              
                                                          
    function locked(uint256 tokenId) external view returns (bool) {
        if (_getUnlockReceiptStorage().positions[tokenId].createdAt == 0) {
            revert ERC721NonexistentToken(tokenId);
        }
        return true;
    }

                                                     

                                  
    function setFeeCurve(FeeCurve calldata curve) external restricted {
        curve.requireValid();
        _getUnlockReceiptStorage().feeCurve = curve;
        emit FeeCurveUpdated(curve);
    }

                                  
    function setFeeWallet(address wallet) external restricted {
        if (wallet == address(0) || wallet == address(this)) revert InvalidAddress("feeWallet");
        _getUnlockReceiptStorage().feeWallet = wallet;
        emit FeeWalletUpdated(wallet);
    }

                                        

                                  
    function pause() external restricted {
        _pause();
    }

                                  
    function unpause() external restricted {
        _unpause();
    }

                                                    

                                                                                         
                                                                                    
                                                                                           
                                                                                 
                               
    function name() public view override returns (string memory) {
        return string.concat(IERC20Metadata(address(_getUnlockReceiptStorage().asset)).name(), " Unlock Receipt");
    }

                                                                                 
    function symbol() public view override returns (string memory) {
        return string.concat(IERC20Metadata(address(_getUnlockReceiptStorage().asset)).symbol(), "_receipt");
    }

    function _baseURI() internal pure override returns (string memory) {
        return BASE_TOKEN_URI;
    }

                                                                               
                                                                         
                              
       
                                                                                  
                                                                                
                                                                          
                                                                        
                                                                               
                                                                               
                           
    function _update(address to, uint256 tokenId, address auth) internal override returns (address from) {
        from = super._update(to, tokenId, auth);
        if (from != address(0) && to != address(0)) revert Soulbound();
    }

                                                                                     
                                                                                  
                                                                                        
                                                                                       
                                                                                       
                                                                      
    function approve(address, uint256) public pure override(ERC721Upgradeable, IERC721) {
        revert Soulbound();
    }

                                                        
    function setApprovalForAll(address, bool) public pure override(ERC721Upgradeable, IERC721) {
        revert Soulbound();
    }

                                          

    function supportsInterface(bytes4 interfaceId)
        public
        view
        virtual
        override(ERC721Upgradeable, IERC165)
        returns (bool)
    {
        return interfaceId == type(IReceipt).interfaceId || interfaceId == type(IReceiptClaimableAfter).interfaceId
            || interfaceId == type(IReceiptWithFee).interfaceId || interfaceId == type(IUnlockReceipt).interfaceId
            || interfaceId == type(IERC5192).interfaceId || interfaceId == type(IERC4906).interfaceId
            || interfaceId == type(IERC7572).interfaceId || interfaceId == type(IERC721Metadata).interfaceId
            || super.supportsInterface(interfaceId);                              
    }

                                                                    

                                                                    
                                                                                                      
    function STORAGE_LOCATION() external pure returns (bytes32) {
        return UNLOCK_RECEIPT_STORAGE_LOC;
    }
}
