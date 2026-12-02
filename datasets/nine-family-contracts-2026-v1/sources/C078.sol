                                    
pragma solidity =0.8.19;

import {BaseManagedNFTStrategyUpgradeable, IManagedNFTManager} from "./BaseManagedNFTStrategyUpgradeable.sol";
import {SafeERC20Upgradeable, IERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/utils/SafeERC20Upgradeable.sol";
import {IERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/IERC721Upgradeable.sol";
import {IERC721ReceiverUpgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/IERC721ReceiverUpgradeable.sol";
import {IERC721EnumerableUpgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/extensions/IERC721EnumerableUpgradeable.sol";
import {IVotingEscrow} from "../core/interfaces/IVotingEscrow.sol";
import {ISingelTokenVirtualRewarder} from "./interfaces/ISingelTokenVirtualRewarder.sol";
import {ICompoundVeNESTManagedNFTStrategy} from "./interfaces/ICompoundVeNESTManagedNFTStrategy.sol";
import {IRouterV2PathProvider, SingelTokenBuybackUpgradeable} from "./SingelTokenBuybackUpgradeable.sol";
import {LibStrategyFlags} from "./libraries/LibStrategyFlags.sol";
import {LibStrategyFlags} from "./libraries/LibStrategyFlags.sol";

   
                                                          
                                                                                                       
                                                                                              
                                                                                                                              
   
contract CompoundVeNESTManagedNFTStrategyUpgradeable is
    ICompoundVeNESTManagedNFTStrategy,
    IERC721ReceiverUpgradeable,
    BaseManagedNFTStrategyUpgradeable,
    SingelTokenBuybackUpgradeable
{
    using SafeERC20Upgradeable for IERC20Upgradeable;

       
                                                                                                                
                                                     
       
    error IncorrectRecoverToken();

       
                                                                                                    
                                                  
       
    error ZeroCompoundVeNFTsReward();

       
                                                                                                         
       
    error InvalidVeNFTTokenIds();

       
                                                                                                                          
       
    error NotOtherVeNFTsAvailable();

       
                                                            
       
    error NotAllowedActionWithManagedTokenId();

       
                                                                                                 
                                                                           
                                                              
       
    error DetachmentLockDurationTooLong(uint256 value, uint256 max);

       
                                                                                    
                                                                                   
       
    error DettachLockWindowActive(uint256 unlockAt);

                                                                                                   
    address public override nest;

                                                                                                 
    address public override virtualRewarder;

       
                                                                               
                                                                                           
       
    uint256 public detachmentLockDuration;

        
                                                                                                        
                                                       
       
    uint256 internal constant STRATEGY_MAX_DETACH_LOCK_DURATION = 6 days;

       
                          
       
    uint256 internal constant WEEK = 86400 * 7;

       
                                                                                                       
                                                                                                           
                                                                           
       
    constructor() {
        _disableInitializers();
    }

       
                                                                  
                                                                                             
                                                                                              
                                   
      
                                                                                    
                                                                                                               
                                                                                                            
                                                                                                     
       
    function initialize(
        address managedNFTManager_,
        address virtualRewarder_,
        address routerV2PathProvider_,
        string memory name_
    ) external override initializer {
        _checkAddressZero(virtualRewarder_);
        __BaseManagedNFTStrategy__init(managedNFTManager_, name_);
        __SingelTokenBuyback__init(routerV2PathProvider_);
        nest = IVotingEscrow(votingEscrow).token();
        virtualRewarder = virtualRewarder_;
    }

       
                                                                                                       
           
                                                                         
                                                             
                                                                                                   
                                                                                        
                                                                                                       
                                       
                                                                           
                                                                                           
                                                                                  
                                                                                                 
                                                                  
       
    function dettachLockWindowInfo()
        public
        view
        returns (
            bool locked,
            uint256 epochStart,
            uint256 lockEnd
        )
    {
        epochStart = (block.timestamp / WEEK) * WEEK;
        uint256 duration = detachmentLockDuration;

        if (duration == 0) {
            duration = IManagedNFTManager(managedNFTManager).defaultDetachmentLockDuration();
        }

        if(duration == 0) {
            return (false, epochStart, epochStart);
        }

        lockEnd = epochStart + duration;

        return (block.timestamp < lockEnd, epochStart, lockEnd);
    }

       
                                                                                                          
                                                                                                                        
      
                                                           
                                                                                                          
       
    function onAttach(uint256 tokenId_, uint256 userBalance_) external override onlyManagedNFTManager {
        ISingelTokenVirtualRewarder(virtualRewarder).deposit(tokenId_, userBalance_);
        emit OnAttach(tokenId_, userBalance_);
    }

       
                                                                                                  
           
                                                                                            
                                                                                               
                                                                                                         
                           
                                                           
                                                                                                            
                                                                                        
       
    function onDettach(uint256 tokenId_, uint256 userBalance_) external override onlyManagedNFTManager returns (uint256 lockedRewards) {
        (bool locked, , uint256 lockEnd) = dettachLockWindowInfo();
        if(locked) {
            revert DettachLockWindowActive(lockEnd);
        }

        ISingelTokenVirtualRewarder virtualRewarderCache = ISingelTokenVirtualRewarder(virtualRewarder);
        virtualRewarderCache.withdraw(tokenId_, userBalance_);
        lockedRewards = virtualRewarderCache.harvest(tokenId_);
        emit OnDettach(tokenId_, userBalance_, lockedRewards);
    }

       
                                                                                                              
                                                          
                                                                        
       
    function getLockedRewardsBalance(uint256 tokenId_) external view returns (uint256) {
        return ISingelTokenVirtualRewarder(virtualRewarder).calculateAvailableRewardsAmount(tokenId_);
    }

       
                                                                             
                                                          
                                                
       
    function balanceOf(uint256 tokenId_) external view returns (uint256) {
        return ISingelTokenVirtualRewarder(virtualRewarder).balanceOf(tokenId_);
    }

       
                                                                            
                                          
       
    function totalSupply() external view returns (uint256) {
        return ISingelTokenVirtualRewarder(virtualRewarder).totalSupply();
    }

       
                                                                                                              
                                                                                             
                                                                                             
                                          
       
    function compoundVeNFTsAll() external {
        _requirePermisisonIfNotSetupFlag(LibStrategyFlags.IGNORE_RESTRICTIONS_ON_PUBLIC_VE_NFT_COMPOUND);

        IVotingEscrow votingEscrowCache = IVotingEscrow(votingEscrow);
        uint256 totalBalance = votingEscrowCache.balanceOf(address(this));

        if (totalBalance <= 1) {
            revert NotOtherVeNFTsAvailable();
        }

        uint256 managedTokenIdCache = managedTokenId;
        uint256 length = totalBalance - 1;
        uint256 count;
        uint256[] memory tokenIds = new uint256[](length);

        for (uint256 i; i < totalBalance; ) {
            uint256 tokenId = IERC721EnumerableUpgradeable(address(votingEscrowCache)).tokenOfOwnerByIndex(address(this), i);

            if (tokenId != managedTokenIdCache) {
                tokenIds[count] = tokenId;
                ++count;
            }

            unchecked {
                ++i;
            }
        }
        _compoundVeNFTs(tokenIds);
    }

       
                                                                                         
                                                                                                
                                                         
                                                           
       
    function compoundVeNFTs(uint256[] calldata tokenIds_) external {
        _requirePermisisonIfNotSetupFlag(LibStrategyFlags.IGNORE_RESTRICTIONS_ON_PUBLIC_VE_NFT_COMPOUND);

        IVotingEscrow votingEscrowCache = IVotingEscrow(votingEscrow);
        uint256 length = tokenIds_.length;

        for (uint256 i; i < length; ) {
            if (votingEscrowCache.ownerOf(tokenIds_[i]) != address(this)) {
                revert InvalidVeNFTTokenIds();
            }
            unchecked {
                ++i;
            }
        }
        _compoundVeNFTs(tokenIds_);
    }

       
                                                                                                   
                                                                                      
                                                                                    
                                                     
       
    function compound() external {
        _requirePermisisonIfNotSetupFlag(LibStrategyFlags.IGNORE_RESTRICTIONS_ON_PUBLIC_ERC20_COMPOUND);

        IERC20Upgradeable nestCache = IERC20Upgradeable(nest);
        uint256 currentBalance = nestCache.balanceOf(address(this));
        if (currentBalance > 0) {
            address votingEscrowCache = votingEscrow;
            nestCache.safeApprove(votingEscrowCache, currentBalance);
            IVotingEscrow(votingEscrowCache).depositFor(managedTokenId, currentBalance, false, false);
            ISingelTokenVirtualRewarder(virtualRewarder).notifyRewardAmount(currentBalance);
            emit Compound(msg.sender, currentBalance);
        }
    }

       
                                                                                                         
                                                                                                   
                                                                                                
                                                                                                     
                                                                                                                                           
                                                                              
                                                                                                                  
      
             
                                                       
       
    function claimBribesWithERC20Recover(
        address[] calldata bribes_,
        address[][] calldata tokens_,
        address recipient_,
        address[] calldata tokensToRecover_
    ) external {
        _checkBuybackSwapPermissions();
        if (bribes_.length > 0) {
            claimBribes(bribes_, tokens_);
        }
        for (uint256 i; i < tokensToRecover_.length; ) {
            _erc20Recover(tokensToRecover_[i], recipient_);
            unchecked {
                i++;
            }
        }
    }

       
                                                                                                                                          
                                                                                                                      
                                                          
                                                                                   
                                                                                                         
                                                                                         
                                                                                                              
                                                                                                            
       
    function claimBribesWithTokensRecover(
        address[] calldata bribes_,
        address[][] calldata tokens_,
        address recipient_,
        address[] calldata tokensToRecover_,
        uint256[] calldata veNftTokenIdsToRecover_
    ) external {
        _checkBuybackSwapPermissions();
        if (bribes_.length > 0) {
            claimBribes(bribes_, tokens_);
        }
        for (uint256 i; i < tokensToRecover_.length; ) {
            _erc20Recover(tokensToRecover_[i], recipient_);
            unchecked {
                i++;
            }
        }
        if (veNftTokenIdsToRecover_.length > 0) {
            _erc721Recover(votingEscrow, recipient_, veNftTokenIdsToRecover_);
        }
    }

       
                                                             
            
                                                      
                                                             
                                           
                                                                             
       
    function setDetachmentLockDuration(uint256 newDuration_) external onlyAdmin {
        if(newDuration_ > STRATEGY_MAX_DETACH_LOCK_DURATION) {
            revert DetachmentLockDurationTooLong(newDuration_, STRATEGY_MAX_DETACH_LOCK_DURATION);
        }
        uint256 old = detachmentLockDuration;
        detachmentLockDuration = newDuration_;
        emit SetDetachmentLockDuration(old, newDuration_);
    }

       
                                                                  
                                                                                                                                      
                                                                            
       
    function setRouterV2PathProvider(address routerV2PathProvider_) external virtual onlyAdmin {
        _checkAddressZero(routerV2PathProvider_);
        emit SetRouterV2PathProvider(routerV2PathProvider, routerV2PathProvider_);
        routerV2PathProvider = routerV2PathProvider_;
    }

       
                                                                                                            
                                                                                        
                                                         
                                                                               
       
    function erc20Recover(address token_, address recipient_) external {
        _checkBuybackSwapPermissions();
        _erc20Recover(token_, recipient_);
    }

       
                                                                                     
                                                                                        
                                                                  
                                                         
       
    function erc721Recover(address token_, address recipient_, uint256[] calldata tokenIds_) external {
        _checkBuybackSwapPermissions();
        _erc721Recover(token_, recipient_, tokenIds_);
    }

       
                                                               
                                                                 
                                                                            
       
    function onERC721Received(address, address, uint256, bytes memory) public virtual override returns (bytes4) {
        return this.onERC721Received.selector;
    }

       
                                                                                                       
                                                                              
                                                           
                                                  
                                                        
                                                      
       
    function _erc721Recover(address token_, address recipient_, uint256[] calldata tokenIds_) internal {
        if (!_hasFlag(LibStrategyFlags.IGNORE_RESTRICTIONS_ON_RECOVER_VE_NFT_TOKENS)) {
            if (token_ == address(votingEscrow)) {
                revert IncorrectRecoverToken();
            }
        }
        uint256 managedTokenIdCache;
        if (votingEscrow == token_) {
            managedTokenIdCache = managedTokenId;
        }

        for (uint256 i; i < tokenIds_.length; ) {
            uint256 tokenId = tokenIds_[i];

            if (managedTokenIdCache > 0 && tokenId == managedTokenIdCache) {
                revert NotAllowedActionWithManagedTokenId();
            }

            IERC721Upgradeable(token_).safeTransferFrom(address(this), recipient_, tokenId, "");

            unchecked {
                i++;
            }
        }
        emit Erc721Recover(msg.sender, recipient_, token_, tokenIds_);
    }

       
                                                                                          
                                                                                                  
                                              
                                                            
                                                          
      
             
                               
       
    function _erc20Recover(address token_, address recipient_) internal {
        if (!_hasFlag(LibStrategyFlags.IGNORE_RESTRICTIONS_ON_RECOVER_TOKENS)) {
            if (token_ == address(nest) || IRouterV2PathProvider(routerV2PathProvider).isAllowedTokenInInputRoutes(token_)) {
                revert IncorrectRecoverToken();
            }
        }

        uint256 amount = IERC20Upgradeable(token_).balanceOf(address(this));
        if (amount > 0) {
            IERC20Upgradeable(token_).safeTransfer(recipient_, amount);
            emit Erc20Recover(msg.sender, recipient_, token_, amount);
        }
    }

       
                                                                                         
                                   
                                                                        
                                                                                                           
                                                                
                                                                                       
                                                                                                       
                                                        
       
    function _compoundVeNFTs(uint256[] memory tokenIds_) internal {
        IVotingEscrow votingEscrowCache = IVotingEscrow(votingEscrow);
        uint256 managedTokenIdCache = managedTokenId;

        uint256 balanceBefore = uint256(int256(votingEscrowCache.getNftState(managedTokenIdCache).locked.amount));

        uint256 length = tokenIds_.length;
        for (uint256 i; i < length; ) {
            uint256 tokenId = tokenIds_[i];

            if (tokenId == managedTokenIdCache) {
                revert NotAllowedActionWithManagedTokenId();
            }

            votingEscrowCache.merge(tokenId, managedTokenIdCache);

            unchecked {
                i++;
            }
        }
        uint256 balanceAfter = uint256(int256(votingEscrowCache.getNftState(managedTokenIdCache).locked.amount));
        uint256 compoundRewards = balanceAfter - balanceBefore;

        if (compoundRewards == 0) {
            revert ZeroCompoundVeNFTsReward();
        }

        ISingelTokenVirtualRewarder(virtualRewarder).notifyRewardAmount(compoundRewards);

        emit Compound(msg.sender, compoundRewards);
    }

       
                                                             
       
    function _checkBuybackSwapPermissions() internal view virtual override {
        IManagedNFTManager managedNFTManagerCache = IManagedNFTManager(managedNFTManager);
        if (managedNFTManagerCache.isAdmin(msg.sender) || managedNFTManagerCache.isAuthorized(managedTokenId, msg.sender)) {
            return;
        }
        revert AccessDenied();
    }

       
                                                                   
                                                       
       
    function _getBuybackTargetToken() internal view virtual override returns (address) {
        return nest;
    }

       
                                                                                       
                                                                                   
                                         
       
    function _checkAddressZero(address addr_) internal pure override(BaseManagedNFTStrategyUpgradeable, SingelTokenBuybackUpgradeable) {
        if (addr_ == address(0)) {
            revert AddressZero();
        }
    }

       
                                                                                                  
                                                                                
                                                                     
       
    function _requirePermisisonIfNotSetupFlag(uint256 flag_) internal view {
        if (!_hasFlag(flag_)) {
            _checkBuybackSwapPermissions();
        }
    }

       
                                                                          
                                                              
                                                        
       
    function _hasFlag(uint256 flag_) internal view returns (bool) {
        return LibStrategyFlags.hasFlag(IManagedNFTManager(managedNFTManager).getStrategyFlags(address(this)), flag_);
    }

       
                                                                                         
                                                                        
                                                                               
       
    uint256[50] private __gap;
}
