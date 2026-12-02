                               
pragma solidity ^0.8.22;

import {IERC20, SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {Counters} from "../utils/Counters.sol";
import {TimestampChecker} from "../utils/TimestampChecker.sol";
import {ICampaignTreasury} from "../interfaces/ICampaignTreasury.sol";
import {ICampaignInfo} from "../interfaces/ICampaignInfo.sol";
import {BaseTreasury} from "../utils/BaseTreasury.sol";
import {IReward} from "../interfaces/IReward.sol";

   
                      
                                                                       
   
contract AllOrNothing is IReward, BaseTreasury, TimestampChecker, ReentrancyGuard {
    using Counters for Counters.Counter;
    using SafeERC20 for IERC20;

                                                                                                 
    mapping(uint256 => uint256) private s_tokenToTotalCollectedAmount;
                                                       
    mapping(uint256 => uint256) private s_tokenToPledgedAmount;
                                              
    mapping(bytes32 => Reward) private s_reward;
                                                      
    mapping(uint256 => address) private s_tokenIdToPledgeToken;

                               
    Counters.Counter private s_rewardCounter;

       
                                                 
                                                                 
                                                        
                                            
                                              
                                                                  
                                               
       
    event Receipt(
        address indexed backer,
        address indexed pledgeToken,
        bytes32 reward,
        uint256 pledgeAmount,
        uint256 shippingFee,
        uint256 tokenId,
        bytes32[] rewards
    );

       
                                                           
                                                   
                                                 
       
    event RewardsAdded(bytes32[] rewardNames, Reward[] rewards);

       
                                                               
                                                
       
    event RewardRemoved(bytes32 indexed rewardName);

       
                                             
                                                                  
                                                     
                                                 
       
    event RefundClaimed(uint256 tokenId, uint256 refundAmount, address claimer);

       
                                                             
       
    error AllOrNothingUnAuthorized();

       
                                                      
       
    error AllOrNothingInvalidInput();

       
                                                
       
    error AllOrNothingTransferFailed();

       
                                                        
       
    error AllOrNothingNotSuccessful();

       
                                                
       
    error AllOrNothingFeeNotDisbursed();

       
                                                                       
       
    error AllOrNothingFeeAlreadyDisbursed();
       
                                                                   
       
    error AllOrNothingRewardExists();

       
                                                                  
       
    error AllOrNothingTokenNotAccepted(address token);

       
                                                        
                                                                  
       
    error AllOrNothingNotClaimable(uint256 tokenId);

       
                                                      
       
    constructor() {}

    function initialize(bytes32 _platformHash, address _infoAddress, address _trustedForwarder) external initializer {
        __BaseContract_init(_platformHash, _infoAddress, _trustedForwarder);
    }

       
                                                 
                                                
                                                                     
       
    function getReward(bytes32 rewardName) external view returns (Reward memory reward) {
        if (s_reward[rewardName].rewardValue == 0) {
            revert AllOrNothingInvalidInput();
        }
        return s_reward[rewardName];
    }

       
                                    
       
    function getRaisedAmount() external view override returns (uint256) {
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        uint256 totalNormalized = 0;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 amount = s_tokenRaisedAmounts[token];
            if (amount > 0) {
                totalNormalized += _normalizeAmount(token, amount);
            }
        }

        return totalNormalized;
    }

       
                                    
       
    function getLifetimeRaisedAmount() external view override returns (uint256) {
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        uint256 totalNormalized = 0;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 amount = s_tokenLifetimeRaisedAmounts[token];
            if (amount > 0) {
                totalNormalized += _normalizeAmount(token, amount);
            }
        }

        return totalNormalized;
    }

       
                                    
       
    function getRefundedAmount() external view override returns (uint256) {
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        uint256 totalNormalized = 0;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 lifetimeAmount = s_tokenLifetimeRaisedAmounts[token];
            uint256 currentAmount = s_tokenRaisedAmounts[token];
            uint256 refundedAmount = lifetimeAmount - currentAmount;
            if (refundedAmount > 0) {
                totalNormalized += _normalizeAmount(token, refundedAmount);
            }
        }

        return totalNormalized;
    }

       
                                                
                                                                            
                                                             
                                                                                                                           
                                                                                
                                                   
                                                                             
       
    function addRewards(bytes32[] calldata rewardNames, Reward[] calldata rewards)
        external
        onlyCampaignOwner
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        if (rewardNames.length != rewards.length) {
            revert AllOrNothingInvalidInput();
        }

        for (uint256 i = 0; i < rewardNames.length; i++) {
            bytes32 rewardName = rewardNames[i];
            Reward calldata reward = rewards[i];

                                                                                   
            if (rewardName == ZERO_BYTES || reward.rewardValue == 0) {
                revert AllOrNothingInvalidInput();
            }

                                                                        
            if (
                (reward.itemId.length != reward.itemValue.length)
                    || (reward.itemId.length != reward.itemQuantity.length)
            ) {
                revert AllOrNothingInvalidInput();
            }

                                         
            if (s_reward[rewardName].rewardValue != 0) {
                revert AllOrNothingRewardExists();
            }

            s_reward[rewardName] = reward;
            s_rewardCounter.increment();
        }
        emit RewardsAdded(rewardNames, rewards);
    }

       
                                                  
                                                
       
    function removeReward(bytes32 rewardName)
        external
        onlyCampaignOwner
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        if (s_reward[rewardName].rewardValue == 0) {
            revert AllOrNothingInvalidInput();
        }
        delete s_reward[rewardName];
        s_rewardCounter.decrement();
        emit RewardRemoved(rewardName);
    }

       
                                                      
                                                                                                                                                
                                                                        
                                                                 
                                                                  
                                                  
                                              
       
    function pledgeForAReward(address backer, address pledgeToken, uint256 shippingFee, bytes32[] calldata reward)
        external
        nonReentrant
        currentTimeIsWithinRange(INFO.getLaunchTime(), INFO.getDeadline())
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        uint256 rewardLen = reward.length;
        Reward storage tempReward = s_reward[reward[0]];
        if (
            backer == address(0) || rewardLen > s_rewardCounter.current() || reward[0] == ZERO_BYTES
                || !tempReward.isRewardTier
        ) {
            revert AllOrNothingInvalidInput();
        }
        uint256 pledgeAmount = tempReward.rewardValue;
        for (uint256 i = 1; i < rewardLen; i++) {
            if (reward[i] == ZERO_BYTES) {
                revert AllOrNothingInvalidInput();
            }
            tempReward = s_reward[reward[i]];
            if (tempReward.rewardValue == 0) {
                revert AllOrNothingInvalidInput();
            }
            pledgeAmount += tempReward.rewardValue;
        }
        _pledge(backer, pledgeToken, reward[0], pledgeAmount, shippingFee, reward);
    }

       
                                                                    
                                                                 
                                                                  
                                                    
       
    function pledgeWithoutAReward(address backer, address pledgeToken, uint256 pledgeAmount)
        external
        nonReentrant
        currentTimeIsWithinRange(INFO.getLaunchTime(), INFO.getDeadline())
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        bytes32[] memory emptyByteArray = new bytes32[](0);

        _pledge(backer, pledgeToken, ZERO_BYTES, pledgeAmount, 0, emptyByteArray);
    }

       
                                                 
                                                                  
       
    function claimRefund(uint256 tokenId)
        external
        currentTimeIsGreater(INFO.getLaunchTime())
        whenCampaignNotPaused
        whenNotPaused
    {
        if (block.timestamp >= INFO.getDeadline() && _checkSuccessCondition()) {
            revert AllOrNothingNotClaimable(tokenId);
        }

                                       
        address nftOwner = INFO.ownerOf(tokenId);

        uint256 amountToRefund = s_tokenToTotalCollectedAmount[tokenId];
        uint256 pledgedAmount = s_tokenToPledgedAmount[tokenId];
        address pledgeToken = s_tokenIdToPledgeToken[tokenId];

        if (amountToRefund == 0) {
            revert AllOrNothingNotClaimable(tokenId);
        }

        s_tokenToTotalCollectedAmount[tokenId] = 0;
        s_tokenToPledgedAmount[tokenId] = 0;
        s_tokenRaisedAmounts[pledgeToken] -= pledgedAmount;
        delete s_tokenIdToPledgeToken[tokenId];

                                                               
        INFO.burn(tokenId);

        IERC20(pledgeToken).safeTransfer(nftOwner, amountToRefund);
        emit RefundClaimed(tokenId, amountToRefund, nftOwner);
    }

       
                                    
       
    function disburseFees() public override currentTimeIsGreater(INFO.getDeadline()) whenNotPaused whenNotCancelled {
        if (s_feesDisbursed) {
            revert AllOrNothingFeeAlreadyDisbursed();
        }
        super.disburseFees();
    }

       
                                    
       
    function withdraw() public override whenNotPaused whenNotCancelled {
        super.withdraw();
    }

       
                               
                                                                                                                
       
    function cancelTreasury(bytes32 message) public override {
        if (_msgSender() != INFO.getPlatformAdminAddress(PLATFORM_HASH) && _msgSender() != INFO.owner()) {
            revert AllOrNothingUnAuthorized();
        }
        _cancel(message);
    }

       
                               
       
    function _checkSuccessCondition() internal view virtual override returns (bool) {
        return INFO.getTotalRaisedAmount() >= INFO.getGoalAmount();
    }

    function _pledge(
        address backer,
        address pledgeToken,
        bytes32 reward,
        uint256 pledgeAmount,
        uint256 shippingFee,
        bytes32[] memory rewards
    ) private {
                                     
        if (!INFO.isTokenAccepted(pledgeToken)) {
            revert AllOrNothingTokenNotAccepted(pledgeToken);
        }

                                                                                   
                                                                     
        uint256 pledgeAmountInTokenDecimals;
        uint256 shippingFeeInTokenDecimals;

        if (reward != ZERO_BYTES) {
                                                                            
            pledgeAmountInTokenDecimals = _denormalizeAmount(pledgeToken, pledgeAmount);
            shippingFeeInTokenDecimals = _denormalizeAmount(pledgeToken, shippingFee);
        } else {
                                                           
            pledgeAmountInTokenDecimals = pledgeAmount;
            shippingFeeInTokenDecimals = shippingFee;
        }

        uint256 totalAmount = pledgeAmountInTokenDecimals + shippingFeeInTokenDecimals;

        IERC20(pledgeToken).safeTransferFrom(backer, address(this), totalAmount);

        uint256 tokenId = INFO.mintNFTForPledge(
            backer, reward, pledgeToken, pledgeAmountInTokenDecimals, shippingFeeInTokenDecimals, 0
        );

        s_tokenToPledgedAmount[tokenId] = pledgeAmountInTokenDecimals;
        s_tokenToTotalCollectedAmount[tokenId] = totalAmount;
        s_tokenIdToPledgeToken[tokenId] = pledgeToken;
        s_tokenRaisedAmounts[pledgeToken] += pledgeAmountInTokenDecimals;
        s_tokenLifetimeRaisedAmounts[pledgeToken] += pledgeAmountInTokenDecimals;

        emit Receipt(backer, pledgeToken, reward, pledgeAmount, shippingFee, tokenId, rewards);
    }
}
