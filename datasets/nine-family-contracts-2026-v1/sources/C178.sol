                               
pragma solidity ^0.8.22;

import {IERC20, SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {Counters} from "../utils/Counters.sol";
import {TimestampChecker} from "../utils/TimestampChecker.sol";
import {BaseTreasury} from "../utils/BaseTreasury.sol";
import {ICampaignTreasury} from "../interfaces/ICampaignTreasury.sol";
import {ICampaignInfo} from "../interfaces/ICampaignInfo.sol";
import {IReward} from "../interfaces/IReward.sol";
import {ICampaignData} from "../interfaces/ICampaignData.sol";

   
                         
                                                                                           
   
contract KeepWhatsRaised is IReward, BaseTreasury, TimestampChecker, ICampaignData, ReentrancyGuard {
    using Counters for Counters.Counter;
    using SafeERC20 for IERC20;

                                                       
    mapping(uint256 => uint256) private s_tokenToPledgedAmount;
                                                      
    mapping(uint256 => uint256) private s_tokenToTippedAmount;
                                                    
    mapping(uint256 => uint256) private s_tokenToPaymentFee;
                                              
    mapping(bytes32 => Reward) private s_reward;
                                                                             
    mapping(bytes32 => bool) public s_processedPledges;
                                                                 
    mapping(bytes32 => uint256) public s_paymentGatewayFees;
                                                                               
    mapping(bytes32 => uint256) private s_feeValues;

                          
    mapping(uint256 => address) private s_tokenIdToPledgeToken;                              
    mapping(address => uint256) private s_protocolFeePerToken;                           
    mapping(address => uint256) private s_platformFeePerToken;                           
    mapping(address => uint256) private s_tipPerToken;                  
    mapping(address => uint256) private s_availablePerToken;                              

                               
    Counters.Counter private s_rewardCounter;

       
                                                                           
                                                                                      
       
    struct FeeKeys {
                                                            
        bytes32 flatFeeKey;
                                                                                    
        bytes32 cumulativeFlatFeeKey;
                                                                                     
        bytes32[] grossPercentageFeeKeys;
    }

       
                                                                                 
                                                                               
                                                                    
       
    struct FeeValues {
                                                              
        uint256 flatFeeValue;
                                                                                      
        uint256 cumulativeFlatFeeValue;
                                                                                       
        uint256[] grossPercentageFeeValues;
    }
       
                                                                                      
       

    struct Config {
                                                                                     
        uint256 minimumWithdrawalForFeeExemption;
                                                                                         
        uint256 withdrawalDelay;
                                                                                          
        uint256 refundDelay;
                                                                                                          
        uint256 configLockPeriod;
                                                                   
        bool isColombianCreator;
    }

    uint256 private s_cancellationTime;
    bool private s_isWithdrawalApproved;
    bool private s_tipClaimed;
    bool private s_fundClaimed;
    FeeKeys private s_feeKeys;
    Config private s_config;
    CampaignData private s_campaignData;

       
                                                 
                                                                 
                                                        
                                            
                                              
                                                                  
                                                                  
                                               
       
    event Receipt(
        address indexed backer,
        address indexed pledgeToken,
        bytes32 reward,
        uint256 pledgeAmount,
        uint256 tip,
        uint256 tokenId,
        bytes32[] rewards
    );

       
                                                           
                                                   
                                                 
       
    event RewardsAdded(bytes32[] rewardNames, Reward[] rewards);

       
                                                               
                                                
       
    event RewardRemoved(bytes32 indexed rewardName);

                                                                                           
    event WithdrawalApproved();

       
                                                               
                                                                                     
                                                                                        
                                                                        
                                                                     
       
    event TreasuryConfigured(Config config, CampaignData campaignData, FeeKeys feeKeys, FeeValues feeValues);

       
                                                                                           
                                                           
                                                                
                                                              
       
    event WithdrawalWithFeeSuccessful(address indexed to, uint256 amount, uint256 fee);

       
                                                            
                                               
                                                       
       
    event TipClaimed(uint256 amount, address indexed claimer);

       
                                                                                                           
                                                 
                                                         
       
    event FundClaimed(uint256 amount, address indexed claimer);

       
                                             
                                                                  
                                                     
                                                 
       
    event RefundClaimed(uint256 indexed tokenId, uint256 refundAmount, address indexed claimer);

       
                                                                 
                                           
       
    event KeepWhatsRaisedDeadlineUpdated(uint256 newDeadline);

       
                                                                   
                                                                     
       
    event KeepWhatsRaisedGoalAmountUpdated(uint256 newGoalAmount);

       
                                                                    
                                                           
                                                            
       
    event KeepWhatsRaisedPaymentGatewayFeeSet(bytes32 indexed pledgeId, uint256 fee);

       
                                                             
       
    error KeepWhatsRaisedUnAuthorized();

       
                                                      
       
    error KeepWhatsRaisedInvalidInput();

       
                                                                  
       
    error KeepWhatsRaisedTokenNotAccepted(address token);

       
                                                                   
       
    error KeepWhatsRaisedRewardExists();

       
                                                           
       
    error KeepWhatsRaisedDisabled();

       
                                                                                       
       
    error KeepWhatsRaisedAlreadyEnabled();

       
                                                                                                       
                                                                       
                                                               
                                                                  
       
    error KeepWhatsRaisedInsufficientFundsForWithdrawalAndFee(
        uint256 availableAmount, uint256 withdrawalAmount, uint256 fee
    );

       
                                                                            
      
                                                                   
                                                                                  
       
    error KeepWhatsRaisedInsufficientFundsForFee(uint256 withdrawalAmount, uint256 fee);

       
                                                                                   
       
    error KeepWhatsRaisedAlreadyWithdrawn();

       
                                                                                          
       
    error KeepWhatsRaisedAlreadyClaimed();

       
                                                                                                                      
                                                                           
       
    error KeepWhatsRaisedNotClaimable(uint256 tokenId);

       
                                                                                                            
       
    error KeepWhatsRaisedNotClaimableAdmin();

       
                                                                                    
       
    error KeepWhatsRaisedConfigLocked();

       
                                                                                        
       
    error KeepWhatsRaisedDisbursementBlocked();

       
                                                                                                
                                                                                 
       
    error KeepWhatsRaisedPledgeAlreadyProcessed(bytes32 pledgeId);

       
                                                           
                                                                                         
       
    modifier withdrawalEnabled() {
        if (!s_isWithdrawalApproved) {
            revert KeepWhatsRaisedDisabled();
        }
        _;
    }

       
                                                                                   
                                                                                                        
                                                                                                                         
       
    modifier onlyBeforeConfigLock() {
        if (block.timestamp > s_campaignData.deadline - s_config.configLockPeriod) {
            revert KeepWhatsRaisedConfigLocked();
        }
        _;
    }

                                                                                  
                                                                                                       
                                                                                                                      
    modifier onlyPlatformAdminOrCampaignOwner() {
        if (_msgSender() != INFO.getPlatformAdminAddress(PLATFORM_HASH) && _msgSender() != INFO.owner()) {
            revert KeepWhatsRaisedUnAuthorized();
        }
        _;
    }

       
                                                         
       
    constructor() {}

    function initialize(bytes32 _platformHash, address _infoAddress, address _trustedForwarder) external initializer {
        __BaseContract_init(_platformHash, _infoAddress, _trustedForwarder);
    }

       
                                                        
       
    function getWithdrawalApprovalStatus() public view returns (bool) {
        return s_isWithdrawalApproved;
    }

       
                                                 
                                                
                                                                     
       
    function getReward(bytes32 rewardName) external view returns (Reward memory reward) {
        if (s_reward[rewardName].rewardValue == 0) {
            revert KeepWhatsRaisedInvalidInput();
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

       
                                                                               
                                                                      
       
    function getAvailableRaisedAmount() external view returns (uint256) {
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        uint256 totalNormalized = 0;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 amount = s_availablePerToken[token];
            if (amount > 0) {
                totalNormalized += _normalizeAmount(token, amount);
            }
        }

        return totalNormalized;
    }

       
                                                    
                                                            
       
    function getLaunchTime() public view returns (uint256) {
        return s_campaignData.launchTime;
    }

       
                                                 
                                                    
       
    function getDeadline() public view returns (uint256) {
        return s_campaignData.deadline;
    }

       
                                                            
                                                       
       
    function getGoalAmount() external view returns (uint256) {
        return s_campaignData.goalAmount;
    }

       
                                                                       
                                                           
                                                                          
       
    function getPaymentGatewayFee(bytes32 pledgeId) public view returns (uint256) {
        return s_paymentGatewayFees[pledgeId];
    }

       
                                                                                    
                                                                                                 
      
                                                                             
       
    function getFeeValue(bytes32 feeKey) public view returns (uint256) {
        return s_feeValues[feeKey];
    }

       
                                                                        
                                                           
                                                                                   
       
    function setPaymentGatewayFee(bytes32 pledgeId, uint256 fee)
        public
        onlyPlatformAdmin(PLATFORM_HASH)
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        s_paymentGatewayFees[pledgeId] = fee;

        emit KeepWhatsRaisedPaymentGatewayFeeSet(pledgeId, fee);
    }

       
                                                                             
       
    function approveWithdrawal()
        external
        onlyPlatformAdmin(PLATFORM_HASH)
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        if (s_isWithdrawalApproved) {
            revert KeepWhatsRaisedAlreadyEnabled();
        }

        s_isWithdrawalApproved = true;

        emit WithdrawalApproved();
    }

       
                                                                                    
                                                               
      
                                                                                         
                                                                            
                                                                                             
                                                                                                  
                                                                     
       
    function configureTreasury(
        Config memory config,
        CampaignData memory campaignData,
        FeeKeys memory feeKeys,
        FeeValues memory feeValues
    )
        external
        onlyPlatformAdmin(PLATFORM_HASH)
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        if (campaignData.launchTime < block.timestamp || campaignData.deadline <= campaignData.launchTime) {
            revert KeepWhatsRaisedInvalidInput();
        }
        if (feeKeys.grossPercentageFeeKeys.length != feeValues.grossPercentageFeeValues.length) {
            revert KeepWhatsRaisedInvalidInput();
        }

        s_config = config;
        s_feeKeys = feeKeys;
        s_campaignData = campaignData;

        s_feeValues[feeKeys.flatFeeKey] = feeValues.flatFeeValue;
        s_feeValues[feeKeys.cumulativeFlatFeeKey] = feeValues.cumulativeFlatFeeValue;

        for (uint256 i = 0; i < feeKeys.grossPercentageFeeKeys.length; i++) {
            s_feeValues[feeKeys.grossPercentageFeeKeys[i]] = feeValues.grossPercentageFeeValues[i];
        }

        emit TreasuryConfigured(config, campaignData, feeKeys, feeValues);
    }

       
                                            
      
                                                                   
      
                    
                                                                                          
                                                     
       
    function updateDeadline(uint256 deadline)
        external
        onlyPlatformAdminOrCampaignOwner
        onlyBeforeConfigLock
        whenNotPaused
        whenNotCancelled
    {
        if (deadline <= getLaunchTime() || deadline <= block.timestamp) {
            revert KeepWhatsRaisedInvalidInput();
        }

        s_campaignData.deadline = deadline;
        emit KeepWhatsRaisedDeadlineUpdated(deadline);
    }

       
                                                             
      
                                             
      
                    
                                                                                          
       
    function updateGoalAmount(uint256 goalAmount)
        external
        onlyPlatformAdminOrCampaignOwner
        onlyBeforeConfigLock
        whenNotPaused
        whenNotCancelled
    {
        if (goalAmount == 0) {
            revert KeepWhatsRaisedInvalidInput();
        }
        s_campaignData.goalAmount = goalAmount;
        emit KeepWhatsRaisedGoalAmountUpdated(goalAmount);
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
            revert KeepWhatsRaisedInvalidInput();
        }

        for (uint256 i = 0; i < rewardNames.length; i++) {
            bytes32 rewardName = rewardNames[i];
            Reward calldata reward = rewards[i];

                                                                                   
            if (rewardName == ZERO_BYTES || reward.rewardValue == 0) {
                revert KeepWhatsRaisedInvalidInput();
            }

                                                                        
            if (
                (reward.itemId.length != reward.itemValue.length)
                    || (reward.itemId.length != reward.itemQuantity.length)
            ) {
                revert KeepWhatsRaisedInvalidInput();
            }

                                         
            if (s_reward[rewardName].rewardValue != 0) {
                revert KeepWhatsRaisedRewardExists();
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
            revert KeepWhatsRaisedInvalidInput();
        }
        delete s_reward[rewardName];
        s_rewardCounter.decrement();
        emit RewardRemoved(rewardName);
    }

       
                                                                                          
                                                           
                                                                 
                                                    
                                                                  
                                                                        
                                              
                                                                                                      
       
    function setFeeAndPledge(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        uint256 pledgeAmount,
        uint256 tip,
        uint256 fee,
        bytes32[] calldata reward,
        bool isPledgeForAReward
    )
        external
        nonReentrant
        onlyPlatformAdmin(PLATFORM_HASH)
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
                                 
        setPaymentGatewayFee(pledgeId, fee);

        if (isPledgeForAReward) {
            _pledgeForAReward(pledgeId, backer, pledgeToken, tip, reward, _msgSender());                              
        } else {
            _pledgeWithoutAReward(pledgeId, backer, pledgeToken, pledgeAmount, tip, _msgSender());                              
        }
    }

       
                                                      
                                                                                                                                                
                                                                        
                                                           
                                                                 
                                                          
                                                                  
                                              
       
    function pledgeForAReward(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        uint256 tip,
        bytes32[] calldata reward
    )
        public
        nonReentrant
        currentTimeIsWithinRange(getLaunchTime(), getDeadline())
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        _pledgeForAReward(pledgeId, backer, pledgeToken, tip, reward, backer);                                                
    }

       
                                                                                                                             
                                                                                                                                                
                                                                        
                                                                                                                
                                                         
                                                           
                                                                                    
                                                          
                                                                  
                                              
                                                                                                                                                
       
    function _pledgeForAReward(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        uint256 tip,
        bytes32[] calldata reward,
        address tokenSource
    ) internal {
        bytes32 internalPledgeId = keccak256(abi.encodePacked(pledgeId, _msgSender()));

        if (s_processedPledges[internalPledgeId]) {
            revert KeepWhatsRaisedPledgeAlreadyProcessed(internalPledgeId);
        }
        s_processedPledges[internalPledgeId] = true;

        uint256 rewardLen = reward.length;
        Reward memory tempReward = s_reward[reward[0]];
        if (
            backer == address(0) || rewardLen > s_rewardCounter.current() || reward[0] == ZERO_BYTES
                || !tempReward.isRewardTier
        ) {
            revert KeepWhatsRaisedInvalidInput();
        }
        uint256 pledgeAmount = tempReward.rewardValue;
        for (uint256 i = 1; i < rewardLen; i++) {
            if (reward[i] == ZERO_BYTES) {
                revert KeepWhatsRaisedInvalidInput();
            }
            tempReward = s_reward[reward[i]];
            if (tempReward.rewardValue == 0) {
                revert KeepWhatsRaisedInvalidInput();
            }
            pledgeAmount += tempReward.rewardValue;
        }
        _pledge(pledgeId, backer, pledgeToken, reward[0], pledgeAmount, tip, reward, tokenSource);
    }

       
                                                                    
                                                           
                                                                 
                                                          
                                                    
                                                                  
       
    function pledgeWithoutAReward(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        uint256 pledgeAmount,
        uint256 tip
    )
        public
        nonReentrant
        currentTimeIsWithinRange(getLaunchTime(), getDeadline())
        whenCampaignNotPaused
        whenNotPaused
        whenCampaignNotCancelled
        whenNotCancelled
    {
        _pledgeWithoutAReward(pledgeId, backer, pledgeToken, pledgeAmount, tip, backer);                                                
    }

       
                                                                                                                                           
                                                                                                                    
                                                         
                                                           
                                                                                    
                                                          
                                                    
                                                                  
                                                                                                                                                
       
    function _pledgeWithoutAReward(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        uint256 pledgeAmount,
        uint256 tip,
        address tokenSource
    ) internal {
        bytes32 internalPledgeId = keccak256(abi.encodePacked(pledgeId, _msgSender()));

        if (s_processedPledges[internalPledgeId]) {
            revert KeepWhatsRaisedPledgeAlreadyProcessed(internalPledgeId);
        }
        s_processedPledges[internalPledgeId] = true;

        bytes32[] memory emptyByteArray = new bytes32[](0);

        _pledge(pledgeId, backer, pledgeToken, ZERO_BYTES, pledgeAmount, tip, emptyByteArray, tokenSource);
    }

       
                                    
       
    function withdraw() public view override whenNotPaused whenNotCancelled {
        revert KeepWhatsRaisedDisabled();
    }

       
                                                                                                            
      
                                          
                                                                           
      
                    
                                   
                                                                              
                                                 
                                 
                                                                  
                               
                                                                
      
               
                                                                          
                                             
                                              
      
               
                                                
      
             
                                       
       
    function withdraw(address token, uint256 amount)
        public
        onlyPlatformAdminOrCampaignOwner
        currentTimeIsLess(getDeadline() + s_config.withdrawalDelay)
        whenNotPaused
        whenNotCancelled
        withdrawalEnabled
    {
        if (!INFO.isTokenAccepted(token)) {
            revert KeepWhatsRaisedTokenNotAccepted(token);
        }

                                                                                       
        uint256 flatFee = _denormalizeAmount(token, getFeeValue(s_feeKeys.flatFeeKey));
        uint256 cumulativeFee = _denormalizeAmount(token, getFeeValue(s_feeKeys.cumulativeFlatFeeKey));
        uint256 minimumWithdrawalForFeeExemption = _denormalizeAmount(token, s_config.minimumWithdrawalForFeeExemption);

        uint256 currentTime = block.timestamp;
        uint256 withdrawalAmount = s_availablePerToken[token];
        uint256 totalFee = 0;
        address recipient = INFO.owner();
        bool isFinalWithdrawal = (currentTime > getDeadline());

                   
        if (isFinalWithdrawal) {
            if (withdrawalAmount == 0) {
                revert KeepWhatsRaisedAlreadyWithdrawn();
            }
            if (withdrawalAmount < minimumWithdrawalForFeeExemption) {
                s_platformFeePerToken[token] += flatFee;
                totalFee += flatFee;
            }
        } else {
            withdrawalAmount = amount;
            if (withdrawalAmount == 0) {
                revert KeepWhatsRaisedInvalidInput();
            }
            if (withdrawalAmount > s_availablePerToken[token]) {
                revert KeepWhatsRaisedInsufficientFundsForWithdrawalAndFee(
                    s_availablePerToken[token], withdrawalAmount, totalFee
                );
            }

            if (withdrawalAmount < minimumWithdrawalForFeeExemption) {
                s_platformFeePerToken[token] += cumulativeFee;
                totalFee += cumulativeFee;
            } else {
                s_platformFeePerToken[token] += flatFee;
                totalFee += flatFee;
            }
        }

        uint256 availableBeforeTax = withdrawalAmount;                                                  

                                
        if (s_config.isColombianCreator) {
                                                                                                    
            uint256 scaled = availableBeforeTax * PERCENT_DIVIDER;
            uint256 numerator = scaled * 40;
            uint256 denominator = 10040;
            uint256 columbianCreatorTax = numerator / (denominator * PERCENT_DIVIDER);

            s_platformFeePerToken[token] += columbianCreatorTax;
            totalFee += columbianCreatorTax;
        }

        if (isFinalWithdrawal) {
            if (withdrawalAmount < totalFee) {
                revert KeepWhatsRaisedInsufficientFundsForFee(withdrawalAmount, totalFee);
            }

            s_availablePerToken[token] = 0;
            IERC20(token).safeTransfer(recipient, withdrawalAmount - totalFee);
        } else {
            if (s_availablePerToken[token] < (withdrawalAmount + totalFee)) {
                revert KeepWhatsRaisedInsufficientFundsForWithdrawalAndFee(
                    s_availablePerToken[token], withdrawalAmount, totalFee
                );
            }

            s_availablePerToken[token] -= (withdrawalAmount + totalFee);
            IERC20(token).safeTransfer(recipient, withdrawalAmount);
        }

        emit WithdrawalWithFeeSuccessful(
            recipient, isFinalWithdrawal ? withdrawalAmount - totalFee : withdrawalAmount, totalFee
        );
    }

       
                                                                                           
      
                                                                           
      
                    
                                       
                                                                            
       
    function claimRefund(uint256 tokenId)
        external
        currentTimeIsGreater(getLaunchTime())
        whenCampaignNotPaused
        whenNotPaused
    {
        if (!_checkRefundPeriodStatus(false)) {
            revert KeepWhatsRaisedNotClaimable(tokenId);
        }

                                       
        address nftOwner = INFO.ownerOf(tokenId);

        address pledgeToken = s_tokenIdToPledgeToken[tokenId];
        uint256 amountToRefund = s_tokenToPledgedAmount[tokenId];
        uint256 paymentFee = s_tokenToPaymentFee[tokenId];
        uint256 netRefundAmount = amountToRefund - paymentFee;

        if (netRefundAmount == 0 || s_availablePerToken[pledgeToken] < netRefundAmount) {
            revert KeepWhatsRaisedNotClaimable(tokenId);
        }

        s_tokenToPledgedAmount[tokenId] = 0;
        s_tokenRaisedAmounts[pledgeToken] -= amountToRefund;
        s_availablePerToken[pledgeToken] -= netRefundAmount;
        s_tokenToPaymentFee[tokenId] = 0;

                                                               
        INFO.burn(tokenId);

        IERC20(pledgeToken).safeTransfer(nftOwner, netRefundAmount);
        emit RefundClaimed(tokenId, netRefundAmount, nftOwner);
    }

       
                                                                                        
      
                    
                                               
       
    function disburseFees() public override whenNotPaused whenNotCancelled {
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        address protocolAdmin = INFO.getProtocolAdminAddress();
        address platformAdmin = INFO.getPlatformAdminAddress(PLATFORM_HASH);

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 protocolShare = s_protocolFeePerToken[token];
            uint256 platformShare = s_platformFeePerToken[token];

            if (protocolShare > 0 || platformShare > 0) {
                s_protocolFeePerToken[token] = 0;
                s_platformFeePerToken[token] = 0;

                if (protocolShare > 0) {
                    IERC20(token).safeTransfer(protocolAdmin, protocolShare);
                }

                if (platformShare > 0) {
                    IERC20(token).safeTransfer(platformAdmin, platformShare);
                }

                emit FeesDisbursed(token, protocolShare, platformShare);
            }
        }
    }

       
                                                                                         
      
                    
                                                 
                                     
       
    function claimTip() external onlyPlatformAdmin(PLATFORM_HASH) whenCampaignNotPaused whenNotPaused {
        if (s_cancellationTime == 0 && block.timestamp <= getDeadline()) {
            revert KeepWhatsRaisedNotClaimableAdmin();
        }

        if (s_tipClaimed) {
            revert KeepWhatsRaisedAlreadyClaimed();
        }

        address platformAdmin = INFO.getPlatformAdminAddress(PLATFORM_HASH);
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        s_tipClaimed = true;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 tip = s_tipPerToken[token];

            if (tip > 0) {
                s_tipPerToken[token] = 0;
                IERC20(token).safeTransfer(platformAdmin, tip);
                emit TipClaimed(tip, platformAdmin);
            }
        }
    }

       
                                                                                   
      
                    
                                                                    
                                      
       
    function claimFund() external onlyPlatformAdmin(PLATFORM_HASH) whenCampaignNotPaused whenNotPaused {
        bool isCancelled = s_cancellationTime > 0;
        uint256 cancelLimit = s_cancellationTime + s_config.refundDelay;
        uint256 deadlineLimit = getDeadline() + s_config.withdrawalDelay;

        if ((isCancelled && block.timestamp <= cancelLimit) || (!isCancelled && block.timestamp <= deadlineLimit)) {
            revert KeepWhatsRaisedNotClaimableAdmin();
        }

        if (s_fundClaimed) {
            revert KeepWhatsRaisedAlreadyClaimed();
        }

        address platformAdmin = INFO.getPlatformAdminAddress(PLATFORM_HASH);
        address[] memory acceptedTokens = INFO.getAcceptedTokens();
        s_fundClaimed = true;

        for (uint256 i = 0; i < acceptedTokens.length; i++) {
            address token = acceptedTokens[i];
            uint256 amountToClaim = s_availablePerToken[token];

            if (amountToClaim > 0) {
                s_availablePerToken[token] = 0;
                IERC20(token).safeTransfer(platformAdmin, amountToClaim);
                emit FundClaimed(amountToClaim, platformAdmin);
            }
        }
    }

       
                               
                                                                                                                
       
    function cancelTreasury(bytes32 message) public override onlyPlatformAdminOrCampaignOwner {
        s_cancellationTime = block.timestamp;
        _cancel(message);
    }

       
                               
       
    function _checkSuccessCondition() internal view virtual override returns (bool) {
        return true;
    }

    function _pledge(
        bytes32 pledgeId,
        address backer,
        address pledgeToken,
        bytes32 reward,
        uint256 pledgeAmount,
        uint256 tip,
        bytes32[] memory rewards,
        address tokenSource
    ) private {
                                     
        if (!INFO.isTokenAccepted(pledgeToken)) {
            revert KeepWhatsRaisedTokenNotAccepted(pledgeToken);
        }

                                                                                               
                                                                                                
                                                                                    
        uint256 pledgeAmountInTokenDecimals;
        if (reward != ZERO_BYTES) {
                                                                            
            pledgeAmountInTokenDecimals = _denormalizeAmount(pledgeToken, pledgeAmount);
        } else {
                                                           
            pledgeAmountInTokenDecimals = pledgeAmount;
        }

        uint256 totalAmount = pledgeAmountInTokenDecimals + tip;

        IERC20(pledgeToken).safeTransferFrom(tokenSource, address(this), totalAmount);

        uint256 tokenId = INFO.mintNFTForPledge(backer, reward, pledgeToken, pledgeAmountInTokenDecimals, 0, tip);

        s_tokenToPledgedAmount[tokenId] = pledgeAmountInTokenDecimals;
        s_tokenToTippedAmount[tokenId] = tip;
        s_tokenIdToPledgeToken[tokenId] = pledgeToken;
        s_tipPerToken[pledgeToken] += tip;
        s_tokenRaisedAmounts[pledgeToken] += pledgeAmountInTokenDecimals;
        s_tokenLifetimeRaisedAmounts[pledgeToken] += pledgeAmountInTokenDecimals;

        uint256 netAvailable = _calculateNetAvailable(pledgeId, pledgeToken, tokenId, pledgeAmountInTokenDecimals);
        s_availablePerToken[pledgeToken] += netAvailable;

        emit Receipt(backer, pledgeToken, reward, pledgeAmount, tip, tokenId, rewards);
    }

       
                                                                                
                                   
      
                                                
                                                                
                                                              
                                                                  
                                                                    
                                                          
      
                                                          
                                                       
                                                          
                                                                        
      
                                                                   
       
    function _calculateNetAvailable(bytes32 pledgeId, address pledgeToken, uint256 tokenId, uint256 pledgeAmount)
        internal
        returns (uint256)
    {
        uint256 totalFee = 0;

                                                           
        uint256 len = s_feeKeys.grossPercentageFeeKeys.length;
        for (uint256 i = 0; i < len; i++) {
            uint256 fee = (pledgeAmount * getFeeValue(s_feeKeys.grossPercentageFeeKeys[i])) / PERCENT_DIVIDER;
            s_platformFeePerToken[pledgeToken] += fee;
            totalFee += fee;
        }

                                                             
        uint256 paymentGatewayFeeNormalized = getPaymentGatewayFee(pledgeId);
        uint256 paymentGatewayFee = _denormalizeAmount(pledgeToken, paymentGatewayFeeNormalized);
        s_platformFeePerToken[pledgeToken] += paymentGatewayFee;
        totalFee += paymentGatewayFee;

                                                   
        uint256 protocolFee = (pledgeAmount * INFO.getProtocolFeePercent()) / PERCENT_DIVIDER;
        s_protocolFeePerToken[pledgeToken] += protocolFee;
        totalFee += protocolFee;

        s_tokenToPaymentFee[tokenId] = totalFee;

        return pledgeAmount - totalFee;
    }

       
                                                                   
                                                                                                                                  
                                                         
      
                                   
                                                                                                                  
                                                                                                            
                                                                      
      
                                                                                     
       
    function _checkRefundPeriodStatus(bool checkIfOver) internal view returns (bool) {
        uint256 deadline = getDeadline();
        bool isCancelled = s_cancellationTime > 0;

        bool refundPeriodOver;

        if (isCancelled) {
                                                                                                 
            refundPeriodOver = block.timestamp > s_cancellationTime + s_config.refundDelay;
        } else {
                                                                                            
            refundPeriodOver = block.timestamp > deadline + s_config.refundDelay;
        }

        if (checkIfOver) {
            return refundPeriodOver;
        } else {
                                                                              
            if (!isCancelled) {
                return block.timestamp > deadline && !refundPeriodOver;
            }
            return !refundPeriodOver;
        }
    }
}
