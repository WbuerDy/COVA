                                    
pragma solidity 0.8.29;

import { Address } from "@openzeppelin/contracts/utils/Address.sol";
import { AccessControlUpgradeable } from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import { Initializable } from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import { PausableUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import { ReentrancyGuardUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";

import { IMultiVault } from "src/interfaces/IMultiVault.sol";
import {
    AffiliateConfig,
    AffiliateStats,
    AffiliateUserStats,
    FeeConfig,
    FeeGuard,
    IFeeProxy
} from "src/interfaces/IFeeProxy.sol";

   
                   
                      
                                                                                 
                                                                               
                                                                      
                                                                           
                                  
                                                                             
                                                                             
                                                             
                                                                            
                                                                        
                                                                        
                                                                   
                                                                             
   
contract FeeProxy is
    IFeeProxy,
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable
{
                                                             
                                                             
                                                             

                                                                            
                                                                 
                                                                           
                                                                        
                                                                           
                                                               
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

                                                             
                                                             
                                                             

                                                                              
    uint256 public constant BPS_DIVISOR = 10_000;

                                                             
                                                             
                                                             

                             
    address public multiVault;

                             
    address public treasury;

                             
    uint256 public maxFeeBps;

                             
    uint256 public maxFixedFee;

                             
    uint256 public registrationFee;

                                                                              
                                                                             
                                                         
    mapping(address affiliate => AffiliateConfig config) internal _affiliateConfigs;

                             
    mapping(address user => uint256 amount) public pendingRefund;

                                                                               
                                                                             
                                                 
    mapping(address affiliate => AffiliateStats stats) internal _affiliateStats;

                                                                     
                                                
                                                      
    mapping(address affiliate => mapping(address user => AffiliateUserStats stats)) internal _affiliateUserStats;

                                                      
    uint256[50] private __gap;

                                                             
                                                             
                                                             

                                                    
    constructor() {
        _disableInitializers();
    }

                                                             
                                                             
                                                             

                                                       
                                                                         
                                                                             
                                                                        
                                                                     
                                                                         
                                                          
                                                           
                                                                             
                                                                   
                                                                      
    function initialize(
        address multiVault_,
        address treasury_,
        address admin_,
        uint256 maxFeeBps_,
        uint256 maxFixedFee_,
        uint256 registrationFee_
    ) external initializer {
        if (multiVault_ == address(0) || treasury_ == address(0) || admin_ == address(0)) {
            revert FeeProxy_ZeroAddress();
        }
        if (maxFeeBps_ > BPS_DIVISOR) revert FeeProxy_MaxFeeBpsOutOfRange(maxFeeBps_);

        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
        _grantRole(PAUSER_ROLE, admin_);

        multiVault = multiVault_;
        treasury = treasury_;
        maxFeeBps = maxFeeBps_;
        maxFixedFee = maxFixedFee_;
        registrationFee = registrationFee_;
    }

                                                             
                                                             
                                                             

                             
    function registerAffiliate(FeeConfig calldata fees, address feeRecipient)
        external
        payable
        whenNotPaused
        nonReentrant
        returns (address affiliate)
    {
        if (feeRecipient == address(0)) revert FeeProxy_ZeroAddress();

        uint256 required = registrationFee;
        if (msg.value != required) revert FeeProxy_RegistrationFeeMismatch(msg.value, required);

        affiliate = msg.sender;
        AffiliateConfig storage row = _affiliateConfigs[affiliate];
        if (row.registeredAt != 0) revert FeeProxy_AffiliateAlreadyRegistered(affiliate);

        _assertFeesWithinCaps(fees);

        row.fees = fees;
        row.feeRecipient = feeRecipient;
        row.registeredAt = uint64(block.timestamp);

        if (required != 0) {
            Address.sendValue(payable(treasury), required);
            emit RegistrationFeeForwarded(treasury, required);
        }

        emit AffiliateRegistered(affiliate, feeRecipient, fees, required);
    }

                             
    function pauseAffiliate(address affiliate) external onlyRole(PAUSER_ROLE) {
        AffiliateConfig storage row = _affiliateConfigs[affiliate];
        if (row.registeredAt == 0) revert FeeProxy_AffiliateNotRegistered(affiliate);
        if (row.paused) revert FeeProxy_AffiliateAlreadyPaused(affiliate);

        row.paused = true;

        emit AffiliatePaused(affiliate);
    }

                             
    function unpauseAffiliate(address affiliate) external onlyRole(DEFAULT_ADMIN_ROLE) {
        AffiliateConfig storage row = _affiliateConfigs[affiliate];
        if (row.registeredAt == 0) revert FeeProxy_AffiliateNotRegistered(affiliate);
        if (!row.paused) revert FeeProxy_AffiliateNotPaused(affiliate);

        row.paused = false;

        emit AffiliateUnpaused(affiliate);
    }

                             
                                                                             
                                                                           
                                                                               
                                                                          
                                                                             
                                                            
    function updateAffiliateFees(FeeConfig calldata fees) external {
        AffiliateConfig storage row = _affiliateConfigs[msg.sender];
        if (row.registeredAt == 0) revert FeeProxy_AffiliateNotRegistered(msg.sender);

        _assertFeesWithinCaps(fees);

        FeeConfig memory previous = row.fees;
        row.fees = fees;

        emit AffiliateFeesUpdated(msg.sender, previous, fees);
    }

                             
                                                                              
                                                                          
                                   
    function updateFeeRecipient(address feeRecipient) external {
        if (feeRecipient == address(0)) revert FeeProxy_ZeroAddress();

        AffiliateConfig storage row = _affiliateConfigs[msg.sender];
        if (row.registeredAt == 0) revert FeeProxy_AffiliateNotRegistered(msg.sender);

        address previous = row.feeRecipient;
        row.feeRecipient = feeRecipient;

        emit AffiliateFeeRecipientUpdated(msg.sender, previous, feeRecipient);
    }

                                                             
                                                             
                                                             

                             
    function depositVia(
        address affiliate,
        address receiver,
        bytes32 termId,
        uint256 curveId,
        uint256 grossAssets,
        uint256 minShares,
        FeeGuard calldata feeGuard
    ) external payable whenNotPaused nonReentrant returns (uint256 shares) {
        if (receiver == address(0)) revert FeeProxy_ZeroAddress();
        _assertDepositReceiverApproved(receiver);
        if (grossAssets == 0) revert FeeProxy_ZeroAssets();
        if (msg.value < grossAssets) revert FeeProxy_InsufficientValue(msg.value, grossAssets);

        AffiliateConfig storage row = _requireActiveAffiliate(affiliate);
        _assertSideWithinCaps(row.fees.depositBps, row.fees.depositFixedFee);
        _assertFeeGuard(row.fees.depositBps, row.fees.depositFixedFee, feeGuard);

        uint256 affiliateFee = _calcFee(grossAssets, row.fees.depositBps, row.fees.depositFixedFee);
        if (affiliateFee >= grossAssets) revert FeeProxy_FeeExceedsGross(affiliateFee, grossAssets);
        uint256 forwardedAssets = grossAssets - affiliateFee;

        _payAffiliate(row.feeRecipient, affiliate, msg.sender, affiliateFee);

        shares = IMultiVault(multiVault).deposit{ value: forwardedAssets }(receiver, termId, curveId, minShares);

        _recordAffiliateStats(affiliate, msg.sender, grossAssets, affiliateFee, forwardedAssets, false);
        _refundExcess(msg.sender, msg.value - grossAssets);

        emit DepositedVia(msg.sender, affiliate, termId, grossAssets, affiliateFee, forwardedAssets, shares);
    }

                             
    function depositBatchVia(
        address affiliate,
        address receiver,
        bytes32[] calldata termIds,
        uint256[] calldata curveIds,
        uint256[] calldata grossAssets,
        uint256[] calldata minShares,
        FeeGuard calldata feeGuard
    ) external payable whenNotPaused nonReentrant returns (uint256[] memory shares) {
        if (receiver == address(0)) revert FeeProxy_ZeroAddress();
        _assertDepositReceiverApproved(receiver);
        if (
            termIds.length == 0 || termIds.length != curveIds.length || termIds.length != grossAssets.length
                || termIds.length != minShares.length
        ) revert FeeProxy_LengthMismatch();

        RoutingFlow memory flow = _setupRoutingFlow(affiliate, grossAssets, feeGuard, false);

        _payAffiliate(flow.feeRecipient, affiliate, msg.sender, flow.affiliateFee);

        shares = IMultiVault(multiVault).depositBatch{ value: flow.totalForwardedAssets }(
            receiver, termIds, curveIds, flow.forwardedAssets, minShares
        );

        _recordAffiliateStats(
            affiliate, msg.sender, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, false
        );
        _refundExcess(msg.sender, msg.value - flow.totalGrossAssets);

        emit DepositedBatchVia(
            msg.sender, affiliate, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets
        );
    }

                             
    function createAtomsVia(
        address affiliate,
        bytes[] calldata atomDatas,
        uint256[] calldata grossAssets,
        FeeGuard calldata feeGuard
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory termIds) {
        if (atomDatas.length == 0 || atomDatas.length != grossAssets.length) {
            revert FeeProxy_LengthMismatch();
        }
        _assertCreatorApproved();

        RoutingFlow memory flow = _setupRoutingFlow(affiliate, grossAssets, feeGuard, true);

        _payAffiliate(flow.feeRecipient, affiliate, msg.sender, flow.affiliateFee);

        termIds = IMultiVault(multiVault).createAtomsFor{ value: flow.totalForwardedAssets }(
            msg.sender, atomDatas, flow.forwardedAssets
        );

        _recordAffiliateStats(
            affiliate, msg.sender, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, true
        );
        _refundExcess(msg.sender, msg.value - flow.totalGrossAssets);

        emit CreatedAtomsVia(
            msg.sender, affiliate, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, atomDatas.length
        );
    }

                             
    function createAtomsWithUrisVia(
        address affiliate,
        bytes[] calldata atomDatas,
        uint256[] calldata grossAssets,
        bytes[][] calldata uris,
        FeeGuard calldata feeGuard
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory termIds) {
        if (atomDatas.length == 0 || atomDatas.length != grossAssets.length || atomDatas.length != uris.length) {
            revert FeeProxy_LengthMismatch();
        }
        _assertCreatorApproved();

        RoutingFlow memory flow = _setupRoutingFlow(affiliate, grossAssets, feeGuard, true);

        _payAffiliate(flow.feeRecipient, affiliate, msg.sender, flow.affiliateFee);

        termIds = IMultiVault(multiVault).createAtomsWithUris{ value: flow.totalForwardedAssets }(
            msg.sender, atomDatas, flow.forwardedAssets, uris
        );

        _recordAffiliateStats(
            affiliate, msg.sender, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, true
        );
        _refundExcess(msg.sender, msg.value - flow.totalGrossAssets);

        emit CreatedAtomsVia(
            msg.sender, affiliate, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, atomDatas.length
        );
    }

                             
    function createTriplesVia(
        address affiliate,
        bytes32[] calldata subjectIds,
        bytes32[] calldata predicateIds,
        bytes32[] calldata objectIds,
        uint256[] calldata grossAssets,
        FeeGuard calldata feeGuard
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory termIds) {
        if (
            subjectIds.length == 0 || subjectIds.length != predicateIds.length || subjectIds.length != objectIds.length
                || subjectIds.length != grossAssets.length
        ) revert FeeProxy_LengthMismatch();
        _assertCreatorApproved();

        RoutingFlow memory flow = _setupRoutingFlow(affiliate, grossAssets, feeGuard, true);
        termIds = _executeCreateTriples(affiliate, subjectIds, predicateIds, objectIds, flow);
    }

                                                                                  
                                                                             
                                                                                   
                                                                                  
    function _executeCreateTriples(
        address affiliate,
        bytes32[] calldata subjectIds,
        bytes32[] calldata predicateIds,
        bytes32[] calldata objectIds,
        RoutingFlow memory flow
    ) private returns (bytes32[] memory termIds) {
        _payAffiliate(flow.feeRecipient, affiliate, msg.sender, flow.affiliateFee);

        termIds = IMultiVault(multiVault).createTriplesFor{ value: flow.totalForwardedAssets }(
            msg.sender, subjectIds, predicateIds, objectIds, flow.forwardedAssets
        );

        _recordAffiliateStats(
            affiliate, msg.sender, flow.totalGrossAssets, flow.affiliateFee, flow.totalForwardedAssets, true
        );
        _refundExcess(msg.sender, msg.value - flow.totalGrossAssets);

        emit CreatedTriplesVia(
            msg.sender,
            affiliate,
            flow.totalGrossAssets,
            flow.affiliateFee,
            flow.totalForwardedAssets,
            subjectIds.length
        );
    }

                             
    function claimRefund() external nonReentrant returns (uint256 amount) {
        return _claimRefundTo(payable(msg.sender));
    }

                             
    function claimRefundTo(address payable recipient) external nonReentrant returns (uint256 amount) {
        if (recipient == address(0)) revert FeeProxy_ZeroAddress();
                                                                                                      
                                                                                                     
        if (recipient == address(this)) revert FeeProxy_RefundRecipientIsProxy();
        return _claimRefundTo(recipient);
    }

                                                             
                                                             
                                                             

                             
    function setMaxFeeBps(uint256 newMaxFeeBps) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newMaxFeeBps > BPS_DIVISOR) revert FeeProxy_MaxFeeBpsOutOfRange(newMaxFeeBps);
        uint256 previous = maxFeeBps;
        maxFeeBps = newMaxFeeBps;
        emit MaxFeeBpsUpdated(previous, newMaxFeeBps);
    }

                             
    function setMaxFixedFee(uint256 newMaxFixedFee) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint256 previous = maxFixedFee;
        maxFixedFee = newMaxFixedFee;
        emit MaxFixedFeeUpdated(previous, newMaxFixedFee);
    }

                             
    function setRegistrationFee(uint256 newRegistrationFee) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint256 previous = registrationFee;
        registrationFee = newRegistrationFee;
        emit RegistrationFeeUpdated(previous, newRegistrationFee);
    }

                                                             
                                                             
                                                             

                             
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

                             
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

                                                             
                                                             
                                                             

                             
    function affiliateConfig(address affiliate) external view returns (AffiliateConfig memory config) {
        return _affiliateConfigs[affiliate];
    }

                             
    function isAffiliateRegistered(address affiliate) external view returns (bool) {
        return _affiliateConfigs[affiliate].registeredAt != 0;
    }

                             
    function isAffiliateActive(address affiliate) external view returns (bool) {
        AffiliateConfig storage row = _affiliateConfigs[affiliate];
        return row.registeredAt != 0 && !row.paused;
    }

                             
    function previewDepositFee(address affiliate, uint256 grossAssets)
        external
        view
        returns (uint256 affiliateFee, uint256 forwardedAssets)
    {
        FeeConfig storage cfg = _affiliateConfigs[affiliate].fees;
        affiliateFee = _calcFee(grossAssets, cfg.depositBps, cfg.depositFixedFee);
        forwardedAssets = affiliateFee >= grossAssets ? 0 : grossAssets - affiliateFee;
    }

                             
    function previewCreationFee(address affiliate, uint256 grossAssets)
        external
        view
        returns (uint256 affiliateFee, uint256 forwardedAssets)
    {
        FeeConfig storage cfg = _affiliateConfigs[affiliate].fees;
        affiliateFee = _calcFee(grossAssets, cfg.creationBps, cfg.creationFixedFee);
        forwardedAssets = affiliateFee >= grossAssets ? 0 : grossAssets - affiliateFee;
    }

                             
    function affiliateStats(address affiliate) external view returns (AffiliateStats memory stats) {
        return _affiliateStats[affiliate];
    }

                             
    function affiliateUserStats(address affiliate, address user)
        external
        view
        returns (AffiliateUserStats memory stats)
    {
        return _affiliateUserStats[affiliate][user];
    }

                                                             
                                                             
                                                             

                                                                           
                                                                      
                                                                       
    receive() external payable {
        if (msg.sender != multiVault && msg.sender != address(this)) {
            revert FeeProxy_UnauthorizedEthSender(msg.sender);
        }
    }

                                                             
                                                             
                                                             

                                                                      
                                                                            
                                                     
    struct RoutingFlow {
        uint256 totalGrossAssets;
        uint256 affiliateFee;
        uint256 totalForwardedAssets;
        address feeRecipient;
        uint256[] forwardedAssets;
    }

                                                                             
                                                                                
                                                                            
                                                                        
                                                         
    function _setupRoutingFlow(
        address affiliate,
        uint256[] calldata grossAssets,
        FeeGuard calldata feeGuard,
        bool isCreation
    ) internal view returns (RoutingFlow memory flow) {
        AffiliateConfig storage row = _requireActiveAffiliate(affiliate);
        uint256 bps = isCreation ? row.fees.creationBps : row.fees.depositBps;
        uint256 fixedFee = isCreation ? row.fees.creationFixedFee : row.fees.depositFixedFee;
        _assertSideWithinCaps(bps, fixedFee);
        _assertFeeGuard(bps, fixedFee, feeGuard);

                                                                          
                                                                                 
        uint256 totalGrossAssets = _sum(grossAssets);
        if (msg.value < totalGrossAssets) revert FeeProxy_InsufficientValue(msg.value, totalGrossAssets);

        uint256 affiliateFee = _calcFee(totalGrossAssets, bps, fixedFee);
        if (affiliateFee >= totalGrossAssets) revert FeeProxy_FeeExceedsGross(affiliateFee, totalGrossAssets);

        flow.totalGrossAssets = totalGrossAssets;
        flow.affiliateFee = affiliateFee;
        flow.totalForwardedAssets = totalGrossAssets - affiliateFee;
        flow.feeRecipient = row.feeRecipient;
        flow.forwardedAssets = _allocate(grossAssets, flow.totalForwardedAssets, totalGrossAssets);
    }

                                                                  
                                                                               
                                                                            
                                             
    function _claimRefundTo(address payable recipient) internal returns (uint256 amount) {
        amount = pendingRefund[msg.sender];
        if (amount == 0) revert FeeProxy_NoRefundOwed();
        pendingRefund[msg.sender] = 0;

        Address.sendValue(recipient, amount);

        emit RefundClaimed(msg.sender, amount);
    }

                                                                              
                                                                         
                                                                         
                                                                 
                                                                                 
    function _recordAffiliateStats(
        address affiliate,
        address user,
        uint256 grossAssets,
        uint256 affiliateFee,
        uint256 forwardedAssets,
        bool isCreation
    ) internal {
        AffiliateStats storage aggregate = _affiliateStats[affiliate];
        AffiliateUserStats storage userStats = _affiliateUserStats[affiliate][user];

        if (userStats.txCount == 0) {
            aggregate.uniqueUsers += 1;
        }

        aggregate.txCount += 1;
        aggregate.totalGrossAssets += grossAssets;
        aggregate.totalFees += affiliateFee;
        aggregate.totalForwardedAssets += forwardedAssets;

        userStats.txCount += 1;
        userStats.totalGrossAssets += grossAssets;
        userStats.totalFees += affiliateFee;
        userStats.totalForwardedAssets += forwardedAssets;

        if (isCreation) {
            aggregate.creationCount += 1;
            aggregate.creationGrossAssets += grossAssets;
            aggregate.creationFees += affiliateFee;
            aggregate.creationForwardedAssets += forwardedAssets;

            userStats.creationCount += 1;
            userStats.creationGrossAssets += grossAssets;
            userStats.creationFees += affiliateFee;
            userStats.creationForwardedAssets += forwardedAssets;
        } else {
            aggregate.depositCount += 1;
            aggregate.depositGrossAssets += grossAssets;
            aggregate.depositFees += affiliateFee;
            aggregate.depositForwardedAssets += forwardedAssets;

            userStats.depositCount += 1;
            userStats.depositGrossAssets += grossAssets;
            userStats.depositFees += affiliateFee;
            userStats.depositForwardedAssets += forwardedAssets;
        }
    }

                                                                             
                                                 
    function _requireActiveAffiliate(address affiliate) internal view returns (AffiliateConfig storage row) {
        row = _affiliateConfigs[affiliate];
        if (row.registeredAt == 0) revert FeeProxy_AffiliateNotRegistered(affiliate);
        if (row.paused) revert FeeProxy_AffiliatePaused(affiliate);
    }

                                                                          
                                                              
    function _assertDepositReceiverApproved(address receiver) internal view {
        IMultiVault multiVaultContract = IMultiVault(multiVault);

        if (!multiVaultContract.isApprovedToDeposit(address(this), receiver)) {
            revert FeeProxy_ProxyNotApprovedForDeposit(receiver, address(this));
        }

        if (receiver != msg.sender && !multiVaultContract.isApprovedToDeposit(msg.sender, receiver)) {
            revert FeeProxy_ReceiverNotApproved(receiver, msg.sender);
        }
    }

                                                                           
    function _assertCreatorApproved() internal view {
        IMultiVault multiVaultContract = IMultiVault(multiVault);

        if (!multiVaultContract.isApprovedToCreate(address(this), msg.sender)) {
            revert FeeProxy_ProxyNotApprovedForCreation(msg.sender, address(this));
        }
    }

                                                                             
                                                                                
                                        
    function _assertFeesWithinCaps(FeeConfig calldata fees) internal view {
        _assertSideWithinCaps(fees.depositBps, fees.depositFixedFee);
        _assertSideWithinCaps(fees.creationBps, fees.creationFixedFee);
    }

                                                                          
                                                                      
                                                                        
                                                                    
                                                                         
                                                                    
    function _assertSideWithinCaps(uint256 bps, uint256 fixedFee) internal view {
        uint256 bpsCap = maxFeeBps;
        uint256 fixedFeeCap = maxFixedFee;
        if (bps > bpsCap) revert FeeProxy_BpsExceedsCap(bps, bpsCap);
        if (fixedFee > fixedFeeCap) revert FeeProxy_FixedFeeExceedsCap(fixedFee, fixedFeeCap);
    }

                                                                        
                                                       
    function _assertFeeGuard(uint256 configuredBps, uint256 configuredFixedFee, FeeGuard calldata feeGuard)
        internal
        pure
    {
        if (configuredBps > feeGuard.maxFeeBps) {
            revert FeeProxy_BpsExceedsCallerGuard(configuredBps, feeGuard.maxFeeBps);
        }
        if (configuredFixedFee > feeGuard.maxFixedFee) {
            revert FeeProxy_FixedFeeExceedsCallerGuard(configuredFixedFee, feeGuard.maxFixedFee);
        }
    }

                                                                           
                                                                
                                           
    function _calcFee(uint256 grossAssets, uint256 bps, uint256 fixedFee) internal pure returns (uint256) {
        return (grossAssets * bps) / BPS_DIVISOR + fixedFee;
    }

                                                                 
                                                                         
                                                                             
                                                          
    function _payAffiliate(address feeRecipient, address affiliate, address user, uint256 affiliateFee) internal {
        if (affiliateFee == 0) {
            emit AffiliateFeePaid(affiliate, user, 0);
            return;
        }
        Address.sendValue(payable(feeRecipient), affiliateFee);
        emit AffiliateFeePaid(affiliate, user, affiliateFee);
    }

                                                                           
                                                                            
                                           
    function _refundExcess(address user, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = payable(user).call{ value: amount }("");
        if (!ok) {
            pendingRefund[user] += amount;
            emit RefundCredited(user, amount);
        }
    }

                                                                            
                                                                        
                                                             
    function _sum(uint256[] calldata values) internal pure returns (uint256 total) {
        uint256 length = values.length;
        for (uint256 i = 0; i < length;) {
            if (values[i] == 0) revert FeeProxy_ZeroAssets();
            total += values[i];
            unchecked {
                ++i;
            }
        }
    }

                                                                               
                                                                             
                                                                                  
                                                                            
    function _allocate(uint256[] calldata grossAssets, uint256 totalForwardedAssets, uint256 totalGrossAssets)
        internal
        pure
        returns (uint256[] memory forwardedAssets)
    {
        uint256 length = grossAssets.length;
        forwardedAssets = new uint256[](length);
        uint256 last = length - 1;
        uint256 accumulated;
        for (uint256 i = 0; i < last;) {
            uint256 piece = (grossAssets[i] * totalForwardedAssets) / totalGrossAssets;
            forwardedAssets[i] = piece;
            accumulated += piece;
            unchecked {
                ++i;
            }
        }
        forwardedAssets[last] = totalForwardedAssets - accumulated;
    }
}
