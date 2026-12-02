                               
pragma solidity 0.8.34;

import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {MulticallUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/MulticallUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

import {IOOReporter, RequestData, RerequestTrigger, RerequestType} from "./interfaces/IOOReporter.sol";
import {IOptimisticOracleV2} from "./interfaces/IOptimisticOracleV2.sol";
import {IOptimisticRequester} from "./interfaces/IOptimisticRequester.sol";

                     
                                                                                                    
                                                                                                     
                                                                                                          
                                                                                                      
                                                
contract OOReporter is OwnableUpgradeable, UUPSUpgradeable, MulticallUpgradeable, IOOReporter, IOptimisticRequester {
    using SafeERC20 for IERC20;

                                                                    
                                      
                                                                    

                                                                               
    uint256 public constant MAX_REQUEST_RULES = 8139;
                                                                                         
    uint256 public constant MAXIMUM_CUSTOM_LIVENESS = 5200 weeks;
                                                                       
    int256 public constant P4_PRICE = type(int256).min;

                                                                    
                                     
                                                                    

                                                               
    struct OOReporterStorage {
                                                                                    
        IOptimisticOracleV2 optimisticOracle;
                                                                                 
        IERC20 rewardCurrency;
                                                                   
        mapping(address requester => bool enabled) isRequester;
                                                                                
        mapping(address oracleInitializer => bool enabled) isOracleInitializer;
                                                                                      
        mapping(bytes32 requestId => RequestData request) requests;
                                                                                                     
        mapping(bytes32 reporterRequestKey => bytes32 requestId) requestIdsByReporterKey;
                                                                                         
        uint256 defaultRerequestBudget;
                                                                                   
        bool automaticRerequestsEnabled;
    }

                                                                                                        
    bytes32 private constant OOReporterStorageLocation =
        0xe597f8c3629f5ca2bbd4f416c338811ff317bd2d6db5ce34f2567207506cc400;

                                                                    
                                             
                                                                    

                                                    
    constructor() {
        _disableInitializers();
    }

    function _getStorage() private pure returns (OOReporterStorage storage $) {
        assembly {
            $.slot := OOReporterStorageLocation
        }
    }

    modifier onlyRequester() {
        if (!isRequester(msg.sender)) revert CallerNotRequester();
        _;
    }

    modifier onlyOracleInitializer() {
        if (!isOracleInitializer(msg.sender)) revert CallerNotOracleInitializer();
        _;
    }

    modifier onlyOptimisticOracle() {
        if (msg.sender != address(optimisticOracle())) revert CallerNotOptimisticOracle();
        _;
    }

                                                                    
                                               
                                                                    

                               
    function initialize(
        address initialOwner,
        address _optimisticOracle,
        address _rewardCurrency,
        address initialOracleInitializer,
        address initialRequester,
        uint256 initialDefaultRerequestBudget
    ) external initializer {
        if (initialOwner == address(0) || _optimisticOracle == address(0) || _rewardCurrency == address(0)) {
            revert AddressCannotBeZero();
        }

        __Ownable_init(initialOwner);
        __Multicall_init();

        OOReporterStorage storage $ = _getStorage();
        $.optimisticOracle = IOptimisticOracleV2(_optimisticOracle);
        $.rewardCurrency = IERC20(_rewardCurrency);

        if (initialOracleInitializer != address(0)) {
            _setOracleInitializerEnabled(initialOracleInitializer, true);
        }
        if (initialRequester != address(0)) {
            _setRequesterEnabled(initialRequester, true);
        }

        $.defaultRerequestBudget = initialDefaultRerequestBudget;
        $.automaticRerequestsEnabled = true;
        emit DefaultRerequestBudgetSet(initialDefaultRerequestBudget);
        emit AutomaticRerequestsEnabledSet(true);
    }

                                                                            
                                                        
    function optimisticOracle() public view returns (IOptimisticOracleV2) {
        return _getStorage().optimisticOracle;
    }

                                                                                          
                                                 
    function rewardCurrency() public view returns (IERC20) {
        return _getStorage().rewardCurrency;
    }

                               
    function isRequester(address candidate) public view returns (bool) {
        return _getStorage().isRequester[candidate];
    }

                               
    function isOracleInitializer(address candidate) public view returns (bool) {
        return _getStorage().isOracleInitializer[candidate];
    }

                                                                             
                                                                                              
                                                                               
    function requestIdsByReporterKey(bytes32 reporterRequestKey) public view returns (bytes32 requestId) {
        return _getStorage().requestIdsByReporterKey[reporterRequestKey];
    }

                               
    function defaultRerequestBudget() public view returns (uint256) {
        return _getStorage().defaultRerequestBudget;
    }

                               
    function automaticRerequestsEnabled() public view returns (bool) {
        return _getStorage().automaticRerequestsEnabled;
    }

                               
    function setRequesterEnabled(address requester, bool enabled) external onlyOwner {
        _setRequesterEnabled(requester, enabled);
    }

                               
    function setOracleInitializerEnabled(address oracleInitializer, bool enabled) external onlyOwner {
        _setOracleInitializerEnabled(oracleInitializer, enabled);
    }

                               
    function setDefaultRerequestBudget(uint256 newDefaultRerequestBudget) external onlyOwner {
        if (defaultRerequestBudget() == newDefaultRerequestBudget) revert DefaultRerequestBudgetUnchanged();

        _getStorage().defaultRerequestBudget = newDefaultRerequestBudget;
        emit DefaultRerequestBudgetSet(newDefaultRerequestBudget);
    }

                               
    function setAutomaticRerequestsEnabled(bool enabled) external onlyOwner {
        if (automaticRerequestsEnabled() == enabled) revert AutomaticRerequestsEnabledUnchanged();

        _getStorage().automaticRerequestsEnabled = enabled;
        emit AutomaticRerequestsEnabledSet(enabled);
    }

                               
    function registerRequest(
        bytes32 requestId,
        bytes32 priceIdentifier,
        bytes calldata requestRules,
        uint64 minimumLiveness,
        uint64 maximumLiveness
    ) external onlyRequester {
        if (requestId == bytes32(0) || priceIdentifier == bytes32(0)) {
            revert InvalidRequestKey();
        }
        if (requestRules.length == 0 || requestRules.length > MAX_REQUEST_RULES) {
            revert InvalidRequestRules();
        }
        if (minimumLiveness > maximumLiveness) revert InvalidLivenessRange(minimumLiveness, maximumLiveness);

                                                                                                            
                                                                                                  
        uint256 oracleMinimumLiveness = optimisticOracle().minimumDisputeWindow();
        if (minimumLiveness >= MAXIMUM_CUSTOM_LIVENESS || maximumLiveness < oracleMinimumLiveness) {
            revert LivenessRangeOutsideManagedBounds(
                minimumLiveness, maximumLiveness, oracleMinimumLiveness, MAXIMUM_CUSTOM_LIVENESS
            );
        }

        OOReporterStorage storage $ = _getStorage();
        RequestData storage request = $.requests[requestId];
        if (request.registered) revert RequestAlreadyRegistered();

        bytes32 reporterRequestKey = _reporterRequestKey(priceIdentifier, requestRules);
        bytes32 existingRequestId = requestIdsByReporterKey(reporterRequestKey);
        if (existingRequestId != bytes32(0)) revert ReporterRequestKeyAlreadyRegistered(existingRequestId);

        request.registered = true;
        request.requester = msg.sender;
        request.priceIdentifier = priceIdentifier;
        request.requestRules = requestRules;
        request.minimumLiveness = minimumLiveness;
        request.maximumLiveness = maximumLiveness;
        $.requestIdsByReporterKey[reporterRequestKey] = requestId;

        emit RequestRegistered(requestId, msg.sender, priceIdentifier, requestRules, minimumLiveness, maximumLiveness);
    }

                               
    function updateRequestRules(bytes32 requestId, bytes calldata updatedRules) external onlyRequester {
        RequestData storage request = _requireRegistered(requestId);
        if (request.resolved) revert RequestAlreadyResolved();
        if (msg.sender != request.requester) revert CallerNotRequestRegistrar();

        optimisticOracle().updateRequestRules(request.priceIdentifier, request.requestRules, updatedRules);

        emit RequestRulesUpdated(requestId, block.timestamp, msg.sender, updatedRules);
    }

                               
    function initializeRequest(bytes32 requestId, uint256 reward, uint256 proposalBond, uint64 liveness)
        external
        onlyOracleInitializer
    {
        RequestData storage request = _requireRegistered(requestId);
        if (request.initialized) revert RequestAlreadyInitialized();
        if (request.resolved) revert RequestAlreadyResolved();
        _requireValidRequestLiveness(request, liveness);

        uint256 requestTimestamp = block.timestamp;
        uint256 manualRerequestsRemaining = defaultRerequestBudget();
        request.initialized = true;
        request.oracleInitializer = msg.sender;
        request.requestTimestamp = requestTimestamp;
        request.reward = reward;
        request.proposalBond = proposalBond;
        request.liveness = liveness;
        request.manualRerequestsRemaining = manualRerequestsRemaining;

        _requestPrice(request.priceIdentifier, requestTimestamp, request.requestRules, reward, proposalBond, liveness);

        emit RequestInitialized(
            requestId,
            requestTimestamp,
            msg.sender,
            request.priceIdentifier,
            request.requestRules,
            address(rewardCurrency()),
            reward,
            proposalBond,
            liveness,
            manualRerequestsRemaining
        );
    }

                               
    function rerequest(bytes32 requestId, uint256 reward, uint256 proposalBond, uint64 liveness)
        external
        onlyOracleInitializer
    {
        RequestData storage request = _requireRegistered(requestId);
        if (!request.initialized) revert RequestNotInitialized();
        if (request.resolved) revert RequestAlreadyResolved();
        if (!request.rerequestAllowed) revert RequestRerequestNotAllowed();
        if (request.manualRerequestsRemaining == 0) revert RequestRerequestBudgetExhausted();
        _requireValidRequestLiveness(request, liveness);

        uint256 previousRequestTimestamp = _executeRerequest(request, reward, proposalBond, liveness, msg.sender);

        request.manualRerequestsRemaining -= 1;

        _emitRequestRerequested(requestId, request, previousRequestTimestamp, msg.sender, RerequestType.Manual);
    }

                               
    function setRequestRerequestBudget(bytes32 requestId, uint256 newManualRerequestsRemaining) external onlyOwner {
        RequestData storage request = _requireRegistered(requestId);
        if (!request.initialized) revert RequestNotInitialized();
        if (request.resolved) revert RequestAlreadyResolved();
        uint256 budgetCeiling = defaultRerequestBudget();
        if (newManualRerequestsRemaining > budgetCeiling) {
            revert RequestRerequestBudgetAboveDefault(newManualRerequestsRemaining, budgetCeiling);
        }
        if (request.manualRerequestsRemaining == newManualRerequestsRemaining) {
            revert RequestRerequestBudgetUnchanged();
        }

        request.manualRerequestsRemaining = newManualRerequestsRemaining;

        emit RequestRerequestBudgetSet(requestId, newManualRerequestsRemaining);
    }

                                                                                                           
                                        
    function priceDisputed(bytes32 identifier, uint256 timestamp, bytes memory requestRules, uint256)
        external
        override
        onlyOptimisticOracle
    {
        (bytes32 requestId, RequestData storage request, bool shouldIgnore) =
            _loadCallbackRequest(identifier, timestamp, requestRules);
        if (shouldIgnore || request.resolved) return;

        if (!request.automaticDisputeRerequestUsed && _shouldAttemptAutomaticRerequest(request)) {
            try this.executeAutomaticRerequest(requestId, RerequestType.AutomaticDispute) {
                request.automaticDisputeRerequestUsed = true;
                return;
            } catch {
                emit AutomaticRerequestFailed(requestId, timestamp, RerequestType.AutomaticDispute);
            }
        }

        _allowRerequest(requestId, timestamp, request, RerequestTrigger.Dispute);
    }

                                                                                                                          
                                        
    function priceSettled(bytes32 identifier, uint256 timestamp, bytes memory requestRules, int256 price)
        external
        override
        onlyOptimisticOracle
    {
        (bytes32 requestId, RequestData storage request, bool shouldIgnore) =
            _loadCallbackRequest(identifier, timestamp, requestRules);
        if (shouldIgnore || request.resolved) return;

        if (price == P4_PRICE) {
                                                                                                             
                                                                                                                     
                                                               
            uint256 budget = defaultRerequestBudget();
            if (request.manualRerequestsRemaining != budget) {
                request.manualRerequestsRemaining = budget;
                emit RequestRerequestBudgetSet(requestId, budget);
            }
            if (_shouldAttemptAutomaticRerequest(request)) {
                try this.executeAutomaticRerequest(requestId, RerequestType.AutomaticInvalidSettlement) {
                    return;
                } catch {
                    emit AutomaticRerequestFailed(requestId, timestamp, RerequestType.AutomaticInvalidSettlement);
                }
            }
            _allowRerequest(requestId, timestamp, request, RerequestTrigger.InvalidSettlement);
        } else {
            request.resolved = true;
            request.outcome = price;
            request.rerequestAllowed = false;

            emit RequestResolved(requestId, timestamp, price);
        }
    }

                               
    function isRequestResolved(bytes32 requestId) external view returns (bool) {
        return _requireRegistered(requestId).resolved;
    }

                               
    function getRequestResolution(bytes32 requestId) external view returns (int256) {
        RequestData storage request = _requireRegistered(requestId);
        if (!request.resolved) revert RequestResolutionUnavailable();
        return request.outcome;
    }

                               
    function getRequest(bytes32 requestId) external view returns (RequestData memory) {
        return _requireRegistered(requestId);
    }

                               
    function getRequestId(bytes32 priceIdentifier, bytes calldata requestRules)
        public
        view
        returns (bytes32 requestId)
    {
        requestId = requestIdsByReporterKey(_reporterRequestKey(priceIdentifier, requestRules));
        if (requestId == bytes32(0)) revert RequestNotRegistered();
    }

                                                                                               
    function executeAutomaticRerequest(bytes32 requestId, RerequestType rerequestType) external {
        if (msg.sender != address(this)) revert CallerNotSelf();

        RequestData storage request = _requireRegistered(requestId);
        _executeAutomaticRerequest(requestId, request, rerequestType);
    }

                               
    function claimDeferredPayout(address repaymentAddress) external onlyOwner {
        if (repaymentAddress == address(0)) revert AddressCannotBeZero();

        IERC20 currency = rewardCurrency();
        IOptimisticOracleV2 oracle = optimisticOracle();
        uint256 amount = oracle.deferredPayouts(currency, address(this));
        if (amount == 0) revert DeferredPayoutUnavailable(address(currency));

        oracle.claimDeferredPayout(currency, repaymentAddress);

        emit DeferredPayoutClaimed(address(currency), repaymentAddress, amount);
    }

                               
    function sweep(address token, address recipient, uint256 amount) external onlyOwner {
        if (recipient == address(0)) revert AddressCannotBeZero();

        if (token == address(0)) {
            Address.sendValue(payable(recipient), amount);
        } else {
            IERC20(token).safeTransfer(recipient, amount);
        }

        emit FundsSwept(token, recipient, amount);
    }

                                                                    
                                           
                                                                    

                                                                                                               
    function _executeRerequest(
        RequestData storage request,
        uint256 reward,
        uint256 proposalBond,
        uint64 liveness,
        address oracleInitializer
    ) private returns (uint256 previousRequestTimestamp) {
        previousRequestTimestamp = request.requestTimestamp;
        uint256 requestTimestamp = block.timestamp;
        if (requestTimestamp <= previousRequestTimestamp) {
            revert RequestRerequestTimestampNotAdvanced(requestTimestamp, previousRequestTimestamp);
        }

        request.requestTimestamp = requestTimestamp;
        request.reward = reward;
        request.proposalBond = proposalBond;
        request.liveness = liveness;
        request.oracleInitializer = oracleInitializer;
        request.rerequestAllowed = false;

        _requestPrice(request.priceIdentifier, requestTimestamp, request.requestRules, reward, proposalBond, liveness);
    }

                                                                          
    function _executeAutomaticRerequest(bytes32 requestId, RequestData storage request, RerequestType rerequestType)
        private
    {
        uint256 previousRequestTimestamp =
            _executeRerequest(request, request.reward, request.proposalBond, request.liveness, address(this));
        _emitRequestRerequested(requestId, request, previousRequestTimestamp, address(this), rerequestType);
    }

                                                                        
    function _shouldAttemptAutomaticRerequest(RequestData storage request) private view returns (bool) {
        if (!automaticRerequestsEnabled()) return false;
        return block.timestamp > request.requestTimestamp;
    }

                                                                       
    function _emitRequestRerequested(
        bytes32 requestId,
        RequestData storage request,
        uint256 previousRequestTimestamp,
        address rerequester,
        RerequestType rerequestType
    ) private {
        emit RequestRerequested(
            requestId,
            request.requestTimestamp,
            rerequester,
            rerequestType,
            previousRequestTimestamp,
            address(rewardCurrency()),
            request.reward,
            request.proposalBond,
            request.liveness,
            request.manualRerequestsRemaining
        );
    }

                                                                                                         
    function _requestPrice(
        bytes32 priceIdentifier,
        uint256 requestTimestamp,
        bytes memory requestRules,
        uint256 reward,
        uint256 proposalBond,
        uint64 liveness
    ) private {
        IERC20 currency = rewardCurrency();
        IOptimisticOracleV2 oracle = optimisticOracle();
        if (reward > 0) {
            uint256 balance = currency.balanceOf(address(this));
            if (balance < reward) revert InsufficientRewardBalance(address(currency), balance, reward);
            if (currency.allowance(address(this), address(oracle)) < reward) {
                currency.forceApprove(address(oracle), type(uint256).max);
            }
        }

        oracle.requestPrice(priceIdentifier, requestTimestamp, requestRules, currency, reward);
        oracle.setEventBased(priceIdentifier, requestTimestamp, requestRules);
        oracle.setCallbacks(priceIdentifier, requestTimestamp, requestRules, false, true, true);
        if (proposalBond > 0) {
            oracle.setBond(priceIdentifier, requestTimestamp, requestRules, proposalBond);
        }

        oracle.setCustomLiveness(priceIdentifier, requestTimestamp, requestRules, liveness);
    }

                                                                                                        
    function _requireValidRequestLiveness(RequestData storage request, uint64 liveness) private view {
        if (liveness == 0) revert RequestLivenessCannotBeZero();
        if (liveness < request.minimumLiveness || liveness > request.maximumLiveness) {
            revert RequestLivenessOutOfRange(liveness, request.minimumLiveness, request.maximumLiveness);
        }
    }

                                                                                        
    function _setRequesterEnabled(address requester, bool enabled) private {
        if (requester == address(0)) revert AddressCannotBeZero();
        if (isRequester(requester) == enabled) revert RequesterEnabledUnchanged();

        _getStorage().isRequester[requester] = enabled;
        emit RequesterEnabledSet(requester, enabled);
    }

                                                                                                     
    function _setOracleInitializerEnabled(address oracleInitializer, bool enabled) private {
        if (oracleInitializer == address(0)) revert AddressCannotBeZero();
        if (isOracleInitializer(oracleInitializer) == enabled) revert OracleInitializerEnabledUnchanged();

        _getStorage().isOracleInitializer[oracleInitializer] = enabled;
        emit OracleInitializerEnabledSet(oracleInitializer, enabled);
    }

                                                                                                                     
    function _loadCallbackRequest(bytes32 identifier, uint256 timestamp, bytes memory requestRules)
        private
        view
        returns (bytes32 requestId, RequestData storage request, bool shouldIgnore)
    {
        requestId = requestIdsByReporterKey(_reporterRequestKey(identifier, requestRules));
        request = _getStorage().requests[requestId];
        shouldIgnore = !request.initialized || timestamp != request.requestTimestamp;
    }

                                                                             
    function _allowRerequest(
        bytes32 requestId,
        uint256 requestTimestamp,
        RequestData storage request,
        RerequestTrigger trigger
    ) private {
        if (request.rerequestAllowed) return;

        request.rerequestAllowed = true;
        emit RequestRerequestAllowed(requestId, requestTimestamp, trigger);
    }

                                                                     
    function _requireRegistered(bytes32 requestId) private view returns (RequestData storage request) {
        request = _getStorage().requests[requestId];
        if (!request.registered) revert RequestNotRegistered();
    }

                                                                                                                 
    function _reporterRequestKey(bytes32 identifier, bytes memory requestRules) internal pure returns (bytes32) {
        return keccak256(abi.encode(identifier, requestRules));
    }

                                                                    
    function _authorizeUpgrade(address) internal override onlyOwner {}
}
