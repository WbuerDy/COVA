                                         
  
                                              
                                                       
                                       
pragma solidity 0.8.28;

import { IInterfold, E3, IE3Program } from "./interfaces/IInterfold.sol";
import { ICiphernodeRegistry } from "./interfaces/ICiphernodeRegistry.sol";
import { IBondingRegistry } from "./interfaces/IBondingRegistry.sol";
import { ISlashingManager } from "./interfaces/ISlashingManager.sol";
import { IE3RefundManager } from "./interfaces/IE3RefundManager.sol";
import { IDecryptionVerifier } from "./interfaces/IDecryptionVerifier.sol";
import { IPkVerifier } from "./interfaces/IPkVerifier.sol";
import {
    Ownable2StepUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {
    SafeERC20
} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { InterfoldPricing } from "./lib/InterfoldPricing.sol";

   
                   
                                                                           
                                                                                                         
   
                                             
contract Interfold is IInterfold, Ownable2StepUpgradeable {
    using SafeERC20 for IERC20;

                                                          
    error RenounceOwnershipDisabled();

                                             
    uint256 public constant MAX_DURATION_CAP = 365 days;                                           

                                                         
    uint256 public constant MAX_TIMEOUT_WINDOW = 30 days;

                                                         
    uint32 public constant MAX_COMMITTEE_SIZE = 256;

                                                                       
                                                                            
                                                                          
    uint16 public constant MAX_PROTOCOL_SHARE_BPS = 5_000;

                                                                                   
                                                                                   
    uint16 public constant MAX_MARGIN_BPS = 5_000;

                                                                
                                                                
                                                                
                                                                
                                                                

                                                            
                                                                     
    ICiphernodeRegistry public ciphernodeRegistry;

                                                         
                                                                     
    IBondingRegistry public bondingRegistry;

                                                                          
                                                                    
    IE3RefundManager public e3RefundManager;

                                                                
                                                                     
    ISlashingManager public slashingManager;

                                                            
                                                            
    IERC20 public feeToken;

                                                                          
                                                                          
    uint256 public maxDuration;

                                                         
                                                          
    uint256 public nexte3Id;

                                               
                                                                          
    mapping(IE3Program e3Program => bool allowed) public e3Programs;

                                                             
                                                                  
    mapping(uint256 e3Id => E3 e3) public e3s;

                                                                                    
                                                                                            
    mapping(bytes32 encryptionSchemeId => IDecryptionVerifier decryptionVerifier)
        public decryptionVerifiers;

                                                                                           
                                                                            
    mapping(bytes32 encryptionSchemeId => IPkVerifier pkVerifier)
        public pkVerifiers;

                                                                           
                                                                      
                                                                    
    mapping(uint8 => bytes) public paramSetRegistry;

                                                          
                                                                                        
    mapping(uint256 e3Id => uint256 e3Payment) public e3Payments;

                                               
    mapping(uint256 e3Id => E3Stage stage) internal _e3Stages;

                                           
    mapping(uint256 e3Id => E3Deadlines deadlines) internal _e3Deadlines;

                                                        
    mapping(uint256 e3Id => FailureReason reason) internal _e3FailureReasons;

                                               
    mapping(uint256 e3Id => address requester) internal _e3Requesters;

                                                                
    mapping(uint256 e3Id => IERC20 token) internal _e3FeeTokens;

                                                                       
    mapping(CommitteeSize => uint32[2] threshold) public committeeThresholds;

                                                                                
    mapping(uint256 e3Id => uint16 protocolShareBps)
        internal _e3ProtocolShareBps;

                                                                               
    mapping(uint256 e3Id => address protocolTreasury)
        internal _e3ProtocolTreasury;
                                            
    E3TimeoutConfig internal _timeoutConfig;

                                                 
    PricingConfig internal _pricingConfig;
                                        
    uint16 internal constant BPS_BASE = 10000;

                                                                                      
                                                                                             
    mapping(IERC20 token => bool allowed) internal _feeTokenAllowed;

                                                                                      
                                                                                         
    mapping(uint256 e3Id => mapping(address account => uint256 amount))
        internal _pendingRewards;

                                                                        
                                                                                
    mapping(address treasury => mapping(IERC20 token => uint256 amount))
        internal _pendingTreasury;

    struct E3Dependencies {
        ICiphernodeRegistry registry;
        IE3RefundManager refundManager;
        ISlashingManager slashManager;
    }

                                                                               
                                                                            
                                                                       
                                                                      
                                                                       
                                         
    uint256 public markFailedGracePeriod;

                                                                     
    mapping(uint256 e3Id => E3Dependencies dependencies)
        internal _e3Dependencies;

                                                                          
    event MarkFailedGracePeriodSet(uint256 gracePeriod);

                                                                
                                                                
                                                                
                                                                
                                                                

                                                                
                                                                
                                                                
                                                                

                                                                   
    constructor() {
        _disableInitializers();
    }

                                                                              
                                                         
                                                                                   
                                                                             
                                                                              
                                                                         
                                                                             
                                                                            
    function initialize(
        address _owner,
        ICiphernodeRegistry _ciphernodeRegistry,
        IBondingRegistry _bondingRegistry,
        IE3RefundManager _e3RefundManager,
        IERC20 _feeToken,
        uint256 _maxDuration,
        E3TimeoutConfig calldata config,
        PricingConfig calldata pricingConfig
    ) public initializer {
        require(_owner != address(0), "Invalid owner");
        __Ownable_init(msg.sender);
        setMaxDuration(_maxDuration);
        setCiphernodeRegistry(_ciphernodeRegistry);
        setBondingRegistry(_bondingRegistry);
        setE3RefundManager(_e3RefundManager);
        setFeeToken(_feeToken);
        _setTimeoutConfig(config);

        _setPricingConfig(pricingConfig);

        if (_owner != owner()) _transferOwnership(_owner);
    }

                                                                      
                                                              
    function renounceOwnership() public view override onlyOwner {
        revert RenounceOwnershipDisabled();
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                              
    function request(
        E3RequestParams calldata requestParams
    ) external returns (uint256 e3Id, E3 memory e3) {
                                                                    
                                                                            
                                                                             
        require(_feeTokenAllowed[feeToken], FeeTokenNotAllowed(feeToken));

                                                                                                     
        uint32[2] memory threshold = committeeThresholds[
            requestParams.committeeSize
        ];

                                                        
                                                                                   
        require(
            e3Programs[requestParams.e3Program],
            E3ProgramNotAllowed(requestParams.e3Program)
        );

        uint256 e3Fee = getE3Quote(requestParams);
        InterfoldPricing.validateRequest(
            requestParams.inputWindow,
            block.timestamp,
            _timeoutConfig.computeWindow,
            _timeoutConfig.decryptionWindow,
            maxDuration
        );

        e3Id = nexte3Id;
        nexte3Id++;
        E3Dependencies storage dependencies = _e3Dependencies[e3Id];
        dependencies.registry = ciphernodeRegistry;
        dependencies.refundManager = e3RefundManager;
        dependencies.slashManager = slashingManager;
        dependencies.refundManager.snapshotE3Policy(
            e3Id,
            address(dependencies.registry)
        );
                                                                         
                                                                             
                                                    
        uint256 seed = uint256(keccak256(abi.encode(block.prevrandao, e3Id)));

        e3Payments[e3Id] = e3Fee;
        _e3FeeTokens[e3Id] = feeToken;
        _e3ProtocolShareBps[e3Id] = _pricingConfig.protocolShareBps;
        _e3ProtocolTreasury[e3Id] = _pricingConfig.protocolTreasury;

                                  
        _e3Stages[e3Id] = E3Stage.Requested;
        _e3Requesters[e3Id] = msg.sender;

                                                                       
        _e3Deadlines[e3Id].computeDeadline =
            requestParams.inputWindow[1] +
            _timeoutConfig.computeWindow;

        e3.seed = seed;
        e3.committeeSize = requestParams.committeeSize;
                                                                 
                                                                         
                                                                   
                                                                  
                                                       
        e3.requestBlock = block.timestamp;
        e3.inputWindow = requestParams.inputWindow;
        e3.e3Program = requestParams.e3Program;
        e3.paramSet = requestParams.paramSet;
        e3.customParams = requestParams.customParams;
        e3.requester = msg.sender;

        bytes memory e3ProgramParams = paramSetRegistry[requestParams.paramSet];

        bytes32 encryptionSchemeId = requestParams.e3Program.validate(
            e3Id,
            seed,
            e3ProgramParams,
            requestParams.computeProviderParams,
            requestParams.customParams
        );
        IDecryptionVerifier decryptionVerifier = decryptionVerifiers[
            encryptionSchemeId
        ];

        require(
            address(decryptionVerifier) != address(0),
            InvalidEncryptionScheme(encryptionSchemeId)
        );

        IPkVerifier pkVerifier = pkVerifiers[encryptionSchemeId];
        require(
            address(pkVerifier) != address(0),
            InvalidEncryptionScheme(encryptionSchemeId)
        );

        e3.encryptionSchemeId = encryptionSchemeId;
        e3.decryptionVerifier = decryptionVerifier;
        e3.pkVerifier = pkVerifier;
                                                           
        e3s[e3Id] = e3;

                                                               
        feeToken.safeTransferFrom(msg.sender, address(this), e3Fee);

        require(
            dependencies.registry.requestCommittee(e3Id, seed, threshold),
            CommitteeSelectionFailed()
        );

        emit E3Requested(e3Id, e3, requestParams.e3Program);
        emit E3StageChanged(e3Id, E3Stage.None, E3Stage.Requested);
    }

                              
    function publishCiphertextOutput(
        uint256 e3Id,
        bytes calldata ciphertextOutput,
        bytes32 ciphertextCommitment,
        bytes calldata proof
    ) external returns (bool success) {
        E3 memory e3 = getE3(e3Id);

        E3Stage current = _e3Stages[e3Id];
        E3Deadlines memory deadlines = _e3Deadlines[e3Id];
                                                                         
                                                                              
                                                                          
                                                  
        InterfoldPricing.validatePublishCiphertext(
            e3Id,
            uint8(current),
            deadlines.computeDeadline,
            e3.inputWindow[1],
            e3.ciphertextOutput,
            block.timestamp
        );

        bytes32 ciphertextOutputHash = keccak256(ciphertextOutput);
        e3s[e3Id].ciphertextOutput = ciphertextOutputHash;
        e3s[e3Id].ciphertextCommitment = ciphertextCommitment;
        _e3Stages[e3Id] = E3Stage.CiphertextReady;
        _e3Deadlines[e3Id].decryptionDeadline =
            block.timestamp +
            _timeoutConfig.decryptionWindow;

        (success) = e3.e3Program.verify(e3Id, ciphertextOutputHash, proof);
        require(success, InvalidOutput(ciphertextOutput));

        emit CiphertextOutputPublished(
            e3Id,
            ciphertextOutput,
            ciphertextCommitment
        );
        emit E3StageChanged(
            e3Id,
            E3Stage.KeyPublished,
            E3Stage.CiphertextReady
        );
    }

                              
    function publishPlaintextOutput(
        uint256 e3Id,
        bytes calldata plaintextOutput,
        bytes calldata proof
    ) external returns (bool success) {
        require(
            e3s[e3Id].e3Program != IE3Program(address(0)),
            E3DoesNotExist(e3Id)
        );

                                          
                                                                   
                                     
        E3Stage current = _e3Stages[e3Id];
        require(
            current == E3Stage.CiphertextReady,
            InvalidStage(e3Id, E3Stage.CiphertextReady, current)
        );

                                                                     
        E3Deadlines memory deadlines = _e3Deadlines[e3Id];
        require(
            deadlines.decryptionDeadline >= block.timestamp,
            CommitteeDutiesCompleted(e3Id, deadlines.decryptionDeadline)
        );

        e3s[e3Id].plaintextOutput = plaintextOutput;
        _e3Stages[e3Id] = E3Stage.Complete;

        _verifyPlaintext(e3Id, keccak256(plaintextOutput), proof);
        success = true;

        _distributeRewards(e3Id);

        emit PlaintextOutputPublished(e3Id, plaintextOutput, proof);
        emit E3StageChanged(e3Id, E3Stage.CiphertextReady, E3Stage.Complete);
    }

    function _verifyPlaintext(
        uint256 e3Id,
        bytes32 plaintextHash,
        bytes calldata proof
    ) internal view {
        E3 storage e3 = e3s[e3Id];
        InterfoldPricing.verifyPlaintext(
            address(e3.decryptionVerifier),
            address(_registryFor(e3Id)),
            e3Id,
            e3.ciphertextOutput,
            e3.committeePublicKey,
            plaintextHash,
            e3.ciphertextCommitment,
            proof
        );
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                                                                                          
                                                                                      
                                                                                   
                                                                  
                                                                     
    function _distributeRewards(uint256 e3Id) internal {
        (address[] memory activeNodes, ) = _registryFor(e3Id)
            .getActiveCommitteeNodes(e3Id);
        IE3RefundManager refundManager = _refundManagerFor(e3Id);
        uint256 activeLength = activeNodes.length;

        uint256 totalAmount = e3Payments[e3Id];
        e3Payments[e3Id] = 0;

                                                                                     
        IERC20 paymentToken = _e3FeeTokens[e3Id];

        if (totalAmount == 0) {
            refundManager.distributeSlashedFundsOnSuccess(e3Id, paymentToken);
            return;
        }

                                                                             
                                                                      
                          
        if (activeLength == 0) {
            address requester = _e3Requesters[e3Id];
            if (requester != address(0)) {
                paymentToken.safeTransfer(requester, totalAmount);
            }
            refundManager.distributeSlashedFundsOnSuccess(e3Id, paymentToken);
            return;
        }

                                                         
        uint256 protocolAmount = 0;
        uint16 _protocolShareBps = _e3ProtocolShareBps[e3Id];
        address _protocolTreasury = _e3ProtocolTreasury[e3Id];
        if (_protocolShareBps > 0 && _protocolTreasury != address(0)) {
            protocolAmount =
                (totalAmount * uint256(_protocolShareBps)) /
                uint256(BPS_BASE);
            if (protocolAmount > 0) {
                _pendingTreasury[_protocolTreasury][
                    paymentToken
                ] += protocolAmount;
                emit TreasuryCredited(
                    e3Id,
                    _protocolTreasury,
                    paymentToken,
                    protocolAmount
                );
            }
        }

        uint256 cnAmount = totalAmount - protocolAmount;

        uint256[] memory amounts = InterfoldPricing.computeNodeAmounts(
            cnAmount,
            activeLength,
            e3Id
        );

                                                                                           
        _creditRewards(e3Id, activeNodes, amounts, paymentToken);

        emit RewardsDistributed(e3Id, activeNodes, amounts);

        refundManager.distributeSlashedFundsOnSuccess(e3Id, paymentToken);
    }

                                                                            
    function _creditRewards(
        uint256 e3Id,
        address[] memory nodes,
        uint256[] memory amounts,
        IERC20 token
    ) private {
        uint256 n = nodes.length;
        for (uint256 i = 0; i < n; i++) {
            uint256 a = amounts[i];
            if (a == 0) continue;
            _pendingRewards[e3Id][nodes[i]] += a;
            emit RewardCredited(e3Id, nodes[i], token, a);
        }
    }

                                                                    
                                                                                                    
                                     
                                                                            
                                                                
                                                                
                                                                
                                                                
                                                                

                              
    function setMaxDuration(uint256 _maxDuration) public onlyOwner {
        require(
            _maxDuration > 0 && _maxDuration <= MAX_DURATION_CAP,
            InvalidDuration(_maxDuration)
        );
        maxDuration = _maxDuration;
        emit MaxDurationSet(_maxDuration);
    }

                              
    function setCiphernodeRegistry(
        ICiphernodeRegistry _ciphernodeRegistry
    ) public onlyOwner {
        require(
            address(_ciphernodeRegistry) != address(0) &&
                _ciphernodeRegistry != ciphernodeRegistry,
            InvalidCiphernodeRegistry(_ciphernodeRegistry)
        );
        ciphernodeRegistry = _ciphernodeRegistry;
        emit CiphernodeRegistrySet(address(_ciphernodeRegistry));
    }

                              
    function setBondingRegistry(
        IBondingRegistry _bondingRegistry
    ) public onlyOwner {
        require(
            address(_bondingRegistry) != address(0) &&
                _bondingRegistry != bondingRegistry,
            InvalidBondingRegistry(_bondingRegistry)
        );
        bondingRegistry = _bondingRegistry;
        emit BondingRegistrySet(address(_bondingRegistry));
    }

                              
    function setFeeToken(IERC20 _feeToken) public onlyOwner {
        require(
            address(_feeToken) != address(0) && _feeToken != feeToken,
            InvalidFeeToken(_feeToken)
        );
        feeToken = _feeToken;
                                                                            
                                                                                
                                                                          
        _feeTokenAllowed[_feeToken] = true;
        emit FeeTokenSet(address(_feeToken));
    }

                              
    function setFeeTokenAllowed(IERC20 token, bool allowed) external onlyOwner {
        require(address(token) != address(0), InvalidFeeToken(token));
        _feeTokenAllowed[token] = allowed;
        emit FeeTokenAllowed(token, allowed);
    }

                                                                        
                                                                                   
                                                                            
                                                                                     
    function setMarkFailedGracePeriod(uint256 gracePeriod) external onlyOwner {
        markFailedGracePeriod = gracePeriod;
        emit MarkFailedGracePeriodSet(gracePeriod);
    }

                              
    function isFeeTokenAllowed(IERC20 token) external view returns (bool) {
        return _feeTokenAllowed[token];
    }

                              
    function registerE3Program(IE3Program e3Program) external {
        require(
            !e3Programs[e3Program],
            ModuleAlreadyEnabled(address(e3Program))
        );
        e3Programs[e3Program] = true;
        emit E3ProgramRegistered(e3Program);
    }

                              
    function setDecryptionVerifier(
        bytes32 encryptionSchemeId,
        IDecryptionVerifier decryptionVerifier
    ) external onlyOwner {
        require(
            decryptionVerifier != IDecryptionVerifier(address(0)) &&
                decryptionVerifiers[encryptionSchemeId] != decryptionVerifier,
            InvalidEncryptionScheme(encryptionSchemeId)
        );
        decryptionVerifiers[encryptionSchemeId] = decryptionVerifier;
        emit EncryptionSchemeEnabled(encryptionSchemeId);
    }

                              
    function setPkVerifier(
        bytes32 encryptionSchemeId,
        IPkVerifier pkVerifier
    ) external onlyOwner {
        require(
            address(pkVerifier) != address(0) &&
                pkVerifiers[encryptionSchemeId] != pkVerifier,
            InvalidEncryptionScheme(encryptionSchemeId)
        );
        pkVerifiers[encryptionSchemeId] = pkVerifier;
        emit PkVerifierSet(encryptionSchemeId, pkVerifier);
    }

                              
    function disableEncryptionScheme(
        bytes32 encryptionSchemeId
    ) external onlyOwner {
        require(
            decryptionVerifiers[encryptionSchemeId] !=
                IDecryptionVerifier(address(0)),
            InvalidEncryptionScheme(encryptionSchemeId)
        );
        decryptionVerifiers[encryptionSchemeId] = IDecryptionVerifier(
            address(0)
        );
        emit EncryptionSchemeDisabled(encryptionSchemeId);
    }

                                                                           
                          
                                                                     
                                                                        
                                                                            
                                                                                   
                                                                                              
    function setParamSet(
        uint8 paramSet,
        bytes calldata encodedParams
    ) external onlyOwner {
        require(encodedParams.length > 0, "Empty params");
        bytes memory previous = paramSetRegistry[paramSet];
        paramSetRegistry[paramSet] = encodedParams;
        InterfoldPricing.emitParamSetChange(paramSet, previous, encodedParams);
    }

                                                           
                                                                          
    function setE3RefundManager(
        IE3RefundManager _e3RefundManager
    ) public onlyOwner {
        require(address(_e3RefundManager) != address(0));
        e3RefundManager = _e3RefundManager;
        emit E3RefundManagerSet(address(_e3RefundManager));
    }

                                                          
                                                                         
    function setSlashingManager(
        ISlashingManager _slashingManager
    ) external onlyOwner {
        require(address(_slashingManager) != address(0));
        slashingManager = _slashingManager;
        emit SlashingManagerSet(address(_slashingManager));
    }

                                                         
                                                                
                                                                                              
                                           
    function processE3Failure(uint256 e3Id) external {
        E3Stage stage = _e3Stages[e3Id];
        require(stage == E3Stage.Failed, E3NotFailed(e3Id));

        uint256 payment = e3Payments[e3Id];
        require(payment > 0, NoPaymentToRefund(e3Id));
        e3Payments[e3Id] = 0;                             

        address[] memory honestNodes = InterfoldPricing.honestNodes(
            address(_registryFor(e3Id)),
            e3Id,
            uint8(_e3FailureReasons[e3Id])
        );

        IERC20 paymentToken = _e3FeeTokens[e3Id];

        IE3RefundManager refundManager = _refundManagerFor(e3Id);
        paymentToken.safeTransfer(address(refundManager), payment);
        refundManager.calculateRefund(e3Id, payment, honestNodes, paymentToken);

        emit E3FailureProcessed(e3Id, payment, honestNodes.length);
    }

                              
    function escrowSlashedFunds(
        uint256 e3Id,
        IERC20 token,
        uint256 amount
    ) external {
        InterfoldPricing.validateSlashCaller(
            msg.sender,
            address(_slashingManagerFor(e3Id))
        );
        _refundManagerFor(e3Id).escrowSlashedFunds(e3Id, token, amount);
        emit SlashedFundsEscrowed(e3Id, token, amount);
    }

                              
    function onCommitteeFinalized(uint256 e3Id) external {
        InterfoldPricing.validateRegistryCaller(
            msg.sender,
            address(_registryFor(e3Id))
        );
                                                                        
        E3Stage current = _e3Stages[e3Id];
        if (current != E3Stage.Requested) {
            revert InvalidStage(e3Id, E3Stage.Requested, current);
        }
        _e3Stages[e3Id] = E3Stage.CommitteeFinalized;
        _e3Deadlines[e3Id].dkgDeadline =
            block.timestamp +
            _timeoutConfig.dkgWindow;

        emit CommitteeFinalized(e3Id);
        emit E3StageChanged(
            e3Id,
            E3Stage.Requested,
            E3Stage.CommitteeFinalized
        );
    }

                              
    function onCommitteePublished(
        uint256 e3Id,
        bytes32 committeePublicKey
    ) external {
        InterfoldPricing.validateRegistryCaller(
            msg.sender,
            address(_registryFor(e3Id))
        );
        E3 storage e3 = e3s[e3Id];
        E3Stage current = _e3Stages[e3Id];
        if (current != E3Stage.CommitteeFinalized) {
            revert InvalidStage(e3Id, E3Stage.CommitteeFinalized, current);
        }

        _e3Stages[e3Id] = E3Stage.KeyPublished;
        e3.committeePublicKey = committeePublicKey;

        emit CommitteeFormed(e3Id);
        emit E3StageChanged(
            e3Id,
            E3Stage.CommitteeFinalized,
            E3Stage.KeyPublished
        );
    }

                              
    function onE3Failed(uint256 e3Id, uint8 reason) external {
        InterfoldPricing.validateRegistryOrSlashCaller(
            msg.sender,
            address(_registryFor(e3Id)),
            address(_slashingManagerFor(e3Id))
        );
        require(
            reason > 0 && reason <= uint8(FailureReason._MAX_FAILURE_REASON),
            "Invalid failure reason"
        );
        E3Stage current = _e3Stages[e3Id];
        InterfoldPricing.validateMarkFailedStage(e3Id, uint8(current));
        _markE3FailedWithReason(e3Id, current, FailureReason(reason));
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                                                                 
                                                                                      
                                                                          
                                                                                   
                                                                          
                             
                                         
    function markE3Failed(
        uint256 e3Id
    ) external returns (FailureReason reason) {
        E3Stage current = _e3Stages[e3Id];

        InterfoldPricing.validateMarkFailedStage(e3Id, uint8(current));

        bool canFail;
        uint256 deadline;
        (canFail, reason, deadline) = _checkFailureCondition(e3Id, current);
        if (!canFail) revert FailureConditionNotMet(e3Id);

        InterfoldPricing.validateMarkFailedCaller(
            e3Id,
            deadline,
            markFailedGracePeriod,
            msg.sender,
            _e3Requesters[e3Id],
            owner(),
            address(_registryFor(e3Id))
        );

        _markE3FailedWithReason(e3Id, current, reason);
    }

                                                                           
                             
                                                                   
                                        
    function _markE3FailedWithReason(
        uint256 e3Id,
        E3Stage current,
        FailureReason reason
    ) internal {
        _e3Stages[e3Id] = E3Stage.Failed;
        _e3FailureReasons[e3Id] = reason;

        emit E3StageChanged(e3Id, current, E3Stage.Failed);
        emit E3Failed(e3Id, current, reason);
    }

                                                   
                             
                                                        
                                                       
    function checkFailureCondition(
        uint256 e3Id
    ) external view returns (bool canFail, FailureReason reason) {
        E3Stage current = _e3Stages[e3Id];
        (canFail, reason, ) = _checkFailureCondition(e3Id, current);
    }

                                                             
                                                                   
                                                      
                                                                            
                                                               
    function _checkFailureCondition(
        uint256 e3Id,
        E3Stage stage
    )
        internal
        view
        returns (bool canFail, FailureReason reason, uint256 deadline)
    {
        (deadline, reason) = _stageDeadlineAndReason(e3Id, stage);
        canFail = deadline != 0 && block.timestamp > deadline;
        if (!canFail) reason = FailureReason.None;
    }

                                                                          
                                                                             
    function _stageDeadlineAndReason(
        uint256 e3Id,
        E3Stage stage
    ) private view returns (uint256 deadline, FailureReason reason) {
        if (stage == E3Stage.Requested)
            return (
                _registryFor(e3Id).getCommitteeDeadline(e3Id),
                FailureReason.CommitteeFormationTimeout
            );
        E3Deadlines memory d = _e3Deadlines[e3Id];
        if (stage == E3Stage.CommitteeFinalized)
            return (d.dkgDeadline, FailureReason.DKGTimeout);
        if (stage == E3Stage.KeyPublished)
            return (d.computeDeadline, FailureReason.ComputeTimeout);
        if (stage == E3Stage.CiphertextReady)
            return (d.decryptionDeadline, FailureReason.DecryptionTimeout);
        return (0, FailureReason.None);
    }

                                          
                             
                                       
    function getE3Stage(uint256 e3Id) external view returns (E3Stage stage) {
        return _e3Stages[e3Id];
    }

                                            
                             
                                         
    function getFailureReason(
        uint256 e3Id
    ) external view returns (FailureReason reason) {
        return _e3FailureReasons[e3Id];
    }

                                               
                             
                                               
    function getRequester(
        uint256 e3Id
    ) external view returns (address requester) {
        return _e3Requesters[e3Id];
    }

                                       
                             
                                          
    function getDeadlines(
        uint256 e3Id
    ) external view returns (E3Deadlines memory deadlines) {
        return _e3Deadlines[e3Id];
    }

                                         
                                                 
    function getTimeoutConfig()
        external
        view
        returns (E3TimeoutConfig memory config)
    {
        return _timeoutConfig;
    }

                                         
                                            
    function setTimeoutConfig(
        E3TimeoutConfig calldata config
    ) external onlyOwner {
        _setTimeoutConfig(config);
    }

                                                       
    function _setTimeoutConfig(E3TimeoutConfig calldata config) internal {
        InterfoldPricing.validateTimeoutConfig(config, MAX_TIMEOUT_WINDOW);
        _timeoutConfig = config;
        emit TimeoutConfigUpdated(config);
    }

                              
    function setCommitteeThresholds(
        CommitteeSize size,
        uint32[2] calldata threshold
    ) external onlyOwner {
        PricingConfig memory pc = _pricingConfig;
        InterfoldPricing.validateCommitteeThresholds(
            threshold,
            pc.minCommitteeSize,
            pc.minThreshold
        );
        committeeThresholds[size] = threshold;
        emit CommitteeThresholdsUpdated(size, threshold);
    }

                              
    function setPricingConfig(
        PricingConfig calldata config
    ) external onlyOwner {
        _setPricingConfig(config);
    }

    function _setPricingConfig(PricingConfig calldata config) internal {
                                                                              
                                                                         
                                                                           
                                                                
        InterfoldPricing.validatePricingConfig(config);
        _pricingConfig = config;
        emit PricingConfigUpdated(config);
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                              
    function getE3(uint256 e3Id) public view returns (E3 memory e3) {
        e3 = e3s[e3Id];
        require(e3.e3Program != IE3Program(address(0)), E3DoesNotExist(e3Id));
    }

                              
    function getE3Quote(
        E3RequestParams calldata requestParams
    ) public view returns (uint256 fee) {
        require(
            paramSetRegistry[requestParams.paramSet].length > 0,
            "BFV param set not registered"
        );
        uint32[2] memory threshold = committeeThresholds[
            requestParams.committeeSize
        ];
        PricingConfig memory pc = _pricingConfig;
        InterfoldPricing.validateQuoteThresholds(
            threshold,
            uint8(requestParams.committeeSize),
            pc.minCommitteeSize,
            pc.minThreshold
        );

                                                                           
                                                                              
                                                                            
                                                                      
                                           
        fee = InterfoldPricing.quote(
            _pricingConfig,
            _timeoutConfig,
            ciphernodeRegistry.sortitionSubmissionWindow(),
            threshold,
            requestParams.inputWindow[0],
            requestParams.inputWindow[1]
        );
    }

                              
    function getPricingConfig() external view returns (PricingConfig memory) {
        return _pricingConfig;
    }

                              
    function getDecryptionVerifier(
        bytes32 encryptionSchemeId
    ) external view returns (IDecryptionVerifier) {
        return decryptionVerifiers[encryptionSchemeId];
    }

                              
    function getPkVerifier(
        bytes32 encryptionSchemeId
    ) external view returns (IPkVerifier) {
        return pkVerifiers[encryptionSchemeId];
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                              
    function claimReward(uint256 e3Id) external returns (uint256 amount) {
        amount = _claimReward(e3Id, msg.sender);
        require(amount > 0, NothingToClaim());
    }

                              
    function claimRewards(uint256[] calldata e3Ids) external {
        uint256 len = e3Ids.length;
        uint256 totalClaimed;
        for (uint256 i = 0; i < len; i++) {
            totalClaimed += _claimReward(e3Ids[i], msg.sender);
        }
        require(totalClaimed > 0, NothingToClaim());
    }

                                                                            
                                                                        
                                                                        
    function _claimReward(
        uint256 e3Id,
        address account
    ) internal returns (uint256 amount) {
        amount = _pendingRewards[e3Id][account];
        if (amount == 0) return 0;
        _pendingRewards[e3Id][account] = 0;
        IERC20 token = _e3FeeTokens[e3Id];
        token.safeTransfer(account, amount);
        emit RewardClaimed(e3Id, account, token, amount);
    }

                              
    function pendingReward(
        uint256 e3Id,
        address account
    ) external view returns (uint256) {
        return _pendingRewards[e3Id][account];
    }

                              
    function treasuryClaim(IERC20 token) external returns (uint256 amount) {
        amount = _pendingTreasury[msg.sender][token];
        require(amount > 0, NothingToClaim());
        _pendingTreasury[msg.sender][token] = 0;
        token.safeTransfer(msg.sender, amount);
        emit TreasuryClaimed(msg.sender, token, amount);
    }

                              
    function pendingTreasuryClaim(
        address treasury,
        IERC20 token
    ) external view returns (uint256) {
        return _pendingTreasury[treasury][token];
    }

    function _registryFor(
        uint256 e3Id
    ) private view returns (ICiphernodeRegistry) {
        return _e3Dependencies[e3Id].registry;
    }

    function _refundManagerFor(
        uint256 e3Id
    ) private view returns (IE3RefundManager) {
        return _e3Dependencies[e3Id].refundManager;
    }

    function _slashingManagerFor(
        uint256 e3Id
    ) private view returns (ISlashingManager) {
        return _e3Dependencies[e3Id].slashManager;
    }

                                                                
                                                                
                                                                
                                                                
                                                                

                                                                        
                                                                               
                                                          
                                                                    
    function supportsInterface(
        bytes4 interfaceId
    ) external pure virtual returns (bool) {
        return
            interfaceId == type(IInterfold).interfaceId ||
            interfaceId == 0x01ffc9a7;                                      
    }

                                                                         
                                                                            
                                                                                
                             
                                                   
    uint256[49] private __gap;
}
