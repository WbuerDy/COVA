                                    
pragma solidity 0.8.29;

import { Address } from "@openzeppelin/contracts/utils/Address.sol";
import { AccessControlUpgradeable } from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import { PausableUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import { ReentrancyGuardUpgradeable } from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import { FixedPointMathLib } from "solady/utils/FixedPointMathLib.sol";

import { IMultiVault, ApprovalTypes, VaultState, VaultType } from "src/interfaces/IMultiVault.sol";
import { IAtomWallet } from "src/interfaces/IAtomWallet.sol";
import {
    IMultiVaultCore,
    GeneralConfig,
    AtomConfig,
    AtomUriConfig,
    TripleConfig,
    WalletConfig,
    VaultFees,
    BondingCurveConfig
} from "src/interfaces/IMultiVaultCore.sol";
import { MultiVaultCore } from "src/protocol/MultiVaultCore.sol";
import { MultiVaultLib } from "src/libraries/MultiVaultLib.sol";

   
                     
                      
                                                                                                 
                                                                         
  
                                                                                              
                                                                                                
                                                                                                     
                                                                                                     
                                                                                              
                                                                                                
                                                                                                  
                                                                                                 
                                                                                                 
                                                                                             
                                                                                                    
   
contract MultiVault is
    IMultiVault,
    MultiVaultCore,
    AccessControlUpgradeable,
    ReentrancyGuardUpgradeable,
    PausableUpgradeable
{
    using FixedPointMathLib for uint256;

                                                             
                                                             
                                                             

                                                                   
                                                                                                    
                                                                                                
    uint256 public constant MAX_BATCH_SIZE = MultiVaultLib.MAX_BATCH_SIZE;

                                                                                               
                                                                                                    
                                                                                              
    address public constant BURN_ADDRESS = MultiVaultLib.BURN_ADDRESS;

                                                                         
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    uint32 private constant DEFAULT_ATOM_URI_COUNT = 5;
    uint32 private constant DEFAULT_ATOM_URI_LENGTH = 700;

                                                             
                                                             
                                                             

                                                                             
                                                                              
                                                                               
                                                                             
    mapping(address receiver => mapping(address sender => uint8 approvalType)) internal approvals;

                                                                     
                                                                     
    mapping(bytes32 termId => mapping(uint256 curveId => VaultState vaultState)) internal _vaults;

                                                                       
                                         
    mapping(uint256 epoch => uint256 accumulatedFees) public accumulatedProtocolFees;

                                                                                          
                                              
    mapping(address atomWallet => uint256 accumulatedFees) public accumulatedAtomWalletDepositFees;

                                                                            
                                                                                                
                                                                                                              
                                                                                                              
                                                                                           
                                                                                                            
                                                                                                   
    mapping(uint256 epoch => int256 utilizationAmount) public totalUtilization;

                                                                                         
                                                                                              
                                                                                                                
                                                                                                               
                                                                                                                
                                                                                                    
       
                                                                                                                 
                                                                                                             
                                                                                                                 
                                         
       
                                                                                                              
                                                                                                                  
                                                                                                               
                                                                                                           
                                            
       
                                                                                                               
                                                                                                              
                                                                                                              
                                                                                                           
                                                                                                                
                                                                  
       
                                                                                                               
                                                                                                    
                                                                                                            
                                                                                                         
                                                      
    mapping(address user => mapping(uint256 epoch => int256 utilizationAmount)) public personalUtilization;

                                                                 
    mapping(address user => uint256[3] epoch) public userEpochHistory;

                                                                                                      
    mapping(uint256 epoch => bool hasRolledOver) public hasRolledOverSystemUtilization;

                                                                 
    address public timelock;

                                                                             
                                                                            
    mapping(bytes32 atomId => address creator) public atomCreators;

                                                                                         
                                                                   
    mapping(bytes32 atomId => uint48 createdAt) public atomCreatedAt;

                                                                                                   
                                                                                                     
                                                                                                 
                                                                                                   
                                                                
    uint256 public lastSystemUtilizationEpoch;

                                                                                  
                                                                                 
                                                       
    AtomUriConfig private _atomUriConfig;

                                                  
    uint256[46] private __gap;

                                                             
                                                             
                                                             

                                                     
                                                                         
                                                                        
                                                                               
                                        
    bool private transient _inMulticall;

                                                                 
                                                                           
                                                                       
                                                      
    uint256 private transient _virtualMsgValue;

                                                             
                                                             
                                                             

    error MultiVault_ArraysNotSameLength();

    error MultiVault_AtomExists(bytes atomData);

    error MultiVault_AtomDoesNotExist(bytes32 atomId);

    error MultiVault_AtomDataTooLong();

    error MultiVault_AtomUriCountExceeded();

    error MultiVault_AtomUriLengthExceeded();

    error MultiVault_BurnFromZeroAddress();

                                                                                                  
                                                            
    error MultiVault_RedeemYieldsNoAssets();

    error MultiVault_BurnInsufficientBalance();

    error MultiVault_CannotApproveOrRevokeSelf();

    error MultiVault_DepositBelowMinimumDeposit();

    error MultiVault_DepositOrRedeemZeroShares();

    error MultiVault_HasCounterStake();

    error MultiVault_InvalidArrayLength();

    error MultiVault_InsufficientAssets();

    error MultiVault_InsufficientBalance();

    error MultiVault_InsufficientRemainingSharesInVault(uint256 remainingShares);

    error MultiVault_InsufficientSharesInVault();

    error MultiVault_NoAtomDataProvided();

    error MultiVault_OnlyAssociatedAtomWallet();

    error MultiVault_CreatorNotApproved();

    error MultiVault_RedeemerNotApproved();

    error MultiVault_SenderNotApproved();

    error MultiVault_SlippageExceeded();

    error MultiVault_TripleExists(bytes32 tripleId, bytes32 subjectId, bytes32 predicateId, bytes32 objectId);

    error MultiVault_TermNotTriple();

    error MultiVault_ActionExceedsMaxAssets();

    error MultiVault_ActionExceedsMaxShares();

    error MultiVault_DefaultCurveMustBeInitializedViaCreatePaths();

    error MultiVault_DepositTooSmallToCoverMinShares();

    error MultiVault_CannotDirectlyInitializeCounterTriple();

    error MultiVault_TermDoesNotExist(bytes32 termId);

    error MultiVault_EpochNotTracked();

    error MultiVault_InvalidEpoch();

    error MultiVault_InvalidAtomUriConfig();

    error MultiVault_OnlyTimelock();

    error MultiVault_ZeroAddress();

    error MultiVault_MulticallValueMismatch();

    error MultiVault_NestedMulticall();

    error MultiVault_UnexpectedValue();

                                                             
                                                             
                                                             

                                                                    
    modifier onlyTimelock() {
        _checkTimelock();
        _;
    }

                                                                             
                                                                              
                                                            
    modifier requiresZeroValue() {
        _checkZeroValue();
        _;
    }

                                                             
                                                             
                                                             

                                                    
    constructor() {
        _disableInitializers();
    }

                                                             
                                                             
                                                             

                                                                
                                                                                 
                                                                 
                                                                     
                                                                         
                                                                
                                                                                  
    function initialize(
        GeneralConfig memory _generalConfig,
        AtomConfig memory _atomConfig,
        TripleConfig memory _tripleConfig,
        WalletConfig memory _walletConfig,
        VaultFees memory _vaultFees,
        BondingCurveConfig memory _bondingCurveConfig
    ) external initializer {
        __AccessControl_init();
        __ReentrancyGuard_init();
        __Pausable_init();
        __MultiVaultCore_init(
            _generalConfig, _atomConfig, _tripleConfig, _walletConfig, _vaultFees, _bondingCurveConfig
        );
        _grantRole(DEFAULT_ADMIN_ROLE, _generalConfig.admin);
    }

                                                                                              
                                                                             
                                                        
    function reinitialize(address _timelock) external onlyRole(DEFAULT_ADMIN_ROLE) reinitializer(2) {
        _setTimelock(_timelock);
        _grantRole(PAUSER_ROLE, generalConfig.admin);
                                                                                    
                                                                     
        lastSystemUtilizationEpoch = _currentEpoch();
    }

                                                             
                                                             
                                                             

                               
    function isTermCreated(bytes32 termId) external view returns (bool) {
        return MultiVaultLib.isTermCreated(termId);
    }

                                   
    function getAtomUriConfig() external view returns (uint32 maxUriCount, uint32 maxUriLength) {
        AtomUriConfig memory config = _atomUriConfig;
        maxUriCount = config.maxUriCount == 0 ? DEFAULT_ATOM_URI_COUNT : config.maxUriCount;
        maxUriLength = config.maxUriLength == 0 ? DEFAULT_ATOM_URI_LENGTH : config.maxUriLength;
    }

                               
    function protocolFeeAmount(uint256 assets) external view returns (uint256) {
        return _feeOnRaw(assets, vaultFees.protocolFee);
    }

                               
    function entryFeeAmount(uint256 assets) external view returns (uint256) {
        return _feeOnRaw(assets, vaultFees.entryFee);
    }

                               
    function exitFeeAmount(uint256 assets) external view returns (uint256) {
        return _feeOnRaw(assets, vaultFees.exitFee);
    }

                               
    function atomDepositFractionAmount(uint256 assets) external view returns (uint256) {
        return _feeOnRaw(assets, tripleConfig.atomDepositFractionForTriple);
    }

                               
    function getTotalUtilizationForEpoch(uint256 epoch) external view returns (int256) {
        return totalUtilization[epoch];
    }

                               
    function getUserUtilizationForEpoch(address user, uint256 epoch) external view returns (int256) {
        return personalUtilization[user][epoch];
    }

                               
    function getUserLastActiveEpoch(address user) external view returns (uint256) {
        return userEpochHistory[user][0];
    }

                               
    function getUserUtilizationInEpoch(address user, uint256 epoch) external view returns (int256) {
        return MultiVaultLib.getUserUtilizationInEpoch(user, epoch);
    }

                               
    function getAtomWarden() external view returns (address) {
        return walletConfig.atomWarden;
    }

                               
    function getAtomCreator(bytes32 atomId) external view override(IMultiVault, IMultiVaultCore) returns (address) {
        return atomCreators[atomId];
    }

                               
    function getAtomCreatedAt(bytes32 atomId) external view override(IMultiVault, IMultiVaultCore) returns (uint48) {
        return atomCreatedAt[atomId];
    }

                               
    function getVault(bytes32 termId, uint256 curveId) external view returns (uint256, uint256) {
        VaultState storage vault = _vaults[termId][curveId];
        return (vault.totalAssets, vault.totalShares);
    }

                               
    function getShares(address account, bytes32 termId, uint256 curveId) public view returns (uint256) {
        return _vaults[termId][curveId].balanceOf[account];
    }

                               
    function computeAtomWalletAddr(bytes32 atomId) external view returns (address) {
        return _computeAtomWalletAddr(atomId);
    }

                               
    function maxRedeem(address account, bytes32 termId, uint256 curveId) external view returns (uint256) {
        return MultiVaultLib.maxRedeem(account, termId, curveId);
    }

                               
    function isApprovedToDeposit(address sender, address receiver) external view returns (bool approved) {
        return MultiVaultLib.isApprovedToDeposit(sender, receiver);
    }

                               
    function isApprovedToRedeem(address sender, address receiver) external view returns (bool approved) {
        return MultiVaultLib.isApprovedToRedeem(sender, receiver);
    }

                               
    function isApprovedToCreate(address sender, address creator) external view returns (bool approved) {
        return MultiVaultLib.isApprovedToCreate(sender, creator);
    }

                               
    function currentEpoch() external view returns (uint256) {
        return _currentEpoch();
    }

                               
    function currentSharePrice(bytes32 termId, uint256 curveId) external view returns (uint256) {
        return MultiVaultLib.currentSharePrice(termId, curveId);
    }

                               
    function previewAtomCreate(bytes32 termId, uint256 assets)
        external
        view
        returns (uint256 shares, uint256 feeBaseAssets, uint256 assetsAfterFees)
    {
        return MultiVaultLib.calculateAtomCreate(termId, assets);
    }

                               
    function previewTripleCreate(bytes32 termId, uint256 assets)
        external
        view
        returns (uint256 shares, uint256 feeBaseAssets, uint256 assetsAfterFees)
    {
        return MultiVaultLib.calculateTripleCreate(termId, assets);
    }

                               
    function previewDeposit(bytes32 termId, uint256 curveId, uint256 assets)
        public
        view
        returns (uint256 shares, uint256 assetsAfterFees)
    {
        if (!MultiVaultLib.isTermCreated(termId)) revert MultiVault_TermDoesNotExist(termId);
        bool isAtomVault = _isAtom(termId);
        (shares,, assetsAfterFees) = MultiVaultLib.calculateDeposit(termId, curveId, assets, isAtomVault);
    }

                               
    function previewRedeem(bytes32 termId, uint256 curveId, uint256 shares)
        public
        view
        returns (uint256 assetsAfterFees, uint256 sharesUsed)
    {
        if (!MultiVaultLib.isTermCreated(termId)) revert MultiVault_TermDoesNotExist(termId);
        return MultiVaultLib.calculateRedeem(termId, curveId, shares);
    }

                               
    function convertToShares(bytes32 termId, uint256 curveId, uint256 assets) external view returns (uint256) {
        if (!MultiVaultLib.isTermCreated(termId)) revert MultiVault_TermDoesNotExist(termId);
        return MultiVaultLib.convertToShares(termId, curveId, assets);
    }

                               
    function convertToAssets(bytes32 termId, uint256 curveId, uint256 shares) external view returns (uint256) {
        if (!MultiVaultLib.isTermCreated(termId)) revert MultiVault_TermDoesNotExist(termId);
        return _convertToAssets(termId, curveId, shares);
    }

                                                             
                                                             
                                                             

                               
    function approve(address sender, ApprovalTypes approvalType) external payable requiresZeroValue nonReentrant {
        address receiver = msg.sender;

        if (receiver == sender) {
            revert MultiVault_CannotApproveOrRevokeSelf();
        }

        if (approvalType == ApprovalTypes.NONE) {
            delete approvals[receiver][sender];
        } else {
            approvals[receiver][sender] = uint8(approvalType);
        }

        emit ApprovalTypeUpdated(sender, receiver, approvalType);
    }

                                                             
                                                             
                                                             

                                                                                
                                 
                                                                            
                                                                              
                                                                                 
                                                                   
                                                                            
                                              
       
                                                                              
                                                                              
                                                                              
                                                                            
       
                                                                               
                                                                     
                                                           
                                                                          
                                                                                
                                                                                 
                                                                                
                                                      
       
                                                                           
                                                                  
                                                                                    
                                                                                
                                          
                                                                   
    function multicall(bytes[] calldata data, uint256[] calldata values)
        external
        payable
        returns (bytes[] memory results)
    {
        if (_inMulticall) revert MultiVault_NestedMulticall();
        if (data.length != values.length) revert MultiVault_ArraysNotSameLength();

        uint256 length = data.length;
        uint256 total;
        for (uint256 i = 0; i < length;) {
            total += values[i];
            unchecked {
                ++i;
            }
        }
        if (total != msg.value) revert MultiVault_MulticallValueMismatch();

        _inMulticall = true;
        results = new bytes[](length);

        for (uint256 i = 0; i < length;) {
            _virtualMsgValue = values[i];
            (bool ok, bytes memory ret) = address(this).delegatecall(data[i]);
            if (!ok) {
                assembly {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
            results[i] = ret;
            unchecked {
                ++i;
            }
        }

        _virtualMsgValue = 0;
        _inMulticall = false;
    }

                                                                          
                                                                 
                                                                           
                                                                     
    function _effectiveMsgValue() internal view returns (uint256) {
        return _inMulticall ? _virtualMsgValue : msg.value;
    }

                                                                                 
    function _checkZeroValue() internal view {
        if (_effectiveMsgValue() != 0) revert MultiVault_UnexpectedValue();
    }

                                                             
                                                             
                                                             
                                                                                         
                                                                                               
                                                                                             
                                                                                                 
                                                                                                     

                               
    function createAtoms(bytes[] calldata data, uint256[] calldata assets)
        external
        payable
        whenNotPaused
        nonReentrant
        returns (bytes32[] memory)
    {
        return MultiVaultLib.createAtoms(data, assets, _effectiveMsgValue());
    }

                               
    function createAtomsWithUris(
        address creator,
        bytes[] calldata data,
        uint256[] calldata assets,
        bytes[][] calldata uris
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory) {
        return MultiVaultLib.createAtomsWithUris(creator, data, assets, uris, _effectiveMsgValue());
    }

                               
    function createTriples(
        bytes32[] calldata subjectIds,
        bytes32[] calldata predicateIds,
        bytes32[] calldata objectIds,
        uint256[] calldata assets
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory) {
        return MultiVaultLib.createTriples(subjectIds, predicateIds, objectIds, assets, _effectiveMsgValue());
    }

                               
    function createAtomsFor(address creator, bytes[] calldata data, uint256[] calldata assets)
        external
        payable
        whenNotPaused
        nonReentrant
        returns (bytes32[] memory)
    {
        return MultiVaultLib.createAtomsFor(creator, data, assets, _effectiveMsgValue());
    }

                               
    function createTriplesFor(
        address creator,
        bytes32[] calldata subjectIds,
        bytes32[] calldata predicateIds,
        bytes32[] calldata objectIds,
        uint256[] calldata assets
    ) external payable whenNotPaused nonReentrant returns (bytes32[] memory) {
        return MultiVaultLib.createTriplesFor(
            creator, subjectIds, predicateIds, objectIds, assets, _effectiveMsgValue()
        );
    }

                               
    function deposit(address receiver, bytes32 termId, uint256 curveId, uint256 minShares)
        external
        payable
        whenNotPaused
        nonReentrant
        returns (uint256)
    {
        return MultiVaultLib.deposit(receiver, termId, curveId, minShares, _effectiveMsgValue());
    }

                               
    function depositBatch(
        address receiver,
        bytes32[] calldata termIds,
        uint256[] calldata curveIds,
        uint256[] calldata assets,
        uint256[] calldata minShares
    ) external payable whenNotPaused nonReentrant returns (uint256[] memory) {
        return MultiVaultLib.depositBatch(receiver, termIds, curveIds, assets, minShares, _effectiveMsgValue());
    }

                               
    function redeem(address receiver, bytes32 termId, uint256 curveId, uint256 shares, uint256 minAssets)
        external
        payable
        requiresZeroValue
        whenNotPaused
        nonReentrant
        returns (uint256)
    {
        return MultiVaultLib.redeem(receiver, termId, curveId, shares, minAssets);
    }

                               
    function redeemBatch(
        address receiver,
        bytes32[] calldata termIds,
        uint256[] calldata curveIds,
        uint256[] calldata shares,
        uint256[] calldata minAssets
    ) external payable requiresZeroValue whenNotPaused nonReentrant returns (uint256[] memory) {
        return MultiVaultLib.redeemBatch(receiver, termIds, curveIds, shares, minAssets);
    }

                                                             
                                                             
                                                             

                               
    function claimAtomWalletDepositFees(bytes32 atomId) external nonReentrant {
        address atomWalletAddress = _computeAtomWalletAddr(atomId);

                                                        
        if (msg.sender != atomWalletAddress) {
            revert MultiVault_OnlyAssociatedAtomWallet();
        }

        uint256 accumulatedFeesForAtomWallet = accumulatedAtomWalletDepositFees[atomWalletAddress];

                                                             
        if (accumulatedFeesForAtomWallet > 0) {
            accumulatedAtomWalletDepositFees[atomWalletAddress] = 0;
            address atomWalletOwner = IAtomWallet(payable(atomWalletAddress)).owner();

            Address.sendValue(payable(atomWalletOwner), accumulatedFeesForAtomWallet);

            emit AtomWalletDepositFeesClaimed(atomId, atomWalletOwner, accumulatedFeesForAtomWallet);
        }
    }

                                                             
                                                             
                                                             

                               
    function pause() external onlyRole(PAUSER_ROLE) whenNotPaused {
        _pause();
    }

                               
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) whenPaused {
        _unpause();
    }

                               
    function setGeneralConfig(GeneralConfig memory _generalConfig) external onlyTimelock {
        _setGeneralConfig(_generalConfig);
        emit GeneralConfigUpdated(
            _generalConfig.admin,
            _generalConfig.protocolMultisig,
            _generalConfig.feeDenominator,
            _generalConfig.trustBonding,
            _generalConfig.minDeposit,
            _generalConfig.minShare,
            _generalConfig.atomDataMaxLength,
            _generalConfig.feeThreshold
        );
    }

                               
    function setAtomConfig(AtomConfig memory _atomConfig) external onlyTimelock {
        atomConfig = _atomConfig;
        emit AtomConfigUpdated(_atomConfig.atomCreationProtocolFee, _atomConfig.atomWalletDepositFee);
    }

                               
    function setAtomUriConfig(uint32 maxUriCount, uint32 maxUriLength) external onlyTimelock {
        if (maxUriCount == 0 || maxUriLength == 0) {
            revert MultiVault_InvalidAtomUriConfig();
        }
        _atomUriConfig = AtomUriConfig({ maxUriCount: maxUriCount, maxUriLength: maxUriLength });
        emit AtomUriConfigUpdated(maxUriCount, maxUriLength);
    }

                               
    function setTripleConfig(TripleConfig memory _tripleConfig) external onlyTimelock {
        tripleConfig = _tripleConfig;
        emit TripleConfigUpdated(_tripleConfig.tripleCreationProtocolFee, _tripleConfig.atomDepositFractionForTriple);
    }

                               
    function setWalletConfig(WalletConfig memory _walletConfig) external onlyTimelock {
        walletConfig = _walletConfig;
        emit WalletConfigUpdated(
            _walletConfig.entryPoint,
            _walletConfig.atomWarden,
            _walletConfig.atomWalletBeacon,
            _walletConfig.atomWalletFactory
        );
    }

                               
    function setVaultFees(VaultFees memory _vaultFees) external onlyTimelock {
        vaultFees = _vaultFees;
        emit VaultFeesUpdated(_vaultFees.entryFee, _vaultFees.exitFee, _vaultFees.protocolFee);
    }

                               
    function setBondingCurveConfig(BondingCurveConfig memory _bondingCurveConfig) external onlyTimelock {
        bondingCurveConfig = _bondingCurveConfig;
        emit BondingCurveConfigUpdated(_bondingCurveConfig.registry, _bondingCurveConfig.defaultCurveId);
    }

                               
                                                                                                 
                                                                                                             
                                                                                                          
    function sweepAccumulatedProtocolFees(uint256 epoch) external nonReentrant {
        uint256 protocolFees = accumulatedProtocolFees[epoch];
        if (protocolFees == 0) return;

        accumulatedProtocolFees[epoch] = 0;

        Address.sendValue(payable(generalConfig.protocolMultisig), protocolFees);

        emit ProtocolFeeTransferred(epoch, generalConfig.protocolMultisig, protocolFees);
    }

                               
    function setTimelock(address _timelock) external onlyTimelock {
        _setTimelock(_timelock);
    }

                                                             
                                                             
                                                             

                                                                                                             
                                                                                             
                                 
                                              
    function _computeAtomWalletAddr(bytes32 atomId) internal view returns (address) {
        return MultiVaultLib.computeAtomWalletAddr(atomId);
    }

                                                                                            
                                        
    function _currentEpoch() internal view returns (uint256) {
        return MultiVaultLib.currentEpoch();
    }

                                                                                                     
                                                                                                    
                                                                          
                                                                  
                                                                                              
                                                                     
    function _feeOnRaw(uint256 assets, uint256 feeRate) internal view returns (uint256) {
        return assets.mulDivUp(feeRate, generalConfig.feeDenominator);
    }

                                                                                                     
                                                          
    function _initializeTripleState(bytes32 tripleId, bytes32 counterTripleId, bytes32[3] memory atomsArray) internal {
        MultiVaultLib.initializeTripleState(tripleId, counterTripleId, atomsArray);
    }

                                                                                     
                                                    
    function _convertToAssets(bytes32 termId, uint256 curveId, uint256 shares) internal view returns (uint256) {
        return MultiVaultLib.convertToAssets(termId, curveId, shares);
    }

                                                                                                
                                           
    function _burn(address from, bytes32 termId, uint256 curveId, uint256 shares) internal returns (uint256) {
        return MultiVaultLib.burn(from, termId, curveId, shares);
    }

                                                                                                   
                                                            
    function _validateRedeem(bytes32 termId, uint256 curveId, address account, uint256 shares, uint256 minAssets)
        internal
        view
    {
        MultiVaultLib.validateRedeem(termId, curveId, account, shares, minAssets);
    }

                                                                                                   
                                                            
    function _setVaultTotals(
        bytes32 termId,
        uint256 curveId,
        uint256 totalAssets,
        uint256 totalShares,
        VaultType vaultType
    ) internal {
        MultiVaultLib.setVaultTotals(termId, curveId, totalAssets, totalShares, vaultType);
    }

                                                                                                       
                                                            
    function _addUtilization(address user, int256 assets) internal {
        MultiVaultLib.addUtilization(user, assets);
    }

                                                     
                                                                                                  
    function _removeUtilization(address user, int256 assets) internal {
        MultiVaultLib.removeUtilization(user, assets);
    }

                                                                            
    function _checkTimelock() internal view {
        if (msg.sender != timelock) revert MultiVault_OnlyTimelock();
    }

                                                                                               
                                                                                              
    function _setTimelock(address _timelock) internal {
        if (_timelock == address(0)) revert MultiVault_ZeroAddress();
        timelock = _timelock;
        emit TimelockSet(_timelock);
    }
}
