                                      
pragma solidity ^0.8.23;

import {
    AccessControlEnumerableUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlEnumerableUpgradeable.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import {IERC20, SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {Versioned} from "echo/Versioned.sol";

import {PurchasePermitV3, PurchasePermitV3Lib} from "sales/permits/PurchasePermitV3.sol";

import {ICommitmentDataReader} from "sales/interfaces/ICommitmentDataReader.sol";
import {IOffchainSettlement} from "sales/interfaces/IOffchainSettlement.sol";
import {ITotalCommitmentsReader} from "sales/interfaces/ITotalCommitmentsReader.sol";
import {IEntityAllocationDataReader} from "sales/interfaces/IEntityAllocationDataReader.sol";
import {ITotalAllocationsReader} from "sales/interfaces/ITotalAllocationsReader.sol";
import {TokenAmount, WalletTokenAmount} from "sales/interfaces/types.sol";

                          
                                                                                       
   
        
                                                          
                                                                                    
                                                                                                                  
                                                                                                                                                
   
                 
   
                                                     
   
                                                         
                                                              
                                                                               
                                                                               
                                                         
   
                    
   
                                                                                    
                                                                                                                                                               
   
                              
   
                       
   
                                                                                                                                               
                                                               
                                                                                                                                                                          
                                                                                            
   
                                                                                                    
                                                                                                      
                                                                          
   
                                            
   
                         
   
                                                                                                                      
                                                                                                                                          
                                                                                                                                      
   
                              
   
                       
   
                                                                                
                                                                                      
   
                        
   
                                         
   
                                                                                                                               
                                                                                                                                                         
                                                                                                            
                                                                               
   
                        
   
                                                                                                                             
   
                     
   
                                                                                         
                                                                                                                              
   
                                                                                                                
                                                            
                                                                                               
   
                                                                               
                                                  
                                      
                                                                                                
   
                         
   
                                                                                                                                                  
                                                                                                                                   
                                                                                                                                
                                                                                                                                 
   
                                                                                                                                  
                                                                                                                                                    
   
                                 
   
                                                                                                          
                                                                                                          
                                                                                                       
                                
   
                                              
contract SettlementSale is
    AccessControlEnumerableUpgradeable,
    ICommitmentDataReader,
    ITotalCommitmentsReader,
    IOffchainSettlement,
    IEntityAllocationDataReader,
    ITotalAllocationsReader,
    Versioned(2, 0, 0)
{
    using SafeERC20 for IERC20;
    using EnumerableSet for EnumerableSet.AddressSet;

                                                                     
                                                                                                                             
    bytes32 public constant TOKEN_RECOVERER_ROLE = keccak256("TOKEN_RECOVERER_ROLE");

                                                          
    bytes32 public constant PURCHASE_PERMIT_SIGNER_ROLE = keccak256("PURCHASE_PERMIT_SIGNER_ROLE");

                                                                               
    bytes32 public constant SALE_MANAGER_ROLE = keccak256("SALE_MANAGER_ROLE");

                                                                      
    bytes32 public constant SETTLER_ROLE = keccak256("SETTLER_ROLE");

                                                            
    bytes32 public constant SETTLEMENT_FINALIZER_ROLE = keccak256("SETTLEMENT_FINALIZER_ROLE");

                                                   
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

                                                    
    bytes32 public constant REFUNDER_ROLE = keccak256("REFUNDER_ROLE");

                            
    error InvalidPaymentTokenDecimals(address token, uint256 got, uint256 want);
    error DuplicatePaymentToken(address token);
    error NoPaymentTokens();

                                        
    error InvalidSaleUUID(bytes16 got, bytes16 want);
    error PurchasePermitExpired(uint256 expiresAt, uint256 currentTime);
    error BidOutsideAllowedWindow(uint64 opensAt, uint64 closesAt, uint256 currentTime);
    error InvalidSender(address got, address want);
    error UnauthorizedSigner(address signer);

                                   
    error BidBelowMinAmount(uint256 amount, uint256 min);
    error BidExceedsMaxAmount(uint256 amount, uint256 max);
    error WalletTiedToAnotherEntity(bytes16 got, bytes16 want, address wallet);
    error MaxWalletsPerEntityExceeded(bytes16 entityID, uint256 count, uint256 max);
    error ZeroAmount();
    error BidAmountCannotBeLowered(uint256 got, uint256 want);
    error BidPriceCannotBeLowered(uint256 got, uint256 want);
    error BidPriceExceedsMaxPrice(uint256 price, uint256 max);
    error BidPriceBelowMinPrice(uint256 price, uint256 min);
    error BidMustHaveLockup();
    error BidLockupCannotBeUndone();
    error InvalidPaymentToken(address token);

                        
    error AllocationAlreadySet(bytes16 entityID);
    error AllocationExceedsCommitment(
        bytes16 entityID, address wallet, address token, uint256 allocation, uint256 commitment
    );
    error WalletNotAssociatedWithEntity(address wallet, bytes16 entityID);
    error UnexpectedTotalAcceptedAmount(uint256 got, uint256 want);

                          
    error ReduceCommitmentDisabled();
    error ReductionExceedsCommitment(
        bytes16 entityID, address wallet, address token, uint256 amount, uint256 committed
    );

                    
    error AlreadyRefunded(bytes16 entityID);
    error ClaimRefundDisabled();

                        
    error WithdrawalExceedsAvailable(address token, uint256 requested, uint256 available);

                     
    error InvalidStage(Stage got, Stage[] want);
    error ZeroAddress();
    error ZeroEntityID();
    error ZeroMaxWalletsPerEntity();
    error SalePaused();
    error EntityNotInitialized(bytes16 entityID);
    error WalletNotInitialized(address wallet);

    event StageChanged(Stage indexed previousStage, Stage indexed newStage);
    event EntityInitialized(bytes16 indexed entityID, address indexed wallet);
    event WalletInitialized(bytes16 indexed entityID, address indexed wallet);
    event BidPlaced(bytes16 indexed entityID, address indexed wallet, Bid bid);
    event CommitmentIncreased(bytes16 indexed entityID, address indexed wallet, address indexed token, uint256 amount);
    event CommitmentReduced(bytes16 indexed entityID, address indexed wallet, address indexed token, uint256 amount);
    event AllocationSet(
        bytes16 indexed entityID, address indexed wallet, address indexed token, uint256 acceptedAmount
    );
    event EntityRefunded(bytes16 indexed entityID, uint256 amount);
    event WalletRefunded(bytes16 indexed entityID, address indexed wallet, address indexed token, uint256 amount);
    event RefundedEntitySkipped(bytes16 indexed entityID);
    event ProceedsWithdrawn(address indexed receiver, address indexed token, uint256 amount);
    event ProceedsReceiverChanged(address indexed previousReceiver, address indexed newReceiver);

    event ClaimRefundEnabledChanged(bool enabled);
    event MaxWalletsPerEntityChanged(uint8 previousMax, uint8 newMax);
    event PausedStateChanged(bool paused);
    event TokensRecovered(address indexed token, uint256 amount, address indexed to);
    event ReduceCommitmentEnabledChanged(bool enabled);

                                                  
                                                                                                        
    struct WalletState {
                                                                                                          
                                                                                             
        mapping(IERC20 => uint256) committedAmountByToken;
                                                                                                   
                                                                                                    
                                                                   
        mapping(IERC20 => uint256) cancelledAmountByToken;
                                                                                                                               
                                                                                      
                                                                                                                                          
        mapping(IERC20 => uint256) acceptedAmountByToken;
    }

                                                   
                                                                                                                            
    struct EntityState {
                                                               
        uint32 bidTimestamp;
                                                                                                                 
        bool refunded;
                                                                                                                                   
                                                                                                   
        Bid currentBid;
                                                                                    
        EnumerableSet.AddressSet wallets;
                                                                                          
        mapping(address => WalletState) walletStates;
    }

                                              
                                                                                                      
                                                                                                     
                                                                                                                                        
    struct Bid {
        bool lockup;
        uint64 price;
        uint256 amount;
    }

                                                                              
                                                                                                 
    struct PurchasePermitPayload {
        bool forcedLockup;
    }

                                       
                                                                  
    enum Stage {
        PreOpen,
        Commitment,
        Cancellation,
        Settlement,
        Done
    }

                                           
                                       
    bytes16 public saleUUID;

                                                         
                                                                   
    IERC20[] internal _paymentTokens;

                                                                 
    function paymentTokens() external view returns (IERC20[] memory) {
        return _paymentTokens;
    }

                                                           
                                                                              
                                                                   
    mapping(IERC20 => bool) private _isValidPaymentToken;

                                           
                                                                                                                              
    bool public paused;

                                                                                          
                                                                                   
    uint8 public maxWalletsPerEntity;

                                              
    Stage public stage;

                                                                                                                                   
                                                                                                                                                  
                                                                                                                            
    mapping(IERC20 => uint256) internal _totalCommittedAmountByToken;

                                                                                              
                                                                                                                               
    function totalCommittedAmountByToken() external view returns (TokenAmount[] memory) {
        return _toTokenAmounts(_totalCommittedAmountByToken);
    }

                                                                             
                                                                                                                        
    function totalCommittedAmount() external view returns (uint256) {
        return _sumByToken(_totalCommittedAmountByToken);
    }

                                                                                                                            
                                                                                  
    mapping(IERC20 => uint256) internal _totalCancelledAmountByToken;

                                                                                              
    function totalCancelledAmountByToken() external view returns (TokenAmount[] memory) {
        return _toTokenAmounts(_totalCancelledAmountByToken);
    }

                                                                             
    function totalCancelledAmount() external view returns (uint256) {
        return _sumByToken(_totalCancelledAmountByToken);
    }

                                                                                                  
                                                                                                                                                                      
                                                                                                                                                                     
    mapping(IERC20 => uint256) internal _totalRefundedAmountByToken;

                                                                                             
                                                                                            
    function totalRefundedAmountByToken() external view returns (TokenAmount[] memory) {
        return _toTokenAmounts(_totalRefundedAmountByToken);
    }

                                                                            
                                                                                           
    function totalRefundedAmount() external view returns (uint256) {
        return _sumByToken(_totalRefundedAmountByToken);
    }

                                                                                                                                             
                                                                                                      
                                                                                                                             
    mapping(IERC20 => uint256) internal _totalAcceptedAmountByToken;

                                                                                             
                                                                                            
    function totalAcceptedAmountByToken() external view returns (TokenAmount[] memory) {
        return _toTokenAmounts(_totalAcceptedAmountByToken);
    }

                                                                            
                                                                                           
    function totalAcceptedAmount() public view returns (uint256) {
        return _sumByToken(_totalAcceptedAmountByToken);
    }

                                                                       
    address public proceedsReceiver;

                                                                                                                  
                                                                                      
    mapping(IERC20 => uint256) internal _withdrawnAmountByToken;

                                                                    
    function withdrawnAmountByToken() external view returns (TokenAmount[] memory) {
        return _toTokenAmounts(_withdrawnAmountByToken);
    }

                                                                             
    function withdrawnAmount() public view returns (uint256) {
        return _sumByToken(_withdrawnAmountByToken);
    }

                                                                                    
                                                                                    
    bool public claimRefundEnabled;

                                                                                        
                                                                                                                  
                                                                                           
    bool public reduceCommitmentEnabled;

                                                                              
    bytes16[] internal _entityIDs;

                                                           
                                                            
    mapping(bytes16 => EntityState) internal _entityStateByID;

                                                              
                                                                                                                                             
    mapping(address => bytes16) internal _entityIDByAddress;

                                                           
    struct Init {
        bytes16 saleUUID;
        address admin;
        address[] extraManagers;
        address[] extraPausers;
        address extraSettler;
        address extraRefunder;
        address purchasePermitSigner;
        address proceedsReceiver;
        bool claimRefundEnabled;
        bool reduceCommitmentEnabled;
        bool skipPreOpen;
        uint8 maxWalletsPerEntity;
        IERC20Metadata[] paymentTokens;
        uint256 expectedPaymentTokenDecimals;
    }

                                                                     
                                                                                                     
    constructor() {
        _disableInitializers();
    }

                                              
                                                                                
                                                  
    function initialize(Init memory init) external initializer {
        __AccessControlEnumerable_init();

        if (init.admin == address(0)) {
            revert ZeroAddress();
        }
        if (init.purchasePermitSigner == address(0)) {
            revert ZeroAddress();
        }
        if (init.proceedsReceiver == address(0)) {
            revert ZeroAddress();
        }
        if (init.maxWalletsPerEntity == 0) {
            revert ZeroMaxWalletsPerEntity();
        }

        saleUUID = init.saleUUID;
        proceedsReceiver = init.proceedsReceiver;
        claimRefundEnabled = init.claimRefundEnabled;
        reduceCommitmentEnabled = init.reduceCommitmentEnabled;
        maxWalletsPerEntity = init.maxWalletsPerEntity;

        if (init.paymentTokens.length == 0) {
            revert NoPaymentTokens();
        }

        for (uint256 i = 0; i < init.paymentTokens.length; i++) {
                                                                                                          
                                                                                                                          
            if (init.paymentTokens[i].decimals() != init.expectedPaymentTokenDecimals) {
                revert InvalidPaymentTokenDecimals(
                    address(init.paymentTokens[i]), init.paymentTokens[i].decimals(), init.expectedPaymentTokenDecimals
                );
            }

            if (_isValidPaymentToken[init.paymentTokens[i]]) {
                revert DuplicatePaymentToken(address(init.paymentTokens[i]));
            }

            _paymentTokens.push(init.paymentTokens[i]);
            _isValidPaymentToken[init.paymentTokens[i]] = true;
        }

                                                                 
        _grantRole(DEFAULT_ADMIN_ROLE, init.admin);
        _grantRole(SALE_MANAGER_ROLE, init.admin);
        _grantRole(SETTLER_ROLE, init.admin);
        _grantRole(SETTLEMENT_FINALIZER_ROLE, init.admin);
        _grantRole(PAUSER_ROLE, init.admin);
        _grantRole(REFUNDER_ROLE, init.admin);

        _grantRole(PURCHASE_PERMIT_SIGNER_ROLE, init.purchasePermitSigner);

                            
        if (init.extraSettler != address(0)) {
            _grantRole(SETTLER_ROLE, init.extraSettler);
        }

        if (init.extraRefunder != address(0)) {
            _grantRole(REFUNDER_ROLE, init.extraRefunder);
        }

        for (uint256 i = 0; i < init.extraManagers.length; i++) {
            _grantRole(SALE_MANAGER_ROLE, init.extraManagers[i]);
        }

        for (uint256 i = 0; i < init.extraPausers.length; i++) {
            _grantRole(PAUSER_ROLE, init.extraPausers[i]);
        }

        if (init.skipPreOpen) {
            _setStage(Stage.Commitment);
        }
    }

                                                                                               
    function openCommitment() external onlyRole(SALE_MANAGER_ROLE) onlyStage(Stage.PreOpen) {
        _setStage(Stage.Commitment);
    }

                                                             
                                                                                                                                                 
    function _trackEntity(bytes16 entityID, address addr) internal {
        if (entityID == bytes16(0)) {
            revert ZeroEntityID();
        }

        if (addr == address(0)) {
            revert ZeroAddress();
        }

                                                                      
        bytes16 existingEntityIDForAddress = _entityIDByAddress[addr];
        if (existingEntityIDForAddress != bytes16(0)) {
            if (existingEntityIDForAddress != entityID) {
                revert WalletTiedToAnotherEntity(entityID, existingEntityIDForAddress, addr);
            }
                                                            
            return;
        }

                                    
        _entityIDByAddress[addr] = entityID;

        EntityState storage state = _entityStateByID[entityID];

                           
        bool isNewEntity = state.wallets.length() == 0;
        if (isNewEntity) {
            _entityIDs.push(entityID);
            emit EntityInitialized(entityID, addr);
        }

                                            
        state.wallets.add(addr);

                                             
        uint8 maxWallets = maxWalletsPerEntity;
        if (state.wallets.length() > maxWallets) {
            revert MaxWalletsPerEntityExceeded(entityID, state.wallets.length(), maxWallets);
        }

        emit WalletInitialized(entityID, addr);
    }

                                                                                                                                
                                                                                                 
                                                                                                                                           
       
                                                                                                         
                                                                                                                                
                                                                                                                       
       
                                                                     
                                      
                                                                      
                                                                            
                                                                               
                                                                                                 
    function replaceBidWithPermit(
        IERC20 token,
        Bid calldata bid,
        PurchasePermitV3 calldata purchasePermit,
        bytes calldata purchasePermitSignature,
        uint256 erc20PermitDeadline,
        bytes calldata erc20PermitSignature
    ) external onlyStage(Stage.Commitment) onlyUnpaused {
        uint256 amountDelta = _processBid(token, bid, purchasePermit, purchasePermitSignature);
        if (amountDelta > 0) {
                                                                                                                                     
                                                                      
                                                                                                                                         
                                                                                                                                                  
                                                                                                                 
            IERC20Permit ptoken = IERC20Permit(address(token));
            try ptoken.permit({
                owner: msg.sender,
                spender: address(this),
                value: amountDelta,
                deadline: erc20PermitDeadline,
                r: bytes32(erc20PermitSignature[0:32]),
                s: bytes32(erc20PermitSignature[32:64]),
                v: uint8(bytes1(erc20PermitSignature[64]))
            }) {}
                catch {}

            token.safeTransferFrom(msg.sender, address(this), amountDelta);
        }
    }

                                                                                                     
                                                                                                 
                                                                                                                                           
       
                                                                                                            
                                                                                                   
                                                                                                                    
                                                                                                                        
       
                                                                                            
                                                                 
       
                                                                     
                                      
                                                                      
                                                                            
    function replaceBidWithApproval(
        IERC20 token,
        Bid calldata bid,
        PurchasePermitV3 calldata purchasePermit,
        bytes calldata purchasePermitSignature
    ) external onlyStage(Stage.Commitment) onlyUnpaused {
        uint256 amountDelta = _processBid(token, bid, purchasePermit, purchasePermitSignature);
        if (amountDelta > 0) {
            token.safeTransferFrom(msg.sender, address(this), amountDelta);
        }
    }

                                                                                                                                                             
                                                                                                                                                                                                  
    function _processBid(
        IERC20 token,
        Bid calldata newBid,
        PurchasePermitV3 calldata purchasePermit,
        bytes calldata purchasePermitSignature
    ) internal returns (uint256) {
        _validatePurchasePermit(purchasePermit, purchasePermitSignature);

        if (!_isValidPaymentToken[token]) {
            revert InvalidPaymentToken(address(token));
        }

        if (block.timestamp < purchasePermit.opensAt || block.timestamp >= purchasePermit.closesAt) {
            revert BidOutsideAllowedWindow(purchasePermit.opensAt, purchasePermit.closesAt, block.timestamp);
        }

        if (newBid.amount == 0) {
            revert ZeroAmount();
        }

        if (newBid.price > purchasePermit.maxPrice) {
            revert BidPriceExceedsMaxPrice(newBid.price, purchasePermit.maxPrice);
        }

        if (newBid.price < purchasePermit.minPrice) {
            revert BidPriceBelowMinPrice(newBid.price, purchasePermit.minPrice);
        }

        if (newBid.amount < purchasePermit.minAmount) {
            revert BidBelowMinAmount(newBid.amount, purchasePermit.minAmount);
        }

        if (newBid.amount > purchasePermit.maxAmount) {
            revert BidExceedsMaxAmount(newBid.amount, purchasePermit.maxAmount);
        }

        PurchasePermitPayload memory payload = abi.decode(purchasePermit.payload, (PurchasePermitPayload));
        if (payload.forcedLockup && !newBid.lockup) {
            revert BidMustHaveLockup();
        }

        EntityState storage state = _entityStateByID[purchasePermit.saleSpecificEntityID];
                                                                                                                                       
                                                                                                                    
        if (state.refunded) {
            revert AlreadyRefunded(purchasePermit.saleSpecificEntityID);
        }

        Bid memory previousBid = state.currentBid;

        if (newBid.amount < previousBid.amount) {
            revert BidAmountCannotBeLowered(newBid.amount, previousBid.amount);
        }

        if (newBid.price < previousBid.price) {
            revert BidPriceCannotBeLowered(newBid.price, previousBid.price);
        }

        if (previousBid.lockup && !newBid.lockup) {
            revert BidLockupCannotBeUndone();
        }

        uint256 amountDelta = newBid.amount - previousBid.amount;

                                      
        address wallet = purchasePermit.wallet;
        _trackEntity(purchasePermit.saleSpecificEntityID, wallet);

                                         
        state.currentBid = newBid;
        state.bidTimestamp = uint32(block.timestamp);
        state.walletStates[wallet].committedAmountByToken[token] += amountDelta;

                                
        _totalCommittedAmountByToken[token] += amountDelta;

        emit BidPlaced(purchasePermit.saleSpecificEntityID, wallet, newBid);
        emit CommitmentIncreased(purchasePermit.saleSpecificEntityID, wallet, address(token), amountDelta);

        return amountDelta;
    }

                                            
                                                                                                                               
                                                                    
    function _validatePurchasePermit(PurchasePermitV3 memory permit, bytes calldata signature) internal view {
        if (permit.saleUUID != saleUUID) {
            revert InvalidSaleUUID(permit.saleUUID, saleUUID);
        }

        if (permit.expiresAt <= block.timestamp) {
            revert PurchasePermitExpired(permit.expiresAt, block.timestamp);
        }

        if (permit.wallet != msg.sender) {
            revert InvalidSender(msg.sender, permit.wallet);
        }

        address recoveredSigner = PurchasePermitV3Lib.recoverSigner(permit, signature);
        if (!hasRole(PURCHASE_PERMIT_SIGNER_ROLE, recoveredSigner)) {
            revert UnauthorizedSigner(recoveredSigner);
        }
    }

                                                                                                                           
    function openCancellation() external onlyRole(SALE_MANAGER_ROLE) onlyStage(Stage.Commitment) {
        _setStage(Stage.Cancellation);
    }

                                                                                                               
                                                                                                                              
    function cancelBid() external onlyStage(Stage.Cancellation) onlyUnpaused {
        bytes16 entityID = _entityIDByAddress[msg.sender];
        if (entityID == bytes16(0)) {
            revert WalletNotInitialized(msg.sender);
        }

        EntityState storage state = _entityStateByID[entityID];
        if (state.refunded) {
            revert AlreadyRefunded(entityID);
        }

                                                                         
        address[] memory wallets = state.wallets.values();
        uint256 numTokens = _paymentTokens.length;
        for (uint256 i = 0; i < wallets.length; i++) {
            WalletState storage walletState = state.walletStates[wallets[i]];
            for (uint256 j = 0; j < numTokens; j++) {
                IERC20 token = _paymentTokens[j];
                uint256 amount = walletState.committedAmountByToken[token];
                if (amount > 0) {
                    _reduceCommitment(entityID, wallets[i], token, amount);
                }
            }
        }
    }

                                                                                                    
                                                                                                        
                                                                                            
    function reduceCommitment(WalletTokenAmount[] calldata reductions)
        external
        onlyStage(Stage.Cancellation)
        onlyUnpaused
    {
        if (!reduceCommitmentEnabled) {
            revert ReduceCommitmentDisabled();
        }

        bytes16 entityID = _entityIDByAddress[msg.sender];
        if (entityID == bytes16(0)) {
            revert WalletNotInitialized(msg.sender);
        }

        EntityState storage state = _entityStateByID[entityID];
        if (state.refunded) {
            revert AlreadyRefunded(entityID);
        }

        for (uint256 i = 0; i < reductions.length; i++) {
            WalletTokenAmount calldata c = reductions[i];
            _reduceCommitment(entityID, c.wallet, IERC20(c.token), c.amount);
        }
    }

                                                                                                         
    function _reduceCommitment(bytes16 entityID, address wallet, IERC20 token, uint256 amount) internal {
        EntityState storage state = _entityStateByID[entityID];

        if (!state.wallets.contains(wallet)) {
            revert WalletNotAssociatedWithEntity(wallet, entityID);
        }

        if (!_isValidPaymentToken[token]) {
            revert InvalidPaymentToken(address(token));
        }

        if (amount == 0) {
            revert ZeroAmount();
        }

        WalletState storage walletState = state.walletStates[wallet];
        if (walletState.committedAmountByToken[token] < amount) {
            revert ReductionExceedsCommitment(
                entityID, wallet, address(token), amount, walletState.committedAmountByToken[token]
            );
        }

        walletState.committedAmountByToken[token] -= amount;
        walletState.cancelledAmountByToken[token] += amount;
        _totalCommittedAmountByToken[token] -= amount;
        _totalCancelledAmountByToken[token] += amount;
        state.currentBid.amount -= amount;

        if (state.currentBid.amount == 0) {
            state.refunded = true;
        }

        emit CommitmentReduced(entityID, wallet, address(token), amount);
        token.safeTransfer(wallet, amount);
    }

                                                                                                  
                                                                                                                       
    function openSettlement() external onlyRole(SALE_MANAGER_ROLE) onlyStages(Stage.Commitment, Stage.Cancellation) {
        _setStage(Stage.Settlement);
    }

                                                                                                    
                                                                                      
                                                                                                                                                                       
                                                         
                                                                                                                                                   
    function setAllocations(
        Allocation[] calldata allocations,
        bool allowOverwrite
    ) external onlyRole(SETTLER_ROLE) onlyStage(Stage.Settlement) {
        for (uint256 i = 0; i < allocations.length; i++) {
            _setAllocation(allocations[i], allowOverwrite);
        }
    }

                                                                                                                             
    function _setAllocation(Allocation calldata allocation, bool allowOverwrite) internal {
        EntityState storage entityState = _entityStateByID[allocation.saleSpecificEntityID];
        if (entityState.wallets.length() == 0) {
            revert EntityNotInitialized(allocation.saleSpecificEntityID);
        }
        if (entityState.refunded) {
            revert AlreadyRefunded(allocation.saleSpecificEntityID);
        }

                                                               
                                                                                                                                          
        if (!entityState.wallets.contains(allocation.wallet)) {
            revert WalletNotAssociatedWithEntity(allocation.wallet, allocation.saleSpecificEntityID);
        }

        IERC20 token = IERC20(allocation.token);
        if (!_isValidPaymentToken[token]) {
            revert InvalidPaymentToken(address(token));
        }

        WalletState storage walletState = entityState.walletStates[allocation.wallet];

                                                                
                                                                                                                                    
        if (walletState.committedAmountByToken[token] < allocation.acceptedAmount) {
            revert AllocationExceedsCommitment(
                allocation.saleSpecificEntityID,
                allocation.wallet,
                address(token),
                allocation.acceptedAmount,
                walletState.committedAmountByToken[token]
            );
        }

                                                                                           
        uint256 prevAcceptedAmountForToken = walletState.acceptedAmountByToken[token];
        if (prevAcceptedAmountForToken > 0) {
            if (!allowOverwrite) {
                revert AllocationAlreadySet(allocation.saleSpecificEntityID);
            }

                                   
            _totalAcceptedAmountByToken[token] -= prevAcceptedAmountForToken;
        }

                                
        _totalAcceptedAmountByToken[token] += allocation.acceptedAmount;

                           
        walletState.acceptedAmountByToken[token] = allocation.acceptedAmount;

        emit AllocationSet(
            allocation.saleSpecificEntityID, allocation.wallet, address(token), allocation.acceptedAmount
        );
    }

                                                                                                                                  
                                                                                                  
    function finalizeSettlement(uint256 expectedTotalAcceptedAmount)
        external
        onlyRole(SETTLEMENT_FINALIZER_ROLE)
        onlyStage(Stage.Settlement)
    {
        if (totalAcceptedAmount() != expectedTotalAcceptedAmount) {
            revert UnexpectedTotalAcceptedAmount(totalAcceptedAmount(), expectedTotalAcceptedAmount);
        }

        _setStage(Stage.Done);
    }

                                                                  
                                                                                                                       
                                                                                                                                      
                                                  
                                                                                                                                                              
    function processRefunds(
        bytes16[] calldata entityIDs,
        bool skipAlreadyRefunded
    ) external onlyRole(REFUNDER_ROLE) onlyStage(Stage.Done) {
        for (uint256 i = 0; i < entityIDs.length; i++) {
            EntityState storage state = _entityStateByID[entityIDs[i]];
            if (skipAlreadyRefunded && state.refunded) {
                emit RefundedEntitySkipped(entityIDs[i]);
                continue;
            }

            _refund(entityIDs[i]);
        }
    }

                                                                              
                                                                                                                                    
                                                                                                    
    function claimRefund() external onlyStage(Stage.Done) onlyUnpaused {
        if (!claimRefundEnabled) {
            revert ClaimRefundDisabled();
        }

        bytes16 entityID = _entityIDByAddress[msg.sender];
        if (entityID == bytes16(0)) {
            revert WalletNotInitialized(msg.sender);
        }

        _refund(entityID);
    }

                                                                   
                                                                                      
                                                                                                                           
    function _refund(bytes16 entityID) internal {
        EntityState storage state = _entityStateByID[entityID];
        if (state.wallets.length() == 0) {
            revert EntityNotInitialized(entityID);
        }
        if (state.refunded) {
            revert AlreadyRefunded(entityID);
        }
        state.refunded = true;

        address[] memory wallets = state.wallets.values();
        uint256 numTokens = _paymentTokens.length;

        uint256 entityTotalRefundAmount = 0;
        for (uint256 i = 0; i < wallets.length; i++) {
            WalletState storage walletState = state.walletStates[wallets[i]];
            for (uint256 j = 0; j < numTokens; j++) {
                IERC20 token = _paymentTokens[j];
                uint256 refundAmount =
                    walletState.committedAmountByToken[token] - walletState.acceptedAmountByToken[token];

                                    
                if (refundAmount == 0) {
                    continue;
                }

                                            
                entityTotalRefundAmount += refundAmount;
                _totalRefundedAmountByToken[token] += refundAmount;
                emit WalletRefunded(entityID, wallets[i], address(token), refundAmount);

                                                                                                                 
                                                       
                                                                                                                
                                                                                                                    
                                                                       
                token.safeTransfer(wallets[i], refundAmount);
            }
        }

        emit EntityRefunded(entityID, entityTotalRefundAmount);
    }

                                                                                                     
                                                                                                                            
                                                   
                                             
    function withdrawPartial(IERC20 token, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) onlyStage(Stage.Done) {
        _withdrawPartial(token, amount);
    }

                                                                                                 
                                                                       
    function withdraw() external onlyRole(DEFAULT_ADMIN_ROLE) onlyStage(Stage.Done) {
        for (uint256 i = 0; i < _paymentTokens.length; i++) {
            IERC20 token = _paymentTokens[i];
            uint256 available = _totalAcceptedAmountByToken[token] - _withdrawnAmountByToken[token];
            if (available > 0) {
                _withdrawPartial(token, available);
            }
        }
    }

                                                                                                
                                                   
                                             
    function _withdrawPartial(IERC20 token, uint256 amount) internal {
        if (!_isValidPaymentToken[token]) {
            revert InvalidPaymentToken(address(token));
        }

        uint256 available = _totalAcceptedAmountByToken[token] - _withdrawnAmountByToken[token];
        if (amount > available) {
            revert WithdrawalExceedsAvailable(address(token), amount, available);
        }

        _withdrawnAmountByToken[token] += amount;
        emit ProceedsWithdrawn(proceedsReceiver, address(token), amount);

        token.safeTransfer(proceedsReceiver, amount);
    }

                                                                            
    function setProceedsReceiver(address newProceedsReceiver) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newProceedsReceiver == address(0)) {
            revert ZeroAddress();
        }

        address previousReceiver = proceedsReceiver;
        proceedsReceiver = newProceedsReceiver;
        emit ProceedsReceiverChanged(previousReceiver, newProceedsReceiver);
    }

                                                                                         
    function setClaimRefundEnabled(bool enabled) external onlyRole(SALE_MANAGER_ROLE) {
        claimRefundEnabled = enabled;
        emit ClaimRefundEnabledChanged(enabled);
    }

                                                                                             
    function setReduceCommitmentEnabled(bool enabled) external onlyRole(SALE_MANAGER_ROLE) {
        reduceCommitmentEnabled = enabled;
        emit ReduceCommitmentEnabledChanged(enabled);
    }

                                                                                               
                                                
    function setMaxWalletsPerEntity(uint8 max) external onlyRole(SALE_MANAGER_ROLE) {
        if (max == 0) {
            revert ZeroMaxWalletsPerEntity();
        }
        uint8 previousMax = maxWalletsPerEntity;
        maxWalletsPerEntity = max;
        emit MaxWalletsPerEntityChanged(previousMax, max);
    }

                                
                                                                 
    function pause() external onlyRole(PAUSER_ROLE) {
        paused = true;
        emit PausedStateChanged(true);
    }

                                                
                                                                
    function setPaused(bool isPaused) external onlyRole(SALE_MANAGER_ROLE) {
        paused = isPaused;
        emit PausedStateChanged(isPaused);
    }

                                                               
                                                              
    function _setStage(Stage newStage) internal {
        emit StageChanged(stage, newStage);
        stage = newStage;
    }

                                           
                                                                           
                                                                                    
    function unsafeSetStage(Stage newStage) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setStage(newStage);
    }

                                                                                  
    function numEntities() public view returns (uint256) {
        return _entityIDs.length;
    }

                                                       
    function entityAt(uint256 index) public view returns (bytes16) {
        return _entityIDs[index];
    }

                                                                
    function entitiesIn(uint256 from, uint256 to) external view returns (bytes16[] memory) {
        bytes16[] memory ids = new bytes16[](to - from);
        for (uint256 i = from; i < to; i++) {
            ids[i - from] = entityAt(i);
        }
        return ids;
    }

    struct WalletStateView {
        address addr;
        bytes16 entityID;
        TokenAmount[] committedAmountByToken;
        TokenAmount[] cancelledAmountByToken;
        TokenAmount[] acceptedAmountByToken;
    }

    function _walletStateViewByAddress(address addr) internal view returns (WalletStateView memory) {
        bytes16 entityID = _entityIDByAddress[addr];
        if (entityID == bytes16(0)) {
            revert WalletNotInitialized(addr);
        }

        EntityState storage state = _entityStateByID[entityID];
        return WalletStateView({
            addr: addr,
            entityID: entityID,
            committedAmountByToken: _toTokenAmounts(state.walletStates[addr].committedAmountByToken),
            cancelledAmountByToken: _toTokenAmounts(state.walletStates[addr].cancelledAmountByToken),
            acceptedAmountByToken: _toTokenAmounts(state.walletStates[addr].acceptedAmountByToken)
        });
    }

    function walletStatesByAddresses(address[] memory addrs) public view returns (WalletStateView[] memory) {
        WalletStateView[] memory states = new WalletStateView[](addrs.length);
        for (uint256 i = 0; i < addrs.length; i++) {
            states[i] = _walletStateViewByAddress(addrs[i]);
        }
        return states;
    }

    struct EntityStateView {
        bytes16 entityID;
        uint32 bidTimestamp;
        bool refunded;
        Bid currentBid;
        WalletStateView[] walletStates;
    }

                                               
    function _entityStateViewByID(bytes16 entityID) internal view returns (EntityStateView memory) {
        EntityState storage state = _entityStateByID[entityID];
        address[] memory wallets = state.wallets.values();

        return EntityStateView({
            entityID: entityID,
            bidTimestamp: state.bidTimestamp,
            refunded: state.refunded,
            currentBid: state.currentBid,
            walletStates: walletStatesByAddresses(wallets)
        });
    }

                                                         
    function entityStatesByIDs(bytes16[] calldata entityIDs) external view returns (EntityStateView[] memory) {
        EntityStateView[] memory states = new EntityStateView[](entityIDs.length);
        for (uint256 i = 0; i < entityIDs.length; i++) {
            states[i] = _entityStateViewByID(entityIDs[i]);
        }
        return states;
    }

                                                                        
    function entityStatesIn(uint256 from, uint256 to) external view returns (EntityStateView[] memory) {
        EntityStateView[] memory states = new EntityStateView[](to - from);
        for (uint256 i = from; i < to; i++) {
            states[i - from] = _entityStateViewByID(entityAt(i));
        }
        return states;
    }

                                                                                        
                                                                      
                                                                                           
                                                                                             
                                                                            
    function numCommitments() external view returns (uint256) {
        return _entityIDs.length;
    }

                                                                         
                                                                                     
    function readCommitmentDataAt(uint256 index) public view returns (CommitmentData memory) {
        bytes16 entityID = _entityIDs[index];
        EntityState storage state = _entityStateByID[entityID];

        address[] memory wallets = state.wallets.values();
        uint256 numTokens = _paymentTokens.length;

                                        
                                                                       
        uint256 numWalletTokenPairs = wallets.length * numTokens;
        WalletTokenAmount[] memory committedAmounts = new WalletTokenAmount[](numWalletTokenPairs);

        uint256 idx = 0;
        for (uint256 i = 0; i < wallets.length; i++) {
            WalletState storage walletState = state.walletStates[wallets[i]];
            for (uint256 j = 0; j < numTokens; j++) {
                IERC20 token = _paymentTokens[j];
                committedAmounts[idx] = WalletTokenAmount({
                    wallet: wallets[i], token: address(token), amount: walletState.committedAmountByToken[token]
                });
                idx++;
            }
        }

        return CommitmentData({
            commitmentID: bytes32(entityID),
            saleSpecificEntityID: entityID,
            timestamp: state.bidTimestamp,
            price: state.currentBid.price,
            lockup: state.currentBid.lockup,
            refunded: state.refunded,
            amounts: committedAmounts,
            extraData: hex""
        });
    }

                                                                              
                                                                            
                                                                                                   
                                                                                                    
                                                                                             
                                                                                 
                                                           
                                              
    function readCommitmentDataIn(uint256 from, uint256 to) public view returns (CommitmentData[] memory) {
        CommitmentData[] memory commitmentData = new CommitmentData[](to - from);
        for (uint256 i = from; i < to; i++) {
            commitmentData[i - from] = readCommitmentDataAt(i);
        }
        return commitmentData;
    }

                                                                           
                                                                                  
                                                                                                  
                                                                           
    function numEntityAllocations() external view returns (uint256) {
        return _entityIDs.length;
    }

                                                                         
                                                                                        
                                                                                           
                                                                               
                                                                                     
    function readEntityAllocationDataAt(uint256 index) public view returns (EntityAllocationData memory) {
        bytes16 entityID = _entityIDs[index];

        EntityState storage state = _entityStateByID[entityID];
        address[] memory wallets = state.wallets.values();

        uint256 numWalletTokenPairs = wallets.length * _paymentTokens.length;
        WalletTokenAmount[] memory amounts = new WalletTokenAmount[](numWalletTokenPairs);
        uint256 idx = 0;
        for (uint256 i = 0; i < wallets.length; i++) {
            for (uint256 j = 0; j < _paymentTokens.length; j++) {
                amounts[idx] = WalletTokenAmount({
                    wallet: wallets[i],
                    token: address(_paymentTokens[j]),
                    amount: state.walletStates[wallets[i]].acceptedAmountByToken[_paymentTokens[j]]
                });
                idx++;
            }
        }

        return EntityAllocationData({saleSpecificEntityID: entityID, acceptedAmounts: amounts});
    }

                                                                                     
                                                                                        
                                                                           
                                                                                             
                                                                                 
                                                           
                                              
    function readEntityAllocationDataIn(uint256 from, uint256 to) public view returns (EntityAllocationData[] memory) {
        EntityAllocationData[] memory entityAllocationData = new EntityAllocationData[](to - from);
        for (uint256 i = from; i < to; i++) {
            entityAllocationData[i - from] = readEntityAllocationDataAt(i);
        }
        return entityAllocationData;
    }

                                                                        
                                                                                             
    function recoverTokens(IERC20 token, uint256 amount, address to) external onlyRole(TOKEN_RECOVERER_ROLE) {
        emit TokensRecovered(address(token), amount, to);
        token.safeTransfer(to, amount);
    }

                                                             
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(AccessControlEnumerableUpgradeable)
        returns (bool)
    {
        return interfaceId == type(ICommitmentDataReader).interfaceId
            || interfaceId == type(ITotalCommitmentsReader).interfaceId
            || interfaceId == type(IEntityAllocationDataReader).interfaceId
            || interfaceId == type(ITotalAllocationsReader).interfaceId
            || interfaceId == type(IOffchainSettlement).interfaceId || super.supportsInterface(interfaceId);
    }

                                                                    
    modifier onlyStage(Stage want) {
        _onlyStage(want);
        _;
    }

    function _onlyStage(Stage want) private view {
        Stage s = stage;
        if (s != want) {
            Stage[] memory wanted = new Stage[](1);
            wanted[0] = want;
            revert InvalidStage(s, wanted);
        }
    }

                                                                            
    modifier onlyStages(Stage want1, Stage want2) {
        _onlyStages(want1, want2);
        _;
    }

    function _onlyStages(Stage want1, Stage want2) private view {
        Stage s = stage;
        if (s != want1 && s != want2) {
            Stage[] memory wanted = new Stage[](2);
            wanted[0] = want1;
            wanted[1] = want2;
            revert InvalidStage(s, wanted);
        }
    }

                                                          
    modifier onlyUnpaused() {
        _onlyUnpaused();
        _;
    }

    function _onlyUnpaused() private view {
        if (paused) {
            revert SalePaused();
        }
    }

                                                                                          
    function _sumByToken(mapping(IERC20 => uint256) storage amounts) private view returns (uint256) {
        uint256 total = 0;
        uint256 numTokens = _paymentTokens.length;
        for (uint256 i = 0; i < numTokens; i++) {
            total += amounts[_paymentTokens[i]];
        }
        return total;
    }

                                                                                                             
    function _toTokenAmounts(mapping(IERC20 => uint256) storage amounts) private view returns (TokenAmount[] memory) {
        uint256 numTokens = _paymentTokens.length;
        TokenAmount[] memory arr = new TokenAmount[](numTokens);
        for (uint256 i = 0; i < numTokens; i++) {
            arr[i] = TokenAmount({token: address(_paymentTokens[i]), amount: amounts[_paymentTokens[i]]});
        }
        return arr;
    }
}
