                               
pragma solidity 0.8.24;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IBascule} from "../bascule/interfaces/IBascule.sol";
import {INativeLBTC} from "./interfaces/INativeLBTC.sol";
import {INotaryConsortium} from "../consortium/INotaryConsortium.sol";
import {IAssetRouter} from "./interfaces/IAssetRouter.sol";
import {Actions} from "../libs/Actions.sol";
import {Assert} from "./libraries/Assert.sol";
import {BaseLBTC} from "./BaseLBTC.sol";

   
                                                
                          
                                                                
                                                 
   
contract NativeLBTC is INativeLBTC, BaseLBTC {
                                                                          
    struct NativeLBTCStorage {
                                   
        address consortium;
                                                  
        uint64 __removed__burnCommission;
                                                        
        bool __removed__isWithdrawalsEnabled;
                           
        address treasury;
                           
        IBascule bascule;
                            
                                        
        string __removed__name;
                                          
        string __removed__symbol;
                                               
        uint256 __removed__dustFeeRate;
                                              
        uint256 __removed__maximumFee;
        mapping(bytes32 => bool) usedPayloads;                              
        IAssetRouter assetRouter;
    }

                                                                                                                   
    bytes32 private constant NATIVE_LBTC_STORAGE_LOCATION =
        0xb773c428c0cecc1b857b133b10e11481edd580cedc90e62754fff20b7c0d6000;

    bytes32 public constant CLAIMER_ROLE = keccak256("CLAIMER_ROLE");

                                                                                                                            
                                                    
    constructor() {
        _disableInitializers();
    }

                       

    function initialize(
        address consortium_,
        address treasury_,
        string calldata name_,
        string calldata symbol_,
        address initialOwner,
        uint48 initialOwnerDelay
    ) external initializer {
        __AccessControlDefaultAdminRules_init(initialOwnerDelay, initialOwner);

        __ERC20_init("", "");
        __ERC20Pausable_init();

        __ReentrancyGuard_init();
        __ERC20Permit_init(name_);

        __NativeLBTC_init(name_, symbol_, consortium_, treasury_);
    }

                                

    function toggleRedeemsForBtc() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _getNativeLBTCStorage().assetRouter.toggleRedeem();
    }

    function changeNameAndSymbol(
        string calldata name_,
        string calldata symbol_
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeNameAndSymbol(name_, symbol_);
    }

    function changeConsortium(
        address newVal
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeConsortium(newVal);
    }

    function changeTreasuryAddress(
        address newValue
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeTreasury(newValue);
    }

       
                                                             
                                                           
                                     
      
                                      
       
    function changeBascule(
        address newVal
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeBascule(newVal);
    }

    function changeAssetRouter(
        address newVal
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeAssetRouter(newVal);
    }

    function changeRedeemFee(
        uint256 newVal
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeRedeemFee(newVal);
    }

    function changeRedeemForBtcMinAmount(
        uint256 newVal
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _changeRedeemForBtcMinAmount(newVal);
    }

                   

                                                                                         
                                                                                                
    function getMintFee() external view returns (uint256) {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        if (address($.assetRouter) == address(0)) {
            revert AssetRouterNotSet();
        }
        return IAssetRouter($.assetRouter).maxMintCommission(address(this));
    }

                                                                                                 
                                                                                                           
                                                                         
                                                           
                                                                                                     
                                                                                          
    function calcUnstakeRequestAmount(
        bytes calldata scriptPubkey,
        uint256 amount
    ) external view returns (uint256 amountAfterFee, bool isAboveDust) {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        return
            $.assetRouter.calcUnstakeRequestAmount(
                address(this),
                scriptPubkey,
                amount
            );
    }

    function consortium() external view virtual returns (address) {
        return _getNativeLBTCStorage().consortium;
    }

    function getAssetRouter() external view override returns (address) {
        return address(_getNativeLBTCStorage().assetRouter);
    }

                                                                     
                                                                                  
                                              
    function decimals() public view virtual override returns (uint8) {
        return 8;
    }

    function isNative() public pure returns (bool) {
        return true;
    }

    function isRedeemsEnabled() public view override returns (bool) {
        (, , bool isRedeemEnabled) = _getNativeLBTCStorage()
            .assetRouter
            .tokenConfig(address(this));
        return isRedeemEnabled;
    }

    function getTreasury() public view override returns (address) {
        return _getNativeLBTCStorage().treasury;
    }

    function toNativeCommission() public view returns (uint64) {
        return
            _getNativeLBTCStorage().assetRouter.toNativeCommission(
                address(this)
            );
    }

    function getRedeemFee() public view override returns (uint256) {
        (uint256 redeemFee, , ) = _getNativeLBTCStorage()
            .assetRouter
            .tokenConfig(address(this));
        return redeemFee;
    }

    function getRedeemForBtcMinAmount() public view returns (uint256) {
        (, uint256 redeemForBtcMinAmount, ) = _getNativeLBTCStorage()
            .assetRouter
            .tokenConfig(address(this));
        return redeemForBtcMinAmount;
    }

                                                                                  
                                                                             
    function Bascule() external view returns (IBascule) {
        return _getNativeLBTCStorage().bascule;
    }

                        

       
                                                       
                                       
                                                     
                                                
       
    function mint(
        address to,
        uint256 amount
    ) external override onlyRole(MINTER_ROLE) whenMintBurnAllowed {
        _mintWithLimit(to, amount);
    }

       
                                         
                                         
                                                      
                                                
       
    function batchMint(
        address[] calldata to,
        uint256[] calldata amount
    ) external onlyRole(MINTER_ROLE) whenMintBurnAllowed {
        _batchMintWithLimit(to, amount);
    }

       
                                                           
                                                        
                                                                  
       
    function mintV1(
        bytes calldata rawPayload,
        bytes calldata proof
    ) public nonReentrant whenMintBurnAllowed {
        _mint(rawPayload, proof);
    }

       
                                                               
                                                      
                                                                    
       
    function batchMintV1(
        bytes[] calldata payload,
        bytes[] calldata proof
    ) external whenMintBurnAllowed {
        Assert.equalLength(payload.length, proof.length);

        for (uint256 i; i < payload.length; ++i) {
                                                                                  
            bytes32 payloadHash = sha256(payload[i]);
            if (_getNativeLBTCStorage().usedPayloads[payloadHash]) {
                emit BatchMintSkipped(payloadHash, payload[i]);
                continue;
            }

            mintV1(payload[i], proof[i]);
        }
    }

       
                                                                  
                                                                                     
                                           
                                                                  
                                                                        
                                                              
       
    function mintV1WithFee(
        bytes calldata mintPayload,
        bytes calldata proof,
        bytes calldata feePayload,
        bytes calldata userSignature
    ) external onlyRole(CLAIMER_ROLE) whenMintBurnAllowed {
        _mintWithFee(mintPayload, proof, feePayload, userSignature);
    }

       
                                                                        
                                            
                                                                    
                                                                         
                                                                
       
    function batchMintV1WithFee(
        bytes[] calldata mintPayload,
        bytes[] calldata proof,
        bytes[] calldata feePayload,
        bytes[] calldata userSignature
    ) external onlyRole(CLAIMER_ROLE) whenMintBurnAllowed {
        Assert.equalLength(mintPayload.length, proof.length);
        Assert.equalLength(mintPayload.length, feePayload.length);
        Assert.equalLength(mintPayload.length, userSignature.length);

        for (uint256 i; i < mintPayload.length; ++i) {
                                                                                  
            bytes32 payloadHash = sha256(mintPayload[i]);
            if (_getNativeLBTCStorage().usedPayloads[payloadHash]) {
                emit BatchMintSkipped(payloadHash, mintPayload[i]);
                continue;
            }

            _mintWithFee(
                mintPayload[i],
                proof[i],
                feePayload[i],
                userSignature[i]
            );
        }
    }

       
                                                                                                   
      
                                                  
                                                 
       
    function redeemForBtc(
        bytes calldata scriptPubkey,
        uint256 amount
    ) external whenMintBurnAllowed {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        if (address($.assetRouter) == address(0)) {
            revert AssetRouterNotSet();
        }
        $.assetRouter.redeemForBtc(
            address(_msgSender()),
            address(this),
            scriptPubkey,
            amount
        );
    }

                                                  
                                                                     
    function burn(uint256 amount) external whenMintBurnAllowed {
        _burn(_msgSender(), amount);
    }

                                                                       
                                                               
                                                   
    function burn(
        address from,
        uint256 amount
    ) external override onlyRole(MINTER_ROLE) whenMintBurnAllowed {
        _burn(from, amount);
    }

                             

    function __NativeLBTC_init(
        string memory name_,
        string memory symbol_,
        address consortium_,
        address treasury
    ) internal onlyInitializing {
        _changeNameAndSymbol(name_, symbol_);
        _changeConsortium(consortium_);
        _changeTreasury(treasury);
    }

    function _mint(bytes calldata rawPayload, bytes calldata proof) internal {
        _mintV1(rawPayload, proof);
    }

    function _mintV1(
        bytes calldata rawPayload,
        bytes calldata proof
    ) internal returns (address, uint256) {
        Assert.selector(rawPayload, Actions.DEPOSIT_BTC_ACTION_V1);
        Actions.DepositBtcActionV1 memory action = Actions.depositBtcV1(
            rawPayload[4:]
        );

        _validateAndMint(action.recipient, action.amount, rawPayload, proof);
        return (action.recipient, action.amount);
    }

                                                                                               
                                                                                             
                                                                                                 
    function _mintWithFee(
        bytes calldata mintPayload,
        bytes calldata proof,
        bytes calldata feePayload,
        bytes calldata userSignature
    ) internal {
        (address recipient, uint256 amount) = _mintV1(mintPayload, proof);

        Assert.selector(feePayload, Actions.FEE_APPROVAL_ACTION);
        Actions.FeeApprovalAction memory feeAction = Actions.feeApproval(
            feePayload[4:]
        );

        uint256 maxFee = _getMaxFee();
        address treasury = _getTreasury();
        uint256 fee = Math.min(maxFee, feeAction.fee);

        if (fee >= amount) {
            revert FeeGreaterThanAmount();
        }

        {
            bytes32 digest = _hashTypedDataV4(
                keccak256(
                    abi.encode(
                        Actions.FEE_APPROVAL_EIP712_ACTION,
                        block.chainid,
                        feeAction.fee,
                        feeAction.expiry
                    )
                )
            );

            Assert.feeApproval(digest, recipient, userSignature);
        }

        if (fee > 0) {
            _transfer(recipient, treasury, fee);
        }

        emit FeeCharged(fee, userSignature);
    }

    function _validateAndMint(
        address recipient,
        uint256 amountToMint,
        bytes calldata payload,
        bytes calldata proof
    ) internal {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();

                                                          
                                                                   
        bytes32 payloadHash = sha256(payload);
        bytes32 legacyHash = keccak256(payload[4:]);                                            
        if ($.usedPayloads[payloadHash]) {
            revert PayloadAlreadyUsed();
        }
        INotaryConsortium($.consortium).checkProof(payloadHash, proof);
        $.usedPayloads[payloadHash] = true;

                                          
        _confirmDeposit($, legacyHash, amountToMint);

                                                                             
        _consumeMinterLimit(address(this), amountToMint);
        _mint(recipient, amountToMint);

        emit MintProofConsumed(recipient, payloadHash, payload);
    }

       
                                                                            
                                   
                                                     
                                           
       
    function _confirmDeposit(
        NativeLBTCStorage storage $,
        bytes32 depositID,
        uint256 amount
    ) internal {
        IBascule bascule = $.bascule;
        if (address(bascule) != address(0)) {
            bascule.validateWithdrawal(depositID, amount);
        }
    }

                     
    function _changeConsortium(address newVal) internal {
        Assert.zeroAddress(newVal);
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        emit ConsortiumChanged($.consortium, newVal);
        $.consortium = newVal;
    }

    function _changeBascule(address newVal) internal {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        emit BasculeChanged(address($.bascule), newVal);
        $.bascule = IBascule(newVal);
    }

                                
    function _changeTreasury(address newValue) internal {
        Assert.zeroAddress(newValue);
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        address prevValue = $.treasury;
        $.treasury = newValue;
        emit TreasuryAddressChanged(prevValue, newValue);
    }

                                                   
    function _changeAssetRouter(address newVal) internal {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        address prevValue = address($.assetRouter);
        $.assetRouter = IAssetRouter(newVal);
        emit AssetRouterChanged(prevValue, newVal);
    }

    function _changeRedeemFee(uint256 newVal) internal {
        _getNativeLBTCStorage().assetRouter.changeRedeemFee(newVal);
    }

    function _changeRedeemForBtcMinAmount(uint256 newVal) internal {
        _getNativeLBTCStorage().assetRouter.changeRedeemForBtcMinAmount(newVal);
    }

    function _getNativeLBTCStorage()
        private
        pure
        returns (NativeLBTCStorage storage $)
    {
        assembly {
            $.slot := NATIVE_LBTC_STORAGE_LOCATION
        }
    }

    function _getMaxFee() internal view virtual returns (uint256) {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        if (address($.assetRouter) == address(0)) {
            revert AssetRouterNotSet();
        }
        return $.assetRouter.maxMintCommission(address(this));
    }

    function _getTreasury() internal view virtual returns (address) {
        NativeLBTCStorage storage $ = _getNativeLBTCStorage();
        return $.treasury;
    }
}
