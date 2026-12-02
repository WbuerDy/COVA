                                    
pragma solidity 0.8.28;

import {IUnderlyingVault} from "./interfaces/IUnderlyingVault.sol";
import {IPassthroughVault, IPassthroughVaultFactory} from "./interfaces/IPassthroughVault.sol";
import {QueuePosition, QueueLib} from "./libraries/QueueLib.sol";

import {MathLib} from "protocol/misc/libraries/MathLib.sol";
import {SafeTransferLib} from "protocol/misc/libraries/SafeTransferLib.sol";
import {IERC7714} from "protocol/misc/interfaces/IERC7540.sol";

                            
                                                                            
   
                                                                                           
                                                     
   
                                                                                             
                                                                                           
   
                                                                                
   
                                                                                                 
                                                                                       
                                                              
   
                                                                                         
                                                                                                  
                                                         
contract PassthroughVault is IPassthroughVault {
    using MathLib for *;
    using QueueLib for QueuePosition;

    address public immutable asset;
    address public immutable share;
    bool public immutable claimForAll;
    bool public immutable asyncDeposit;
    IERC7714 public immutable memberlist;
    IUnderlyingVault public immutable vault;

    uint128 public totalDepositClaimed;
    uint128 public totalRedeemClaimed;
    uint128 public cumulativeDepositRequested;
    uint128 public cumulativeRedeemRequested;
    mapping(address => QueuePosition) public depositPosition;
    mapping(address => QueuePosition) public redeemPosition;

    constructor(address vault_, address memberlist_, bool asyncDeposit_, bool claimForAll_) {
        vault = IUnderlyingVault(vault_);
        asset = IUnderlyingVault(vault_).asset();
        share = IUnderlyingVault(vault_).share();
        memberlist = IERC7714(memberlist_);
        asyncDeposit = asyncDeposit_;
        claimForAll = claimForAll_;

        SafeTransferLib.safeApprove(asset, vault_, type(uint256).max);
    }

    modifier permissioned(address controller) {
        require(isPermissioned(controller), NotMember());
        _;
    }

                                                                                                    
                       
                                                                                                    

                                     
    function requestDeposit(uint256 assets, address controller, address owner)
        external
        permissioned(controller)
        returns (uint256)
    {
        require(owner == msg.sender, InvalidOwner());
        require(asyncDeposit, AsyncDepositDisabled());
        require(controller == msg.sender, InvalidController());

        uint128 assets_ = assets.toUint128();
        SafeTransferLib.safeTransferFrom(asset, owner, address(this), assets_);

                                                                                          
                                                                         
        uint128 claimable = depositPosition[controller].claimable(_getCumulativeDepositSettled());
        if (claimable > 0) _claimDeposit(claimable, controller, controller);

        cumulativeDepositRequested = depositPosition[controller].enqueue(assets_, cumulativeDepositRequested);
        vault.requestDeposit(assets_, address(this), address(this));

        emit DepositRequest(controller, owner, 0, msg.sender, assets_);
        return 0;
    }

                                     
    function deposit(uint256 assets, address receiver) external permissioned(msg.sender) returns (uint256 shares) {
        shares = deposit(assets, receiver, msg.sender);
    }

                                     
    function deposit(uint256 assets, address receiver, address controller)
        public
        permissioned(controller)
        returns (uint256 shares)
    {
        require(controller == msg.sender || claimForAll && controller == receiver, InvalidController());

        if (asyncDeposit) {
            uint128 claimable = depositPosition[controller].claimable(_getCumulativeDepositSettled());
            require(claimable > 0, InsufficientClaimable());
            uint128 actualAssets =
                assets == type(uint256).max ? claimable : MathLib.min(assets, uint256(claimable)).toUint128();
            shares = _claimDeposit(actualAssets, receiver, controller);
        } else {
            uint128 assets_ = assets.toUint128();
            SafeTransferLib.safeTransferFrom(asset, msg.sender, address(this), assets_);
            shares = vault.deposit(assets_, address(this));
            SafeTransferLib.safeTransfer(share, receiver, shares);

            emit Deposit(msg.sender, receiver, assets_, shares);
        }
    }

                                     
    function pendingDepositRequest(uint256, address controller) external view returns (uint256) {
        if (!asyncDeposit) return 0;
        uint128 settled = _getCumulativeDepositSettled();
        return depositPosition[controller].pending - depositPosition[controller].claimable(settled);
    }

                                     
    function claimableDepositRequest(uint256, address controller) external view returns (uint256) {
        if (!asyncDeposit) return 0;
        return depositPosition[controller].claimable(_getCumulativeDepositSettled());
    }

                                     
    function maxDeposit(address controller) external view returns (uint256) {
        if (depositPosition[controller].pending > 0) {
            return depositPosition[controller].claimable(_getCumulativeDepositSettled());
        }
        if (!asyncDeposit) return vault.maxDeposit(address(this));
        return 0;
    }

                                     
    function previewDeposit(uint256 assets) external view returns (uint256) {
        return vault.previewDeposit(assets);
    }

    function _claimDeposit(uint128 assets, address receiver, address controller) internal returns (uint128 shares) {
        depositPosition[controller].claim(assets);
        totalDepositClaimed += assets;

                                                                                                   
                                                      
        uint256 sharesOut = vault.deposit(assets, address(this), address(this));
        if (sharesOut > 0) SafeTransferLib.safeTransfer(share, receiver, sharesOut);
        shares = sharesOut.toUint128();

        emit Deposit(msg.sender, receiver, assets, sharesOut);
    }

    function _getCumulativeDepositSettled() internal view returns (uint128) {
        return vault.maxDeposit(address(this)).toUint128() + totalDepositClaimed;
    }

                                                                                                    
                      
                                                                                                    

                                     
                                                                                                                    
    function requestRedeem(uint256 shares, address controller, address owner)
        external
        permissioned(controller)
        returns (uint256)
    {
        require(owner == msg.sender, InvalidOwner());
        require(controller == msg.sender, InvalidController());

        uint128 shares_ = shares.toUint128();
        SafeTransferLib.safeTransferFrom(share, owner, address(this), shares_);

                                                                                          
                                                                            
        uint128 claimable = redeemPosition[controller].claimable(_getCumulativeRedeemSettled());
        if (claimable > 0) _redeem(claimable, controller, controller);

        cumulativeRedeemRequested = redeemPosition[controller].enqueue(shares_, cumulativeRedeemRequested);
        vault.requestRedeem(shares_, address(this), address(this));

        emit RedeemRequest(controller, owner, 0, msg.sender, shares_);
        return 0;
    }

                                     
    function redeem(uint256 shares, address receiver, address controller)
        external
        permissioned(controller)
        returns (uint256 assets)
    {
        require(controller == msg.sender || claimForAll && controller == receiver, InvalidController());

        uint256 claimable = redeemPosition[controller].claimable(_getCumulativeRedeemSettled());
        require(claimable > 0, InsufficientClaimable());

        uint256 actualShares = shares == type(uint256).max ? claimable : MathLib.min(shares, claimable);
        assets = _redeem(actualShares.toUint128(), receiver, controller);
    }

                                     
    function pendingRedeemRequest(uint256, address controller) external view returns (uint256) {
        uint128 settled = _getCumulativeRedeemSettled();
        return redeemPosition[controller].pending - redeemPosition[controller].claimable(settled);
    }

                                     
    function claimableRedeemRequest(uint256, address controller) external view returns (uint256) {
        return redeemPosition[controller].claimable(_getCumulativeRedeemSettled());
    }

                                     
    function maxRedeem(address controller) external view returns (uint256) {
        return redeemPosition[controller].claimable(_getCumulativeRedeemSettled());
    }

    function _redeem(uint128 shares, address receiver, address controller) internal returns (uint128 assets) {
        redeemPosition[controller].claim(shares);
        totalRedeemClaimed += shares;

                                                                                                   
                                                      
        uint256 grossAssets = vault.redeem(shares, address(this), address(this));
        if (grossAssets > 0) SafeTransferLib.safeTransfer(asset, receiver, grossAssets);
        assets = grossAssets.toUint128();

        emit Withdraw(msg.sender, receiver, controller, assets, shares);
    }

    function _getCumulativeRedeemSettled() internal view returns (uint128) {
        return vault.maxRedeem(address(this)).toUint128() + totalRedeemClaimed;
    }

                                                                                                    
               
                                                                                                    

                                     
    function totalAssets() external view returns (uint256) {
        return vault.totalAssets();
    }

                                     
    function convertToShares(uint256 assets) external view returns (uint256) {
        return vault.convertToShares(assets);
    }

                                     
    function convertToAssets(uint256 shares_) external view returns (uint256) {
        return vault.convertToAssets(shares_);
    }

                                                                                                    
               
                                                                                                    

                            
    function isPermissioned(address controller) public view returns (bool) {
        return address(memberlist) == address(0) || memberlist.isPermissioned(controller);
    }
}

contract PassthroughVaultFactory is IPassthroughVaultFactory {
                                            
    function newVault(address vault, address memberlist, bool asyncDeposit, bool claimForAll)
        external
        returns (IPassthroughVault)
    {
        bytes32 salt = keccak256(abi.encode(vault, memberlist, asyncDeposit, claimForAll));
        return new PassthroughVault{salt: salt}(vault, memberlist, asyncDeposit, claimForAll);
    }

                                            
    function getVaultAddress(address vault, address memberlist, bool asyncDeposit, bool claimForAll)
        external
        view
        returns (address)
    {
        bytes32 salt = keccak256(abi.encode(vault, memberlist, asyncDeposit, claimForAll));
        bytes32 initcodeHash = keccak256(
            abi.encodePacked(
                type(PassthroughVault).creationCode, abi.encode(vault, memberlist, asyncDeposit, claimForAll)
            )
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initcodeHash)))));
    }
}
