                                    
pragma solidity ^0.8.18;

import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC4626} from "@openzeppelin/contracts/interfaces/IERC4626.sol";

import {IVault} from "@yearn-vaults/interfaces/IVault.sol";
import {Authorized} from "./periphery/Authorized.sol";

   
                           
                
          
                                                                         
                                                                       
                                                                                  
                                                                         
                                     
  
                                                                       
                                                                     
                                                                       
                                                                        
                 
  
                                                                              
                                    
  
                                                                        
                                                                         
                                                                     
                                                           
   
contract TrancheController is Authorized {
    using SafeERC20 for IERC20;

                                                                    
                                       
                                                                    

    event ReserveVaultSet(address indexed newReserveVault);
    event TrancheRegistered(
        address indexed tranche, uint256 indexed priority, uint256 targetRatePerSecondWad, uint16 excessShareBps
    );
    event TrancheTargetRateSet(address indexed tranche, uint256 newRatePerSecondWad);
    event TrancheExcessShareSet(address indexed tranche, uint16 newExcessShareBps);
    event TrancheAccrualPausedSet(address indexed tranche, bool accrualPaused);
    event TrancheLoss(address indexed tranche, uint256 amount);
    event ReserveFunded(address indexed funder, uint256 amount);
    event ReserveSwept(address indexed receiver, uint256 amount);
    event TokenSwept(address indexed token, address indexed receiver, uint256 amount);
    event Settled(int256 pnl);
    event ExcessRealized(address indexed tranche, uint256 amount);

                                                                    
                                         
                                                                    

       
                                                               
                                                                             
                                                                         
                                                                            
                                                                             
                                                                                   
                                                                            
                                                                             
                                                                            
                                                                             
                                                                             
       
    struct Tranche {
        bool registered;
        bool accrualPaused;
        uint16 excessShareBps;
        uint256 targetRatePerSecondWad;
        uint256 baselineAssets;
        uint256 lastAccrual;
        uint256 pendingExcess;
    }

                                                                    
                                       
                                                                    

    modifier onlyTranche() {
        require(tranches[msg.sender].registered, "!tranche");
        _;
    }

                                                                    
                                        
                                                                    

    uint256 internal constant WAD = 1e18;
    uint256 internal constant MAX_BPS = 10_000;
    uint256 internal constant SECONDS_PER_YEAR = 31_556_952;

                                                                    
                                        
                                                                    

                                                     
    IERC20 public immutable ASSET;

                                              
    IVault public immutable VAULT;

                                                                    
                                      
                                                                    

                                                                         
                                                                  
    IERC4626 public reserveVault;

                                                                                   
    bool public reserveDepositInProgress;

       
                                                                        
                                                                      
                       
       
    address[] public tranchesByPriority;

                                                                          
    mapping(address => Tranche) public tranches;

                                                                    
                                        
                                                                    

       
                                                                   
                                                                           
                                                                          
                                                                           
                                                                     
       
    constructor(address _asset, address _mainVault, address _authorizer) Authorized(_authorizer) {
        ASSET = IERC20(_asset);
        VAULT = IVault(_mainVault);

        require(VAULT.asset() == _asset, "asset mismatch");

                                                                           
                                       
        ASSET.forceApprove(_mainVault, type(uint256).max);
    }

                                                                    
                                             
                                                                    

       
                                                                             
                                                                           
                                                        
                                                                      
                                                                  
       
    function registerTranche(address _tranche, uint16 _targetBps, uint16 _excessShareBps)
        external
        isAuthorized(GOVERNANCE_ROLE)
    {
        _registerTrancheAt(_tranche, _targetBps, _excessShareBps, tranchesByPriority.length);
    }

       
                                                                                 
                                                                               
                                                                                 
                                                                      
                                                                              
                                                                                 
                                                                                 
                                                             
       
    function registerTrancheAt(address _tranche, uint16 _targetBps, uint16 _excessShareBps, uint256 _index)
        external
        isAuthorized(GOVERNANCE_ROLE)
    {
        _registerTrancheAt(_tranche, _targetBps, _excessShareBps, _index);
    }

    function _registerTrancheAt(address _tranche, uint16 _targetBps, uint16 _excessShareBps, uint256 _index) internal {
        require(_tranche != address(0), "ZERO tranche");
        require(!tranches[_tranche].registered, "already registered");
        require(_index <= tranchesByPriority.length, "bad index");
        require(_excessShareBps + _totalExcessShareBpsExcluding(_tranche) <= MAX_BPS, "excess > MAX_BPS");
        require(_targetBps < MAX_BPS, "target > MAX_BPS");

        uint256 ratePerSecondWad = _bpsToPerSecondWad(_targetBps);
        tranches[_tranche] = Tranche({
            registered: true,
            targetRatePerSecondWad: ratePerSecondWad,
            excessShareBps: _excessShareBps,
            baselineAssets: 0,
            lastAccrual: block.timestamp,
            accrualPaused: false,
            pendingExcess: 0
        });

                                                                      
        uint256 len = tranchesByPriority.length;
        tranchesByPriority.push(_tranche);
        for (uint256 i = len; i > _index; --i) {
            tranchesByPriority[i] = tranchesByPriority[i - 1];
        }
        tranchesByPriority[_index] = _tranche;

        emit TrancheRegistered(_tranche, _index, ratePerSecondWad, _excessShareBps);
    }

                                                                           
                                                                             
                                                                              
                                                                 
    function setReserveVault(address _newReserveVault) external isAuthorized(GOVERNANCE_ROLE) {
        if (_newReserveVault != address(0)) {
            require(IERC4626(_newReserveVault).asset() == address(ASSET), "asset mismatch");
        }
        if (address(reserveVault) != address(0)) {
            require(reserveVault.balanceOf(address(this)) == 0, "reserve not empty");
        }
        reserveVault = IERC4626(_newReserveVault);

        emit ReserveVaultSet(_newReserveVault);
    }

                                                                       
                                                
                                                                              
                                                                                  
                                                                                         
                                                                                   
    function setTrancheTargetBps(address _tranche, uint16 _newBps) external isAuthorized(GOVERNANCE_ROLE) {
        require(_newBps < MAX_BPS, "target > MAX_BPS");
        Tranche storage tranche = tranches[_tranche];
        require(tranche.registered, "!tranche");

        _accrue(tranche);
        uint256 ratePerSecondWad = _bpsToPerSecondWad(_newBps);
        tranche.targetRatePerSecondWad = ratePerSecondWad;

        emit TrancheTargetRateSet(_tranche, ratePerSecondWad);
    }

                                                             
    function setTrancheExcessShareBps(address _tranche, uint16 _newBps) external isAuthorized(GOVERNANCE_ROLE) {
        Tranche storage tranche = tranches[_tranche];
        require(tranche.registered, "!tranche");
        require(uint256(_newBps) + _totalExcessShareBpsExcluding(_tranche) <= MAX_BPS, "excess > MAX_BPS");

        tranche.excessShareBps = _newBps;

        emit TrancheExcessShareSet(_tranche, _newBps);
    }

                                                                                  
    function resumeAccrual(address _tranche) external isAuthorized(MANAGEMENT_ROLE) {
        Tranche storage tranche = tranches[_tranche];
        require(tranche.registered, "!tranche");
        require(tranche.accrualPaused, "!paused");

        tranche.accrualPaused = false;
        tranche.lastAccrual = block.timestamp;

        emit TrancheAccrualPausedSet(_tranche, false);
    }

                                                                    
                                           
                                                                    

                                                               
    function fundReserve(uint256 _amount) external {
        require(_amount > 0, "zero");

        IERC4626 _reserveVault = reserveVault;
        require(address(_reserveVault) != address(0), "!reserve vault");

        ASSET.safeTransferFrom(msg.sender, address(this), _amount);
        ASSET.forceApprove(address(_reserveVault), _amount);
        _reserveVault.deposit(_amount, address(this));

        emit ReserveFunded(msg.sender, _amount);
    }

                                                                             
                                                                            
                                                                               
                                                                        
    function withdrawReserve(uint256 _shares, address _receiver) external isAuthorized(GOVERNANCE_ROLE) {
        require(_shares > 0 && _receiver != address(0), "bad arg");
        IERC20(address(reserveVault)).safeTransfer(_receiver, _shares);

        emit ReserveSwept(_receiver, _shares);
    }

                                                                                 
                                                               
    function sweep(address _token, uint256 _amount, address _receiver) external isAuthorized(GOVERNANCE_ROLE) {
        require(_token != address(VAULT) && _token != address(reserveVault), "protected token");
        require(_token != address(0) && _amount > 0 && _receiver != address(0), "bad arg");

        IERC20(_token).safeTransfer(_receiver, _amount);

        emit TokenSwept(_token, _receiver, _amount);
    }

                                                                    
                                  
                                                                    

                                              
    function tranchesLength() external view returns (uint256) {
        return tranchesByPriority.length;
    }

    function getTranchesByPriority() external view returns (address[] memory) {
        return tranchesByPriority;
    }

                                                                            
                                                                
    function isTranche(address _tranche) external view returns (bool) {
        return tranches[_tranche].registered;
    }

    function isAccrualPaused(address _tranche) external view returns (bool) {
        return tranches[_tranche].accrualPaused;
    }

                                      
    function liveAssets(address _tranche) external view returns (uint256) {
        return _liveAssetsView(tranches[_tranche]);
    }

                                                                      
                                                                    
    function pendingExcess(address _tranche) external view returns (uint256) {
        return tranches[_tranche].pendingExcess;
    }

                                                                          
    function vaultAssets() public view returns (uint256) {
        return VAULT.convertToAssets(VAULT.balanceOf(address(this)));
    }

                                                                                  
                                                                                    
                                    
    function vaultMaxWithdraw() external view returns (uint256) {
        return VAULT.convertToAssets(VAULT.maxRedeem(address(this)));
    }

                                               
    function reserveAssets() public view returns (uint256) {
        IERC4626 _reserveVault = reserveVault;
        if (address(_reserveVault) == address(0)) return 0;
        return _reserveVault.convertToAssets(_reserveVault.balanceOf(address(this)));
    }

                                                                                 
    function backingAssets() public view returns (uint256) {
        return vaultAssets() + reserveAssets();
    }

                                                                                 
                                                                             
                                             
    function totalClaims() public view returns (uint256 total) {
        address[] memory trancheAddresses = tranchesByPriority;
        for (uint256 i = 0; i < trancheAddresses.length; ++i) {
            Tranche storage tranche = tranches[trancheAddresses[i]];
            total += _liveAssetsView(tranche) + tranche.pendingExcess;
        }
    }

                                                                                     
                                                                       
                                                                              
    function trancheCoverage(address _tranche) external view returns (uint256 claim, uint256 covered) {
        uint256 remainingBacking = backingAssets();
        address[] memory trancheAddresses = tranchesByPriority;

        for (uint256 i = 0; i < trancheAddresses.length; ++i) {
            address trancheAddress = trancheAddresses[i];
            Tranche storage tranche = tranches[trancheAddress];
            uint256 trancheClaim = _liveAssetsView(tranche) + tranche.pendingExcess;
            uint256 trancheCovered = _min(trancheClaim, remainingBacking);

            if (trancheAddress == _tranche) {
                return (trancheClaim, trancheCovered);
            }

            remainingBacking -= trancheCovered;
        }
    }

                                                                    
                                             
                                                                    

       
                                                                     
                                                  
       
    function depositFromTranche(uint256 _amount) external onlyTranche {
        if (_amount == 0) return;

                                                                              
        Tranche storage tranche = tranches[msg.sender];
        _accrue(tranche);
        tranche.baselineAssets += _amount;

                                                                                 
        ASSET.safeTransferFrom(msg.sender, address(this), _amount);
        VAULT.deposit(_amount, address(this));
    }

       
                                                                       
                                   
                                                                        
                                                                        
                                                      
       
    function withdrawFromTranche(uint256 _amount) external onlyTranche {
        if (_amount == 0) return;

                                                                               
                                                                                  
        Tranche storage tranche = tranches[msg.sender];
        _accrue(tranche);

        if (_amount > tranche.baselineAssets) {
            _amount = tranche.baselineAssets;
        }

        if (_amount == 0) return;
        tranche.baselineAssets -= _amount;

                                                                                
                                                                                               
        uint256 sharesToRedeem = _min(VAULT.maxRedeem(address(this)), VAULT.previewWithdraw(_amount));

        uint256 balanceBefore = ASSET.balanceOf(address(this));
        VAULT.redeem(sharesToRedeem, address(this), address(this));
        uint256 received = ASSET.balanceOf(address(this)) - balanceBefore;

        ASSET.safeTransfer(msg.sender, received);
    }

       
                                                                    
                                                                       
                                                                       
                                                                   
                                            
                                                                    
       
    function realizeExcess() external onlyTranche returns (uint256 realized) {
        Tranche storage tranche = tranches[msg.sender];
        _accrue(tranche);

        realized = tranche.pendingExcess;
        if (realized == 0) return 0;

        tranche.pendingExcess = 0;
        tranche.baselineAssets += realized;

        emit ExcessRealized(msg.sender, realized);
    }

                                                                    
                                        
                                                                    

       
                                           
      
                                 
                                                                                       
                                                                                
                                                                          
                                                                           
                                                                            
                                                                      
                                                                          
                                                                         
                                                                         
                                                                        
                                                                              
                                                                             
                                                                       
       
    function settle() external isAuthorized(KEEPER_ROLE) {
        address[] memory trancheAddresses = tranchesByPriority;

                                                                   
                                                  
        uint256 totalClaim;
        for (uint256 i = 0; i < trancheAddresses.length; ++i) {
            Tranche storage tranche = tranches[trancheAddresses[i]];
            _accrue(tranche);
            totalClaim += tranche.baselineAssets + tranche.pendingExcess;
        }

                                                                    
        int256 pnl = int256(vaultAssets()) - int256(totalClaim);

        if (pnl > 0) {
                                                                                
            uint256 excess = uint256(pnl);

            for (uint256 i = 0; i < trancheAddresses.length; ++i) {
                address trancheAddress = trancheAddresses[i];
                Tranche storage tranche = tranches[trancheAddress];

                                                                            
                if (tranche.accrualPaused) {
                    tranche.accrualPaused = false;
                    emit TrancheAccrualPausedSet(trancheAddress, false);
                }

                                                                        
                uint256 share = (excess * tranche.excessShareBps) / MAX_BPS;
                if (share > 0) {
                    tranche.pendingExcess += share;
                }
            }

                                                                              
                                                                                  
        } else if (pnl < 0) {
                                                                   
            uint256 loss = uint256(-pnl);

                                                                              
                                       
            uint256 fromReserve = _min(loss, reserveAssets());
            if (fromReserve > 0) {
                uint256 drawn = _drawReserveToMain(fromReserve);
                loss -= _min(loss, drawn);
            }

                                                                                 
                                                                                     
                                                                                           
            for (uint256 i = trancheAddresses.length; i > 0; --i) {
                if (loss == 0) break;

                address trancheAddress = trancheAddresses[i - 1];
                Tranche storage tranche = tranches[trancheAddress];

                uint256 fromPending = _min(loss, tranche.pendingExcess);
                if (fromPending > 0) {
                    tranche.pendingExcess -= fromPending;
                    loss -= fromPending;
                }

                uint256 fromBaseline = _min(loss, tranche.baselineAssets);
                if (fromBaseline > 0) {
                    tranche.baselineAssets -= fromBaseline;
                    loss -= fromBaseline;
                }

                                                                                           
                uint256 absorbed = fromPending + fromBaseline;
                if (absorbed > 0) {
                    if (!tranche.accrualPaused) {
                        tranche.accrualPaused = true;
                        emit TrancheAccrualPausedSet(trancheAddress, true);
                    }
                    emit TrancheLoss(trancheAddress, absorbed);
                }
            }
        }

        emit Settled(pnl);
    }

                                                                    
                                          
                                                                    

       
                                                                                
                                                                           
                                                               
       
    function _drawReserveToMain(uint256 _amount) internal returns (uint256 received) {
        IERC4626 _reserveVault = reserveVault;
        uint256 sharesToRedeem = _min(_reserveVault.maxRedeem(address(this)), _reserveVault.previewWithdraw(_amount));

        uint256 balanceBefore = ASSET.balanceOf(address(this));
        _reserveVault.redeem(sharesToRedeem, address(this), address(this));
        received = ASSET.balanceOf(address(this)) - balanceBefore;

        if (received > 0) {
            reserveDepositInProgress = true;
            VAULT.deposit(received, address(this));
            reserveDepositInProgress = false;
        }
    }

                                                                    
                                       
                                                                    

                                                                 
    function _liveAssetsView(Tranche storage _tranche) internal view returns (uint256) {
        if (_tranche.accrualPaused) return _tranche.baselineAssets;
        uint256 dt = block.timestamp - _tranche.lastAccrual;
        if (dt == 0) return _tranche.baselineAssets;
        return _tranche.baselineAssets + (_tranche.baselineAssets * _tranche.targetRatePerSecondWad * dt) / WAD;
    }

                                                                          
    function _accrue(Tranche storage _tranche) internal {
        _tranche.baselineAssets = _liveAssetsView(_tranche);
        _tranche.lastAccrual = block.timestamp;
    }

                                                                          
                                                                
    function _totalExcessShareBpsExcluding(address _excluded) internal view returns (uint256 totalBps) {
        uint256 numberOfTranches = tranchesByPriority.length;
        for (uint256 i = 0; i < numberOfTranches; ++i) {
            address trancheAddress = tranchesByPriority[i];
            if (trancheAddress == _excluded) continue;
            totalBps += tranches[trancheAddress].excessShareBps;
        }
    }

                                                                     
    function _bpsToPerSecondWad(uint16 _bps) internal pure returns (uint256) {
        return (uint256(_bps) * WAD) / (MAX_BPS * SECONDS_PER_YEAR);
    }

    function _min(uint256 _a, uint256 _b) internal pure returns (uint256) {
        return _a < _b ? _a : _b;
    }
}
