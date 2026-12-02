                                      
pragma solidity 0.8.28;

import { IVaultV2 } from "vault-v2/src/interfaces/IVaultV2.sol";
import { EnumerableSet } from "openzeppelin-contracts/contracts/utils/structs/EnumerableSet.sol";

interface IRevokable {
    function revoke(bytes calldata data) external;
}

interface ISkimRecipient {
    function setSkimRecipient(address newSkimRecipient) external;
}

                            
                                
                                                                                                           
                                                                          
contract VaultV2Supervisor {
    using EnumerableSet for EnumerableSet.AddressSet;

                                                
    error NotOwner();
                                      
    error ZeroAddress();
                                                               
    error NotGuardian();
                                          
    error TimelockNotExpired();
                                                                        
    error OnlyOwnerOrVaultOwner();
                                                
    error DataAlreadyTimelocked();
                                            
    error DataNotTimelocked();
                                                                   
    error OnlyOwnerOrGuardian();
                                        
    error InvalidAmount();
                                                   
    error InvalidTimelock();
                                                      
    error OwnershipChangeAlreadyScheduled();
                                              
    error NoOp();
                                                        
    error NotPendingSupervisorOwner();
                                                                   
    error CannotRemoveSupervisorSentinel();

                                                          
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
                                                                
    event OwnershipTransferStarted(address indexed previousOwner, address indexed pendingOwner);
                                                                     
    event AllowedVaultOwnerSet(address indexed vaultOwner, bool allowed);
                                                              
    event TimelockSubmitted(
        address indexed sender,
        address indexed vault,
        bytes4 indexed selector,
        bytes data,
        uint256 executeAfter
    );
                                                            
    event TimelockRevoked(address indexed sender, address indexed vault, bytes4 indexed selector, bytes data);
                                                             
    event GuardianAdded(address indexed vault, address indexed guardian, address indexed sender);
                                                               
    event GuardianRemoved(address indexed vault, address indexed guardian, address indexed sender);
                                                               
    event VaultRevokeForwarded(address indexed sender, address indexed vault, bytes4 indexed selector, bytes data);

                                                
    address public owner;
                                                                      
    address public pendingSupervisorOwner;
                                                                    
    uint256 public immutable timelock;
                                                           
                                                       
    mapping(bytes data => uint256) public executableAt;
                                                                                                  
    mapping(address vault => address) public scheduledNewOwner;
                                                                                   
    mapping(address vaultOwner => bool) public allowedVaultOwners;
                                                                 
    EnumerableSet.AddressSet private _vaults;
                                    
    mapping(address vault => EnumerableSet.AddressSet) private _guardians;

                                                         
    modifier onlyOwner() {
        require(msg.sender == owner, NotOwner());
        _;
    }

                                                                        
    modifier onlyGuardian(address vault) {
        require(_guardians[vault].contains(msg.sender), NotGuardian());
        _;
    }

                                                              
                                                                             
    constructor(uint256 timelock_) {
        require(timelock_ > 0, InvalidTimelock());
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
        timelock = timelock_;
    }

                                                                   
                                                       
    function transferSupervisorOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), ZeroAddress());
        require(newOwner != owner, NoOp());
        require(newOwner != pendingSupervisorOwner, NoOp());

        pendingSupervisorOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

                                                                  
    function acceptSupervisorOwnership() external {
        require(msg.sender == pendingSupervisorOwner, NotPendingSupervisorOwner());

        address previous = owner;
        owner = msg.sender;
        pendingSupervisorOwner = address(0);
        emit OwnershipTransferred(previous, msg.sender);
    }

                                              
                                                                 
    function submit(bytes calldata data) external onlyOwner {
        require(executableAt[data] == 0, DataAlreadyTimelocked());
        require(data.length >= 4, InvalidAmount());

        bytes4 selector = _selector(data);
        address vault = _extractVaultAddress(selector, data);
        uint256 executeAfter = block.timestamp + timelock;

        if (selector == this.setOwner.selector) {
            (address v, address newO) = abi.decode(data[4:], (address, address));
            require(v != address(0) && newO != address(0), ZeroAddress());
            require(newO != IVaultV2(v).owner(), NoOp());
            require(scheduledNewOwner[v] == address(0), OwnershipChangeAlreadyScheduled());
            scheduledNewOwner[v] = newO;
        }

        executableAt[data] = executeAfter;
        emit TimelockSubmitted(msg.sender, vault, selector, data, executeAfter);
    }

                                                    
                                                                
    function revoke(bytes calldata data) external {
        bytes4 selector = _selector(data);
        address vault = _extractVaultAddress(selector, data);

        require(_guardians[vault].contains(msg.sender) || msg.sender == owner, OnlyOwnerOrGuardian());
        require(executableAt[data] != 0, DataNotTimelocked());

        if (selector == this.setOwner.selector) {
            scheduledNewOwner[vault] = address(0);
        }

        executableAt[data] = 0;
        emit TimelockRevoked(msg.sender, vault, selector, data);
    }

                                                            
                                                                    
                                                           
    function revokeGuardianRemoval(IVaultV2 vault, address guardian) external {
        address vaultAddress = address(vault);
        bytes memory data = abi.encodeWithSelector(VaultV2Supervisor.removeGuardian.selector, vault, guardian);
        _revokeKnownVault(data, vaultAddress, VaultV2Supervisor.removeGuardian.selector);
    }

                                                                    
                                                                      
    function revokeVaultOwnerChange(IVaultV2 vault) external {
        address vaultAddress = address(vault);
        bytes memory data = abi.encodeWithSelector(
            VaultV2Supervisor.setOwner.selector,
            vault,
            scheduledNewOwner[vaultAddress]
        );
        _revokeKnownVault(data, vaultAddress, VaultV2Supervisor.setOwner.selector);
    }

                                                                           
    function _revokeKnownVault(bytes memory data, address vault, bytes4 selector) internal {
        require(_guardians[vault].contains(msg.sender) || msg.sender == owner, OnlyOwnerOrGuardian());
        require(executableAt[data] != 0, DataNotTimelocked());

        if (selector == this.setOwner.selector) {
            scheduledNewOwner[vault] = address(0);
        }

        executableAt[data] = 0;
        emit TimelockRevoked(msg.sender, vault, selector, data);
    }

                                                                          
    function timelocked() internal {
        uint256 eta = executableAt[msg.data];
        require(eta != 0, DataNotTimelocked());
        require(block.timestamp >= eta, TimelockNotExpired());
        executableAt[msg.data] = 0;
    }

                                                          
                                         
                                                  
    function setCurator(IVaultV2 vault, address newCurator) external onlyOwner {
        require(vault.curator() != newCurator, NoOp());
        vault.setCurator(newCurator);
    }

                                                       
                                         
                                    
    function setName(IVaultV2 vault, string calldata newName) external onlyOwner {
        require(keccak256(bytes(vault.name())) != keccak256(bytes(newName)), NoOp());
        vault.setName(newName);
    }

                                                         
                                         
                                        
    function setSymbol(IVaultV2 vault, string calldata newSymbol) external onlyOwner {
        require(keccak256(bytes(vault.symbol())) != keccak256(bytes(newSymbol)), NoOp());
        vault.setSymbol(newSymbol);
    }

                                                                         
                                              
                                                               
    function setSkimRecipient(address skimable, address newSkimRecipient) external onlyOwner {
        ISkimRecipient(skimable).setSkimRecipient(newSkimRecipient);
    }

                                                         
                                         
                                                   
    function addSentinel(IVaultV2 vault, address account) external onlyOwner {
        vault.setIsSentinel(account, true);
    }

                                                                                 
                                                  
                                                                                    
    function setAllowedVaultOwner(address vaultOwner, bool allowed) external onlyOwner {
        require(vaultOwner != address(0), ZeroAddress());
        require(allowedVaultOwners[vaultOwner] != allowed, NoOp());
        allowedVaultOwners[vaultOwner] = allowed;
        emit AllowedVaultOwnerSet(vaultOwner, allowed);
    }

                                            
                                                       
                                                    
                                                                                             
    function addGuardian(address vault, address guardian) external {
        require(vault != address(0) && guardian != address(0), ZeroAddress());

        address vaultOwner = IVaultV2(vault).owner();
        require(
            msg.sender == owner || (msg.sender == vaultOwner && allowedVaultOwners[vaultOwner]),
            OnlyOwnerOrVaultOwner()
        );

        require(_guardians[vault].add(guardian), NoOp());
        _vaults.add(vault);
        emit GuardianAdded(vault, guardian, msg.sender);
    }

                                                                     
    function getVaults() external view returns (address[] memory) {
        return _vaults.values();
    }

                                                                          
    function getOwnedVaults() external view returns (address[] memory ownedVaults) {
        ownedVaults = _filterVaultsByOwnership(true);
    }

                                                                              
    function getNonOwnedVaults() external view returns (address[] memory nonOwnedVaults) {
        nonOwnedVaults = _filterVaultsByOwnership(false);
    }

                                                                 
    function _filterVaultsByOwnership(bool ownedBySupervisor) internal view returns (address[] memory vaults_) {
        uint256 length = _vaults.length();
        vaults_ = new address[](length);
        uint256 count;

        for (uint256 i; i < length; ++i) {
            address vault = _vaults.at(i);
            bool isOwned = _ownerOf(vault) == address(this);
            if (isOwned == ownedBySupervisor) {
                vaults_[count] = vault;
                ++count;
            }
        }

        assembly {
            mstore(vaults_, count)
        }
    }

                                                             
                                        
    function getGuardians(address vault) external view returns (address[] memory) {
        return _guardians[vault].values();
    }

                                                             
                                         
                                              
    function setOwner(IVaultV2 vault, address newOwner) external onlyOwner {
        timelocked();
        require(vault.owner() != newOwner, NoOp());
        scheduledNewOwner[address(vault)] = address(0);
        vault.setOwner(newOwner);
    }

                                                
                                         
                                                       
    function removeSentinel(IVaultV2 vault, address sentinel) external onlyOwner {
        require(sentinel != address(this), CannotRemoveSupervisorSentinel());
        vault.setIsSentinel(sentinel, false);
    }

                                                                   
                                         
                                                       
    function removeGuardian(IVaultV2 vault, address guardian) external onlyOwner {
        timelocked();
        address vaultAddress = address(vault);

        require(_guardians[vaultAddress].remove(guardian), NoOp());

        if (_guardians[vaultAddress].length() == 0) {
            _vaults.remove(vaultAddress);
        }

        emit GuardianRemoved(vaultAddress, guardian, msg.sender);
    }

                                                          
                                         
                                                 
    function revoke(address vault, bytes calldata data) external onlyGuardian(vault) {
        IRevokable(vault).revoke(data);
        emit VaultRevokeForwarded(msg.sender, vault, _selector(data), data);
    }

                                                                                       
                                         
                                                                                                       
                                                                                              
    function setSupervisorAsSentinel(IVaultV2 vault) external {
        require(!vault.isSentinel(address(this)), NoOp());
        vault.setIsSentinel(address(this), true);
    }

                                                                           
                                                                         
                                                           
                                                                                
                                                                                
    function _extractVaultAddress(bytes4 selector, bytes calldata data) internal pure returns (address v) {
        if (!_selectorUsesVault(selector)) return address(0);
        if (data.length < 36) return address(0);
        v = abi.decode(data[4:36], (address));
    }

    function _selector(bytes calldata data) internal pure returns (bytes4 selector) {
        if (data.length < 4) return bytes4(0);
        assembly {
            selector := calldataload(data.offset)
        }
    }

                                                                          
    function _selectorUsesVault(bytes4 selector) internal pure returns (bool) {
        return selector == this.setOwner.selector
            || selector == this.removeSentinel.selector
            || selector == this.removeGuardian.selector;
    }

    function _ownerOf(address vault) internal view returns (address owner_) {
        (bool success, bytes memory returnData) =
            vault.staticcall(abi.encodeWithSelector(IVaultV2.owner.selector));
        if (!success || returnData.length < 32) return address(0);
        owner_ = abi.decode(returnData, (address));
    }

                                                                                  
                                        
    function isOwnershipChanging(address vault) external view returns (bool) {
        return scheduledNewOwner[vault] != address(0);
    }

                                                                        
                                        
                                              
    function isGuardianBeingRemoved(address vault, address guardian) external view returns (bool) {
        bytes memory data = abi.encodeWithSelector(VaultV2Supervisor.removeGuardian.selector, vault, guardian);
        return executableAt[data] > 0;
    }

                                                                                               
                                                
    function isVaultSupervised(address vault) external view returns (bool) {
        return _ownerOf(vault) == address(this);
    }
}
