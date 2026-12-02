                                         
  
                                              
                                                       
                                       
pragma solidity 0.8.28;

import { ERC20 } from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {
    SafeERC20
} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {
    ERC20Wrapper
} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Wrapper.sol";
import {
    ERC20Votes
} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";
import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { Ownable2Step } from "@openzeppelin/contracts/access/Ownable2Step.sol";
import { Nonces } from "@openzeppelin/contracts/utils/Nonces.sol";
import { EIP712 } from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {
    ReentrancyGuard
} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

   
                                      
                                                                                              
                                             
                      
  
                                                                                              
                                                                                                
                                                                                          
                                                                                              
                          
  
                                                                                             
                                                                                              
                                                                                             
                                                                                       
                                          
  
                                                                                           
                                                                                            
                                                                         
   
contract InterfoldTicketToken is
    ERC20,
    ERC20Votes,
    Ownable2Step,
    ERC20Wrapper,
    ReentrancyGuard
{
    using SafeERC20 for IERC20;

                                                          
    error RenounceOwnershipDisabled();

                                                                                                                                                                                                          

                                                                                      
    error NotRegistry();

                                                                                    
    error TransferNotAllowed();

                                                                           
    error SameRegistry();

                                                                              
                                                                        
    error OutstandingPayableBalance(uint256 amount);

                                                                                        
    error ZeroAddress();

                                                                                               
    error DelegationLocked();

                                                                                        
    error RegistryAlreadyLocked();

                                                                                             
    error RegistryNotLocked();

                                                                    
    error RegistryLockAlreadySet();

                                                                                      
    error NoPendingRegistry();

                                                                                           
    error RegistryChangeNotReady();

                                                                                 
    error CannotRescueUnderlying();

                                                                                              
    uint64 public constant REGISTRY_CHANGE_DELAY = 1 days;

                                                                                                   
                                                                                                                  
    address public registry;

                                                                                          
    address public pendingRegistry;

                                                                                    
    uint64 public pendingRegistryActivationTime;

                                                                                      
    bool public registryLocked;

                                                                            
                                                                                                         
    uint256 public payableBalance;

                                                                                                                                                                                                                        

                                                                                                      
    event RegistryChanged(
        address indexed oldRegistry,
        address indexed newRegistry
    );

                                                      
    event RegistryLocked();

                                                                 
    event RegistryChangeRequested(
        address indexed newRegistry,
        uint64 activatesAt
    );

                                                                                 
    event RegistryChangeCancelled(address indexed pendingRegistry);

                                                                                     
    event ERC20Rescued(
        address indexed token,
        address indexed to,
        uint256 amount
    );

                                             
    event Payout(address indexed to, uint256 amount);

                                                                       
                                                                           
    modifier onlyRegistry() {
        if (msg.sender != registry) revert NotRegistry();
        _;
    }

       
                                                                                                           
                                                                                               
                                                                                 
                                     
                                                                                 
                                                                                                  
                                                                                          
       
    constructor(
        IERC20 baseToken,
        address registry_,
        address initialOwner_
    )
        ERC20("Interfold Ticket Token", "tFOLD")
        EIP712("Interfold Ticket Token", "1")
        ERC20Wrapper(baseToken)
        Ownable(initialOwner_)
    {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
        emit RegistryChanged(address(0), registry_);
    }

                                                                                                                                                                                      

       
                                                                                              
                                                                                                   
                                                                                                   
       
    function setRegistry(address newRegistry) external onlyOwner {
        if (registryLocked) revert RegistryAlreadyLocked();
        if (newRegistry == address(0)) revert ZeroAddress();
        if (newRegistry == registry) revert SameRegistry();
        _revertIfPayableBalanceOutstanding();
        address old = registry;
        registry = newRegistry;
        emit RegistryChanged(old, newRegistry);
    }

       
                                                                                              
       
    function lockRegistry() external onlyOwner {
        if (registryLocked) revert RegistryLockAlreadySet();
        registryLocked = true;
        emit RegistryLocked();
    }

       
                                                                                            
       
    function requestRegistryChange(address newRegistry) external onlyOwner {
        if (!registryLocked) revert RegistryNotLocked();
        if (newRegistry == address(0)) revert ZeroAddress();
        if (newRegistry == registry) revert SameRegistry();
        _revertIfPayableBalanceOutstanding();
        pendingRegistry = newRegistry;
        uint64 activatesAt = uint64(block.timestamp) + REGISTRY_CHANGE_DELAY;
        pendingRegistryActivationTime = activatesAt;
        emit RegistryChangeRequested(newRegistry, activatesAt);
    }

       
                                                                                        
       
    function activateRegistryChange() external onlyOwner {
        address pending = pendingRegistry;
        if (pending == address(0)) revert NoPendingRegistry();
        if (block.timestamp < pendingRegistryActivationTime) {
            revert RegistryChangeNotReady();
        }
        _revertIfPayableBalanceOutstanding();
        address old = registry;
        registry = pending;
        pendingRegistry = address(0);
        pendingRegistryActivationTime = 0;
        emit RegistryChanged(old, pending);
    }

       
                                                 
       
    function cancelRegistryChange() external onlyOwner {
        address pending = pendingRegistry;
        if (pending == address(0)) revert NoPendingRegistry();
        pendingRegistry = address(0);
        pendingRegistryActivationTime = 0;
        emit RegistryChangeCancelled(pending);
    }

                                                                                                                                                                                     

       
                                                                                                    
                                                                                             
                                                                                   
                                                                                             
                                                                                         
                                                                            
                                                                  
                                                                                
                                             
       
    function depositFor(
        address operator,
        uint256 amount
    ) public override onlyRegistry nonReentrant returns (bool success) {
        if (operator == address(0) || operator == address(this)) {
            revert ZeroAddress();
        }
        IERC20 underlying_ = IERC20(address(underlying()));
        uint256 balanceBefore = underlying_.balanceOf(address(this));
        underlying_.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = underlying_.balanceOf(address(this)) - balanceBefore;
        _mint(operator, received);
        if (delegates(operator) == address(0)) _delegate(operator, operator);
        return true;
    }

       
                                                                                      
                                                                                      
                         
       
    function depositFrom(
        address from,
        address to,
        uint256 amount
    ) external onlyRegistry nonReentrant returns (bool) {
        if (to == address(0) || to == address(this)) revert ZeroAddress();
        IERC20 underlying_ = IERC20(address(underlying()));
        uint256 balanceBefore = underlying_.balanceOf(address(this));
        underlying_.safeTransferFrom(from, address(this), amount);
        uint256 received = underlying_.balanceOf(address(this)) - balanceBefore;
        _mint(to, received);
        if (delegates(to) == address(0)) _delegate(to, to);
        return true;
    }

       
                                                                                                  
                                                                                                   
                                                                                                 
                                                
                                                               
                                                                                      
                                                              
       
    function withdrawTo(
        address receiver,
        uint256 amount
    ) public override onlyRegistry nonReentrant returns (bool success) {
        return super.withdrawTo(receiver, amount);
    }

       
                                                                                                    
                                                                                                   
                                                                                                  
                                                     
                                                                 
                                                                                
       
    function burnTickets(
        address operator,
        uint256 amount
    ) external onlyRegistry {
        payableBalance += amount;
        _burn(operator, amount);
    }

       
                                                                                      
                                                   
                                      
                                                       
       
    function payout(
        address to,
        uint256 amount
    ) external onlyRegistry nonReentrant {
        require(amount <= payableBalance, "Exceeds payable balance");
        payableBalance -= amount;
        SafeERC20.safeTransfer(IERC20(address(underlying())), to, amount);
        emit Payout(to, amount);
    }

       
                                                                                     
                                                                                          
                                                                   
                                                     
                                    
       
    function rescueERC20(
        IERC20 token,
        address to,
        uint256 amount
    ) external onlyOwner {
        if (address(token) == address(underlying())) {
            revert CannotRescueUnderlying();
        }
        if (to == address(0)) revert ZeroAddress();
        token.safeTransfer(to, amount);
        emit ERC20Rescued(address(token), to, amount);
    }

    function _revertIfPayableBalanceOutstanding() internal view {
        uint256 amount = payableBalance;
        if (amount != 0) {
            revert OutstandingPayableBalance(amount);
        }
    }

                                                                                                                                                                                                        

       
                                                                              
       
    function approve(address, uint256) public pure override returns (bool) {
        revert TransferNotAllowed();
    }

       
                                                                                  
       
    function _update(
        address from,
        address to,
        uint256 value
    ) internal override(ERC20, ERC20Votes) {
        if (from != address(0) && to != address(0)) {
            revert TransferNotAllowed();
        }
        super._update(from, to, value);
    }

       
                                                                     
                                                                                                
                                                                         
       
    function delegate(address delegatee) public override {
        if (delegatee != msg.sender) revert DelegationLocked();
        if (delegates(msg.sender) != msg.sender) {
            _delegate(msg.sender, msg.sender);
        }
    }

       
                                                                                             
       
    function delegateBySig(
        address,
        uint256,
        uint256,
        uint8,
        bytes32,
        bytes32
    ) public pure override {
        revert DelegationLocked();
    }

       
                                                      
       
    function decimals()
        public
        view
        override(ERC20, ERC20Wrapper)
        returns (uint8)
    {
        return super.decimals();
    }

       
                                                                              
       
    function nonces(
        address owner
    ) public view override(Nonces) returns (uint256) {
        return super.nonces(owner);
    }

                                                                                                                                                                   

                                                                                                
    function clock() public view override returns (uint48) {
        return uint48(block.timestamp);
    }

                                    
                                                    
    function CLOCK_MODE() public pure override returns (string memory) {
        return "mode=timestamp";
    }

                                                  
    function renounceOwnership() public view override onlyOwner {
        revert RenounceOwnershipDisabled();
    }
}
