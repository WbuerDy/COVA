                               
pragma solidity ^0.8.30;

import {GenericManager} from "./GenericManager.sol";
import {OperatorSignedHashes} from "./utils/OperatorSignedHashes.sol";
import "./interfaces/IService.sol";
import "./interfaces/IServiceTokenUtility.sol";

                               
interface IOperatorWhitelist {
                                               
                                    
                                         
                                           
    function isOperatorWhitelisted(uint256 serviceId, address operator) external view returns (bool status);
}

                   
interface IERC721 {
                                            
                                
                                       
    function ownerOf(uint256 tokenId) external view returns (address);
}

                                        
error AlreadyInitialized();

                                                                                                           
                                                                
                                                        
                                                                    
contract ServiceManager is GenericManager, OperatorSignedHashes {
    event OperatorWhitelistUpdated(address indexed operatorWhitelist);
    event ImplementationUpdated(address indexed implementation);
    event CreateMultisig(address indexed multisig);
    event UnbondWithSignatureExecuted(address indexed operator, uint256 indexed serviceId, uint256 refund);
    event RegisterAgentsWithSignatureExecuted(
        address indexed operator, uint256 indexed serviceId, address[] agentInstances, uint32[] agentIds
    );

                               
    string public constant NAME = "OLAS Service Manager";
                     
    string public constant VERSION = "1.2.0";
                                         
                                                                                                                
    bytes32 public constant PROXY_SERVICE_MANAGER = 0xe39e69948a448ce9239ad71b908b6c5b46225f86ffa735b25a8cd64080315855;
                                                    
    address public constant ETH_TOKEN_ADDRESS = address(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
                             
    uint96 public constant BOND_WRAPPER = 1;

                               
    address public immutable serviceRegistry;
                                             
    address public immutable serviceRegistryTokenUtility;

                                 
    address public operatorWhitelist;

                                        
                                                         
                                                                                   
    constructor(address _serviceRegistry, address _serviceRegistryTokenUtility) OperatorSignedHashes(NAME, VERSION) {
                                                                         
        if (_serviceRegistry == address(0) || _serviceRegistryTokenUtility == address(0)) {
            revert ZeroAddress();
        }

        serviceRegistry = _serviceRegistry;
        serviceRegistryTokenUtility = _serviceRegistryTokenUtility;
    }

                                                
    function initialize() external {
                                                   
        if (owner != address(0)) {
            revert AlreadyInitialized();
        }

        owner = msg.sender;
    }

                                                          
                                                                            
    function setOperatorWhitelist(address newOperatorWhitelist) external {
                                           
        if (msg.sender != owner) {
            revert OwnerOnly(msg.sender, owner);
        }

        operatorWhitelist = newOperatorWhitelist;
        emit OperatorWhitelistUpdated(newOperatorWhitelist);
    }

                                                     
                                                                                            
                                                              
    function changeImplementation(address implementation) external {
                                       
        if (msg.sender != owner) {
            revert OwnerOnly(msg.sender, owner);
        }

                                 
        if (implementation == address(0)) {
            revert ZeroAddress();
        }

                                                                     
        assembly {
            sstore(PROXY_SERVICE_MANAGER, implementation)
        }
        emit ImplementationUpdated(implementation);
    }

                                   
                                                                           
                                                                          
                                                                    
                                            
                                                                                                              
                                                                     
                                             
    function create(
        address serviceOwner,
        address token,
        bytes32 configHash,
        uint32[] memory agentIds,
        IService.AgentParams[] memory agentParams,
        uint32 threshold
    ) external returns (uint256 serviceId) {
                                         
        if (paused) {
            revert Paused();
        }

                                     
        if (token == address(0)) {
            revert ZeroAddress();
        }

                                                             
        if (token == ETH_TOKEN_ADDRESS) {
                                                                  
            serviceId = IService(serviceRegistry).create(serviceOwner, configHash, agentIds, agentParams, threshold);
        } else {
                                                                                                     
                                                                                                  
            uint256 numAgents = agentParams.length;
            uint256[] memory bonds = new uint256[](numAgents);
            for (uint256 i = 0; i < numAgents; ++i) {
                                                
                if (agentParams[i].bond == 0) {
                    revert ZeroValue();
                }

                                                            
                bonds[i] = agentParams[i].bond;
                                                                                                   
                agentParams[i].bond = BOND_WRAPPER;
            }

                                                                  
            serviceId = IService(serviceRegistry).create(serviceOwner, configHash, agentIds, agentParams, threshold);
                                                            
            IServiceTokenUtility(serviceRegistryTokenUtility).createWithToken(serviceId, token, agentIds, bonds);
        }
    }

                                             
                                                                          
                                                                    
                                            
                                                                                                              
                                                                     
                                                  
                                                                
    function update(
        address token,
        bytes32 configHash,
        uint32[] memory agentIds,
        IService.AgentParams[] memory agentParams,
        uint32 threshold,
        uint256 serviceId
    ) external returns (bool success) {
                                     
        if (token == address(0)) {
            revert ZeroAddress();
        }

        uint256 numAgents = agentParams.length;
        if (token == ETH_TOKEN_ADDRESS) {
                                                                                       
            for (uint256 i = 0; i < numAgents; ++i) {
                                                
                if (agentParams[i].slots > 0 && agentParams[i].bond == 0) {
                    revert ZeroValue();
                }
            }

                                                                  
            success =
                IService(serviceRegistry).update(msg.sender, configHash, agentIds, agentParams, threshold, serviceId);

                                                 
                                                                                                         
            IServiceTokenUtility(serviceRegistryTokenUtility).resetServiceToken(serviceId);
        } else {
                                                                                                     
                                                                                                  
            uint256[] memory bonds = new uint256[](numAgents);
            for (uint256 i = 0; i < numAgents; ++i) {
                                                                                                              
                if (agentParams[i].slots > 0) {
                                                    
                    if (agentParams[i].bond == 0) {
                        revert ZeroValue();
                    }
                    bonds[i] = agentParams[i].bond;
                                                                                                       
                    agentParams[i].bond = BOND_WRAPPER;
                }
            }

                                                                  
            success =
                IService(serviceRegistry).update(msg.sender, configHash, agentIds, agentParams, threshold, serviceId);

                                                                               
                                                                                                           
                                                                                                                  
                                                                                
            IServiceTokenUtility(serviceRegistryTokenUtility).createWithToken(serviceId, token, agentIds, bonds);
        }
    }

                                                                
                                                  
                                                                
    function activateRegistration(uint256 serviceId) external payable returns (bool success) {
                                                   
        bool isTokenSecured =
            IServiceTokenUtility(serviceRegistryTokenUtility).activateRegistrationTokenDeposit(serviceId);

                                                                         
        if (isTokenSecured) {
                                  
            if (msg.value != BOND_WRAPPER) {
                revert IncorrectRegistrationDepositValue(msg.value, BOND_WRAPPER, serviceId);
            }

                                                                                                                  
            success = IService(serviceRegistry).activateRegistration{value: BOND_WRAPPER}(msg.sender, serviceId);
        } else {
                                                           
            success = IService(serviceRegistry).activateRegistration{value: msg.value}(msg.sender, serviceId);
        }
    }

                                       
                                                  
                                                       
                                                                                       
                                                                
    function registerAgents(uint256 serviceId, address[] memory agentInstances, uint32[] memory agentIds)
        external
        payable
        returns (bool success)
    {
        if (operatorWhitelist != address(0)) {
                                                   
            if (!IOperatorWhitelist(operatorWhitelist).isOperatorWhitelisted(serviceId, msg.sender)) {
                revert WrongOperator(serviceId);
            }
        }

                                       
        bool isTokenSecured = IServiceTokenUtility(serviceRegistryTokenUtility)
            .registerAgentsTokenDeposit(msg.sender, serviceId, agentIds);

                                                                      
        if (isTokenSecured) {
                                           
            uint256 totalBond = agentInstances.length * BOND_WRAPPER;
                                  
            if (msg.value != totalBond) {
                revert IncorrectAgentBondingValue(msg.value, totalBond, serviceId);
            }

                                                                                                                  
                                                          
            success = IService(serviceRegistry).registerAgents{value: totalBond}(
                msg.sender, serviceId, agentInstances, agentIds
            );
        } else {
                                                           
            success = IService(serviceRegistry).registerAgents{value: msg.value}(
                msg.sender, serviceId, agentInstances, agentIds
            );
        }
    }

                                                                                                                
                                                  
                                                                      
                                                           
                                                         
    function deploy(uint256 serviceId, address multisigImplementation, bytes memory data)
        external
        returns (address multisig)
    {
                                             
        multisig = IService(serviceRegistry).deploy(msg.sender, serviceId, multisigImplementation, data);

        emit CreateMultisig(multisig);
    }

                                    
                                    
                                                                
                                                    
    function terminate(uint256 serviceId) external returns (bool success, uint256 refund) {
                                                                 
        uint256 tokenRefund = IServiceTokenUtility(serviceRegistryTokenUtility).terminateTokenRefund(serviceId);

                                                                          
        (success, refund) = IService(serviceRegistry).terminate(msg.sender, serviceId);

                                                                                                                    
        if (tokenRefund > 0) {
            refund = tokenRefund;
        }
    }

                                                                      
                                    
                                                                
                                                                     
    function unbond(uint256 serviceId) external returns (bool success, uint256 refund) {
                                                                 
        uint256 tokenRefund = IServiceTokenUtility(serviceRegistryTokenUtility).unbondTokenRefund(msg.sender, serviceId);

                                                           
        (success, refund) = IService(serviceRegistry).unbond(msg.sender, serviceId);

                                                                                                                    
        if (tokenRefund > 0) {
            refund = tokenRefund;
        }
    }

                                                                                                                     
                                                                                                            
                                                                                                                    
                                                                                                                 
                                                                                                 
                                                                                                                                              
                                                                                                              
                                                                             
                                    
                                                                                              
                                                                    
                                                                     
    function unbondWithSignature(address operator, uint256 serviceId, bytes memory signature)
        external
        returns (bool success, uint256 refund)
    {
                                  
        address serviceOwner = IERC721(serviceRegistry).ownerOf(serviceId);
        if (msg.sender != serviceOwner) {
            revert OwnerOnly(msg.sender, serviceOwner);
        }

                                                                      
                                                                                                                  
                                                                                   
                                           
        uint256 operatorService = uint256(uint160(operator));
                                          
        operatorService |= serviceId << 160;
        uint256 nonce = mapOperatorUnbondNonces[operatorService];
                                      
        bytes32 msgHash = getUnbondHash(operator, serviceOwner, serviceId, nonce);

                                                              
        _verifySignedHash(operator, msgHash, signature);

                                           
        nonce++;
        mapOperatorUnbondNonces[operatorService] = nonce;

                                                                 
        uint256 tokenRefund = IServiceTokenUtility(serviceRegistryTokenUtility).unbondTokenRefund(operator, serviceId);

                                                           
        (success, refund) = IService(serviceRegistry).unbond(operator, serviceId);

                                                                                                                    
        if (tokenRefund > 0) {
            refund = tokenRefund;
        }

        emit UnbondWithSignatureExecuted(operator, serviceId, refund);
    }

                                                                                                                       
                                                                                                            
                                                                                                                    
                                                                                                                 
                                                                                                 
                                                                                                                                              
                                                                                                              
                                                                                      
                                    
                                                       
                                                                                       
                                                                                              
                                                                        
    function registerAgentsWithSignature(
        address operator,
        uint256 serviceId,
        address[] memory agentInstances,
        uint32[] memory agentIds,
        bytes memory signature
    ) external payable returns (bool success) {
                                  
        address serviceOwner = IERC721(serviceRegistry).ownerOf(serviceId);
        if (msg.sender != serviceOwner) {
            revert OwnerOnly(msg.sender, serviceOwner);
        }

                                                                              
                                                                                                                  
                                                                                   
                                           
        uint256 operatorService = uint256(uint160(operator));
                                                                                        
        operatorService |= serviceId << 160;
        uint256 nonce = mapOperatorRegisterAgentsNonces[operatorService];
                                           
        bytes32 msgHash = getRegisterAgentsHash(operator, serviceOwner, serviceId, agentInstances, agentIds, nonce);

                                                              
        _verifySignedHash(operator, msgHash, signature);

                                           
        nonce++;
        mapOperatorRegisterAgentsNonces[operatorService] = nonce;

                                       
        bool isTokenSecured =
            IServiceTokenUtility(serviceRegistryTokenUtility).registerAgentsTokenDeposit(operator, serviceId, agentIds);

                                                                      
        if (isTokenSecured) {
                                                                                                                  
                                                          
            success = IService(serviceRegistry).registerAgents{value: agentInstances.length * BOND_WRAPPER}(
                operator, serviceId, agentInstances, agentIds
            );
        } else {
                                                           
            success = IService(serviceRegistry).registerAgents{value: msg.value}(
                operator, serviceId, agentInstances, agentIds
            );
        }

        emit RegisterAgentsWithSignatureExecuted(operator, serviceId, agentInstances, agentIds);
    }
}
