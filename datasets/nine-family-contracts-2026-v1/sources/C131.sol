                               
pragma solidity ^0.8.15;

import "./GenericRegistry.sol";
import "./interfaces/IMultisig.sol";
import "./interfaces/IRegistry.sol";

                                   
struct AgentParams {
                                                                                         
    uint32 slots;
                                                                  
    uint96 bond;
}

                                   
struct AgentInstance {
                                   
    address instance;
                                                                                                            
    uint32 agentId;
}

                                                                     
                                                                
contract ServiceRegistry is GenericRegistry {
    event DrainerUpdated(address indexed drainer);
    event Deposit(address indexed sender, uint256 amount);
    event Refund(address indexed receiver, uint256 amount);
    event CreateService(uint256 indexed serviceId);
    event UpdateService(uint256 indexed serviceId, bytes32 configHash);
    event RegisterInstance(address indexed operator, uint256 indexed serviceId, address indexed agentInstance, uint256 agentId);
    event CreateMultisigWithAgents(uint256 indexed serviceId, address indexed multisig);
    event ActivateRegistration(uint256 indexed serviceId);
    event TerminateService(uint256 indexed serviceId);
    event OperatorSlashed(uint256 amount, address indexed operator, uint256 indexed serviceId);
    event OperatorUnbond(address indexed operator, uint256 indexed serviceId);
    event DeployService(uint256 indexed serviceId);
    event Drain(address indexed drainer, uint256 amount);

    enum ServiceState {
        NonExistent,
        PreRegistration,
        ActiveRegistration,
        FinishedRegistration,
        Deployed,
        TerminatedBonded
    }

                         
    struct Service {
                                          
                                             
        uint96 securityDeposit;
                                               
        address multisig;
                                                      
        bytes32 configHash;
                                                                                                                        
                                                                                                  
        uint32 threshold;
                                                                                                         
        uint32 maxNumAgentInstances;
                                                                                                 
        uint32 numAgentInstances;
                        
        ServiceState state;
                                                                                                            
        uint32[] agentIds;
    }

                             
    address public immutable agentRegistry;
                                                                      
    uint96 public slashedFunds;
                                                                                                            
    address public drainer;
                                      
    string public constant VERSION = "1.0.0";
                                                                              
    mapping (uint256 => bytes32[]) public mapConfigHashes;
                                                                                          
    mapping(uint256 => AgentInstance[]) public mapOperatorAndServiceIdAgentInstances;
                                                                                                                  
    mapping(uint256 => AgentParams) public mapServiceAndAgentIdAgentParams;
                                                                                                             
    mapping(uint256 => address[]) public mapServiceAndAgentIdAgentInstances;
                                                                                       
    mapping(uint256 => uint96) public mapOperatorAndServiceIdOperatorBalances;
                                                                                                                        
    mapping (address => address) public mapAgentInstanceOperators;
                                                       
                                                                  
    mapping (uint256 => uint32[]) public mapServiceIdSetComponentIds;
                                                   
    mapping (uint256 => uint32[]) public mapServiceIdSetAgentIds;
                                                 
    mapping (address => bool) public mapMultisigs;
                                        
    mapping (uint256 => Service) public mapServices;

                                          
                                           
                                             
                                                      
                                                     
    constructor(string memory _name, string memory _symbol, string memory _baseURI, address _agentRegistry)
        ERC721(_name, _symbol)
    {
        baseURI = _baseURI;
        agentRegistry = _agentRegistry;
        owner = msg.sender;
    }

                                 
                                               
    function changeDrainer(address newDrainer) external {
        if (msg.sender != owner) {
            revert OwnerOnly(msg.sender, owner);
        }

                                     
        if (newDrainer == address(0)) {
            revert ZeroAddress();
        }

        drainer = newDrainer;
        emit DrainerUpdated(newDrainer);
    }

                                                        
                                                                    
                                            
                                                                                                                       
    function _initialChecks(
        bytes32 configHash,
        uint32[] memory agentIds,
        AgentParams[] memory agentParams
    ) private view
    {
                                            
        if (configHash == 0) {
            revert ZeroValue();
        }

                                                                             
        if (agentIds.length == 0 || agentIds.length != agentParams.length) {
            revert WrongArrayLength(agentIds.length, agentParams.length);
        }

                                                  
        uint256 agentTotalSupply = IRegistry(agentRegistry).totalSupply();
        uint256 lastId;
        for (uint256 i = 0; i < agentIds.length; i++) {
            if (agentIds[i] < (lastId + 1) || agentIds[i] > agentTotalSupply) {
                revert WrongAgentId(agentIds[i]);
            }
            lastId = agentIds[i];
        }
    }

                                   
                                                               
                                            
                                                                                                                       
                                                      
                                   
    function _setServiceData(
        Service memory service,
        uint32[] memory agentIds,
        AgentParams[] memory agentParams,
        uint256 size,
        uint256 serviceId
    ) private
    {
                           
        uint96 securityDeposit;
                                                                    
        service.agentIds = new uint32[](size);
        for (uint256 i = 0; i < size; i++) {
            service.agentIds[i] = agentIds[i];
                                                                                                                    
                                                                                                                       
                                                                                                                      
                                               
            uint256 serviceAgent = serviceId;
                                               
            serviceAgent |= uint256(agentIds[i]) << 32;
            mapServiceAndAgentIdAgentParams[serviceAgent] = agentParams[i];
            service.maxNumAgentInstances += agentParams[i].slots;
                                                                                       
            if (agentParams[i].bond > securityDeposit) {
                securityDeposit = agentParams[i].bond;
            }
        }
        service.securityDeposit = securityDeposit;

                                                                                                                  
        uint256 checkThreshold = uint256(service.maxNumAgentInstances * 2 + 1);
        if (checkThreshold % 3 == 0) {
            checkThreshold = checkThreshold / 3;
        } else {
            checkThreshold = checkThreshold / 3 + 1;
        }
        if (service.threshold < checkThreshold || service.threshold > service.maxNumAgentInstances) {
            revert WrongThreshold(service.threshold, checkThreshold, service.maxNumAgentInstances);
        }
    }

                                   
                                                                           
                                                                    
                                                                        
                                                                                                                       
                                                                                      
                                             
    function create(
        address serviceOwner,
        bytes32 configHash,
        uint32[] memory agentIds,
        AgentParams[] memory agentParams,
        uint32 threshold
    ) external returns (uint256 serviceId)
    {
                           
        if (_locked > 1) {
            revert ReentrancyGuard();
        }
        _locked = 2;

                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                                        
        if (serviceOwner == address(0)) {
            revert ZeroAddress();
        }

                                 
        _initialChecks(configHash, agentIds, agentParams);

                                                                                                                       
        for (uint256 i = 0; i < agentIds.length; i++) {
            if (agentParams[i].slots == 0 || agentParams[i].bond == 0) {
                revert ZeroValue();
            }
        }

                                  
        serviceId = totalSupply;
        serviceId++;

                                                                 
        Service memory service;
                                                             
        service.threshold = threshold;
                                     
        service.configHash = configHash;
                                        
        service.state = ServiceState.PreRegistration;

                           
        _setServiceData(service, agentIds, agentParams, agentIds.length, serviceId);
        mapServices[serviceId] = service;
        totalSupply = serviceId;

                                                                                          
        _safeMint(serviceOwner, serviceId);

        emit CreateService(serviceId);

        _locked = 1;
    }

                                             
                                                                           
                                                                    
                                                                        
                                                                                                                       
                                                                                      
                                                  
                                                                
    function update(
        address serviceOwner,
        bytes32 configHash,
        uint32[] memory agentIds,
        AgentParams[] memory agentParams,
        uint32 threshold,
        uint256 serviceId
    ) external returns (bool success)
    {
                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                          
        address actualOwner = ownerOf(serviceId);
        if (actualOwner != serviceOwner) {
            revert OwnerOnly(serviceOwner, actualOwner);
        }

        Service memory service = mapServices[serviceId];
        if (service.state != ServiceState.PreRegistration) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }

                                 
        _initialChecks(configHash, agentIds, agentParams);

                                                             
        service.threshold = threshold;
        service.maxNumAgentInstances = 0;

                                                                                                                     
        uint32[] memory newAgentIds = new uint32[](agentIds.length);
        AgentParams[] memory newAgentParams = new AgentParams[](agentIds.length);
        uint256 size;
        for (uint256 i = 0; i < agentIds.length; i++) {
            if (agentParams[i].slots == 0) {
                                                                                                                        
                                                                                  
                uint256 serviceAgent = serviceId;
                serviceAgent |= uint256(agentIds[i]) << 32;
                delete mapServiceAndAgentIdAgentParams[serviceAgent];
            } else {
                newAgentIds[size] = agentIds[i];
                newAgentParams[size] = agentParams[i];
                size++;
            }
        }
                                                                        
        bytes32 lastConfigHash = service.configHash;
        if (lastConfigHash != configHash) {
            mapConfigHashes[serviceId].push(lastConfigHash);
            service.configHash = configHash;
        }

                                                                  
        _setServiceData(service, newAgentIds, newAgentParams, size, serviceId);
        mapServices[serviceId] = service;

        emit UpdateService(serviceId, configHash);
        success = true;
    }

                                   
                                                                           
                                                  
                                                                
    function activateRegistration(address serviceOwner, uint256 serviceId) external payable returns (bool success)
    {
                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                          
        address actualOwner = ownerOf(serviceId);
        if (actualOwner != serviceOwner) {
            revert OwnerOnly(serviceOwner, actualOwner);
        }

        Service storage service = mapServices[serviceId];
                                   
        if (service.state != ServiceState.PreRegistration) {
            revert ServiceMustBeInactive(serviceId);
        }

        if (msg.value != service.securityDeposit) {
            revert IncorrectRegistrationDepositValue(msg.value, service.securityDeposit, serviceId);
        }

                                                   
        service.state = ServiceState.ActiveRegistration;

        emit ActivateRegistration(serviceId);
        success = true;
    }

                                       
                                                
                                                  
                                                       
                                                                                       
                                                                
    function registerAgents(
        address operator,
        uint256 serviceId,
        address[] memory agentInstances,
        uint32[] memory agentIds
    ) external payable returns (bool success)
    {
                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                                                                                             
        if (agentInstances.length != agentIds.length) {
            revert WrongArrayLength(agentInstances.length, agentIds.length);
        }

        Service storage service = mapServices[serviceId];
                                                          
        if (service.state != ServiceState.ActiveRegistration) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }

                                                                  
        uint256 numAgents = agentInstances.length;
        uint256 totalBond = 0;
        for (uint256 i = 0; i < numAgents; ++i) {
                                                                
                                                                                                                    
                                                                              
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(agentIds[i]) << 32;
            AgentParams memory agentParams = mapServiceAndAgentIdAgentParams[serviceAgent];
            if (agentParams.slots == 0) {
                revert AgentNotInService(agentIds[i], serviceId);
            }
            totalBond += agentParams.bond;
        }
        if (msg.value != totalBond) {
            revert IncorrectAgentBondingValue(msg.value, totalBond, serviceId);
        }

                                                                               
        if (mapAgentInstanceOperators[operator] != address(0)) {
            revert WrongOperator(serviceId);
        }

                                                                                                                  
                                           
        uint256 operatorService = uint256(uint160(operator));
                                                                                            
        operatorService |= serviceId << 160;
        for (uint256 i = 0; i < numAgents; ++i) {
            address agentInstance = agentInstances[i];
            uint32 agentId = agentIds[i];

                                                                         
            if (operator == agentInstance) {
                revert WrongOperator(serviceId);
            }

                                                                                  
            if (mapAgentInstanceOperators[agentInstance] != address(0)) {
                revert AgentInstanceRegistered(mapAgentInstanceOperators[agentInstance]);
            }

                                                                                              
                                                                              
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(agentIds[i]) << 32;
            if (mapServiceAndAgentIdAgentInstances[serviceAgent].length == mapServiceAndAgentIdAgentParams[serviceAgent].slots) {
                revert AgentInstancesSlotsFilled(serviceId);
            }

                                                                              
            mapServiceAndAgentIdAgentInstances[serviceAgent].push(agentInstance);
            mapOperatorAndServiceIdAgentInstances[operatorService].push(AgentInstance(agentInstance, agentId));
            service.numAgentInstances++;
            mapAgentInstanceOperators[agentInstance] = operator;

            emit RegisterInstance(operator, serviceId, agentInstance, agentId);
        }

                                                                                                       
        if (service.numAgentInstances == service.maxNumAgentInstances) {
            service.state = ServiceState.FinishedRegistration;
        }

                                            
        mapOperatorAndServiceIdOperatorBalances[operatorService] += uint96(msg.value);

        emit Deposit(operator, msg.value);
        success = true;
    }

                                                                                                                
                                                                           
                                                  
                                                                      
                                                           
                                                         
    function deploy(
        address serviceOwner,
        uint256 serviceId,
        address multisigImplementation,
        bytes memory data
    ) external returns (address multisig)
    {
                           
        if (_locked > 1) {
            revert ReentrancyGuard();
        }
        _locked = 2;

                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                          
        address actualOwner = ownerOf(serviceId);
        if (actualOwner != serviceOwner) {
            revert OwnerOnly(serviceOwner, actualOwner);
        }

                                                            
        if (!mapMultisigs[multisigImplementation]) {
            revert UnauthorizedMultisig(multisigImplementation);
        }

        Service storage service = mapServices[serviceId];
        if (service.state != ServiceState.FinishedRegistration) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }

                                                   
        address[] memory agentInstances = _getAgentInstances(service, serviceId);

                                                 
        multisig = IMultisig(multisigImplementation).create(agentInstances, service.threshold, data);

                                                                  
        mapServiceIdSetAgentIds[serviceId] = service.agentIds;
        mapServiceIdSetComponentIds[serviceId] = IRegistry(agentRegistry).calculateSubComponents(service.agentIds);

        service.multisig = multisig;
        service.state = ServiceState.Deployed;

        emit CreateMultisigWithAgents(serviceId, multisig);
        emit DeployService(serviceId);

        _locked = 1;
    }

                                                
                                                       
                                                      
                                    
                                                                
    function slash(address[] memory agentInstances, uint96[] memory amounts, uint256 serviceId) external
        returns (bool success)
    {
                                           
                                                                                                       
                                                                                                                     
                                                                                                                  
                                                              
        Service memory service = mapServices[serviceId];
        if (service.state != ServiceState.Deployed) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }

                                   
        if (agentInstances.length != amounts.length) {
            revert WrongArrayLength(agentInstances.length, amounts.length);
        }

                                                                                     
        if (msg.sender != service.multisig) {
            revert OnlyOwnServiceMultisig(msg.sender, service.multisig, serviceId);
        }

                                        
        uint256 numInstancesToSlash = agentInstances.length;
        for (uint256 i = 0; i < numInstancesToSlash; ++i) {
                                                            
            address operator = mapAgentInstanceOperators[agentInstances[i]];
                                                                                                                      
                                               
            uint256 operatorService = uint256(uint160(operator));
                                              
            operatorService |= serviceId << 160;
                                                                                     
            uint96 balance = mapOperatorAndServiceIdOperatorBalances[operatorService];
            if ((amounts[i] + 1) > balance) {
                                                                                            
                slashedFunds += balance;
                balance = 0;
            } else {
                slashedFunds += amounts[i];
                balance -= amounts[i];
            }
            mapOperatorAndServiceIdOperatorBalances[operatorService] = balance;

            emit OperatorSlashed(amounts[i], operator, serviceId);
        }
        success = true;
    }

                                    
                                                 
                                                  
                                                                
                                                             
    function terminate(address serviceOwner, uint256 serviceId) external returns (bool success, uint256 refund)
    {
                           
        if (_locked > 1) {
            revert ReentrancyGuard();
        }
        _locked = 2;

                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                          
        address actualOwner = ownerOf(serviceId);
        if (actualOwner != serviceOwner) {
            revert OwnerOnly(serviceOwner, actualOwner);
        }

        Service storage service = mapServices[serviceId];
                                                     
        if (service.state == ServiceState.PreRegistration || service.state == ServiceState.TerminatedBonded) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }
                                                                                            
        if (service.numAgentInstances > 0) {
            service.state = ServiceState.TerminatedBonded;
        } else {
            service.state = ServiceState.PreRegistration;
        }
        
                                    
        delete mapServiceIdSetComponentIds[serviceId];
        delete mapServiceIdSetAgentIds[serviceId];
        for (uint256 i = 0; i < service.agentIds.length; ++i) {
                                                                              
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(service.agentIds[i]) << 32;
            delete mapServiceAndAgentIdAgentInstances[serviceAgent];
        }

                                                                
        refund = service.securityDeposit;
                                                                                               
        (bool result, ) = serviceOwner.call{value: refund}("");
        if (!result) {
            revert TransferFailed(address(0), address(this), serviceOwner, refund);
        }

        emit Refund(serviceOwner, refund);
        emit TerminateService(serviceId);
        success = true;

        _locked = 1;
    }

                                                                      
                                                    
                                    
                                                                
                                                                     
    function unbond(address operator, uint256 serviceId) external returns (bool success, uint256 refund) {
                           
        if (_locked > 1) {
            revert ReentrancyGuard();
        }
        _locked = 2;

                                                                   
        if (manager != msg.sender) {
            revert ManagerOnly(msg.sender, manager);
        }

                                                     
        if (operator == address(0)) {
            revert ZeroAddress();
        }

        Service storage service = mapServices[serviceId];
                                                                                                         
        if (service.state != ServiceState.TerminatedBonded) {
            revert WrongServiceState(uint256(service.state), serviceId);
        }

                                                                    
                                                                                                                  
                                           
        uint256 operatorService = uint256(uint160(operator));
                                          
        operatorService |= serviceId << 160;
        AgentInstance[] memory agentInstances = mapOperatorAndServiceIdAgentInstances[operatorService];
        uint256 numAgentsUnbond = agentInstances.length;
        if (numAgentsUnbond == 0) {
            revert OperatorHasNoInstances(operator, serviceId);
        }

                                                      
        service.numAgentInstances -= uint32(numAgentsUnbond);
                                                                                                                   
                                                                                                            
        if (service.numAgentInstances == 0) {
            service.state = ServiceState.PreRegistration;
        }
                                                                                                                
                                                                                                                        

                                                                     
        for (uint256 i = 0; i < numAgentsUnbond; i++) {
                                                                              
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(agentInstances[i].agentId) << 32;
            refund += mapServiceAndAgentIdAgentParams[serviceAgent].bond;
                                                                           
            delete mapAgentInstanceOperators[agentInstances[i].instance];
        }
                                                                          
        delete mapOperatorAndServiceIdAgentInstances[operatorService];

                               
        uint96 balance = mapOperatorAndServiceIdOperatorBalances[operatorService];
                                                                                                    
        if (refund > balance) {
            refund = balance;
        }

                              
        if (refund > 0) {
                                                                      
            mapOperatorAndServiceIdOperatorBalances[operatorService] = 0;
                              
            (bool result, ) = operator.call{value: refund}("");
            if (!result) {
                revert TransferFailed(address(0), address(this), operator, refund);
            }
            emit Refund(operator, refund);
        }

        emit OperatorUnbond(operator, serviceId);
        success = true;

        _locked = 1;
    }

                                       
                                    
                                                     
    function getService(uint256 serviceId) external view returns (Service memory service) {
        service = mapServices[serviceId];
    }

                                                                                                
                                    
                                                                         
                                                                                
    function getAgentParams(uint256 serviceId) external view
        returns (uint256 numAgentIds, AgentParams[] memory agentParams)
    {
        Service memory service = mapServices[serviceId];
        numAgentIds = service.agentIds.length;
        agentParams = new AgentParams[](numAgentIds);
        for (uint256 i = 0; i < numAgentIds; ++i) {
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(service.agentIds[i]) << 32;
            agentParams[i] = mapServiceAndAgentIdAgentParams[serviceAgent];
        }
    }

                                                                                  
                                    
                                          
                                                            
                                                                                         
    function getInstancesForAgentId(uint256 serviceId, uint256 agentId) external view
        returns (uint256 numAgentInstances, address[] memory agentInstances)
    {
        uint256 serviceAgent = serviceId;
        serviceAgent |= agentId << 32;
        numAgentInstances = mapServiceAndAgentIdAgentInstances[serviceAgent].length;
        agentInstances = new address[](numAgentInstances);
        for (uint256 i = 0; i < numAgentInstances; i++) {
            agentInstances[i] = mapServiceAndAgentIdAgentInstances[serviceAgent][i];
        }
    }

                                      
                                        
                                   
                                                                              
    function _getAgentInstances(Service memory service, uint256 serviceId) private view
        returns (address[] memory agentInstances)
    {
        agentInstances = new address[](service.numAgentInstances);
        uint256 count;
        for (uint256 i = 0; i < service.agentIds.length; i++) {
                                                                              
            uint256 serviceAgent = serviceId;
            serviceAgent |= uint256(service.agentIds[i]) << 32;
            for (uint256 j = 0; j < mapServiceAndAgentIdAgentInstances[serviceAgent].length; j++) {
                agentInstances[count] = mapServiceAndAgentIdAgentInstances[serviceAgent][j];
                count++;
            }
        }
    }

                                          
                                   
                                                            
                                                                              
    function getAgentInstances(uint256 serviceId) external view
        returns (uint256 numAgentInstances, address[] memory agentInstances)
    {
        Service memory service = mapServices[serviceId];
        agentInstances = _getAgentInstances(service, serviceId);
        numAgentInstances = agentInstances.length;
    }

                                                 
                                    
                                           
                                                                                               
    function getPreviousHashes(uint256 serviceId) external view
        returns (uint256 numHashes, bytes32[] memory configHashes)
    {
        configHashes = mapConfigHashes[serviceId];
        numHashes = configHashes.length;
    }

                                                                                                      
                                                                                         
                                    
                                                           
                                                     
    function getUnitIdsOfService(IRegistry.UnitType unitType, uint256 serviceId) external view
        returns (uint256 numUnitIds, uint32[] memory unitIds)
    {
        if (unitType == IRegistry.UnitType.Component) {
            unitIds = mapServiceIdSetComponentIds[serviceId];
        } else {
            unitIds = mapServiceIdSetAgentIds[serviceId];
        }
        numUnitIds = unitIds.length;
    }

                                                               
                                         
                                    
                                                    
    function getOperatorBalance(address operator, uint256 serviceId) external view returns (uint256 balance)
    {
        uint256 operatorService = uint256(uint160(operator));
        operatorService |= serviceId << 160;
        balance = mapOperatorAndServiceIdOperatorBalances[operatorService];
    }

                                                                 
                                                             
                                                     
                                                                
    function changeMultisigPermission(address multisig, bool permission) external returns (bool success) {
                                           
        if (msg.sender != owner) {
            revert OwnerOnly(msg.sender, owner);
        }

        if (multisig == address(0)) {
            revert ZeroAddress();
        }
        mapMultisigs[multisig] = permission;
        success = true;
    }

                                  
                                      
    function drain() external returns (uint256 amount) {
                           
        if (_locked > 1) {
            revert ReentrancyGuard();
        }
        _locked = 2;

                                        
        if (msg.sender != drainer) {
            revert ManagerOnly(msg.sender, drainer);
        }

                                  
        amount = slashedFunds;
        if (amount > 0) {
            slashedFunds = 0;
                              
            (bool result, ) = msg.sender.call{value: amount}("");
            if (!result) {
                revert TransferFailed(address(0), address(this), msg.sender, amount);
            }
            emit Drain(msg.sender, amount);
        }

        _locked = 1;
    }

                                          
                                    
                             
    function _getUnitHash(uint256 serviceId) internal view override returns (bytes32) {
        return mapServices[serviceId].configHash;
    }
}
