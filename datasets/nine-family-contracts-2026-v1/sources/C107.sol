                               
pragma solidity 0.8.24;

import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import "./interfaces/VanaPoolEntityStorageV1.sol";

contract VanaPoolEntityImplementation is
    UUPSUpgradeable,
    PausableUpgradeable,
    AccessControlUpgradeable,
    ReentrancyGuardUpgradeable,
    VanaPoolEntityStorageV1
{
    using EnumerableSet for EnumerableSet.UintSet;

                                                                             
                                                                           
    uint256 public constant MAX_COMMISSION = 100e18;

                                                 
    event EntityCreated(uint256 indexed entityId, address ownerAddress, string name, uint256 maxAPY);
    event EntityUpdated(uint256 indexed entityId, address ownerAddress, string name);
    event EntityStatusUpdated(uint256 indexed entityId, EntityStatus newStatus);
    event EntityMaxAPYUpdated(uint256 indexed entityId, uint256 newMaxAPY);
    event EntityRewardModelUpdated(uint256 indexed entityId, RewardModel model);
    event EntityCommissionUpdated(uint256 indexed entityId, uint256 newCommissionRate);
    event CommissionClaimed(uint256 indexed entityId, address indexed to, uint256 amount);
    event EntityStakingBlockedUpdated(uint256 indexed entityId, bool blocked);
    event RewardsAdded(uint256 indexed entityId, uint256 amount);
    event RewardsDistributed(uint256 indexed entityId, uint256 amount, uint64 start, uint32 duration);
    event QueuedRewardsToppedUp(uint256 indexed entityId, uint256 addedAmount, uint256 newQueuedTotal);
    event RewardsProcessed(uint256 indexed entityId, uint256 distributedAmount);
    event ForfeitedRewardsReturned(uint256 indexed entityId, uint256 amount);

                    
    error InvalidParam();
    error InvalidEntityId();
    error InvalidEntityStatus();
    error InvalidAddress();
    error InvalidName();
    error NotEntityOwner();
    error EntityNameAlreadyExists();
    error NameTooShort();
    error InvalidRegistrationStake();
    error StakersStillPresent();
    error InvalidRewardModel();
    error InsufficientRewardFunds();
    error NotAuthorized();
    error TransferFailed();

    modifier onlyEntityOwner(uint256 entityId) {
        if (_entities[entityId].ownerAddress != msg.sender) {
            revert NotEntityOwner();
        }
        _;
    }

                                                    
    constructor() {
        _disableInitializers();
    }

       
                                       
                                            
                                                                                
       
    function initialize(
        address ownerAddress,
        address vanaPoolStakingAddress,
        uint256 initialMinRegistrationStake,
        uint256 initialMaxAPYDefault
    ) external initializer {
        __AccessControl_init();
        __UUPSUpgradeable_init();
        __ReentrancyGuard_init();
        __Pausable_init();

        vanaPoolStaking = IVanaPoolStaking(vanaPoolStakingAddress);
        minRegistrationStake = initialMinRegistrationStake;
        maxAPYDefault = initialMaxAPYDefault;

        _grantRole(DEFAULT_ADMIN_ROLE, ownerAddress);
        _grantRole(MAINTAINER_ROLE, ownerAddress);
        _grantRole(VANA_POOL_ROLE, vanaPoolStakingAddress);
    }

       
                                   
                                                                  
      
                                                                   
       
    function _authorizeUpgrade(address newImplementation) internal virtual override onlyRole(DEFAULT_ADMIN_ROLE) {}

       
                                                                                 
                                                
                                                                               
       
    function addTotalDistributedRewards(
        uint256[] calldata entityIds,
        uint256[] calldata amounts
    ) external onlyRole(MAINTAINER_ROLE) {
        if (entityIds.length != amounts.length) {
            revert InvalidParam();
        }

        for (uint256 i = 0; i < entityIds.length; i++) {
            _entities[entityIds[i]].totalDistributedRewards += amounts[i];
        }
    }

       
                                                  
       
    function version() external pure virtual override returns (uint256) {
        return 2;
    }

       
                                      
                                           
                                 
       
    function entities(uint256 entityId) public view override returns (EntityInfo memory) {
        Entity storage entity = _entities[entityId];

        return
            EntityInfo({
                entityId: entityId,
                ownerAddress: entity.ownerAddress,
                status: entity.status,
                name: entity.name,
                maxAPY: entity.maxAPY,
                lockedRewardPool: entity.lockedRewardPool,
                activeRewardPool: entity.activeRewardPool,
                totalShares: entity.totalShares,
                lastUpdateTimestamp: entity.lastUpdateTimestamp,
                totalDistributedRewards: entity.totalDistributedRewards
            });
    }

       
                                                                            
       
    function entityRewardModel(uint256 entityId) external view override returns (RewardModel) {
        return _entities[entityId].rewardModel;
    }

       
                                                                             
                                                                  
       
    function entityRewardSchedule(
        uint256 entityId
    ) external view override returns (RewardSchedule memory) {
        return _entities[entityId].rewardSchedule;
    }

       
                                                                            
                                                                             
                                                  
       
    function committedRewards(uint256 entityId) external view override returns (uint256) {
        return _committedRewards(_entities[entityId].rewardSchedule);
    }

       
                                                                                  
                                                                       
                                                                                  
                                                        
      
                                                                                  
                                                                                  
                                                                           
       
    function stakeSecondsAt(uint256 entityId) external view override returns (uint256) {
        Entity storage entity = _entities[entityId];
                                                                           
                                                                                
                                                       
        if (entity.stakeSecondsUpdatedAt == 0 || entity.status != EntityStatus.Active) {
            return entity.stakeSeconds;
        }
        return
            entity.stakeSeconds +
            entity.activeRewardPool *
            (block.timestamp - entity.stakeSecondsUpdatedAt);
    }

       
                                                          
      
                                                                
                                                                        
       
    function entityShareToVana(uint256 entityId) external view override returns (uint256) {
        Entity storage entity = _entities[entityId];

        return entity.totalShares > 0 ? (entity.activeRewardPool * 1e18) / entity.totalShares : 1e18;
    }

       
                                                           
      
                                                                
                                                                           
       
    function vanaToEntityShare(uint256 entityId) external view override returns (uint256) {
        Entity storage entity = _entities[entityId];

        return entity.activeRewardPool > 0 ? (entity.totalShares * 1e18) / entity.activeRewardPool : 1e18;
    }

       
                                              
                                               
                                 
       
    function entityByName(string memory entityName) external view override returns (EntityInfo memory) {
        uint256 entityId = entityNameToId[entityName];
        return entities(entityId);
    }

       
                                  
       
    function pause() external override onlyRole(MAINTAINER_ROLE) {
        _pause();
    }

       
                                    
       
    function unpause() external override onlyRole(MAINTAINER_ROLE) {
        _unpause();
    }

       
                                                           
                                                                                
       
    function updateVanaPool(address newVanaPoolStakingAddress) external override onlyRole(MAINTAINER_ROLE) {
        if (address(newVanaPoolStakingAddress) == address(0)) {
            revert InvalidAddress();
        }

        _revokeRole(VANA_POOL_ROLE, address(vanaPoolStaking));
        _grantRole(VANA_POOL_ROLE, address(newVanaPoolStakingAddress));

        vanaPoolStaking = IVanaPoolStaking(newVanaPoolStakingAddress);
    }

       
                                                     
                                                                        
       
    function updateMinRegistrationStake(uint256 newMinRegistrationStake) external override onlyRole(MAINTAINER_ROLE) {
        minRegistrationStake = newMinRegistrationStake;
    }

       
                                   
                                                                        
       
    function createEntity(
        EntityRegistrationInfo calldata entityRegistrationInfo
    ) external payable override whenNotPaused nonReentrant onlyRole(MAINTAINER_ROLE) {
        if (entityRegistrationInfo.ownerAddress == address(0)) {
            revert InvalidAddress();
        }

        if (
            entityNameToId[entityRegistrationInfo.name] != 0 || !_validateEntityNameLength(entityRegistrationInfo.name)
        ) {
            revert InvalidName();
        }

        if (msg.value != minRegistrationStake) {
            revert InvalidRegistrationStake();
        }

        uint256 registrationStake = msg.value;

        uint256 entityId = ++entitiesCount;
        Entity storage entity = _entities[entityId];

        entity.ownerAddress = entityRegistrationInfo.ownerAddress;
        entity.name = entityRegistrationInfo.name;
        entity.status = EntityStatus.Active;
        entity.maxAPY = maxAPYDefault;
        entity.lastUpdateTimestamp = block.timestamp;

        entityNameToId[entityRegistrationInfo.name] = entityId;
        _activeEntityIds.add(entityId);

                                                         
        entity.totalShares = registrationStake;
        entity.activeRewardPool = registrationStake;
        entity.stakeSecondsUpdatedAt = block.timestamp;                                   

                                                            
        vanaPoolStaking.registerEntityStake(entityId, entityRegistrationInfo.ownerAddress, registrationStake);

        (bool success, ) = payable(address(vanaPoolStaking.vanaPoolTreasury())).call{value: registrationStake}("");

        if (!success) {
            revert TransferFailed();
        }

        emit EntityCreated(entityId, entityRegistrationInfo.ownerAddress, entityRegistrationInfo.name, maxAPYDefault);
        emit EntityStatusUpdated(entityId, EntityStatus.Active);
    }

       
                                
                                           
                                                                   
       
    function updateEntity(
        uint256 entityId,
        EntityRegistrationInfo calldata entityRegistrationInfo
    ) external override whenNotPaused nonReentrant onlyEntityOwner(entityId) {
        if (entityRegistrationInfo.ownerAddress == address(0)) {
            revert InvalidAddress();
        }

        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                 
        if (keccak256(bytes(entityRegistrationInfo.name)) != keccak256(bytes(entity.name))) {
            if (
                entityNameToId[entityRegistrationInfo.name] != 0 ||
                !_validateEntityNameLength(entityRegistrationInfo.name)
            ) {
                revert InvalidName();
            }

                                   
            entityNameToId[entity.name] = 0;
            entityNameToId[entityRegistrationInfo.name] = entityId;
            entity.name = entityRegistrationInfo.name;
        }

                        
        entity.ownerAddress = entityRegistrationInfo.ownerAddress;

                                                                                         

        emit EntityUpdated(entityId, entityRegistrationInfo.ownerAddress, entityRegistrationInfo.name);
    }

             
                                      
                                                           
             
                                                                                                                          
                                                          
      
                                                         
                                               
               
      
                                            
                                       
      
                              
                                                   
                                                
      
                                                                       
           

       
                                                            
                                                      
       
    function addRewards(uint256 entityId) external payable override whenNotPaused {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

        if (msg.value == 0) {
            revert InvalidParam();
        }

                                    
        entity.lockedRewardPool += msg.value;

        (bool success, ) = payable(address(vanaPoolStaking.vanaPoolTreasury())).call{value: msg.value}("");

        if (!success) {
            revert TransferFailed();
        }

        emit RewardsAdded(entityId, msg.value);
    }

       
                                                                                
                                                                                 
                                                                                  
                                                                              
                                                                                  
      
                                                          
                                                                        
                                                                 
                                                             
       
    function distributeRewards(
        uint256 entityId,
        uint256 amount,
        uint64 start,
        uint32 duration
    ) external payable override whenNotPaused {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }
        if (msg.sender != entity.ownerAddress && !hasRole(MAINTAINER_ROLE, msg.sender)) {
            revert NotEntityOwner();
        }
        if (entity.rewardModel != RewardModel.STREAM) {
            revert InvalidRewardModel();
        }
        if (amount == 0 || start < block.timestamp) {
            revert InvalidParam();
        }

                                                                              
                                          
        processRewards(entityId);

                                                                                
                                                                     
        if (msg.value > 0) {
            entity.lockedRewardPool += msg.value;

            (bool success, ) = payable(address(vanaPoolStaking.vanaPoolTreasury())).call{value: msg.value}("");
            if (!success) {
                revert TransferFailed();
            }
        }

                                                           
        _scheduleDistribution(entity.rewardSchedule, amount, start, duration);

                                                                 
        if (entity.lockedRewardPool < _committedRewards(entity.rewardSchedule)) {
            revert InsufficientRewardFunds();
        }

        emit RewardsDistributed(entityId, amount, start, duration);
    }

       
                                                                          
                                                                           
                                                                                
                                                                          
      
                                                               
       
    function topUpQueuedRewards(uint256 entityId) external payable override whenNotPaused {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }
        if (msg.sender != entity.ownerAddress && !hasRole(MAINTAINER_ROLE, msg.sender)) {
            revert NotEntityOwner();
        }
        if (entity.rewardModel != RewardModel.STREAM) {
            revert InvalidRewardModel();
        }
        if (msg.value == 0 || entity.rewardSchedule.nextScheduledValue == 0) {
            revert InvalidParam();
        }

                                                               
        entity.lockedRewardPool += msg.value;

        (bool success, ) = payable(address(vanaPoolStaking.vanaPoolTreasury())).call{value: msg.value}("");
        if (!success) {
            revert TransferFailed();
        }

                                                                                
                                                                                  
        entity.rewardSchedule.nextScheduledValue += uint128(msg.value);

        emit QueuedRewardsToppedUp(entityId, msg.value, entity.rewardSchedule.nextScheduledValue);
    }

       
                                            
                                                           
       
    function processRewards(uint256 entityId) public override whenNotPaused {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                                             
        _checkpointStakeSeconds(entity);

                                                   
        uint256 timeElapsed = block.timestamp - entity.lastUpdateTimestamp;
        if (timeElapsed == 0) {
            return;
        }

        uint256 toDistribute;
        if (entity.rewardModel == RewardModel.APY) {
                                                          
            toDistribute = calculateYield(entity.activeRewardPool, entity.maxAPY, timeElapsed);
        } else {
                                                                       
            toDistribute = _vestStream(entity.rewardSchedule, entity.totalShares);
        }

        if (toDistribute > entity.lockedRewardPool) {
            toDistribute = entity.lockedRewardPool;
        }

                                                                             
                                                                              
        uint256 commission = (toDistribute * entity.commissionRate) / MAX_COMMISSION;
        uint256 delegatorReward = toDistribute - commission;

        entity.lockedRewardPool -= toDistribute;
        entity.activeRewardPool += delegatorReward;                                 
        entity.accruedCommission += commission;                             
        entity.totalDistributedRewards += delegatorReward;

                                        
        entity.lastUpdateTimestamp = block.timestamp;

        emit RewardsProcessed(entityId, toDistribute);
    }

       
                                         
                                    
                                                                  
       
    function updateEntityMaxAPY(uint256 entityId, uint256 newMaxAPY) external override onlyRole(MAINTAINER_ROLE) {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                       
        processRewards(entityId);

        entity.maxAPY = newMaxAPY;

        emit EntityMaxAPYUpdated(entityId, newMaxAPY);
    }

       
                                                                      
                                    
                                                 
       
    function updateEntityRewardModel(
        uint256 entityId,
        RewardModel model
    ) external override onlyRole(MAINTAINER_ROLE) {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                                               
                                                                               
                                                                             
        processRewards(entityId);

        entity.rewardModel = model;

        emit EntityRewardModelUpdated(entityId, model);
    }

       
                                                                               
                                                                           
                                                                                
                                                                             
                                                                                
                                                                            
                                                                                 
      
                                                                  
                                                    
                                                      
       
    function switchToStreamModel(
        uint256 entityId,
        uint64 start,
        uint32 duration
    ) external override onlyRole(MAINTAINER_ROLE) {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }
        if (entity.rewardModel != RewardModel.APY) {
            revert InvalidRewardModel();
        }

                                                                              
                                                     
        processRewards(entityId);
        entity.rewardModel = RewardModel.STREAM;
        delete entity.rewardSchedule;
        emit EntityRewardModelUpdated(entityId, RewardModel.STREAM);

                                                                              
                                                                             
                                                                               
                                                                              
                                                 
        uint256 residue = entity.lockedRewardPool;
        if (residue > 0) {
            if (start < block.timestamp) {
                revert InvalidParam();
            }
            _scheduleDistribution(entity.rewardSchedule, residue, start, duration);
            emit RewardsDistributed(entityId, residue, start, duration);
        }
    }

       
                                                                              
                                                                              
                                                                               
                                                                                    
      
                                    
                                                                      
       
    function updateEntityCommission(uint256 entityId, uint256 newCommissionRate) external override {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }
        if (msg.sender != entity.ownerAddress && !hasRole(MAINTAINER_ROLE, msg.sender)) {
            revert NotEntityOwner();
        }
        if (newCommissionRate > MAX_COMMISSION) {
            revert InvalidParam();
        }

                                                                                 
        processRewards(entityId);

        entity.commissionRate = newCommissionRate;

        emit EntityCommissionUpdated(entityId, newCommissionRate);
    }

       
                                                                               
                                                        
      
                                    
       
    function claimCommission(uint256 entityId) external override whenNotPaused nonReentrant {
        Entity storage entity = _entities[entityId];

        if (msg.sender != entity.ownerAddress && !hasRole(MAINTAINER_ROLE, msg.sender)) {
            revert NotEntityOwner();
        }

        processRewards(entityId);

        uint256 amount = entity.accruedCommission;
        if (amount == 0) {
            revert InvalidParam();
        }

        entity.accruedCommission = 0;

        bool success = vanaPoolStaking.vanaPoolTreasury().transferVana(payable(entity.ownerAddress), amount);
        if (!success) {
            revert TransferFailed();
        }

        emit CommissionClaimed(entityId, entity.ownerAddress, amount);
    }

       
                                                            
       
    function entityCommissionRate(uint256 entityId) external view override returns (uint256) {
        return _entities[entityId].commissionRate;
    }

       
                                                                             
       
    function entityAccruedCommission(uint256 entityId) external view override returns (uint256) {
        return _entities[entityId].accruedCommission;
    }

       
                                                                                 
                                                                          
                                                                             
                                                                                
                                            
      
                                    
                                                                       
       
    function updateEntityStakingBlocked(uint256 entityId, bool blocked) external override {
        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }
        if (msg.sender != entity.ownerAddress && !hasRole(MAINTAINER_ROLE, msg.sender)) {
            revert NotEntityOwner();
        }

        entity.stakingBlocked = blocked;

        emit EntityStakingBlockedUpdated(entityId, blocked);
    }

       
                                                                     
       
    function entityStakingBlocked(uint256 entityId) external view override returns (bool) {
        return _entities[entityId].stakingBlocked;
    }

       
                                      
                                                   
       
    function activeEntitiesValues() external view override returns (uint256[] memory) {
        return _activeEntityIds.values();
    }

       
                                           
                                       
                                        
       
    function _validateEntityNameLength(string memory name) internal pure returns (bool) {
        bytes memory nameBytes = bytes(name);
        uint256 count = 0;

        for (uint256 i = 0; i < nameBytes.length; i++) {
            if (nameBytes[i] != 0x20) {
                                                    
                count++;
            }
        }

        return count > 3;
    }

       
                                                                                      
                                    
                                                          
                                                        
                                                         
       
    function updateEntityPool(
        uint256 entityId,
        uint256 shares,
        uint256 amount,
        bool isStake
    ) external override whenNotPaused onlyRole(VANA_POOL_ROLE) {
        if (!hasRole(VANA_POOL_ROLE, msg.sender)) {
            revert NotAuthorized();
        }

        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                                            
                                                                                
        _checkpointStakeSeconds(entity);

                                                                        
        if (isStake) {
            entity.totalShares += shares;
            entity.activeRewardPool += amount;
        } else {
            entity.totalShares -= shares;
            entity.activeRewardPool -= amount;
        }
    }

       
                                                                       
                                                                             
                                                                                              
                                                                            
      
                                                                
                                                                                     
       
    function returnForfeitedRewards(
        uint256 entityId,
        uint256 amount
    ) external override whenNotPaused onlyRole(VANA_POOL_ROLE) {
        if (amount == 0) {
            return;
        }

        Entity storage entity = _entities[entityId];

        if (entity.status != EntityStatus.Active) {
            revert InvalidEntityStatus();
        }

                                                                          
                                                                     
        entity.lockedRewardPool += amount;
        entity.totalDistributedRewards -= amount;

        emit ForfeitedRewardsReturned(entityId, amount);
    }

       
                                                                                 
                                                                               
                                                                             
                                                                              
                                                                    
      
                                                        
                                                           
                                                      
       
    function redelegateDistributedRewards(
        uint256 fromEntityId,
        uint256 toEntityId,
        uint256 amount
    ) external override whenNotPaused onlyRole(VANA_POOL_ROLE) {
        if (amount == 0) {
            return;
        }

        Entity storage from = _entities[fromEntityId];
                                                                           
                                                                              
                                                      
        uint256 debit = amount < from.totalDistributedRewards ? amount : from.totalDistributedRewards;
        from.totalDistributedRewards -= debit;
        _entities[toEntityId].totalDistributedRewards += amount;
    }

       
                                                  
                                                          
                                          
                                                                       
                                                                     
       
    function calculateYield(uint256 principal, uint256 apy, uint256 time) public pure override returns (uint256) {
                                                                         
        uint256 rateAsDecimal = apy / 100;

                                    
        uint256 exponent = (rateAsDecimal * time) / 365 days;
        uint256 eToExponent = calculateExponential(exponent);

                                                                               
        return (principal * (eToExponent - 1e18)) / 1e18;
    }

       
                                                                
                                    
                                 
       
    function calculateContinuousAPYByEntity(uint256 entityId) external view override returns (uint256) {
                                                                         
        uint256 rateAsDecimal = _entities[entityId].maxAPY / 100;

                               
        uint256 eToRate = calculateExponential(rateAsDecimal);

                                                             
        return (eToRate - 1e18) * 100;
    }

       
                                                                        
                                                                                
                                                   
                                                                                
                                                                                 
                                                                                
                                                                                   
                                                                              
                                           
       
    function currentAPYByEntity(uint256 entityId) external view override returns (uint256) {
        Entity storage entity = _entities[entityId];

        if (entity.rewardModel == RewardModel.APY) {
            if (entity.lockedRewardPool == 0) {
                return 0;
            }
            uint256 rateAsDecimal = entity.maxAPY / 100;
            return (calculateExponential(rateAsDecimal) - 1e18) * 100;
        }

                                                                             
                                                                          
                                                   
        RewardSchedule storage schedule = entity.rewardSchedule;
        uint256 end = uint256(schedule.start) + schedule.duration;
        if (
            entity.activeRewardPool == 0 ||
            schedule.scheduledValue == 0 ||
            schedule.duration == 0 ||
            block.timestamp < schedule.start ||
            block.timestamp >= end
        ) {
            return 0;
        }
        return
            (uint256(schedule.scheduledValue) * 365 days * 100 * 1e18) /
            (uint256(schedule.duration) * entity.activeRewardPool);
    }

       
                                                                                
                                                                           
                                                                                
                                                                        
                                      
      
                                                                           
                                                                            
                                                                                
      
                                                                          
                                                            
                                                                
       
    function _vestStream(
        RewardSchedule storage schedule,
        uint256 totalShares
    ) internal returns (uint256 toVest) {
                                                                               
                                                        
        if (schedule.scheduledValue == 0 || totalShares == 0) {
            return 0;
        }

                                                    
        if (block.timestamp < schedule.start) {
            return 0;
        }

        uint256 value = schedule.scheduledValue;
        uint256 start = schedule.start;
        uint256 duration = schedule.duration;
        uint256 last = schedule.lastUpdate;

                                                                            
                                                                               
        uint256 vestedNow;
        uint256 vestedAtLast;
        if (duration == 0) {
                                                                   
            vestedNow = value;
            vestedAtLast = last >= start ? value : 0;
        } else {
            uint256 end = start + duration;
            vestedNow = block.timestamp >= end ? value : (value * (block.timestamp - start)) / duration;
            vestedAtLast = last >= start ? (value * (last - start)) / duration : 0;
        }

        toVest = vestedNow - vestedAtLast;

                                                                               
                                                                               
                                                                           
                                                                              
        if (block.timestamp >= start + duration) {
            schedule.scheduledValue = schedule.nextScheduledValue;
            schedule.start = schedule.nextStart;
            schedule.duration = schedule.nextDuration;
            schedule.nextScheduledValue = 0;
            schedule.nextStart = 0;
            schedule.nextDuration = 0;
            toVest += _vestStream(schedule, totalShares);
        }

                                                                            
                                                                             
                                                                                  
                                                                                 
        schedule.lastUpdate = uint32(block.timestamp);
    }

       
                                                                             
                                                                                 
                                                                              
                                                                           
                                                                          
      
                                                                                  
                                                                                  
                                                                                  
                                                                                   
      
                                                                       
                                                                        
                                                   
                                                             
       
    function _scheduleDistribution(
        RewardSchedule storage schedule,
        uint256 amount,
        uint64 start,
        uint32 duration
    ) internal {
        uint256 activeEnd = uint256(schedule.start) + schedule.duration;

        if (
            start == 0 ||
            schedule.scheduledValue == 0 ||
            block.timestamp > activeEnd ||
            start < activeEnd
        ) {
                                                                              
                                                                              
                                                                               
                                                                               
            schedule.nextScheduledValue = 0;
            schedule.nextStart = 0;
            schedule.nextDuration = 0;
            schedule.scheduledValue = uint128(amount);
            schedule.start = start;
            schedule.duration = duration;
            schedule.lastUpdate = 0;
        } else {
                                                                          
                                                                            
            schedule.nextScheduledValue = uint128(amount);
            schedule.nextStart = start;
            schedule.nextDuration = duration;
        }
    }

       
                                                                              
                                                                                
                                                                       
       
    function _committedRewards(RewardSchedule storage schedule) internal view returns (uint256) {
        uint256 activeRemaining;
        if (schedule.scheduledValue > 0) {
            uint256 end = uint256(schedule.start) + schedule.duration;
            if (schedule.duration == 0) {
                                                                                 
                activeRemaining = schedule.lastUpdate >= schedule.start ? 0 : schedule.scheduledValue;
            } else if (block.timestamp >= end) {
                activeRemaining = 0;                
            } else if (block.timestamp <= schedule.start) {
                activeRemaining = schedule.scheduledValue;                                
            } else {
                uint256 vested = (uint256(schedule.scheduledValue) * (block.timestamp - schedule.start)) /
                    schedule.duration;
                activeRemaining = schedule.scheduledValue - vested;
            }
        }
        return activeRemaining + schedule.nextScheduledValue;
    }

       
                                                                           
                                                                              
                                                                                
                                                                                 
                                                             
      
                                                                              
                                                                            
                                                                                  
                                                                    
       
    function _checkpointStakeSeconds(Entity storage entity) internal {
        if (entity.stakeSecondsUpdatedAt == 0) {
            entity.stakeSecondsUpdatedAt = block.timestamp;                                   
            return;
        }
        if (entity.status == EntityStatus.Active) {
            entity.stakeSeconds += entity.activeRewardPool * (block.timestamp - entity.stakeSecondsUpdatedAt);
        }
        entity.stakeSecondsUpdatedAt = block.timestamp;
    }

                                                                   

       
                                                      
                                                                              
                                                      
                                          
       
    function calculateExponential(uint256 exponent) public pure returns (uint256 r) {
        unchecked {
            int256 x = int256(exponent);

                                                                         
                                                      
            if (x <= -42139678854452767551) return 0;

                                                                                     
                                                                                        
            if (x >= 135305999368893231589) revert("EXP_OVERFLOW");

                                                                                     
                                                                                       
                                                                   
            x = (x << 78) / 5 ** 18;

                                                                                       
                                                                               
                                                                                
            int256 k = ((x << 96) / 54916777467707473351141471128 + 2 ** 95) >> 96;
            x = x - k * 54916777467707473351141471128;

                                            

                                                                   
                                                                       
            int256 y = x + 1346386616545796478920950773328;
            y = ((y * x) >> 96) + 57155421227552351082224309758442;
            int256 p = y + x - 94201549194550492254356042504812;
            p = ((p * y) >> 96) + 28719021644029726153956944680412240;
            p = p * x + (4385272521454847904659076985693276 << 96);

                                                                                                
            int256 q = x - 2855989394907223263936484059900;
            q = ((q * x) >> 96) + 50020603652535783019961831881945;
            q = ((q * x) >> 96) - 533845033583426703283633433725380;
            q = ((q * x) >> 96) + 3604857256930695427073651918091429;
            q = ((q * x) >> 96) - 14423608567350463180887372962807573;
            q = ((q * x) >> 96) + 26449188498355588339934803723976023;

                                              
            assembly {
                                                                                            
                                                                                                
                                                                                
                r := sdiv(p, q)
            }

                                                             

                                            
                                                   
                                                          
                                                             
                                                                            
                                                                              
            r = (uint256(r) * 3822833074963236453042738258902158003155416615667) >> uint256(195 - k);
        }
    }
}
