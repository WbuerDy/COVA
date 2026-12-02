                                        
pragma solidity 0.8.30;

import {SafeCast} from "@openzeppelin4/contracts/utils/math/SafeCast.sol";

import {RocketStorageInterface} from "../../interface/RocketStorageInterface.sol";
import {DepositInterface} from "../../interface/casper/DepositInterface.sol";
import {RocketDAOProtocolSettingsMegapoolInterface} from "../../interface/dao/protocol/settings/RocketDAOProtocolSettingsMegapoolInterface.sol";
import {RocketDepositPoolInterface} from "../../interface/deposit/RocketDepositPoolInterface.sol";
import {RocketMegapoolDelegateInterface} from "../../interface/megapool/RocketMegapoolDelegateInterface.sol";
import {RocketNetworkRevenuesInterface} from "../../interface/network/RocketNetworkRevenuesInterface.sol";
import {RocketNodeDepositInterface} from "../../interface/node/RocketNodeDepositInterface.sol";
import {RocketRewardsPoolInterface} from "../../interface/rewards/RocketRewardsPoolInterface.sol";
import {RocketTokenRETHInterface} from "../../interface/token/RocketTokenRETHInterface.sol";
import {RocketMegapoolDelegateBase} from "./RocketMegapoolDelegateBase.sol";
import {RocketMegapoolStorageLayout} from "./RocketMegapoolStorageLayout.sol";

                                                                                               
                                                                                                  
contract RocketMegapoolDelegate is RocketMegapoolDelegateBase, RocketMegapoolDelegateInterface {
                
    uint256 constant internal prestakeValue = 1 ether;
    uint256 constant internal fullDepositValue = 32 ether;
    uint256 constant internal milliToWei = 10 ** 15;
    uint256 constant internal calcBase = 1 ether;

             
    event MegapoolValidatorEnqueued(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorDequeued(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorAssigned(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorExited(uint32 indexed validatorId, uint256 time);
    event MegapoolValidatorExiting(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorLocked(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorUnlocked(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorDissolved(uint256 indexed validatorId, uint256 time);
    event MegapoolValidatorStaked(uint256 indexed validatorId, uint256 time);
    event MegapoolPenaltyApplied(uint256 amount, uint256 time);
    event MegapoolDebtIncreased(uint256 amount, uint256 time);
    event MegapoolDebtReduced(uint256 amount, uint256 time);
    event MegapoolBondReduced(uint256 amount, uint256 time);
    event RewardsDistributed(uint256 nodeAmount, uint256 voterAmount, uint256 rethAmount, uint256 protocolDaoAmount, uint256 time);
    event RewardsClaimed(uint256 amount, uint256 time);

                 
    bytes32 immutable internal rocketDepositPoolKey;
    bytes32 immutable internal rocketMegapoolManagerKey;
    bytes32 immutable internal rocketNodeDepositKey;
    address payable immutable internal rocketTokenRETH;
    DepositInterface immutable internal casperDeposit;

    modifier onlyRocketMegapoolManager() {
        require(msg.sender == rocketStorage.getAddress(rocketMegapoolManagerKey), "Invalid or outdated contract");
        _;
    }

    modifier onlyRocketNodeDeposit() {
        require(msg.sender == rocketStorage.getAddress(rocketNodeDepositKey), "Invalid or outdated contract");
        _;
    }

                           
                                                                             
    constructor(RocketStorageInterface _rocketStorageAddress) RocketMegapoolDelegateBase(_rocketStorageAddress, 1) {
                                         
        rocketDepositPoolKey = keccak256(abi.encodePacked("contract.address", "rocketDepositPool"));
        rocketMegapoolManagerKey = keccak256(abi.encodePacked("contract.address", "rocketMegapoolManager"));
        rocketNodeDepositKey = keccak256(abi.encodePacked("contract.address", "rocketNodeDeposit"));
                                       
        rocketTokenRETH = payable(getContractAddress("rocketTokenRETH"));
        casperDeposit = DepositInterface(getContractAddress("casperDeposit"));
    }

                                                                 
    function getNodeAddress() public override view returns (address) {
        return nodeAddress;
    }

                                                                          
    function getValidatorCount() override external view returns (uint32) {
        return numValidators;
    }

                                                                                         
    function getActiveValidatorCount() override public view returns (uint32) {
        return numValidators - numInactiveValidators;
    }

                                                                  
    function getExitingValidatorCount() external view returns (uint32) {
        return numExitingValidators;
    }

                                                                           
    function getLockedValidatorCount() external view returns (uint32) {
        return numLockedValidators;
    }

                                                           
    function getValidatorInfo(uint32 _validatorId) override external view returns (ValidatorInfo memory) {
        require(_validatorId < numValidators, "Validator does not exist");
        return validators[_validatorId];
    }

                                                    
    function getValidatorPubkey(uint32 _validatorId) override external view returns (bytes memory) {
        require(_validatorId < numValidators, "Validator does not exist");
        return pubkeys[_validatorId];
    }

                                                             
                                                                 
    function getValidatorInfoAndPubkey(uint32 _validatorId) override external view returns (ValidatorInfo memory info, bytes memory pubkey) {
        require(_validatorId < numValidators, "Validator does not exist");
        info = validators[_validatorId];
        pubkey = pubkeys[_validatorId];
    }

                                                                                                                
    function getAssignedValue() override external view returns (uint256) {
        return assignedValue;
    }

                                                                             
    function getDebt() override external view returns (uint256) {
        return debt;
    }

                                                                                  
    function getRefundValue() override external view returns (uint256) {
        return refundValue;
    }

                                                                                    
    function getNodeBond() override external view returns (uint256) {
        return nodeBond;
    }

                                                                                         
    function getUserCapital() override external view returns (uint256) {
        return userCapital;
    }

                                                                                                                
    function getNodeQueuedBond() override external view returns (uint256) {
        return nodeQueuedBond;
    }

                                                                                                              
    function getUserQueuedCapital() override public view returns (uint256) {
        return userQueuedCapital;
    }

                                                                                    
    function getPendingRewards() override public view returns (uint256) {
        return
            address(this).balance
            - refundValue
            - assignedValue;
    }

                                                                              
    function getLastDistributionTime() override external view returns (uint256) {
        return lastDistributionTime;
    }

                                                                                                  
    function getWithdrawalCredentials() override public view returns (bytes32) {
        return bytes32((uint256(0x01) << 248) | uint256(uint160(address(this))));
    }

                                                                
    function getNewValidatorBondRequirement() override public view returns (uint256) {
        RocketNodeDepositInterface rocketNodeDeposit = _getRocketNodeDeposit();
        uint256 newBondRequirement = rocketNodeDeposit.getBondRequirement(getActiveValidatorCount() + 1);
        uint256 effectiveBond = nodeBond + nodeQueuedBond;
        if (newBondRequirement > effectiveBond) {
            if (newBondRequirement - effectiveBond < prestakeValue) {
                return prestakeValue;
            } else {
                return newBondRequirement - effectiveBond;
            }
        } else {
            return prestakeValue;
        }
    }

                                                         
                                                                        
                                                                    
                                                               
                                                                         
                                                               
    function newValidator(uint256 _bondAmount, bool _useExpressTicket, bytes calldata _validatorPubkey, bytes calldata _validatorSignature, bytes32 _depositDataRoot) external onlyRocketNodeDeposit {
                                           
        require(_bondAmount == getNewValidatorBondRequirement(), "Bond requirement not met");
        require(debt == 0, "Cannot create validator while debt exists");
                              
        RocketDepositPoolInterface rocketDepositPool = _getRocketDepositPool();
        uint32 validatorId = numValidators;
        unchecked {                       
            numValidators += 1;
        }
        {
            ValidatorInfo memory validator;
            validator.inQueue = true;
            validator.lastRequestedBond = SafeCast.toUint32(_bondAmount / milliToWei);
            validator.lastRequestedValue = SafeCast.toUint32(fullDepositValue / milliToWei);
            validator.expressUsed = _useExpressTicket;
            validators[validatorId] = validator;
        }
                                         
        prestakeSignatures[validatorId] = _validatorSignature;
        pubkeys[validatorId] = _validatorPubkey;
                                                                   
                                                                                                          
        bytes32 depositDataRoot = _computeDepositDataRoot(_validatorPubkey, _validatorSignature, SafeCast.toUint64(prestakeValue / 1 gwei));
        require(depositDataRoot == _depositDataRoot, "Invalid deposit data root");
                                           
        userQueuedCapital += fullDepositValue - _bondAmount;
        nodeQueuedBond += _bondAmount;
                                                        
        rocketDepositPool.requestFunds(_bondAmount, validatorId, fullDepositValue, _useExpressTicket);
                     
        emit MegapoolValidatorEnqueued(validatorId, block.timestamp);
    }

                                                          
                                            
    function dequeue(uint32 _validatorId) external onlyMegapoolOwner {
        ValidatorInfo memory validator = validators[_validatorId];
                                    
        require(validator.inQueue, "Validator must be in queue");
        uint256 requestedValue = uint256(validator.lastRequestedValue) * milliToWei;
        uint256 nodeValue = uint256(validator.lastRequestedBond) * milliToWei;
        uint256 userValue = requestedValue - nodeValue;
                                                                   
        RocketDepositPoolInterface rocketDepositPool = _getRocketDepositPool();
        rocketDepositPool.exitQueue(nodeAddress, _validatorId, validator.expressUsed);
        rocketDepositPool.fundsReturned(nodeAddress, nodeValue, userValue);
        rocketDepositPool.applyCredit(nodeAddress, nodeValue);
                                                    
        nodeQueuedBond -= nodeValue;
        userQueuedCapital -= userValue;
                                             
        unchecked {                       
            numInactiveValidators += 1;
        }
                                             
        RocketNodeDepositInterface rocketNodeDeposit = _getRocketNodeDeposit();
        uint256 newBondRequirement = rocketNodeDeposit.getBondRequirement(getActiveValidatorCount());
        require(nodeBond + nodeQueuedBond >= newBondRequirement, "Bond requirement not met");
                                 
        validator.inQueue = false;
        validator.expressUsed = false;
        validator.lastRequestedBond = 0;
        validator.lastRequestedValue = 0;
        validators[_validatorId] = validator;
                                    
        delete prestakeSignatures[_validatorId];
                     
        emit MegapoolValidatorDequeued(_validatorId, block.timestamp);
    }

                                                                                                   
                                                      
    function reduceBond(uint256 _amount) override external onlyMegapoolOwner {
                               
        require(_amount > 0, "Invalid amount");
        require(debt == 0, "Cannot reduce bond with debt");
        require(nodeQueuedBond == 0, "Cannot reduce bond with queued validators");
                                  
        RocketNodeDepositInterface rocketNodeDeposit = _getRocketNodeDeposit();
        uint256 newBondRequirement = rocketNodeDeposit.getBondRequirement(getActiveValidatorCount());
        uint256 effectiveBond = nodeBond + nodeQueuedBond;
        require(effectiveBond > newBondRequirement, "Bond is at minimum");
        unchecked {                                                                 
            uint256 maxReduce = effectiveBond - newBondRequirement;
            require(_amount <= maxReduce, "New bond is too low");
        }
                           
        nodeBond -= _amount;
        userCapital += _amount;
                                 
        _snapshotCapitalRatio();
                       
        RocketDepositPoolInterface rocketDepositPool = _getRocketDepositPool();
        rocketDepositPool.applyCredit(nodeAddress, _amount);
        rocketDepositPool.reduceBond(nodeAddress, _amount);
                     
        emit MegapoolBondReduced(_amount, block.timestamp);
    }

                                                             
                                            
    function assignFunds(uint32 _validatorId) external payable onlyLatestContract("rocketDepositPool", msg.sender) {
                                            
        ValidatorInfo memory validator = validators[_validatorId];
                                  
        validator.inQueue = false;
        validator.inPrestake = true;
        validator.lastAssignmentTime = SafeCast.toUint32(block.timestamp);
                                                                                                                  
        validator.depositValue += SafeCast.toUint32(prestakeValue / milliToWei);
        assignedValue += msg.value - prestakeValue;
        validators[_validatorId] = validator;
                                     
        bytes memory signature = prestakeSignatures[_validatorId];
        bytes memory pubkey = pubkeys[_validatorId];
        bytes32 depositDataRoot = _computeDepositDataRoot(pubkey, signature, SafeCast.toUint64(prestakeValue / 1 gwei));
        casperDeposit.deposit{value: prestakeValue}(pubkey, abi.encodePacked(getWithdrawalCredentials()), signature, depositDataRoot);
                                                                      
        uint256 assignedUserCapital = (validator.lastRequestedValue - validator.lastRequestedBond) * milliToWei;
        uint256 assignedNodeBond = (validator.lastRequestedBond * milliToWei);
        userCapital += assignedUserCapital;
        nodeBond += assignedNodeBond;
        userQueuedCapital -= assignedUserCapital;
        nodeQueuedBond -= assignedNodeBond;
                                                                              
        delete prestakeSignatures[_validatorId];
                     
        emit MegapoolValidatorAssigned(_validatorId, block.timestamp);
    }

                                                                      
                                                                             
    function stake(uint32 _validatorId) external onlyRocketMegapoolManager {
                                          
        ValidatorInfo memory validator = validators[_validatorId];
                                    
        require(validator.inPrestake, "Validator must be pre-staked");
                                               
        uint32 lastRequestedValue = validator.lastRequestedValue;
                                                                                
        _snapshotCapitalRatio();
                                     
        uint256 assignedUsed = lastRequestedValue * milliToWei - prestakeValue;
        assignedValue -= assignedUsed;
                                  
        validator.staked = true;
        validator.inPrestake = false;
        validator.lastAssignmentTime = 0;
        validator.lastRequestedBond = 0;
        validator.lastRequestedValue = 0;
        validator.depositValue += SafeCast.toUint32(lastRequestedValue - prestakeValue / milliToWei);
        validators[_validatorId] = validator;
                                                          
                                                                                                                       
        bytes memory signature = hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        bytes memory pubkey = pubkeys[_validatorId];
        bytes32 depositDataRoot = _computeDepositDataRoot(pubkey, signature, SafeCast.toUint64(assignedUsed / 1 gwei));
        casperDeposit.deposit{value: assignedUsed}(pubkey, abi.encodePacked(getWithdrawalCredentials()), signature, depositDataRoot);
                     
        emit MegapoolValidatorStaked(_validatorId, block.timestamp);
    }

                                                                                    
                                                        
                                                                                                        
    function dissolveValidator(uint32 _validatorId) override external {
                                          
        ValidatorInfo memory validator = validators[_validatorId];
                               
        require(validator.inPrestake, "Validator not prestaked");
                                                                                               
        RocketDAOProtocolSettingsMegapoolInterface rocketDAOProtocolSettingsMegapool = RocketDAOProtocolSettingsMegapoolInterface(getContractAddress("rocketDAOProtocolSettingsMegapool"));
        if (msg.sender != rocketStorage.getAddress(rocketMegapoolManagerKey)) {
            uint256 timeBeforeDissolve = rocketDAOProtocolSettingsMegapool.getTimeBeforeDissolve();
            require(block.timestamp > validator.lastAssignmentTime + timeBeforeDissolve, "Not enough time has passed");
        }
                                             
        uint256 dissolvePenalty = rocketDAOProtocolSettingsMegapool.getDissolvePenalty();
        _increaseDebt(dissolvePenalty);
                                
        validator.inPrestake = false;
        validator.dissolved = true;
        validator.lastAssignmentTime = 0;
        validators[_validatorId] = validator;
                                                                     
        uint256 capitalValue = uint256(validator.lastRequestedValue) * milliToWei;
        uint256 recycleValue = capitalValue - prestakeValue;
        (uint256 nodeShare, uint256 userShare) = _calculateCapitalDispersal(capitalValue, getActiveValidatorCount() - 1);
        nodeBond -= nodeShare;
        userCapital -= userShare;
        unchecked {                       
            numInactiveValidators += 1;
        }
                                 
        _snapshotCapitalRatio();
                      
        assignedValue -= recycleValue;
                                                        
        uint256 toUser = userShare;
        if (recycleValue < toUser) {
            uint256 shortFall = toUser - recycleValue;
            toUser -= shortFall;
            _increaseDebt(shortFall);
        }
        uint256 toNode = recycleValue - toUser;
                     
        RocketDepositPoolInterface rocketDepositPool = _getRocketDepositPool();
        if (toUser > 0) {
            rocketDepositPool.recycleDissolvedDeposit{value: toUser}();
        }
        rocketDepositPool.fundsReturned(nodeAddress, nodeShare, userShare);
        refundValue += toNode;
                     
        emit MegapoolValidatorDissolved(_validatorId, block.timestamp);
    }

                                                                                                           
    function repayDebt() override external payable {
        require(msg.value > 0, "Invalid value received");
        _repayDebt(msg.value);
    }

                                                               
                                              
    function _repayDebt(uint256 _amount) internal {
        require(debt >= _amount, "Not enough debt");
        _sendToRETH(_amount);
        _reduceDebt(_amount);
    }

                                                       
    function distribute() override public {
                                                                            
        require(lastDistributionTime != 0, "No first validator");
                                     
        _distributeAmount(getPendingRewards());
                                                 
        if (isNodeCalling(msg.sender)) {
            _claim();
        }
    }

                                                                   
                                                       
    function _distributeAmount(uint256 _rewards) internal {
                                                                         
        require(numExitingValidators == 0, "Pending validator exit");
        require(numLockedValidators == 0, "Megapool locked");
                                                          
        if (_rewards == 0) {
                                                        
            lastDistributionTime = block.timestamp;
            return;
        }
        (uint256 nodeAmount, uint256 voterAmount, uint256 protocolDAOAmount, uint256 rethAmount) = calculateRewards(_rewards);
                                                                                                
        lastDistributionTime = block.timestamp;
                                           
        if (debt > 0) {
            uint256 amountToRepay = nodeAmount;
            if (amountToRepay > debt) {
                amountToRepay = debt;
            }
            nodeAmount -= amountToRepay;
            _repayDebt(amountToRepay);
        }
                                  
        _sendToRETH(rethAmount);
                                           
        if (voterAmount > 0) {
            RocketRewardsPoolInterface rocketRewardsPool = RocketRewardsPoolInterface(getContractAddress("rocketRewardsPool"));
            rocketRewardsPool.depositVoterShare{value: voterAmount}();
        }
                                               
        if (protocolDAOAmount > 0) {
            address rocketClaimDAO = getContractAddress("rocketClaimDAO");
            (bool success,) = rocketClaimDAO.call{value: protocolDAOAmount}("");
            require(success, "Failed to send protocol DAO rewards");
        }
                                      
        refundValue += nodeAmount;
                     
        emit RewardsDistributed(nodeAmount, voterAmount, rethAmount, protocolDAOAmount, block.timestamp);
    }

                                                            
    function claim() override public onlyMegapoolOwner() {
        _claim();
    }

                                                     
    function _claim() internal {
        uint256 amountToSend = refundValue;
                                                          
        if (debt > 0) {
            if (debt > amountToSend) {
                _repayDebt(amountToSend);
                amountToSend = 0;
            } else {
                amountToSend -= debt;
                _repayDebt(debt);
            }
        }
                                
        refundValue = 0;
                                                                    
        if (amountToSend > 0) {
            address nodeWithdrawalAddress = rocketStorage.getNodeWithdrawalAddress(nodeAddress);
            (bool success,) = nodeWithdrawalAddress.call{value: amountToSend}("");
            require(success, "Failed to send ETH");
        }
                     
        emit RewardsClaimed(amountToSend, block.timestamp);
    }

                                                               
    function calculatePendingRewards() override external view returns (uint256 nodeRewards, uint256 voterRewards, uint256 protocolDAORewards, uint256 rethRewards) {
        return calculateRewards(getPendingRewards());
    }

                                                                         
                                                                         
    function calculateRewards(uint256 _amount) public view returns (uint256 nodeRewards, uint256 voterRewards, uint256 protocolDAORewards, uint256 rethRewards) {
                                   
        if (_amount == 0) return (0, 0, 0, 0);
        if (lastDistributionTime == 0) return (_amount, 0, 0, 0);
                                                                                              
        RocketNetworkRevenuesInterface rocketNetworkRevenues = RocketNetworkRevenuesInterface(getContractAddress("rocketNetworkRevenues"));
        uint64 lastDistributionTime64 = SafeCast.toUint64(lastDistributionTime);
        (, uint256 voterShare, uint256 protocolDAOShare, uint256 rethShare) = rocketNetworkRevenues.calculateSplit(lastDistributionTime64);
        uint256 averageCapitalRatio = rocketNetworkRevenues.getNodeAverageCapitalRatioSince(nodeAddress, lastDistributionTime64);
                                    
        require(averageCapitalRatio >= calcBase, "Invalid average capital ratio");
        require(voterShare + protocolDAOShare + rethShare <= calcBase, "Invalid shares");
        unchecked {
            uint256 borrowedPortion = _amount - (_amount * calcBase / averageCapitalRatio);
            rethRewards = rethShare * borrowedPortion / calcBase;
            voterRewards = voterShare * borrowedPortion / calcBase;
            protocolDAORewards = protocolDAOShare * borrowedPortion / calcBase;
            nodeRewards = _amount - rethRewards - voterRewards - protocolDAORewards;
        }
    }

                                                                                                           
                                                                
    function challengeExit(uint32 _validatorId) override external onlyRocketMegapoolManager {
        ValidatorInfo memory validator = validators[_validatorId];
                               
        require(validator.staked, "Validator not staked");
        require(!validator.exiting, "Already exiting");
        require(!validator.exited, "Already exited");
                                                                                                                 
        if (!validator.locked) {
            validator.locked = true;
            unchecked {                       
                numLockedValidators += 1;
            }
        }
                                            
        validator.lockedTime = SafeCast.toUint64(block.timestamp);
        validators[_validatorId] = validator;
                     
        emit MegapoolValidatorLocked(_validatorId, block.timestamp);
    }

                                              
                                                                
                                                                                                       
    function notifyNotExit(uint32 _validatorId, uint64 _slotTimestamp) override external onlyRocketMegapoolManager {
        ValidatorInfo memory validator = validators[_validatorId];
                               
        require(validator.locked, "Validator not locked");
        require(_slotTimestamp >= validator.lockedTime, "Proof is older than challenge");
                                             
        validator.locked = false;
        validator.lockedTime = 0;
                                             
        numLockedValidators -= 1;
        validators[_validatorId] = validator;
                     
        emit MegapoolValidatorUnlocked(_validatorId, block.timestamp);
    }

                                                                                                 
                                                                           
                                          
    function notifyExit(uint32 _validatorId, uint64 _withdrawableEpoch, uint64 _recentEpoch) override external onlyRocketMegapoolManager {
        ValidatorInfo memory validator = validators[_validatorId];
                               
        require(validator.staked || validator.dissolved, "Not staking or dissolved");
        require(!validator.exiting, "Already notified");
        require(!validator.exited, "Already exited");
                                            
        validator.exiting = true;
                                  
        unchecked {                       
            numExitingValidators += 1;
        }
                                                             
        if (validator.locked) {
            validator.locked = false;
            validator.lockedTime = 0;
            numLockedValidators -= 1;
        }
        validators[_validatorId] = validator;
                                            
        RocketDAOProtocolSettingsMegapoolInterface rocketDAOProtocolSettingsMegapool = RocketDAOProtocolSettingsMegapoolInterface(getContractAddress("rocketDAOProtocolSettingsMegapool"));
        uint256 notifyThreshold = rocketDAOProtocolSettingsMegapool.getNotifyThreshold();
        if (_recentEpoch > _withdrawableEpoch - notifyThreshold) {
            _increaseDebt(rocketDAOProtocolSettingsMegapool.getLateNotifyFine());
        }
                     
        emit MegapoolValidatorExiting(_validatorId, block.timestamp);
    }

                                                                                       
                                                                                   
                                                               
                                                                                                                           
                                                                   
                                          
    function notifyFinalBalance(uint32 _validatorId, uint64 _amountInGwei, address _caller, uint64 _withdrawalEpoch, uint64 _recentEpoch) override external onlyRocketMegapoolManager {
                                       
        bool incursShortfall = _notifyFinalBalance(_validatorId, _amountInGwei);
                                                                                    
        RocketTokenRETHInterface(rocketTokenRETH).depositExcessCollateral();
                                                 
        if (isNodeCalling(_caller)) {
            _claim();
        } else {
                                                                                                                                    
            RocketDAOProtocolSettingsMegapoolInterface rocketDAOProtocolSettingsMegapool = RocketDAOProtocolSettingsMegapoolInterface(getContractAddress("rocketDAOProtocolSettingsMegapool"));
            if (incursShortfall) {
                uint256 userDistributeDelay = rocketDAOProtocolSettingsMegapool.getUserDistributeDelayWithShortfall();
                require(uint256(_recentEpoch) >= _withdrawalEpoch + userDistributeDelay, "Not enough time has passed");
            } else {
                uint256 userDistributeDelay = rocketDAOProtocolSettingsMegapool.getUserDistributeDelay();
                require(uint256(_recentEpoch) >= _withdrawalEpoch + userDistributeDelay, "Not enough time has passed");
            }
        }
    }

                                                                          
                                                                                   
                                                               
                                                                                        
    function _notifyFinalBalance(uint32 _validatorId, uint64 _amountInGwei) internal returns (bool) {
        ValidatorInfo memory validator = validators[_validatorId];
        require(!validator.exited, "Already exited");
        require(validator.exiting, "Validator not exiting");
        bool incursShortfall = false;
                         
        validator.exited = true;
        validator.exiting = false;
        validator.exitBalance = _amountInGwei;
        uint256 withdrawalBalance = uint256(_amountInGwei) * 1 gwei;
        validators[_validatorId] = validator;
                                    
        if (validator.dissolved) {
                                                 
            refundValue += withdrawalBalance;
        } else {
                                                     
            uint256 depositBalance = uint256(validator.depositValue) * milliToWei;
            (uint256 nodeShare, uint256 userShare) = _calculateCapitalDispersal(depositBalance, getActiveValidatorCount() - 1);
            {
                uint256 toNode = nodeShare;
                if (withdrawalBalance < depositBalance) {
                    uint256 shortfall = depositBalance - withdrawalBalance;
                    if (shortfall > toNode) {
                        toNode = 0;
                    } else {
                        toNode -= shortfall;
                    }
                }
                uint256 toUser = withdrawalBalance - toNode;
                                                                                     
                if (toUser < userShare) {
                    _increaseDebt(userShare - toUser);
                    incursShortfall = true;
                }
                if (toNode > 0 && debt > 0) {
                    if (toNode > debt) {
                        toNode -= debt;
                        toUser += debt;
                        _reduceDebt(debt);
                    } else {
                        toUser += toNode;
                        _reduceDebt(toNode);
                        toNode = 0;
                    }
                }
                             
                _sendToRETH(toUser);
                if (toNode > 0) {
                    refundValue += toNode;
                }
            }
                           
            if (nodeShare > 0) {
                nodeBond -= nodeShare;
            }
            if (userShare > 0) {
                userCapital -= userShare;
            }
            unchecked {                       
                numInactiveValidators += 1;
            }
                                       
            RocketDepositPoolInterface rocketDepositPool = _getRocketDepositPool();
            rocketDepositPool.fundsReturned(nodeAddress, nodeShare, userShare);
        }
                                   
        numExitingValidators -= 1;
                                 
        _snapshotCapitalRatio();
                     
        emit MegapoolValidatorExited(_validatorId, block.timestamp);
                                                              
        return incursShortfall;
    }

                                                                                                
                                            
    function applyPenalty(uint256 _amount) override external onlyLatestContract("rocketMegapoolPenalties", msg.sender) {
        _increaseDebt(_amount);
        emit MegapoolPenaltyApplied(_amount, block.timestamp);
    }

                                            
    function _increaseDebt(uint256 _amount) internal {
        debt += _amount;
        emit MegapoolDebtIncreased(_amount, block.timestamp);
    }

                                          
    function _reduceDebt(uint256 _amount) internal {
        debt -= _amount;
        emit MegapoolDebtReduced(_amount, block.timestamp);
    }

                                                                               
    function _sendToRETH(uint256 _amount) internal {
        if (_amount == 0) {
            return;
        }
        (bool success,) = rocketTokenRETH.call{value: _amount}("");
        require(success);
    }

                                                                                             
                                                                               
                                                                                                  
    function _calculateCapitalDispersal(uint256 _value, uint256 _newValidatorCount) internal view returns (uint256 _nodeShare, uint256 _userShare) {
        RocketNodeDepositInterface rocketNodeDeposit = _getRocketNodeDeposit();
        uint256 newBondRequirement = rocketNodeDeposit.getBondRequirement(_newValidatorCount);
        uint256 effectiveBond = nodeBond + nodeQueuedBond;
        _nodeShare = 0;
        if (newBondRequirement < effectiveBond) {
            _nodeShare = effectiveBond - newBondRequirement;
        }
        if (_nodeShare > _value) {
            _nodeShare = _value;
        }
        if (_nodeShare > nodeBond) {
            _nodeShare = nodeBond;
        }
        _userShare = _value - _nodeShare;
    }

                                                                          
    function _getRocketDepositPool() internal view returns (RocketDepositPoolInterface) {
        return RocketDepositPoolInterface(rocketStorage.getAddress(rocketDepositPoolKey));
    }

                                                                          
    function _getRocketNodeDeposit() internal view returns (RocketNodeDepositInterface) {
        return RocketNodeDepositInterface(rocketStorage.getAddress(rocketNodeDepositKey));
    }

                                                                                                                    
                                                                                
    function _snapshotCapitalRatio() internal {
                                                                  
        if (numExitingValidators == 0 && numLockedValidators == 0) {
            _distributeAmount(getPendingRewards());
        }
                                                                                     
        RocketNetworkRevenuesInterface rocketNetworkRevenues = RocketNetworkRevenuesInterface(getContractAddress("rocketNetworkRevenues"));
        if (nodeBond > 0) {
                                                                                   
            uint256 capitalRatio = (userCapital + nodeBond) * calcBase / nodeBond;
            rocketNetworkRevenues.setNodeCapitalRatio(nodeAddress, capitalRatio);
        }
                                                                                                                        
    }

                                                                                                               
    function _computeDepositDataRoot(bytes memory pubkey, bytes memory signature, uint64 amount) internal view returns (bytes32 ret) {
        bytes32 withdrawalCredentials = getWithdrawalCredentials();
        assembly {
            let result
            let temp := mload(0x40)

                                     
                                                  
            mstore(0x00, mload(add(pubkey, 0x20)))
            mstore(0x20, and(mload(add(pubkey, 0x40)), 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000))

                                           
            result := staticcall(gas(), 0x02, 0x00, 0x40, temp, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                                              
            mstore(add(temp, 0x20), withdrawalCredentials)

                                               
            result := staticcall(gas(), 0x02, temp, 0x40, temp, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                                                    
            result := staticcall(gas(), 0x02, add(signature, 0x20), 0x40, add(temp, 0x20), 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                                   
                              
            mstore(0x00, mload(add(signature, 0x60)))
            mstore(0x20, 0)

                                       
            result := staticcall(gas(), 0x02, 0x00, 0x40, 0x20, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                              
            mstore(0x00, mload(add(temp, 0x20)))

                                       
            result := staticcall(gas(), 0x02, 0x00, 0x40, 0x20, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                                                         
            mstore(0x00, 0)
            mstore8(0x00, shr(0x00, amount))
            mstore8(0x01, shr(0x08, amount))
            mstore8(0x02, shr(0x10, amount))
            mstore8(0x03, shr(0x18, amount))
            mstore8(0x04, shr(0x20, amount))
            mstore8(0x05, shr(0x28, amount))
            mstore8(0x06, shr(0x30, amount))
            mstore8(0x07, shr(0x38, amount))

                                       
            result := staticcall(gas(), 0x02, 0x00, 0x40, 0x20, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                              
            mstore(0x00, mload(temp))

                                       
            result := staticcall(gas(), 0x02, 0x00, 0x40, 0x00, 0x20)
            if iszero(result) {
                revert(0, 0)
            }

                             
            ret := mload(0x00)
        }
    }
}