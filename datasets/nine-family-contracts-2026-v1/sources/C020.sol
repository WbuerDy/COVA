                               
pragma solidity 0.8.28;

import { ERC20Upgradeable } from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import { UUPSUpgradeable } from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import { AccessControlEnumerableUpgradeable } from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlEnumerableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import { MerkleProof } from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

   
                      
                    
                                                                                                                                       
                                                                             
   
contract CreditToken is ERC20Upgradeable, UUPSUpgradeable, AccessControlEnumerableUpgradeable, PausableUpgradeable {
                                                        
  bytes32 public merkleRoot;

                                                                                                      
  uint256 public versionId;

                                                
  mapping(address => CreditScore) public creditScores;

  struct CreditScore {
    uint256 id;                                  
    uint256 score;                      
  }

                                                                                 
                                                                                                                                                    
  mapping(address => uint256) public userAmounts;                             

                                         
  bytes32 public pendingMerkleRoot;

                                                
  uint256 public lastSetTime;

                                                                                        
  uint256 public waitingPeriod;

                             
  bytes32 public constant MANAGER = keccak256("MANAGER");
  bytes32 public constant PAUSER = keccak256("PAUSER");
  bytes32 public constant BOT = keccak256("BOT");
  bytes32 public constant TRANSFERER = keccak256("TRANSFERER");

                              
  event ScoreSynced(
    address indexed _user,
    uint256 _newScore,
    uint256 _oldScore,
    uint256 _versionId,
    uint256 _lastVersionId
  );
  event SetPendingMerkleRoot(bytes32 indexed _pendingMerkleRoot, uint256 _setTime);
  event AcceptMerkleRoot(bytes32 indexed _merkleRoot, uint256 _acceptTime, uint256 _versionId);
  event WaitingPeriodUpdated(uint256 _newWaitingPeriod);

  constructor() {
    _disableInitializers();
  }

  function initialize(
    address _admin,
    address _manager,
    address _bot,
    address[] calldata _transferers,                                               
    string calldata _name,
    string calldata _symbol
  ) external initializer {
    require(_admin != address(0), "Zero address");
    require(_manager != address(0), "Zero address");
    require(_bot != address(0), "Zero address");

    __ERC20_init(_name, _symbol);
    __AccessControl_init();

    _grantRole(DEFAULT_ADMIN_ROLE, _admin);
    _grantRole(MANAGER, _manager);
    _grantRole(BOT, _bot);

    lastSetTime = type(uint256).max;
    waitingPeriod = 6 hours;

    for (uint256 i = 0; i < _transferers.length; i++) {
      _grantRole(TRANSFERER, _transferers[i]);
    }
    _setRoleAdmin(TRANSFERER, MANAGER);
  }

  function mint(address, uint256) external {
    revert("Disabled");
  }

                                   
                                             
                                                
                                                            
  function transfer(address to, uint256 value) public override onlyRole(TRANSFERER) returns (bool) {
    address owner = _msgSender();
    _transfer(owner, to, value);
    return true;
  }

                                            
  function transferFrom(address from, address to, uint256 value) public override onlyRole(TRANSFERER) returns (bool) {
    address spender = _msgSender();
    _spendAllowance(from, spender, value);
    _transfer(from, to, value);
    return true;
  }

  function bulkSyncCreditScores(
    address[] calldata _users,
    uint256[] calldata _scores,
    bytes32[][] calldata _proofs
  ) external {
    require(_users.length == _scores.length, "Mismatched inputs");
    require(_users.length == _proofs.length, "Mismatched inputs");

    for (uint256 i = 0; i < _users.length; i++) {
      syncCreditScore(_users[i], _scores[i], _proofs[i]);
    }
  }

     
                                                                      
                                          
                                                       
                                                                       
     
  function syncCreditScore(address _user, uint256 _score, bytes32[] memory _proof) public {
    require(merkleRoot != bytes32(0), "Invalid merkle root");

    CreditScore storage userScore = creditScores[_user];

    if (userScore.id != versionId || userScore.score != _score) {
                                                           
      bytes32 leaf = keccak256(abi.encode(block.chainid, address(this), _user, _score, versionId));
      require(MerkleProof.verify(_proof, merkleRoot, leaf), "Invalid proof");

                                                  
      userScore.score = _score;
      userScore.id = versionId;
    }

    _syncCreditScore(_user, _score);

    emit ScoreSynced(_user, _score, userScore.score, versionId, userScore.id);
  }

     
                                                                                  
                                          
                                                       
     
  function _syncCreditScore(address _user, uint256 _newScore) private {
    uint256 debt = debtOf(_user);

    if (_newScore > userAmounts[_user]) {
      uint256 mintAmount = _newScore - userAmounts[_user];
      _mint(_user, mintAmount);
      userAmounts[_user] += mintAmount;
    } else if (_newScore < userAmounts[_user]) {
      uint256 burnAmount = userAmounts[_user] - _newScore;
      uint256 actualBurned = _safeBurn(_user, burnAmount);
      userAmounts[_user] -= actualBurned;
    } else {
                                 
      if (debt > 0 && balanceOf(_user) > 0) {
        uint256 actualBurned = _safeBurn(_user, debt);
        userAmounts[_user] -= actualBurned;
      }
    }
  }

     
                                                                                           
                                                                    
                                                
     
  function _safeBurn(address _account, uint256 _amount) private returns (uint256) {
    uint256 balance = balanceOf(_account);
    uint256 burnAmount = _amount > balance ? balance : _amount;

    if (burnAmount > 0) {
      _burn(_account, burnAmount);
    }

    return burnAmount;
  }

     
                                                                                                                       
                                                                 
                                          
                                                 
     
  function debtOf(address _user) public view returns (uint256) {
    uint256 score = creditScores[_user].score;
    return userAmounts[_user] > score ? userAmounts[_user] - score : 0;
  }

                                                                                  

                                   
                                                             
  function setPendingMerkleRoot(bytes32 _merkleRoot) external onlyRole(BOT) whenNotPaused {
    require(
      _merkleRoot != bytes32(0) &&
        _merkleRoot != pendingMerkleRoot &&
        _merkleRoot != merkleRoot &&
        lastSetTime == type(uint256).max,
      "Invalid new merkle root"
    );

    pendingMerkleRoot = _merkleRoot;
    lastSetTime = block.timestamp;

    emit SetPendingMerkleRoot(_merkleRoot, lastSetTime);
  }

                                                                                                          
  function acceptMerkleRoot() external onlyRole(BOT) whenNotPaused {
    require(pendingMerkleRoot != bytes32(0) && pendingMerkleRoot != merkleRoot, "Invalid pending merkle root");
    require(block.timestamp >= lastSetTime + waitingPeriod, "Not ready to accept");

    merkleRoot = pendingMerkleRoot;
    pendingMerkleRoot = bytes32(0);
    lastSetTime = type(uint256).max;
    versionId += 1;

    emit AcceptMerkleRoot(merkleRoot, block.timestamp, versionId);
  }

                                                    
  function revokePendingMerkleRoot() external onlyRole(MANAGER) {
    require(pendingMerkleRoot != bytes32(0), "Pending merkle root is zero");

    pendingMerkleRoot = bytes32(0);
    lastSetTime = type(uint256).max;

    emit SetPendingMerkleRoot(bytes32(0), lastSetTime);
  }

                                 
                                                    
  function changeWaitingPeriod(uint256 _waitingPeriod) external onlyRole(MANAGER) whenNotPaused {
    require(_waitingPeriod >= 6 hours && _waitingPeriod != waitingPeriod, "Invalid waiting period");
    waitingPeriod = _waitingPeriod;

    emit WaitingPeriodUpdated(_waitingPeriod);
  }

  function _authorizeUpgrade(address newImplementation) internal override onlyRole(DEFAULT_ADMIN_ROLE) {}
}
