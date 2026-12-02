                               
pragma solidity ^0.8.20;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {
    ERC721EnumerableUpgradeable
} from "@openzeppelin/contracts-upgradeable/token/ERC721/extensions/ERC721EnumerableUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {IUSDat} from "./interfaces/IUSDat.sol";
import {IStakedUSDat} from "./interfaces/IStakedUSDat.sol";
import {ITokenizedSTRC} from "./interfaces/ITokenizedSTRC.sol";

                                
                                                                                             
                                                                                                         
contract WithdrawalQueueERC721 is
    Initializable,
    ERC721EnumerableUpgradeable,
    AccessControlUpgradeable,
    ReentrancyGuard,
    PausableUpgradeable,
    UUPSUpgradeable
{
    using SafeERC20 for IERC20;

                                                            
    enum RequestStatus {
        Requested,                                            
        Processed,                                                       
        Claimed                                             
    }

    struct Request {
        uint256 shares;
        uint256 usdatOwed;
        uint256 timestamp;
        uint256 minUsdatReceived;
        RequestStatus status;
    }

            
    bytes32 public constant PROCESSOR_ROLE = keccak256("PROCESSOR_ROLE");
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");
    bytes32 public constant STAKED_USDAT_ROLE = keccak256("STAKED_USDAT_ROLE");

             
    IUSDat public immutable USDAT;
    ITokenizedSTRC public immutable TSTRC;
    IStakedUSDat public stakedUSDat;

                  
    mapping(uint256 tokenId => Request) public requests;
    uint256 public nextTokenId;
    uint256 public pendingCount;

                
    uint256 public constant BPS_DENOMINATOR = 10000;

             
    error ZeroAmount();
    error NoRequestsToProcess();
    error AlreadyProcessed();
    error NothingToClaim();
    error NotOwner();
    error NotBlacklisted();
    error InvalidInputs();
    error ExecutionPriceMismatch();
    error OraclePriceMismatch();
    error RequestNotProcessed();
    error AddressBlacklisted();
    error StakedUSDatNotSet();
    error StakedUSDatAlreadySet();
    error SlippageExceeded();
    error ExceedsVestedBalance();

             
    event WithdrawalRequested(uint256 indexed tokenId, address indexed user, uint256 shares, uint256 timestamp);
    event WithdrawalProcessed(uint256 indexed tokenId, uint256 shares, uint256 usdatAmount);
    event Claimed(uint256 indexed tokenId, address indexed user, uint256 usdatAmount);
    event FundsSeized(uint256 indexed tokenId, address indexed user, uint256 usdatAmount, address indexed to);
    event RequestSeized(uint256 indexed tokenId, address indexed user, address indexed to);
    event MinUsdatReceivedUpdated(uint256 indexed tokenId, uint256 newMinUsdatReceived);

                                                    
                                           
                                                   
    constructor(address usdat, address tstrc) {
        require(usdat != address(0) && tstrc != address(0), ZeroAmount());
        USDAT = IUSDat(usdat);
        TSTRC = ITokenizedSTRC(tstrc);
        _disableInitializers();
    }

                                                                
                                                      
    function initialize(address admin) external initializer {
        require(admin != address(0), ZeroAmount());

        __ERC721_init("Saturn Withdrawal Request", "sWR");
        __ERC721Enumerable_init();
        __AccessControl_init();
        __Pausable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

                                                             
                                                
    function _authorizeUpgrade(address) internal override onlyRole(DEFAULT_ADMIN_ROLE) {}

                                                                           
                                                          
                                                            
    function setStakedUSDat(address _stakedusdat) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(address(stakedUSDat) == address(0), StakedUSDatAlreadySet());
        require(_stakedusdat != address(0), ZeroAmount());
        stakedUSDat = IStakedUSDat(_stakedusdat);
        _grantRole(STAKED_USDAT_ROLE, _stakedusdat);
    }

    function _requireNotBlacklisted(address account) internal view {
        require(!stakedUSDat.isBlacklisted(account), AddressBlacklisted());
        require(!USDAT.isBlacklisted(account), AddressBlacklisted());
    }

    function requireBlacklisted(address account) internal view {
        require(stakedUSDat.isBlacklisted(account) || USDAT.isBlacklisted(account), NotBlacklisted());
    }

                                                 

                                                                 
                                                                           
                                                  
                                                          
                                                                                
                                                             
    function addRequest(address user, uint256 shares, uint256 minUsdatReceived)
        external
        nonReentrant
        whenNotPaused
        onlyRole(STAKED_USDAT_ROLE)
        returns (uint256 tokenId)
    {
        require(shares != 0, ZeroAmount());

        tokenId = nextTokenId++;
        pendingCount++;

        requests[tokenId] = Request({
            shares: shares,
            usdatOwed: 0,
            timestamp: block.timestamp,
            status: RequestStatus.Requested,
            minUsdatReceived: minUsdatReceived
        });

        _mint(user, tokenId);

        emit WithdrawalRequested(tokenId, user, shares, block.timestamp);
    }

                                                                                
                                                            
                                                               
    function updateMinUsdatReceived(uint256 tokenId, uint256 newMinUsdatReceived) external whenNotPaused {
        require(ownerOf(tokenId) == msg.sender, NotOwner());
        _requireNotBlacklisted(msg.sender);
        Request storage req = requests[tokenId];
        require(req.status == RequestStatus.Requested, AlreadyProcessed());
        require(newMinUsdatReceived < req.minUsdatReceived, InvalidInputs());

        req.minUsdatReceived = newMinUsdatReceived;

        emit MinUsdatReceivedUpdated(tokenId, newMinUsdatReceived);
    }

                                           

    function _validateAmount(uint256 usdatAmount, uint256 minUsdatReceived) internal pure {
        require(usdatAmount >= minUsdatReceived, SlippageExceeded());
    }

                                                                                
                                              
                                          
                                                             
    function _isWithinTolerance(uint256 value, uint256 expected) internal view returns (bool) {
        uint256 toleranceBps = stakedUSDat.toleranceBps();
        uint256 minExpected = Math.mulDiv(expected, BPS_DENOMINATOR - toleranceBps, BPS_DENOMINATOR);
        uint256 maxExpected = Math.mulDiv(expected, BPS_DENOMINATOR + toleranceBps, BPS_DENOMINATOR);
        return value >= minExpected && value <= maxExpected;
    }

                                                                                  
                                 
                                                                                    
                                                                                        
                                                                  
                                                                             
                                                                    
                                                                             
    function _validateTotals(uint256 totalUsdatReceived, uint256 totalStrcSold, uint256 executionPrice) internal view {
                                                               
        uint256 strcBalance = TSTRC.balanceOf(address(stakedUSDat));
        uint256 unvestedAmount = stakedUSDat.getUnvestedAmount();
        uint256 vestedBalance = strcBalance - unvestedAmount;
        require(totalStrcSold <= vestedBalance, ExceedsVestedBalance());

                                                                    
        uint256 expectedUsdat = Math.mulDiv(totalStrcSold, executionPrice, 1e8);

                                                                   
        require(_isWithinTolerance(totalUsdatReceived, expectedUsdat), ExecutionPriceMismatch());

                                                                          
                                                                     
        (uint256 oraclePrice,) = TSTRC.getPrice();

        require(_isWithinTolerance(executionPrice, oraclePrice), OraclePriceMismatch());
    }

                                                                       
                                                                                                      
                                                     
                                                                             
                                                                    
                                                                                            
    function processRequests(
        uint256[] calldata tokenIds,
        uint256 totalUsdatReceived,
        uint256 totalStrcSold,
        uint256 executionPrice
    ) external nonReentrant onlyRole(PROCESSOR_ROLE) {
                                         
        _validateTotals(totalUsdatReceived, totalStrcSold, executionPrice);
        uint256 count = tokenIds.length;
        require(count > 0, InvalidInputs());

        uint256 totalShares = 0;
        for (uint256 i = 0; i < count; i++) {
            totalShares += requests[tokenIds[i]].shares;
        }

        uint256 totalUsdat = 0;
        for (uint256 i = 0; i < count; i++) {
            Request storage req = requests[tokenIds[i]];
            require(req.status == RequestStatus.Requested, AlreadyProcessed());

                                                                   
            uint256 usdatAmount = Math.mulDiv(totalUsdatReceived, req.shares, totalShares, Math.Rounding.Floor);

                                              
            _validateAmount(usdatAmount, req.minUsdatReceived);

            req.usdatOwed = usdatAmount;
            req.status = RequestStatus.Processed;
            totalUsdat += usdatAmount;

            emit WithdrawalProcessed(tokenIds[i], req.shares, usdatAmount);
        }

        require(totalUsdat <= totalUsdatReceived, ExecutionPriceMismatch());

        pendingCount -= count;

                                                                                 
        stakedUSDat.burnQueuedShares(totalShares, totalStrcSold);
        USDAT.mint(address(this), totalUsdat);
    }

                                         

                                                               
                                                            
                                                
                                                  
    function claim(uint256 tokenId) external nonReentrant whenNotPaused returns (uint256 amount) {
        _requireNotBlacklisted(msg.sender);
        require(ownerOf(tokenId) == msg.sender, NotOwner());

        Request storage req = requests[tokenId];
        require(req.status == RequestStatus.Processed, RequestNotProcessed());

        amount = req.usdatOwed;
        req.status = RequestStatus.Claimed;

                                                            
        _burn(tokenId);

                         
        IERC20(address(USDAT)).safeTransfer(msg.sender, amount);

        emit Claimed(tokenId, msg.sender, amount);
    }

                                                  
                                                   
                                                             
    function claimBatch(uint256[] calldata tokenIds) external nonReentrant whenNotPaused returns (uint256 totalAmount) {
        _requireNotBlacklisted(msg.sender);
        uint256 len = tokenIds.length;
        require(len > 0, ZeroAmount());

        for (uint256 i = 0; i < len; i++) {
            uint256 tokenId = tokenIds[i];
            require(ownerOf(tokenId) == msg.sender, NotOwner());

            Request storage req = requests[tokenId];
            require(req.status == RequestStatus.Processed, RequestNotProcessed());

            totalAmount += req.usdatOwed;
            req.status = RequestStatus.Claimed;

            _burn(tokenId);

            emit Claimed(tokenId, msg.sender, req.usdatOwed);
        }

        IERC20(address(USDAT)).safeTransfer(msg.sender, totalAmount);
    }

                                                                                     
                                                                         
                                                   
                                                             
    function claimBatchFor(address user, uint256[] calldata tokenIds)
        external
        nonReentrant
        whenNotPaused
        onlyRole(STAKED_USDAT_ROLE)
        returns (uint256 totalAmount)
    {
        _requireNotBlacklisted(user);
        uint256 len = tokenIds.length;
        require(len > 0, ZeroAmount());

        for (uint256 i = 0; i < len; i++) {
            uint256 tokenId = tokenIds[i];
            require(ownerOf(tokenId) == user, NotOwner());

            Request storage req = requests[tokenId];
            require(req.status == RequestStatus.Processed, RequestNotProcessed());

            totalAmount += req.usdatOwed;
            req.status = RequestStatus.Claimed;

            _burn(tokenId);

            emit Claimed(tokenId, user, req.usdatOwed);
        }

        IERC20(address(USDAT)).safeTransfer(user, totalAmount);
    }

                                                              
                                                                                             
                                                             
    function claimAll() external nonReentrant whenNotPaused returns (uint256 totalAmount) {
        _requireNotBlacklisted(msg.sender);
        totalAmount = _claimAllFor(msg.sender);
    }

                                                                                  
                                         
                                                             
    function claimAllFor(address user)
        external
        nonReentrant
        whenNotPaused
        onlyRole(STAKED_USDAT_ROLE)
        returns (uint256 totalAmount)
    {
        _requireNotBlacklisted(user);
        totalAmount = _claimAllFor(user);
    }

                                                                            
                                                                             
                                                             
    function _claimAllFor(address user) internal returns (uint256 totalAmount) {
        uint256 balance = balanceOf(user);

                                                                              
        uint256[] memory toClaim = new uint256[](balance);
        uint256 claimCount = 0;

        for (uint256 i = 0; i < balance; i++) {
            uint256 tokenId = tokenOfOwnerByIndex(user, i);
            if (requests[tokenId].status == RequestStatus.Processed) {
                toClaim[claimCount++] = tokenId;
                totalAmount += requests[tokenId].usdatOwed;
            }
        }

        require(totalAmount != 0, NothingToClaim());

                                  
        for (uint256 i = 0; i < claimCount; i++) {
            requests[toClaim[i]].status = RequestStatus.Claimed;
            emit Claimed(toClaim[i], user, requests[toClaim[i]].usdatOwed);
            _burn(toClaim[i]);
        }

        IERC20(address(USDAT)).safeTransfer(user, totalAmount);
    }

                                               

                                                     
    function getMyRequests() external view returns (uint256[] memory tokenIds) {
        return _getTokensOf(msg.sender);
    }

                                                 
    function getUserRequests(address user) external view returns (uint256[] memory tokenIds) {
        return _getTokensOf(user);
    }

                                                                    
    function _getTokensOf(address user) internal view returns (uint256[] memory tokenIds) {
        uint256 balance = balanceOf(user);
        tokenIds = new uint256[](balance);
        for (uint256 i = 0; i < balance; i++) {
            tokenIds[i] = tokenOfOwnerByIndex(user, i);
        }
    }

                                                             
    function getClaimable(address user) external view returns (uint256 total, uint256[] memory claimableIds) {
        uint256 balance = balanceOf(user);
        uint256[] memory temp = new uint256[](balance);
        uint256 count = 0;

        for (uint256 i = 0; i < balance; i++) {
            uint256 tokenId = tokenOfOwnerByIndex(user, i);
            Request storage req = requests[tokenId];
            if (req.status == RequestStatus.Processed) {
                temp[count++] = tokenId;
                total += req.usdatOwed;
            }
        }

        claimableIds = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            claimableIds[i] = temp[i];
        }
    }

                                                             
    function getPending(address user) external view returns (uint256 totalShares, uint256[] memory pendingIds) {
        uint256 balance = balanceOf(user);
        uint256[] memory temp = new uint256[](balance);
        uint256 count = 0;

        for (uint256 i = 0; i < balance; i++) {
            uint256 tokenId = tokenOfOwnerByIndex(user, i);
            Request storage req = requests[tokenId];
            if (req.status == RequestStatus.Requested) {
                temp[count++] = tokenId;
                totalShares += req.shares;
            }
        }

        pendingIds = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            pendingIds[i] = temp[i];
        }
    }

                                                
    function getRequest(uint256 tokenId) external view returns (Request memory) {
        return requests[tokenId];
    }

                                                    
                                            
                                                 
    function getStatus(uint256 tokenId) external view returns (RequestStatus) {
        return requests[tokenId].status;
    }

                                                        
                                                                              
    function isClaimable(uint256 tokenId) external view returns (bool) {
        return requests[tokenId].status == RequestStatus.Processed;
    }

                                                               
    function getPendingCount() external view returns (uint256) {
        return pendingCount;
    }

                                                               
    function getTotalPendingShares() external view returns (uint256) {
        return IERC20(address(stakedUSDat)).balanceOf(address(this));
    }

                                                          
    function getTotalRequests() external view returns (uint256) {
        return nextTokenId;
    }

                                                      
                                                 
                                             
                                                                 
    function getPendingIdsInRange(uint256 start, uint256 end) external view returns (uint256[] memory pendingIds) {
        require(start < end, InvalidInputs());
        if (end > nextTokenId) {
            end = nextTokenId;
        }

        uint256[] memory temp = new uint256[](end - start);
        uint256 count = 0;

        for (uint256 i = start; i < end; i++) {
            if (requests[i].status == RequestStatus.Requested) {
                temp[count++] = i;
            }
        }

        pendingIds = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            pendingIds[i] = temp[i];
        }
    }

                                                     

                                                                                    
                                                                                                     
                                                   
                                                     
    function seizeRequests(uint256[] calldata tokenIds, address to) external nonReentrant onlyRole(COMPLIANCE_ROLE) {
        require(to != address(0), ZeroAmount());
        _requireNotBlacklisted(to);

        uint256 len = tokenIds.length;
        require(len > 0, ZeroAmount());

        for (uint256 i = 0; i < len; i++) {
            uint256 tokenId = tokenIds[i];
            address owner = ownerOf(tokenId);
            requireBlacklisted(owner);

            Request storage req = requests[tokenId];
            require(req.status == RequestStatus.Requested, AlreadyProcessed());

            _transfer(owner, to, tokenId);

            emit RequestSeized(tokenId, owner, to);
        }
    }

                                                                                       
                                                                                                
                                                   
                                                      
    function seizeBlacklistedFunds(uint256[] calldata tokenIds, address to)
        external
        nonReentrant
        onlyRole(COMPLIANCE_ROLE)
    {
        require(to != address(0), ZeroAmount());
        uint256 len = tokenIds.length;
        require(len > 0, ZeroAmount());

        uint256 totalUsdatSeized = 0;

        for (uint256 i = 0; i < len; i++) {
            uint256 tokenId = tokenIds[i];
            address owner = ownerOf(tokenId);
            requireBlacklisted(owner);

            Request storage req = requests[tokenId];
            require(req.status == RequestStatus.Processed, RequestNotProcessed());

            totalUsdatSeized += req.usdatOwed;
            req.status = RequestStatus.Claimed;

            _burn(tokenId);

            emit FundsSeized(tokenId, owner, req.usdatOwed, to);
        }

        IERC20(address(USDAT)).safeTransfer(to, totalUsdatSeized);
    }

                                                

    function pause() external onlyRole(COMPLIANCE_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

                                                   

                                                     
                                                 
                                                     
                                                               
                                               
    function _update(address to, uint256 tokenId, address auth) internal override returns (address) {
        address from = _ownerOf(tokenId);

                                                                    
        if (from != address(0) && to != address(0)) {
            require(address(stakedUSDat) != address(0), StakedUSDatNotSet());
                                                                           
            if (hasRole(COMPLIANCE_ROLE, msg.sender)) {
                requireBlacklisted(from);
                _requireNotBlacklisted(to);
            } else {
                                                              
                _requireNotBlacklisted(from);
                _requireNotBlacklisted(to);
            }
        }

        return super._update(to, tokenId, auth);
    }

                                                                   
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC721EnumerableUpgradeable, AccessControlUpgradeable)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
