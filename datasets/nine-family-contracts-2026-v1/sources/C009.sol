                                

                                                                                                                                                                                                               
                                                                                                                                                                                                                         
                                                                                                                                                                                                     
                                                                                                                                                                                                     
                                                                                                                                                                                                                       
                                                                                                                                                                                                               

    
                                 
                                                                                                                            
                              
                      
                   
   

                                                     

pragma solidity ^0.8.0;

    
                                                                                
                                                                               
                                                                             
                                                                             
                                                                               
                  
   
                                                                            
   
abstract contract Context {
    function _msgSender() internal view virtual returns (address) {
        return msg.sender;
    }

    function _msgData() internal view virtual returns (bytes calldata) {
        return msg.data;
    }
}

                                                                     

pragma solidity ^0.8.0;

    
                                                                               
                                                                          
                       
   
                                                                                 
                                                  
   
                                                                                
                                                                                
              
   
abstract contract Ownable is Context {
    address private _owner;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

        
                                                                                
       
    constructor() {
        _transferOwnership(_msgSender());
    }

        
                                                                  
       
    modifier onlyOwner() {
        _checkOwner();
        _;
    }

        
                                                      
       
    function owner() public view virtual returns (address) {
        return _owner;
    }

        
                                                   
       
    function _checkOwner() internal view virtual {
        require(owner() == _msgSender(), "Ownable: caller is not the owner");
    }

        
                                                                               
                                                                       
       
                                                                            
                                                                                
       
    function renounceOwnership() public virtual onlyOwner {
        _transferOwnership(address(0));
    }

        
                                                                               
                                                
       
    function transferOwnership(address newOwner) public virtual onlyOwner {
        require(newOwner != address(0), "Ownable: new owner is the zero address");
        _transferOwnership(newOwner);
    }

        
                                                                               
                                                     
       
    function _transferOwnership(address newOwner) internal virtual {
        address oldOwner = _owner;
        _owner = newOwner;
        emit OwnershipTransferred(oldOwner, newOwner);
    }
}

                                                                         

pragma solidity ^0.8.0;

    
                                                               
   
interface IERC20 {
        
                                                                               
                       
       
                                      
       
    event Transfer(address indexed from, address indexed to, uint256 value);

        
                                                                               
                                                          
       
    event Approval(address indexed owner, address indexed spender, uint256 value);

        
                                                       
       
    function totalSupply() external view returns (uint256);

        
                                                             
       
    function balanceOf(address account) external view returns (uint256);

        
                                                                     
       
                                                                           
       
                                 
       
    function transfer(address to, uint256 amount) external returns (bool);

        
                                                                          
                                                                             
                        
       
                                                                       
       
    function allowance(address owner, address spender) external view returns (uint256);

        
                                                                                  
       
                                                                           
       
                                                                                     
                                                                              
                                                                         
                                                                             
                                 
                                                                         
       
                                  
       
    function approve(address spender, uint256 amount) external returns (bool);

        
                                                                
                                                                        
                  
       
                                                                           
       
                                 
       
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}
                                                                             

pragma solidity ^0.8.0;

    
                                                                               
   
                           
   
interface IERC20Metadata is IERC20 {
        
                                           
       
    function name() external view returns (string memory);

        
                                             
       
    function symbol() external view returns (string memory);

        
                                                      
       
    function decimals() external view returns (uint8);
}

                                                                        

pragma solidity ^0.8.0;

    
                                                  
   
                                                                             
                                                                                
                                                          
   
                                             
                                                                                     
                                    
   
                                                                              
                                                  
   
                                                                                
                                                                      
                                                                     
                 
   
                                                                            
                                                                               
                                                                              
                                                            
   
                                                                         
                                                                              
                                     
   
contract ERC20 is Context, IERC20, IERC20Metadata {
    mapping(address => uint256) private _balances;

    mapping(address => mapping(address => uint256)) private _allowances;

    uint256 private _totalSupply;

    string private _name;
    string private _symbol;

        
                                                     
       
                                                                               
                     
       
    constructor(string memory name_, string memory symbol_) {
        _name = name_;
        _symbol = symbol_;
    }

        
                                           
       
    function name() public view virtual override returns (string memory) {
        return _name;
    }

        
                                                                              
             
       
    function symbol() public view virtual override returns (string memory) {
        return _symbol;
    }

        
                                                                                
                                                                               
                                                           
       
                                                                                
                                                                                  
                        
       
                                                                         
                                                                       
                                                 
       
    function decimals() public view virtual override returns (uint8) {
        return 18;
    }

        
                                      
       
    function totalSupply() public view virtual override returns (uint256) {
        return _totalSupply;
    }

        
                                    
       
    function balanceOf(address account) public view virtual override returns (uint256) {
        return _balances[account];
    }

        
                                   
       
                     
       
                                          
                                                              
       
    function transfer(address to, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _transfer(owner, to, amount);
        return true;
    }

        
                                    
       
    function allowance(address owner, address spender) public view virtual override returns (uint256) {
        return _allowances[owner][spender];
    }

        
                                  
       
                                                                                   
                                                                                
       
                     
       
                                               
       
    function approve(address spender, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _approve(owner, spender, amount);
        return true;
    }

        
                                       
       
                                                                               
                                                                      
       
                                                                    
                                 
       
                     
       
                                                     
                                                          
                                                                          
                 
       
    function transferFrom(address from, address to, uint256 amount) public virtual override returns (bool) {
        address spender = _msgSender();
        _spendAllowance(from, spender, amount);
        _transfer(from, to, amount);
        return true;
    }

        
                                                                                   
       
                                                                                
                                               
       
                                                                   
       
                     
       
                                               
       
    function increaseAllowance(address spender, uint256 addedValue) public virtual returns (bool) {
        address owner = _msgSender();
        _approve(owner, spender, allowance(owner, spender) + addedValue);
        return true;
    }

        
                                                                                   
       
                                                                                
                                               
       
                                                                   
       
                     
       
                                               
                                                                  
                          
       
    function decreaseAllowance(address spender, uint256 subtractedValue) public virtual returns (bool) {
        address owner = _msgSender();
        uint256 currentAllowance = allowance(owner, spender);
        require(currentAllowance >= subtractedValue, "ERC20: decreased allowance below zero");
        unchecked {
            _approve(owner, spender, currentAllowance - subtractedValue);
        }

        return true;
    }

        
                                                          
       
                                                                              
                                                                      
       
                                 
       
                     
       
                                            
                                          
                                                          
       
    function _transfer(address from, address to, uint256 amount) internal virtual {
        require(from != address(0), "ERC20: transfer from the zero address");
        require(to != address(0), "ERC20: transfer to the zero address");

        _beforeTokenTransfer(from, to, amount);

        uint256 fromBalance = _balances[from];
        require(fromBalance >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {
            _balances[from] = fromBalance - amount;
                                                                                                                    
                                               
            _balances[to] += amount;
        }

        emit Transfer(from, to, amount);

        _afterTokenTransfer(from, to, amount);
    }

                                                                               
                         
       
                                                                     
       
                     
       
                                               
       
    function _mint(address account, uint256 amount) internal virtual {
        require(account != address(0), "ERC20: mint to the zero address");

        _beforeTokenTransfer(address(0), account, amount);

        _totalSupply += amount;
        unchecked {
                                                                                                                
            _balances[account] += amount;
        }
        emit Transfer(address(0), account, amount);

        _afterTokenTransfer(address(0), account, amount);
    }

        
                                                                  
                     
       
                                                                   
       
                     
       
                                               
                                                       
       
    function _burn(address account, uint256 amount) internal virtual {
        require(account != address(0), "ERC20: burn from the zero address");

        _beforeTokenTransfer(account, address(0), amount);

        uint256 accountBalance = _balances[account];
        require(accountBalance >= amount, "ERC20: burn amount exceeds balance");
        unchecked {
            _balances[account] = accountBalance - amount;
                                                                               
            _totalSupply -= amount;
        }

        emit Transfer(account, address(0), amount);

        _afterTokenTransfer(account, address(0), amount);
    }

        
                                                                                   
       
                                                                             
                                                                  
       
                                  
       
                     
       
                                             
                                               
       
    function _approve(address owner, address spender, uint256 amount) internal virtual {
        require(owner != address(0), "ERC20: approve from the zero address");
        require(spender != address(0), "ERC20: approve to the zero address");

        _allowances[owner][spender] = amount;
        emit Approval(owner, spender, amount);
    }

        
                                                                               
       
                                                                           
                                                    
       
                                       
       
    function _spendAllowance(address owner, address spender, uint256 amount) internal virtual {
        uint256 currentAllowance = allowance(owner, spender);
        if (currentAllowance != type(uint256).max) {
            require(currentAllowance >= amount, "ERC20: insufficient allowance");
            unchecked {
                _approve(owner, spender, currentAllowance - amount);
            }
        }
    }

        
                                                                             
                            
       
                           
       
                                                                               
                                    
                                                                       
                                                                          
                                              
       
                                                                                                       
       
    function _beforeTokenTransfer(address from, address to, uint256 amount) internal virtual {}

        
                                                                            
                            
       
                           
       
                                                                               
                                     
                                                                         
                                                                            
                                              
       
                                                                                                       
       
    function _afterTokenTransfer(address from, address to, uint256 amount) internal virtual {}
}

                                                                                           

pragma solidity ^0.8.0;


    
                                                                                 
                                                                          
                                              
   
abstract contract ERC20Burnable is Context, ERC20 {
        
                                                      
       
                          
       
    function burn(uint256 amount) public virtual {
        _burn(_msgSender(), amount);
    }

        
                                                                                 
                  
       
                                                
       
                     
       
                                                                              
                 
       
    function burnFrom(address account, uint256 amount) public virtual {
        _spendAllowance(account, _msgSender(), amount);
        _burn(account, amount);
    }
}

pragma solidity ^0.8.25;

import "./IDataFeed.sol";
import "./AggregatorV3Interface.sol";
import "./IERC7802.sol";
import "./EIP3009.sol";
import "./SignatureChecker.sol";

    
                     
                                                                           
                                                                                
                                                                      
   

contract StableGold is ERC20, Ownable, ERC20Burnable, IERC7802, EIP3009 {

                                                                     
                       
                                                                     

    uint256 public maxSupply;
    uint256 public premium;
    uint256 public onchainBuyBackFee;
    uint256 public premintSupply;
    address public buyBackAddress;
    mapping (address => bool) public admin;
    mapping (address => bool) public authority;
    mapping (address => bool) public custody;
    mapping (address => bool) public freezeList;
    mapping (address => bool) public kycStatus;
    mapping (address => bool) public minter;
    mapping (address => uint256) public onChainBBLimit;
    mapping (address => uint256) public onChainBBSpending;
    mapping(address => mapping(bytes32 => bool)) private _authorizationStates;
    bool public pause;
    bool public redeemStatus;
    IDataFeed public priceFeed;
    mapping (address => bool) public acceptedTokens;
    bool public burnRedeem;
    bool public saleStatus;
    bool public buyBackStatus;
    bool public onchainbuyBackStatus;
    bool public enableSignedTxs;
    bool public crossChainStatus;
    uint256 public dataFeedHeartbeat;
    uint256 public minAmountforRedeem;
    uint256 public maxAmountforRedeem;
    mapping (address => uint256) public collectedPremiums;
    mapping (address => uint256) public collectedBBFees;

                                               
    uint256 public chainReserveHeartbeat;
    address public chainReserveFeed;
    bool public proofOfReserveEnabled;

                   
    address public tokenBridge;

                                                                     
                 
                                                                     

                  
    modifier onlyAdmin() {
        require(admin[msg.sender] == true, "Not allowed");
        _;
    }

                      
    modifier onlyAuthority() {
        require(admin[msg.sender] == true || authority[msg.sender] == true, "Not allowed");
        _;
    }

                    
    modifier onlyCustody() {
        require(admin[msg.sender] == true || custody[msg.sender] == true, "Not allowed");
        _;
    }

                   
    modifier onlyMinter() {
        require(admin[msg.sender] == true || minter[msg.sender] == true, "Not allowed");
        _;
    }

                      
    modifier notPaused() {
        require(pause == false, "Contract is paused");
        _;
    }

                            
    modifier onlyTokenBridge() {
    require(msg.sender == tokenBridge, "Only Token Bridge can call");
    _;
  }

                                                                     
              
                                                                     
    event freeze(address indexed addr, bool indexed status);
    event redeemEvent(address indexed addr, uint256 indexed amount, uint256 indexed opt);
    event onchainBuyBackEvent(address indexed to, uint256 goldprice, uint256 buybackprice, uint256 fees, uint256 goldamount, uint256 indexed tokenamount);
    event pauseContract(bool indexed status);
    event buyTokens(address indexed addr, uint256 indexed nooftokens, uint256 goldprice, uint256 goldpremiumprice, uint256 fees, uint256 indexed amount);
    event kycUpdate(address indexed addr, bool indexed status, uint256 indexed limit);
    event LogTokenBridge(address indexed tokenBridge);
    event Burn(address indexed from, uint256 amount);
    event Mint(address indexed _destination, uint256 _amount);

                                                                     
                   
                                                                     

        
                                          
                               
                                   
                                                                      
                                                           
                                                              
                                                                        
       
    constructor(string memory _name, string memory _symbol, uint256 _premintSupply, uint256 _initialMaxSupply, address _priceFeed, uint256 _dataFeedHeartbeat) ERC20(_name, _symbol) {
        premintSupply = _premintSupply;                      
        _mint(msg.sender, premintSupply);                                   
        admin[msg.sender] = true;                              
        maxSupply = _initialMaxSupply;                                          
        priceFeed = IDataFeed(_priceFeed);                                     
        dataFeedHeartbeat = _dataFeedHeartbeat;                                   
        burnRedeem = true;                                            
        buyBackAddress = address(this);                                                                 
        pause = true;                       
    }

                 
    function addAdmin(address _address, bool _status) public onlyOwner {
        admin[_address] = _status;
    }

                  
    function addMinter(address _address, bool _status) public onlyAdmin {
        minter[_address] = _status;
    }

                     
    function addAuthority(address _address, bool _status) public onlyAdmin {
        authority[_address] = _status;
    }

                   
    function addCustody(address _address, bool _status) public onlyAdmin {
        custody[_address] = _status;
    }

                               
    function updatePremium(uint256 _premium) public onlyAdmin {
        premium = _premium;
    }

                                  
    function updateOnChainBuyBackFee(uint256 _onchainBuyBackFee) public onlyAdmin {
        onchainBuyBackFee = _onchainBuyBackFee;
    }

                         
    function freezeAddress(address _address, bool _status) public onlyAuthority {
        freezeList[_address] = _status;
        emit freeze(_address, _status);
    }

                    
    function batchFreezeAddresses(address[] memory _addresses, bool[] memory _status) public onlyAuthority {
        require(_addresses.length == _status.length, "Check arrays size");
        for (uint256 i=0; i < _addresses.length; i++) {
            freezeList[_addresses[i]] = _status[i];
            emit freeze(_addresses[i], _status[i]);
        }
    }

                      
    function pauseStatus(bool _status) public onlyOwner {
        pause = _status;
        emit pauseContract(_status);
    }

                          
    function updateSaleStatus(bool _status) public onlyOwner {
        saleStatus = _status;
    }

                                            
    function updateRedeemMaxMinAmount(uint256 _max, uint256 _min) public onlyOwner {
        maxAmountforRedeem = _max;
        minAmountforRedeem = _min;
    }

                                           
    function updateCrossChainStatus(bool _status) public onlyOwner {
        crossChainStatus = _status;
    }

                               
    function updateBuyBackAddress(address _buyBackAddress) public onlyOwner {
        buyBackAddress = _buyBackAddress;
    }

                                             

    function updateKYCStatus(address _address, bool _status, uint256 _onChainBBLimit) public onlyCustody {
        kycStatus[_address] = _status;
        onChainBBLimit[_address] = _onChainBBLimit;
        emit kycUpdate(_address, _status, _onChainBBLimit);
    }

                                                            

    function updateKYCAddressBatch(address[] memory _addresses, bool[] memory _status, uint256[] memory _onChainBBLimit) public onlyCustody {
        require(_addresses.length == _status.length, "Check arrays size");
        for (uint256 i = 0; i < _addresses.length; i++) {
            kycStatus[_addresses[i]] = _status[i];
            onChainBBLimit[_addresses[i]] = _onChainBBLimit[i];
            emit kycUpdate(_addresses[i], _status[i], _onChainBBLimit[i]);
        }
    }

                                                        
    function updateRedeemStatus(bool _redeemStatus) public onlyOwner {
        redeemStatus = _redeemStatus;
    }

                                      
    function updatePriceFeed(address _priceFeed, uint256 _dataFeedHeartbeat) public onlyOwner {
        priceFeed = IDataFeed(_priceFeed);
        dataFeedHeartbeat = _dataFeedHeartbeat;
    }

                                                                                            
    function updateBurnRedeemStatus(bool _burnRedeem) public onlyOwner {
        burnRedeem = _burnRedeem;
    }

                                                                          
    function updateBuyBackStatus(bool _buyBackStatus) public onlyOwner {
        buyBackStatus = _buyBackStatus;
    }

                                         
    function updateOnChainBuyBackStatus(bool _onchainbuyBackStatus) public onlyOwner {
        onchainbuyBackStatus = _onchainbuyBackStatus;
    }

                                 
    function increaseSupply(uint256 _newSupply) public onlyOwner {
        maxSupply = maxSupply + _newSupply;
    }

                                 
    function decreaseSupply(uint256 _decreaseSupply) public onlyOwner {
        maxSupply = maxSupply - _decreaseSupply;
        require(maxSupply >= totalSupply(), "maxSupply can't be lower than Total Supply");
    }

                     
    function mint(address _to, uint256 amount) public onlyMinter notPaused {
        if (chainReserveFeed == address(0) || proofOfReserveEnabled == false) {
            require(totalSupply() + amount <= maxSupply, "Supply can't exceed maxSupply");
            _mint(_to, amount);
        } else {
                                                          
            (, int256 signedReserves, , uint256 updatedAt, ) = AggregatorV3Interface(chainReserveFeed).latestRoundData();
            require(signedReserves > 0, "Invalid answer from PoR feed");
            uint256 reserves = uint256(signedReserves);
                                                             
            require(block.timestamp >= updatedAt, "Invalid PoR updatedAt");
                                                                                       
            require(block.timestamp - updatedAt <= chainReserveHeartbeat, "PoR answer too old");
            require(totalSupply() + amount <= reserves, "Supply can't exceed Reserves");
            _mint(_to, amount);
        }
    }

                                               
    function setChainReserveFeed(address _newFeed, bool _status, uint256 _chainReserveHeartbeat) public onlyOwner {
        chainReserveFeed = _newFeed;
        proofOfReserveEnabled = _status;
        chainReserveHeartbeat = _chainReserveHeartbeat;
    }

                   
    function buy(address _to, address _token, uint256 amount) public notPaused {
        require(acceptedTokens[_token] == true && amount > 0, "Invalid token address / Invalid amount");
        if (saleStatus == false) {
            require((kycStatus[msg.sender] == true && custody[msg.sender] == true), "Buyer not authorised");
        }
        (, int256 goldPriceData, , uint256 updatedAt,) = priceFeed.latestRoundData();
        require(goldPriceData > 0, "Invalid answer from Datafeed");
                                                         
        require(block.timestamp >= updatedAt, "Invalid Datafeed updatedAt");
                                                                                   
        require(block.timestamp - updatedAt <= dataFeedHeartbeat, "Datafeed answer too old");
                                                                          
        uint8 tokenDec = IERC20Metadata(_token).decimals();
        require(tokenDec == 6 || tokenDec == 18, "Only 6 or 18 decimal tokens accepted");
                                                             
        uint256 goldPrice = uint256(goldPriceData) * 10000000 / 311034768;                                
        uint256 goldPricePremium = goldPrice + (goldPrice * premium / 10000);
                                              
        uint256 noOfTokens = (amount / goldPricePremium) * 100000000;                                               
        require(noOfTokens > 0,"Min amount required");                                              
                          
        if (chainReserveFeed == address(0) || proofOfReserveEnabled == false) {
            require(totalSupply() + noOfTokens <= maxSupply, "Supply can't exceed maxSupply");
            _mint(_to, noOfTokens);
        } else {
                                                          
            (, int256 signedReserves, , uint256 updatedAtReserves, ) = AggregatorV3Interface(chainReserveFeed).latestRoundData();
            require(signedReserves > 0, "Invalid answer from PoR feed");
            uint256 reserves = uint256(signedReserves);
                                                             
            require(block.timestamp >= updatedAtReserves, "Invalid PoR updatedAt");
                                                                                       
            require(block.timestamp - updatedAtReserves <= chainReserveHeartbeat, "PoR answer too old");
            require(totalSupply() + noOfTokens <= reserves, "Supply can't exceed Reserves");
            _mint(_to, noOfTokens);
        }
                                               
        uint256 calcFees;
        if (tokenDec == 18) {                         
                                     
            calcFees = (noOfTokens * (goldPrice * premium / 10000) / 100000000);
            collectedPremiums[_token] =  collectedPremiums[_token] + calcFees;
            bool success = IERC20(_token).transferFrom(_msgSender(), address(this), amount);
            require(success, "Token transferFrom failed");
            emit buyTokens(_to, noOfTokens, goldPrice, goldPricePremium, calcFees, amount);
        } else if (tokenDec == 6) {                        
                                     
            calcFees = ((noOfTokens * (goldPrice * premium / 10000) / 100000000) / 1e12);
            collectedPremiums[_token] =  collectedPremiums[_token] + calcFees;
            bool success = IERC20(_token).transferFrom(_msgSender(), address(this), amount / 1e12);
            require(success, "Token transferFrom failed");
            emit buyTokens(_to, noOfTokens, goldPrice, goldPricePremium, calcFees, amount / 1e12);
        }
    }

                           
    function burnFreezedAssets(address _address, uint256 amount) public onlyOwner {
        require(freezeList[_address] == true, "Address is not frozen");
        _burn(_address, amount);
    }

                                
    function reclaim(address _address, address _to, uint256 amount) public onlyOwner {
        require(freezeList[_address] == true, "Address is not frozen");
        _transfer(_address, _to, amount);
    }
  
                                                           
    function withdrawERC20(address _contractAddress, address _to, uint256 _amount) public onlyOwner {
        IERC20(_contractAddress).transfer(_to, _amount);             
    }

                                                               
    function withdrawCollectedFees(uint256 _opt, address _token, address _to) public onlyOwner {
        if (_opt == 1) {
            IERC20(_token).transfer(_to, collectedPremiums[_token]);
            collectedPremiums[_token] = 0;
        } else {
            IERC20(_token).transfer(_to, collectedBBFees[_token]);
            collectedBBFees[_token] = 0;
        }             
    }

                         
    function transfer(address to, uint256 amount) public notPaused virtual override returns (bool) {
        address owner = _msgSender();
        require(freezeList[owner] == false && freezeList[to] == false, "Not allowed");
        _transfer(owner, to, amount);
        return true;
    }

                             
    function transferFrom(address from, address to, uint256 amount) public notPaused virtual override returns (bool) {
        address spender = _msgSender();
        require(freezeList[from] == false && freezeList[to] == false, "Not allowed");
        _spendAllowance(from, spender, amount);
        _transfer(from, to, amount);
        return true;
    }

                       
    function batchTransfers(address[] memory _addresses, uint256[] memory _amounts) public {
        require(_addresses.length == _amounts.length, "Check arrays size");
        for (uint256 i=0; i< _addresses.length; i++) {
            transfer(_addresses[i], _amounts[i]);
        }
    }

                                          
    function retrieveGoldPrices() public view returns (int256, uint256, uint256) {
        (, int256 goldPriceData, , ,) = priceFeed.latestRoundData();
        uint256 goldPrice = uint256(goldPriceData) * 10000000 / 311034768;              
        uint256 goldPricePremium = goldPrice + (goldPrice * premium / 10000);
        return (goldPriceData, goldPrice, goldPricePremium);
    }

                                                
    function retrieveOnChainGoldBBPrices() public view returns (int256, uint256, uint256) {
        (, int256 goldPriceData, , ,) = priceFeed.latestRoundData();
        uint256 goldPrice = uint256(goldPriceData) * 10000000 / 311034768;              
        uint256 buybackPrice = goldPrice - (goldPrice * onchainBuyBackFee / 10000);
        return (goldPriceData, goldPrice, buybackPrice);
    }

                                       
    function retrieveReserves() public view returns (int256) {
        (, int256 signedReserves, , , ) = AggregatorV3Interface(chainReserveFeed).latestRoundData();
        return signedReserves;
    }

                                             
    function redeem(uint256 amount, uint256 _opt) public notPaused returns (bool) {
        address owner = _msgSender();
        require(freezeList[owner] == false, "Not allowed");
        require(kycStatus[owner] == true, "No KYC");
        require(amount >= minAmountforRedeem && amount <= maxAmountforRedeem, "Max-min amount out of range");
        if (_opt == 1) {                        
        require(redeemStatus == true, "Redeem not active");
            if (burnRedeem == false) {                                           
                _transfer(owner, 0x000000000000000000000000000000000000dEaD, amount);
            } else {                                          
                burn(amount);
            }
        } else if (_opt == 2) {                
            require(buyBackStatus == true, "Buy Back not activated");
            _transfer(owner, buyBackAddress, amount);
        } else {
            revert();
        }
        emit redeemEvent(owner, amount, _opt);
        return true;
    }

                                            
    function addAcceptedStables(address _token, bool _status) public onlyOwner {
        acceptedTokens[_token] = _status;
    }

                                                                              
    function approveTokenContract(address _token, uint256 _amount) public onlyAdmin {
        require(acceptedTokens[_token] == true, "Invalid token address");
        IERC20(_token).approve(address(this), _amount);
    }

                                
    function onchainBuyBack(address _to, address _token, uint256 _amount) public notPaused {
        require(acceptedTokens[_token] == true, "Invalid token address");
        address owner = _msgSender();
        require(freezeList[owner] == false, "Not allowed");
        require(kycStatus[owner] == true, "No KYC");
                          
        require(onchainbuyBackStatus == true, "Onchain Buy Back not activated");
                                
        onChainBBSpending[owner] = onChainBBSpending[owner] + _amount;
        require(onChainBBSpending[owner] <= onChainBBLimit[owner], "Spending limit reached");
                                           
        transfer(address(this), _amount);
        (, int256 goldPriceData, , uint256 updatedAt,) = priceFeed.latestRoundData();
        require(goldPriceData > 0, "Invalid answer from Datafeed");
                                                         
        require(block.timestamp >= updatedAt, "Invalid Datafeed updatedAt");
                                                                                   
        require(block.timestamp - updatedAt <= dataFeedHeartbeat, "Datafeed answer too old");
        uint256 goldPrice = uint256(goldPriceData) * 10000000 / 311034768;              
        uint256 buybackPrice = goldPrice - (goldPrice * onchainBuyBackFee / 10000);
                                                                         
        uint8 tokenDec = IERC20Metadata(_token).decimals();
        require(tokenDec == 6 || tokenDec == 18, "Only 6 or 18 decimal tokens accepted");
                                               
        uint256 noOfTokens;
        uint256 calcFees;
        if (tokenDec == 18) {
            calcFees = (_amount * (goldPrice * onchainBuyBackFee / 10000) / 100000000);
            noOfTokens = (_amount * buybackPrice / 100000000);                                                    
            collectedBBFees[_token] =  collectedBBFees[_token] + calcFees;
        } else if (tokenDec == 6) {
            calcFees = ((_amount * (goldPrice * onchainBuyBackFee / 10000) / 100000000) / 1e12);
            noOfTokens = ((_amount * buybackPrice / 100000000) / 1e12);
            collectedBBFees[_token] =  collectedBBFees[_token] + calcFees;
        }
                                          
        bool success = IERC20(_token).transferFrom(address(this), _to, noOfTokens);
        require(success, "Token transferFrom failed");
        emit onchainBuyBackEvent(_to, goldPrice, buybackPrice, calcFees, _amount, noOfTokens);
    }

                                                

        
                                                                
       

    string private constant DOMAIN_NAME = "Stablegold";
    string private constant DOMAIN_VERSION = "1";

    function domainSeparator()
        internal
        view
        virtual
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(DOMAIN_NAME)),
                keccak256(bytes(DOMAIN_VERSION)),
                block.chainid,
                address(this)
            )
        );
    }

    function domainSeparatorPublic()
        public
        view
        virtual
        returns (bytes32, uint256)
    {
        return (domainSeparator(), block.chainid);
    }

        
                                                             
                                                        
                                           
                                                    
                                                                          
                                                                           
                                        
                                              
                                              
                                              
      

    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public notPaused {
        require(enableSignedTxs == true, "Signed Txs not enabled");
        require(freezeList[from] == false && freezeList[to] == false, "Not allowed");
        _transferWithAuthorizationValidityCheck(
            from,
            to,
            value,
            validAfter,
            validBefore,
            nonce,
            abi.encodePacked(r, s, v)
        );
        _transfer(from, to, value);
    }

    function transferWithAuthorizationSign(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) public notPaused {
        require(enableSignedTxs == true, "Signed Txs not enabled");
        require(freezeList[from] == false && freezeList[to] == false, "Not allowed");
        _transferWithAuthorizationValidityCheck(
            from,
            to,
            value,
            validAfter,
            validBefore,
            nonce,
            signature
        );
        _transfer(from, to, value);
    }

        
                                                                             
                                                                            
                                                                             
                                                         
                                            
                                                     
                                                                           
                                                                            
                                         
                                               
                                               
                                               
       
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public notPaused {
        require(enableSignedTxs == true, "Signed Txs not enabled");
        require(freezeList[from] == false && freezeList[to] == false, "Not allowed");
        _receiveWithAuthorizationValidityCheck(
            from,
            to,
            value,
            validAfter,
            validBefore,
            nonce,
            abi.encodePacked(r, s, v)
        );
        _transfer(from, to, value);
    }

    function receiveWithAuthorizationSig(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        bytes memory signature
    ) public notPaused {
        require(enableSignedTxs == true, "Signed Txs not enabled");
        require(freezeList[from] == false && freezeList[to] == false, "Not allowed");
        _receiveWithAuthorizationValidityCheck(
            from,
            to,
            value,
            validAfter,
            validBefore,
            nonce,
            abi.encodePacked(signature)
        );
        _transfer(from, to, value);
    }

                    
    function recoverSigner(bytes32 digest, bytes memory signature) public pure returns (address) {
    return ECRecover.recover(digest, signature);
    }

                                                    
    function encodeData(uint256 typ, address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce) public pure returns (bytes memory, bytes32) {
        bytes32 datatype;
        if (typ == 1 || typ == 2) {
            if (typ == 1) {
                datatype = TRANSFER_WITH_AUTHORIZATION_TYPEHASH;
            } else if (typ == 2) {
                datatype = RECEIVE_WITH_AUTHORIZATION_TYPEHASH;
            }
            bytes memory data = abi.encodePacked(datatype,
                        from,
                        to,
                        value,
                        validAfter,
                        validBefore,
                        nonce);
            bytes32 hash = keccak256( abi.encode( datatype, from, to, value, validAfter, validBefore, nonce ));
            return (data, hash);
        } else {
            datatype = CANCEL_AUTHORIZATION_TYPEHASH;
            bytes memory data = abi.encodePacked(datatype,
                        from,
                        nonce);
            bytes32 hash = keccak256( abi.encode( datatype, from, nonce ));
            return (data, hash);
        }
    }

                  
    function getDigest(bytes32 domainsep, bytes32 structHash)
        public
        pure
        returns (bytes32 digest)
    {
                                           
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, "\x19\x01")
            mstore(add(ptr, 0x02), domainsep)
            mstore(add(ptr, 0x22), structHash)
            digest := keccak256(ptr, 0x42)
        }
    }

                                 
    function updateSignedTxsStatus(bool _status) public onlyOwner() {
        enableSignedTxs = _status;
    }

                             

                                              
    function crosschainMint(address _destination, uint256 _amount) public override onlyTokenBridge notPaused {
        require(crossChainStatus == true, "Cross Chain not enabled");
        if (chainReserveFeed == address(0) || proofOfReserveEnabled == false) {
            require(totalSupply() + _amount <= maxSupply, "Supply can't exceed maxSupply");
            _mint(_destination, _amount);
        } else {
                                                          
            (, int256 signedReserves, , uint256 updatedAt, ) = AggregatorV3Interface(chainReserveFeed).latestRoundData();
            require(signedReserves > 0, "Invalid answer from PoR feed");
            uint256 reserves = uint256(signedReserves);
                                                             
            require(block.timestamp >= updatedAt, "Invalid PoR updatedAt");
                                                                                       
            require(block.timestamp - updatedAt <= chainReserveHeartbeat, "PoR answer too old");
            require(totalSupply() + _amount <= reserves, "Supply can't exceed Reserves");
            _mint(_destination, _amount);
        }
        emit Mint(_destination, _amount);
        emit CrosschainMint(_destination, _amount, msg.sender);
    }

                                              
    function crosschainBurn(address _from, uint256 _amount) public override onlyTokenBridge {
        require(crossChainStatus == true, "Cross Chain not enabled");
        _burn(_from, _amount);
        emit Burn(_from, _amount);
        emit CrosschainBurn(_from, _amount, msg.sender);
    }

                                
    function setTokenBridge(address _tokenBridge) external onlyOwner {
        tokenBridge = _tokenBridge;
        emit LogTokenBridge(_tokenBridge);
    }

                                   
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC7802).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

}
