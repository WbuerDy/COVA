                               
pragma solidity ^0.8.20;

                                                                                    
contract Lottery {
    enum State { Open, Drawing, Closed }

    address public owner;
    uint256 public ticketPrice;
    uint256 public roundDuration;
    uint256 public feePercent;                                

    struct Round {
        uint256 startTime;
        uint256 endTime;
        address[] players;
        address winner;
        uint256 prize;
        bool drawn;
    }

    uint256 public currentRound;
    mapping(uint256 => Round) public rounds;
    mapping(uint256 => mapping(address => uint256)) public tickets;                                   

    event RoundStarted(uint256 indexed roundId, uint256 endTime);
    event TicketPurchased(uint256 indexed roundId, address indexed player, uint256 count);
    event WinnerDrawn(uint256 indexed roundId, address indexed winner, uint256 prize);
    event FeeCollected(uint256 indexed roundId, uint256 amount);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(uint256 _ticketPrice, uint256 _duration, uint256 _feePercent) {
        require(_ticketPrice > 0, "zero price");
        require(_duration >= 1 hours, "too short");
        require(_feePercent <= 1000, "fee too high");
        owner = msg.sender;
        ticketPrice = _ticketPrice;
        roundDuration = _duration;
        feePercent = _feePercent;
    }

    function startRound() external onlyOwner {
        uint256 id = currentRound;
        Round storage r = rounds[id];
        require(r.startTime == 0, "round exists");

        r.startTime = block.timestamp;
        r.endTime = block.timestamp + roundDuration;

        emit RoundStarted(id, r.endTime);
    }

    function buyTickets(uint256 _count) external payable {
        require(_count > 0, "zero tickets");
        Round storage r = rounds[currentRound];
        require(r.startTime > 0, "no round");
        require(block.timestamp < r.endTime, "round ended");
        require(msg.value == ticketPrice * _count, "wrong ETH");

        for (uint256 i; i < _count; i++) {
            r.players.push(msg.sender);
        }
        tickets[currentRound][msg.sender] += _count;

        emit TicketPurchased(currentRound, msg.sender, _count);
    }

    function draw() external onlyOwner {
        uint256 id = currentRound;
        Round storage r = rounds[id];
        require(r.startTime > 0, "no round");
        require(block.timestamp >= r.endTime, "not ended");
        require(!r.drawn, "already drawn");
        require(r.players.length > 0, "no players");

                                                               
        uint256 rand = uint256(keccak256(abi.encodePacked(
            block.timestamp, block.prevrandao, r.players.length, id
        )));
        uint256 winnerIdx = rand % r.players.length;
        address winner = r.players[winnerIdx];

        uint256 pool = ticketPrice * r.players.length;
        uint256 fee = (pool * feePercent) / 10000;
        uint256 prize = pool - fee;

        r.winner = winner;
        r.prize = prize;
        r.drawn = true;

        (bool ok,) = winner.call{value: prize}("");
        require(ok, "prize transfer failed");

        if (fee > 0) {
            (bool ok2,) = owner.call{value: fee}("");
            require(ok2, "fee transfer failed");
            emit FeeCollected(id, fee);
        }

        currentRound++;
        emit WinnerDrawn(id, winner, prize);
    }

                                                                                                                                                                                            

    function getPlayers(uint256 _roundId) external view returns (address[] memory) {
        return rounds[_roundId].players;
    }

    function getPlayerCount(uint256 _roundId) external view returns (uint256) {
        return rounds[_roundId].players.length;
    }

    function getPrizePool(uint256 _roundId) external view returns (uint256) {
        return ticketPrice * rounds[_roundId].players.length;
    }

    function getState() external view returns (State) {
        Round storage r = rounds[currentRound];
        if (r.startTime == 0) return State.Closed;
        if (block.timestamp < r.endTime) return State.Open;
        return State.Drawing;
    }

    function timeLeft() external view returns (uint256) {
        Round storage r = rounds[currentRound];
        if (r.startTime == 0 || block.timestamp >= r.endTime) return 0;
        return r.endTime - block.timestamp;
    }
}
