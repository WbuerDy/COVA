                               
pragma solidity ^0.8.28;

import {SafeERC20, IERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {OptionsBuilder} from "@layer-zero/devtools/packages/oapp-evm/oapp/libs/OptionsBuilder.sol";
import {OFTComposeMsgCodec} from "@layerzerolabs/oft-evm/contracts/libs/OFTComposeMsgCodec.sol";
import {IOFT, SendParam, OFTReceipt} from "@layerzerolabs/oft-evm/contracts/interfaces/IOFT.sol";

import {MessagingFee} from "@layerzerolabs/lz-evm-protocol-v2/contracts/interfaces/ILayerZeroEndpointV2.sol";
import {BridgeAdapter} from "@shift-defi/core/BridgeAdapter.sol";
import {Errors} from "@shift-defi/core/libraries/Errors.sol";

import {IUSDT0BridgeAdapter} from "./interfaces/IUSDT0BridgeAdapter.sol";
import {IOAppComposer} from "@layer-zero/devtools/packages/oapp-evm/oapp/interfaces/IOAppComposer.sol";
import {ILayerZeroComposer} from "@layerzerolabs/lz-evm-protocol-v2/contracts/interfaces/ILayerZeroComposer.sol";

                             
                                            
contract USDT0BridgeAdapter is BridgeAdapter, IUSDT0BridgeAdapter, IOAppComposer {
    using SafeERC20 for IERC20;
    using OptionsBuilder for bytes;
    using OFTComposeMsgCodec for bytes;

    uint256 private constant ETH_CHAIN_ID = 1;

    address public usdt0;
    address public oft;
    address public lzEndpoint;

    mapping(address => bool) public approvedOApps;

    constructor() {
        _disableInitializers();
    }

       
                                       
                                                                         
                                                                                          
                                                                         
                                                                               
                                                            
                                                              
                                                            
       
    function initialize(
        address _defaultAdmin,
        address _bridgeAdapterManager,
        address _cacheManager,
        uint256 _slippageCapPct,
        uint256 _maxCacheSize,
        address _usdt0,
        address _oft,
        address _lzEndpoint
    ) external initializer {
        require(_usdt0 != address(0), Errors.ZeroAddress());
        require(_oft != address(0), Errors.ZeroAddress());
        require(_lzEndpoint != address(0), Errors.ZeroAddress());
        usdt0 = _usdt0;
        oft = _oft;
        lzEndpoint = _lzEndpoint;
        __BridgeAdapter_init(_defaultAdmin, _bridgeAdapterManager, _cacheManager, _slippageCapPct, _maxCacheSize);
    }

                                       
    function encodeUsdt0Payload(uint32 dstEid, address claimer, address refundRecipient, uint128 gasLimit)
        external
        pure
        override
        returns (bytes memory)
    {
        return abi.encode(
            Payload({dstEid: dstEid, claimer: claimer, refundRecipient: refundRecipient, gasLimit: gasLimit})
        );
    }

                                       
    function decodeUsdt0Payload(bytes memory payload) public pure override returns (Payload memory) {
        return abi.decode(payload, (Payload));
    }

                                       
    function encodeLzComposeMessage(address claimer, uint256 amount) public pure override returns (bytes memory) {
        return abi.encode(claimer, amount);
    }

                                       
    function decodeLzComposeMessage(bytes calldata message) public pure override returns (address, uint256) {
        bytes memory composeMsg = message.composeMsg();
        return abi.decode(composeMsg, (address, uint256));
    }

                                       
    function quoteBridgeNativeFee(BridgeInstruction calldata instruction, address receiver)
        public
        view
        override
        returns (MessagingFee memory, SendParam memory)
    {
        Payload memory payload = decodeUsdt0Payload(instruction.payload);
        bytes memory composeMsg = encodeLzComposeMessage(payload.claimer, instruction.amount);
        bytes memory extraOptions = OptionsBuilder.newOptions().addExecutorLzComposeOption(0, payload.gasLimit, 0);

        SendParam memory sendParam = SendParam({
            dstEid: payload.dstEid,
            to: bytes32(uint256(uint160(receiver))),
            amountLD: instruction.amount,
            minAmountLD: instruction.minTokenAmount,
            extraOptions: extraOptions,
            composeMsg: composeMsg,
            oftCmd: new bytes(0)
        });
        (,, OFTReceipt memory oftReceipt) = IOFT(oft).quoteOFT(sendParam);
        uint256 minAmountReceived = oftReceipt.amountReceivedLD;
        require(
            minAmountReceived >= instruction.minTokenAmount,
            InsufficientAmount(minAmountReceived, instruction.minTokenAmount)
        );
        sendParam.minAmountLD = minAmountReceived;
        MessagingFee memory msgFee = IOFT(oft).quoteSend(sendParam, false);
        return (msgFee, sendParam);
    }

                                       
    function lzCompose(
        address _fromOApp,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable override(IUSDT0BridgeAdapter, ILayerZeroComposer) {
        require(msg.sender == lzEndpoint, NotLZEndpoint());
        require(approvedOApps[_fromOApp], NotApprovedOApp());
        (address claimer, uint256 amount) = decodeLzComposeMessage(_message);
        _finalizeBridge(claimer, usdt0, amount);
    }

                                       
    function setOAppAllowance(address oapp, bool allowance) external override onlyRole(BRIDGE_ADAPTER_MANAGER_ROLE) {
        bool oldAllowance = approvedOApps[oapp];
        require(oldAllowance != allowance, AlreadySet());
        approvedOApps[oapp] = allowance;
        emit OAppAllowanceSet(oapp, oldAllowance, allowance);
    }

    function _bridge(BridgeInstruction calldata instruction, address receiver, address)
        internal
        override
        returns (uint256)
    {
        (MessagingFee memory msgFee, SendParam memory sendParam) = quoteBridgeNativeFee(instruction, receiver);
        uint256 ethSelfBalance = address(this).balance;
        if (ethSelfBalance < msgFee.nativeFee) {
            revert NotEnougthNativeBalance(ethSelfBalance, msgFee.nativeFee);
        }

        address oftCached = oft;
        if (block.chainid == ETH_CHAIN_ID) {
            IERC20(usdt0).safeIncreaseAllowance(oftCached, instruction.amount);
        }
        Payload memory payload = decodeUsdt0Payload(instruction.payload);
        IOFT(oftCached).send{value: msgFee.nativeFee}(sendParam, msgFee, payload.refundRecipient);
        return instruction.amount;
    }
}
