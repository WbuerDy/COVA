                                    
pragma solidity ^0.8.24;

import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { SafeERC20 } from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { Ownable2Step } from "@openzeppelin/contracts/access/Ownable2Step.sol";
import { Pausable } from "@openzeppelin/contracts/utils/Pausable.sol";
import { ReentrancyGuard } from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import { ISignatureTransfer } from "permit2/interfaces/ISignatureTransfer.sol";

import { IExecutor } from "src/interfaces/IExecutor.sol";

                                                                                            
                                                                                                
                                                                                                 
                                                                                               
                                                                                                   
library RouterErrors {
    error Paused();
}

   
                
                                                                                                
                                                                                         
                                                                                              
                                                                                            
                                                                                       
                                                                                                
                                                                                         
                                                                                        
                                             
   
contract Router is Ownable2Step, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

                                                                                
             
      
                                                                                
                                                                              
                                                                                  
                                                       
                                                                                

    error ZeroInputAmount();
    error ZeroOutputQuote();
    error ZeroOutputMin();
    error InvalidSlippageBounds();
    error SelfSwap();
    error ProtocolFeeExceedsCap(uint256 bps);
    error PartnerFeeExceedsCap(uint256 bps);
    error InvalidPartnerRecipient();
    error ETHValueMismatch();
    error SlippageExceeded(address token, uint256 got, uint256 min);
    error ETHTransferFailed();
    error DuplicateToken(address token);
    error InputOutputIntersection(address token);
    error Unauthorized();
    error ExecutorNotSet();
    error ZeroAddress();
    error ArrayLengthMismatch();
    error NativeInputNotPermit2Compatible();
    error InsufficientRouterBalance();

                                                                                
                
                                                                                

                                                                                        
                                                                     
    address public constant NATIVE_ETH_SENTINEL = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

                                                                                          
                                                                           
    uint256 public constant MAX_PROTOCOL_FEE_BPS = 200;

                                                                                         
                                                                                          
                                                                                    
    uint256 public constant MAX_PARTNER_FEE_BPS = 200;

                                                                                             
                                                                                             
                                                                                           
                                            
    ISignatureTransfer public constant PERMIT2 = ISignatureTransfer(0x000000000022D473030F116dDEE9F6B43aC78BA3);

                                                                                
              
                                                                                

                                                                                           
                                                             
    struct SwapParams {
        address inputToken;
        uint256 inputAmount;
        address outputToken;
        uint256 outputQuote;
        uint256 outputMin;
        address recipient;
        uint16 protocolFeeBps;
        uint16 partnerFeeBps;
        address partnerRecipient;
        bool partnerFeeOnOutput;
        bool passPositiveSlippageToUser;
        bytes32[] weirollCommands;
        bytes[] weirollState;
    }

                                                                                             
                                                                                               
                                                                                           
                                                                                           
                                                                                             
                                    
    struct Permit2Data {
        uint256 nonce;
        uint256 deadline;
        bytes signature;
    }

                                                                        
    struct MultiSwapParams {
        address[] inputTokens;
        uint256[] inputAmounts;
        address[] outputTokens;
        uint256[] outputQuotes;
        uint256[] outputMins;
        address recipient;
        uint16 protocolFeeBps;
        uint16 partnerFeeBps;
        address partnerRecipient;
        bool partnerFeeOnOutput;
        bool passPositiveSlippageToUser;
        bytes32[] weirollCommands;
        bytes[] weirollState;
    }

                                                                                
             
                                                                                

                                                                                         
                                                                     
    event Swap(
        address indexed sender,
        address inputToken,
        uint256 inputAmount,
        address outputToken,
        uint256 amountOut,
        uint256 amountToUser,
        uint256 protocolFee,
        uint256 partnerFee,
        uint256 positiveSlippageCaptured,
        address partnerRecipient
    );

                                                                      
    event LiquidatorUpdated(address previousLiquidator, address newLiquidator);

                                                                                   
                                                   
    event PendingExecutorSet(address pendingExecutor);

                                                                                     
    event ExecutorUpdated(address previousExecutor, address newExecutor);

                                                                                                   
    event FundsTransferred(address[] tokens, uint256[] amounts, address dest);

                                                                                
              
                                                                                

                                                                                        
                                                        
    address public executor;

                                                                                       
    address public pendingExecutor;

                                                                                          
                                                                                              
    address public liquidator;

                                                                                
                
                                                                                

                                                                                        
                                                                                         
                             
    modifier onlyOwnerOrLiquidator() {
        if (msg.sender != owner() && msg.sender != liquidator) {
            revert Unauthorized();
        }
        _;
    }

                                                                                
                  
                                                                                

       
                                                                                 
                                                                                            
                                                                          
       
    constructor(address _owner, address _liquidator) Ownable(_owner) {
        if (_owner == address(0)) revert ZeroAddress();
        if (_liquidator == address(0)) revert ZeroAddress();
        liquidator = _liquidator;
        emit LiquidatorUpdated(address(0), _liquidator);
    }

                                                                                
                        
                                                                                

                                                                                   
                                                                                      
                                                                                        
    function _requireNotPaused() internal view virtual override {
        if (paused()) revert RouterErrors.Paused();
    }

                                                                                
                    
                                                                                

                                                                                            
    function setPendingExecutor(address newPendingExecutor) external onlyOwner {
        pendingExecutor = newPendingExecutor;
        emit PendingExecutorSet(newPendingExecutor);
    }

                                                                                               
    function acceptExecutor() external onlyOwner {
        address newExecutor = pendingExecutor;
        if (newExecutor == address(0)) revert ExecutorNotSet();
        address previousExecutor = executor;
        executor = newExecutor;
        pendingExecutor = address(0);
        emit ExecutorUpdated(previousExecutor, newExecutor);
    }

                                                                                               
    function setLiquidator(address newLiquidator) external onlyOwner {
        address previousLiquidator = liquidator;
        liquidator = newLiquidator;
        emit LiquidatorUpdated(previousLiquidator, newLiquidator);
    }

                                                                                        
    function pause() external onlyOwner {
        _pause();
    }

                                        
    function unpause() external onlyOwner {
        _unpause();
    }

                                                                                
                            
                                                                                

                                                                                     
                                                                                      
                                                                                    
                                                                                    
                                                                         
    function _validateSwapCommon(SwapParams calldata p) internal view {
        if (executor == address(0)) revert ExecutorNotSet();
        if (p.inputAmount == 0) revert ZeroInputAmount();
        if (p.outputQuote == 0) revert ZeroOutputQuote();
        if (p.outputMin == 0) revert ZeroOutputMin();
        if (p.outputMin > p.outputQuote) revert InvalidSlippageBounds();
        if (p.inputToken == p.outputToken) revert SelfSwap();
        if (p.protocolFeeBps > MAX_PROTOCOL_FEE_BPS) revert ProtocolFeeExceedsCap(p.protocolFeeBps);
        if (p.partnerFeeBps > MAX_PARTNER_FEE_BPS) revert PartnerFeeExceedsCap(p.partnerFeeBps);
        if (p.partnerFeeBps > 0 && p.partnerRecipient == address(0)) revert InvalidPartnerRecipient();
    }

                                                                                           
                                                                                                    
    function _validateSwap(SwapParams calldata p) internal view {
        _validateSwapCommon(p);
        if (p.inputToken == NATIVE_ETH_SENTINEL) {
            if (msg.value != p.inputAmount) revert ETHValueMismatch();
        } else if (msg.value != 0) {
            revert ETHValueMismatch();
        }
    }

                                                                                                
    function _balanceOf(address token) internal view returns (uint256) {
        if (token == NATIVE_ETH_SENTINEL) return address(this).balance;
        return IERC20(token).balanceOf(address(this));
    }

                                                                                                  
                                                                                              
                                                                                               
                                                                                                  
                                                             
    function _pullInput(address token, uint256 amount) internal returns (uint256 pulled) {
        if (token == NATIVE_ETH_SENTINEL) {
            return amount;
        }
        uint256 balanceBefore = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        return IERC20(token).balanceOf(address(this)) - balanceBefore;
    }

                                                                                               
                                                                                                
                                                                                        
    function _transferOut(address token, address to, uint256 amount) internal {
        if (amount == 0) return;
        if (token == NATIVE_ETH_SENTINEL) {
            (bool ok,) = to.call{ value: amount }("");
            if (!ok) revert ETHTransferFailed();
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }

                                                                                                  
                                                                                                   
                                                                                               
                                                                                                   
    function _forwardToExecutor(address token, uint256 amount, bytes32[] calldata commands, bytes[] calldata state)
        internal
    {
        address exec = executor;
        if (token == NATIVE_ETH_SENTINEL) {
            (bool ok,) = exec.call{ value: amount }(abi.encodeCall(IExecutor.executePath, (commands, state)));
            if (!ok) {
                assembly {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        } else {
            IERC20(token).safeTransfer(exec, amount);
            IExecutor(exec).executePath(commands, state);
        }
    }

                                                                                                 
                                                                                              
                                                                                                  
    function _executeSwap(SwapParams calldata params, uint256 pulled) internal returns (uint256 amountOut) {
        uint256 protocolFee = (pulled * params.protocolFeeBps) / 10_000;
        uint256 inputPartnerFee = params.partnerFeeOnOutput ? 0 : (pulled * params.partnerFeeBps) / 10_000;
        if (inputPartnerFee > 0) {
            _transferOut(params.inputToken, params.partnerRecipient, inputPartnerFee);
        }

        uint256 outputBefore = _balanceOf(params.outputToken);
        _forwardToExecutor(
            params.inputToken, pulled - protocolFee - inputPartnerFee, params.weirollCommands, params.weirollState
        );
        amountOut = _balanceOf(params.outputToken) - outputBefore;

        uint256 positiveSlippage;
        if (!params.passPositiveSlippageToUser && amountOut > params.outputQuote) {
            positiveSlippage = amountOut - params.outputQuote;
            amountOut = params.outputQuote;
        }

        uint256 outputPartnerFee;
        if (params.partnerFeeOnOutput && params.partnerFeeBps > 0) {
            outputPartnerFee = (amountOut * params.partnerFeeBps) / 10_000;
            amountOut -= outputPartnerFee;
            _transferOut(params.outputToken, params.partnerRecipient, outputPartnerFee);
        }

        if (amountOut < params.outputMin) {
            revert SlippageExceeded(params.outputToken, amountOut, params.outputMin);
        }

        _transferOut(params.outputToken, params.recipient, amountOut);

        _emitSwap(
            params, amountOut, outputPartnerFee, protocolFee, inputPartnerFee + outputPartnerFee, positiveSlippage
        );
    }

                                                                                                
                                                                                         
                                                                                            
                                                                                       
    function _emitSwap(
        SwapParams calldata params,
        uint256 amountToUser,
        uint256 outputPartnerFee,
        uint256 protocolFee,
        uint256 partnerFee,
        uint256 positiveSlippage
    ) internal {
        emit Swap(
            msg.sender,
            params.inputToken,
            params.inputAmount,
            params.outputToken,
            amountToUser + outputPartnerFee + positiveSlippage,
            amountToUser,
            protocolFee,
            partnerFee,
            positiveSlippage,
            params.partnerRecipient
        );
    }

                                                                                
                                  
                                                                                

                                                                                               
                                                                                                
                                                                                            
                                                
    function _requireNoDuplicates(address[] memory tokens) internal pure {
        uint256 n = tokens.length;
        for (uint256 i = 0; i < n; ++i) {
            for (uint256 j = i + 1; j < n; ++j) {
                if (tokens[i] == tokens[j]) revert DuplicateToken(tokens[i]);
            }
        }
    }

                                                                                                 
                                                                                               
                                                                                 
    function _requireNoIntersection(address[] memory inputs, address[] memory outputs) internal pure {
        uint256 nIn = inputs.length;
        uint256 nOut = outputs.length;
        for (uint256 i = 0; i < nIn; ++i) {
            for (uint256 j = 0; j < nOut; ++j) {
                if (inputs[i] == outputs[j]) revert InputOutputIntersection(inputs[i]);
            }
        }
    }

                                                                                                
                                                                                               
                                                                                              
                                                                                           
                                                                                              
                                                          
    function _validateMultiSwap(MultiSwapParams calldata p) internal view {
        if (executor == address(0)) revert ExecutorNotSet();

        uint256 nIn = p.inputTokens.length;
        uint256 nOut = p.outputTokens.length;

        if (nIn == 0) revert ZeroInputAmount();
        if (nOut == 0) revert ZeroOutputQuote();
        if (nIn != p.inputAmounts.length) revert ArrayLengthMismatch();
        if (nOut != p.outputQuotes.length) revert ArrayLengthMismatch();
        if (nOut != p.outputMins.length) revert ArrayLengthMismatch();

        if (p.protocolFeeBps > MAX_PROTOCOL_FEE_BPS) revert ProtocolFeeExceedsCap(p.protocolFeeBps);
        if (p.partnerFeeBps > MAX_PARTNER_FEE_BPS) revert PartnerFeeExceedsCap(p.partnerFeeBps);
        if (p.partnerFeeBps > 0 && p.partnerRecipient == address(0)) revert InvalidPartnerRecipient();

        for (uint256 i = 0; i < nIn; ++i) {
            if (p.inputAmounts[i] == 0) revert ZeroInputAmount();
        }
        for (uint256 j = 0; j < nOut; ++j) {
            if (p.outputQuotes[j] == 0) revert ZeroOutputQuote();
            if (p.outputMins[j] == 0) revert ZeroOutputMin();
            if (p.outputMins[j] > p.outputQuotes[j]) revert InvalidSlippageBounds();
        }

        _requireNoDuplicates(p.inputTokens);
        _requireNoDuplicates(p.outputTokens);
        _requireNoIntersection(p.inputTokens, p.outputTokens);

                                                                                                
                                                                                                 
        bool hasNative;
        uint256 nativeAmount;
        for (uint256 i = 0; i < nIn; ++i) {
            if (p.inputTokens[i] == NATIVE_ETH_SENTINEL) {
                hasNative = true;
                nativeAmount = p.inputAmounts[i];
                break;
            }
        }
        if (hasNative) {
            if (msg.value != nativeAmount) revert ETHValueMismatch();
        } else if (msg.value != 0) {
            revert ETHValueMismatch();
        }
    }

                                                                                          
                                                                                           
                                                                                           
                                                                                 
                                                                                      
                                                                                  
                                                               
    function _processPulledInputs(MultiSwapParams calldata params, uint256[] memory pulledArr)
        internal
        returns (
            uint256 nativeForwardAmount,
            uint256 totalProtocolFees,
            uint256 totalInputPartnerFees,
            uint256 inputAmountSum,
            address effectiveInputToken
        )
    {
        uint256 n = params.inputTokens.length;
        effectiveInputToken = params.inputTokens[0];
        address exec = executor;
        for (uint256 i = 0; i < n; ++i) {
            address token = params.inputTokens[i];
            inputAmountSum += params.inputAmounts[i];

            uint256 pulled = pulledArr[i];
            uint256 protocolFee = (pulled * params.protocolFeeBps) / 10_000;
            uint256 inputPartnerFee = params.partnerFeeOnOutput ? 0 : (pulled * params.partnerFeeBps) / 10_000;
            if (inputPartnerFee > 0) {
                _transferOut(token, params.partnerRecipient, inputPartnerFee);
            }

            totalProtocolFees += protocolFee;
            totalInputPartnerFees += inputPartnerFee;
            uint256 forward = pulled - protocolFee - inputPartnerFee;

            if (token == NATIVE_ETH_SENTINEL) {
                nativeForwardAmount = forward;
                effectiveInputToken = NATIVE_ETH_SENTINEL;
            } else {
                IERC20(token).safeTransfer(exec, forward);
            }
        }
    }

                                                                                              
                                                                                            
                                                                                             
                                                                                          
                                                                                             
                     
    function _pullInputViaPermit2(address token, uint256 amount, Permit2Data calldata permit)
        internal
        returns (uint256 pulled)
    {
        if (token == NATIVE_ETH_SENTINEL) revert NativeInputNotPermit2Compatible();
        uint256 balanceBefore = IERC20(token).balanceOf(address(this));
        PERMIT2.permitTransferFrom(
            ISignatureTransfer.PermitTransferFrom({
                permitted: ISignatureTransfer.TokenPermissions({ token: token, amount: amount }),
                nonce: permit.nonce,
                deadline: permit.deadline
            }),
            ISignatureTransfer.SignatureTransferDetails({ to: address(this), requestedAmount: amount }),
            msg.sender,
            permit.signature
        );
        return IERC20(token).balanceOf(address(this)) - balanceBefore;
    }

                                                                                               
                                                                                              
                                                                                             
                                                                                       
                                                                     
    function _pullInputsViaPermit2(MultiSwapParams calldata params, Permit2Data calldata permit)
        internal
        returns (uint256[] memory pulledArr)
    {
        uint256 n = params.inputTokens.length;
        ISignatureTransfer.TokenPermissions[] memory permitted = new ISignatureTransfer.TokenPermissions[](n);
        ISignatureTransfer.SignatureTransferDetails[] memory details =
            new ISignatureTransfer.SignatureTransferDetails[](n);
        uint256[] memory balancesBefore = new uint256[](n);

        for (uint256 i = 0; i < n; ++i) {
            address token = params.inputTokens[i];
            if (token == NATIVE_ETH_SENTINEL) revert NativeInputNotPermit2Compatible();
            uint256 amount = params.inputAmounts[i];
            permitted[i] = ISignatureTransfer.TokenPermissions({ token: token, amount: amount });
            details[i] = ISignatureTransfer.SignatureTransferDetails({ to: address(this), requestedAmount: amount });
            balancesBefore[i] = IERC20(token).balanceOf(address(this));
        }

        PERMIT2.permitTransferFrom(
            ISignatureTransfer.PermitBatchTransferFrom({
                permitted: permitted, nonce: permit.nonce, deadline: permit.deadline
            }),
            details,
            msg.sender,
            permit.signature
        );

        pulledArr = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            pulledArr[i] = IERC20(params.inputTokens[i]).balanceOf(address(this)) - balancesBefore[i];
        }
    }

                                                                                             
                                                                                             
                                                                                        
                                                                                           
                                                   
    function _settleOutputs(MultiSwapParams calldata params, uint256[] memory outputBefore)
        internal
        returns (uint256[] memory amountsOut, uint256[] memory positiveSlippages, uint256[] memory outputPartnerFees)
    {
        uint256 nOut = params.outputTokens.length;
        amountsOut = new uint256[](nOut);
        positiveSlippages = new uint256[](nOut);
        outputPartnerFees = new uint256[](nOut);

        for (uint256 j = 0; j < nOut; ++j) {
            address token = params.outputTokens[j];
            uint256 amt = _balanceOf(token) - outputBefore[j];

            if (!params.passPositiveSlippageToUser && amt > params.outputQuotes[j]) {
                positiveSlippages[j] = amt - params.outputQuotes[j];
                amt = params.outputQuotes[j];
            }

            if (params.partnerFeeOnOutput && params.partnerFeeBps > 0) {
                uint256 fee = (amt * params.partnerFeeBps) / 10_000;
                outputPartnerFees[j] = fee;
                amt -= fee;
                _transferOut(token, params.partnerRecipient, fee);
            }

            if (amt < params.outputMins[j]) {
                revert SlippageExceeded(token, amt, params.outputMins[j]);
            }

            _transferOut(token, params.recipient, amt);
            amountsOut[j] = amt;
        }
    }

                                                                                                
                                                                                                  
    struct _MultiEmitCtx {
        address effectiveInputToken;
        uint256 inputAmountSum;
        uint256 totalProtocolFees;
        uint256 totalInputPartnerFees;
    }

                                                                                            
                                                                                             
                                                                                            
                                                                                          
                                                                 
    function _emitMultiSwaps(
        MultiSwapParams calldata params,
        _MultiEmitCtx memory ctx,
        uint256[] memory amountsOut,
        uint256[] memory positiveSlippages,
        uint256[] memory outputPartnerFees
    ) internal {
        uint256 nOut = params.outputTokens.length;
        for (uint256 j = 0; j < nOut; ++j) {
            _emitSwap10(
                ctx.effectiveInputToken,
                ctx.inputAmountSum,
                params.outputTokens[j],
                amountsOut[j] + outputPartnerFees[j] + positiveSlippages[j],
                amountsOut[j],
                _splitFeeProRata(ctx.totalProtocolFees, j, nOut),
                _splitFeeProRata(ctx.totalInputPartnerFees, j, nOut) + outputPartnerFees[j],
                positiveSlippages[j],
                params.partnerRecipient
            );
        }
    }

                                                                                             
                                                                                             
                                                                                            
    function _splitFeeProRata(uint256 total, uint256 jIdx, uint256 nOut) internal pure returns (uint256) {
        uint256 base = total / nOut;
        if (jIdx == nOut - 1) return base + (total - base * nOut);
        return base;
    }

                                                                                             
                                                                                          
                                                                                            
                                                                                         
                                                                                         
                                             
    function _emitSwap10(
        address _inputToken,
        uint256 _inputAmount,
        address _outputToken,
        uint256 _amountOut,
        uint256 _amountToUser,
        uint256 _protocolFee,
        uint256 _partnerFee,
        uint256 _positiveSlippage,
        address _partnerRecipient
    ) internal {
        emit Swap(
            msg.sender,
            _inputToken,
            _inputAmount,
            _outputToken,
            _amountOut,
            _amountToUser,
            _protocolFee,
            _partnerFee,
            _positiveSlippage,
            _partnerRecipient
        );
    }

                                                                                
                        
                                                                                

                                                                                                 
                                                                                                 
                                                                                                
                                                                                             
    function swap(SwapParams calldata params) external payable nonReentrant whenNotPaused returns (uint256 amountOut) {
        _validateSwap(params);
        uint256 pulled = _pullInput(params.inputToken, params.inputAmount);
        amountOut = _executeSwap(params, pulled);
    }

       
                                                                                             
                                                                                          
                                                                                            
                                                                                                
                                                                                               
                                           
                                                                                             
                                                                                                
                                                                                                
                                                                                              
                                                                                         
       
                                  
    function swapMulti(MultiSwapParams calldata params) external payable nonReentrant whenNotPaused returns (uint256[] memory amountsOut) {
        _validateMultiSwap(params);
        uint256 n = params.inputTokens.length;
        uint256[] memory pulledArr = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            pulledArr[i] = _pullInput(params.inputTokens[i], params.inputAmounts[i]);
        }
        amountsOut = _executeMultiSwap(params, pulledArr);
    }

                                                                         
                                                                                     
                                                                                          
                                                                                           
                                                                                  
    function swapPermit2(SwapParams calldata params, Permit2Data calldata permit)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amountOut)
    {
        if (params.inputToken == NATIVE_ETH_SENTINEL) revert NativeInputNotPermit2Compatible();
        _validateSwapCommon(params);
        uint256 pulled = _pullInputViaPermit2(params.inputToken, params.inputAmount, permit);
        amountOut = _executeSwap(params, pulled);
    }

                                                                                            
                                                                                             
                                                                                                
                                                                                          
                                                 
                                  
    function swapMultiPermit2(MultiSwapParams calldata params, Permit2Data calldata permit) external nonReentrant whenNotPaused returns (uint256[] memory amountsOut) {
        uint256 nIn = params.inputTokens.length;
        for (uint256 i = 0; i < nIn; ++i) {
            if (params.inputTokens[i] == NATIVE_ETH_SENTINEL) revert NativeInputNotPermit2Compatible();
        }
        _validateMultiSwap(params);
        uint256[] memory pulledArr = _pullInputsViaPermit2(params, permit);
        amountsOut = _executeMultiSwap(params, pulledArr);
    }

                                                                                              
                                                                                            
                                                                                           
                                                                                       
                                   
    function _executeMultiSwap(MultiSwapParams calldata params, uint256[] memory pulledArr)
        internal
        returns (uint256[] memory amountsOut)
    {
        (
            uint256 nativeForwardAmount,
            uint256 totalProtocolFees,
            uint256 totalInputPartnerFees,
            uint256 inputAmountSum,
            address effectiveInputToken
        ) = _processPulledInputs(params, pulledArr);

        uint256 nOut = params.outputTokens.length;
        uint256[] memory outputBefore = new uint256[](nOut);
        for (uint256 j = 0; j < nOut; ++j) {
            outputBefore[j] = _balanceOf(params.outputTokens[j]);
        }

        if (nativeForwardAmount > 0) {
            (bool ok,) = executor.call{ value: nativeForwardAmount }(
                abi.encodeCall(IExecutor.executePath, (params.weirollCommands, params.weirollState))
            );
            if (!ok) {
                assembly {
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }
            }
        } else {
            IExecutor(executor).executePath(params.weirollCommands, params.weirollState);
        }

        uint256[] memory positiveSlippages;
        uint256[] memory outputPartnerFees;
        (amountsOut, positiveSlippages, outputPartnerFees) = _settleOutputs(params, outputBefore);

        _emitMultiSwaps(
            params,
            _MultiEmitCtx({
                effectiveInputToken: effectiveInputToken,
                inputAmountSum: inputAmountSum,
                totalProtocolFees: totalProtocolFees,
                totalInputPartnerFees: totalInputPartnerFees
            }),
            amountsOut,
            positiveSlippages,
            outputPartnerFees
        );
    }

                                                                                
                    
                                                                                

       
                                                                                         
                                                                                      
                                                
                                                                                       
                                                               
                                                                                        
                                                              
                                                
       
    function transferRouterFunds(address[] calldata tokens, uint256[] calldata amounts, address dest)
        external
        onlyOwnerOrLiquidator
    {
        if (tokens.length != amounts.length) revert ArrayLengthMismatch();
        if (dest == address(0)) revert ZeroAddress();

        uint256 n = tokens.length;
        for (uint256 i = 0; i < n; ++i) {
            address token = tokens[i];
            uint256 amount = amounts[i];
            if (token == NATIVE_ETH_SENTINEL) {
                (bool ok,) = dest.call{ value: amount }("");
                if (!ok) revert ETHTransferFailed();
            } else {
                IERC20(token).safeTransfer(dest, amount);
            }
        }

        emit FundsTransferred(tokens, amounts, dest);
    }

       
                                                                                               
                                                                                               
                                                                                                
                                                                           
                                                                                         
                                                                                               
       
    function swapRouterFunds(SwapParams calldata params) external onlyOwnerOrLiquidator returns (uint256 amountOut) {
        _validateSwapCommon(params);
        if (params.recipient == address(0)) revert ZeroAddress();
        uint256 pulled = params.inputAmount;
        if (_balanceOf(params.inputToken) < pulled) revert InsufficientRouterBalance();
        amountOut = _executeSwap(params, pulled);
    }

                                                                                
                         
                                                                                

                                                                                               
                                                                 
    receive() external payable { }
}
