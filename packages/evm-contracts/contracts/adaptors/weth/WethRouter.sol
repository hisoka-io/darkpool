// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IDarkPool} from "../../interfaces/IDarkPool.sol";
import {IWithdrawRecipient} from "../../interfaces/IWithdrawRecipient.sol";
import {Poseidon2Lib} from "../../Poseidon/Poseidon2Lib.sol";
import {Field} from "../../Poseidon/Field.sol";
import {IWETH9} from "./IWETH9.sol";

/**
 * @title WethRouter
 * @notice Native ether in and out of the shielded pool. Wraps on entry and unwraps on exit, so the pool only
 *         ever holds WETH and needs no native-asset path. Takes no fee and holds nothing between calls; a
 *         user can always deposit or withdraw WETH directly instead.
 * @dev An unwrap is a withdraw whose proof names this contract as recipient and binds the ether payee through
 *      the withdraw intent hash, so a copied proof cannot be redirected to another payee.
 */
contract WethRouter is ReentrancyGuard, IWithdrawRecipient {
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error InvalidInputsLength();
    error AssetNotWeth();
    error ValueMismatch();
    error InvalidProofRecipient();
    error IntentMismatch();
    error NotTheDarkPool();
    error NoPullInProgress();
    error UnexpectedEther();
    error EtherTransferFailed(address payee, uint256 amount);

    uint256 private constant PRIME =
        0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    /// @notice Domain of the unwrap intent; mirrored by wethUnwrapIntent in @hisoka/adaptors.
    uint256 public constant UNWRAP_DOMAIN =
        uint256(keccak256("hisoka.router.weth.unwrap.v1")) % PRIME;

    uint256 private constant DEPOSIT_INPUTS = 13;
    uint256 private constant DEPOSIT_VALUE = 4;
    uint256 private constant DEPOSIT_ASSET = 5;
    uint256 private constant WITHDRAW_INPUTS = 17;
    uint256 private constant WITHDRAW_RECIPIENT = 1;
    uint256 private constant WITHDRAW_INTENT = 2;
    uint256 private constant WITHDRAW_ASSET = 7;

    address public immutable DARK_POOL;
    IWETH9 public immutable WETH;

    /// @dev Set only across the one pull `withdrawETH` initiates; any other pull naming this router is refused.
    uint256 private _pullIntent;
    bool private _pulling;

    constructor(address darkPool, address weth) {
        if (darkPool == address(0) || weth == address(0)) revert ZeroAddress();
        DARK_POOL = darkPool;
        WETH = IWETH9(weth);
    }

    /// @notice Only the WETH contract pays this router ether, and only while unwrapping.
    receive() external payable {
        if (msg.sender != address(WETH)) revert UnexpectedEther();
    }

    /// @notice The intent hash a withdraw proof must carry to unwrap to `payee`.
    function unwrapIntent(address payee) public pure returns (uint256) {
        return
            Field.Type.unwrap(
                Poseidon2Lib.hash_2(
                    Field.toField(UNWRAP_DOMAIN),
                    Field.toField(payee)
                )
            );
    }

    /// @notice Wraps `msg.value` and deposits it; the proof's value and asset must be exactly that ether as WETH.
    /// @dev Layout as `DarkPool.deposit`: [4] value; [5] asset.
    function depositETH(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external payable nonReentrant {
        if (publicInputs.length != DEPOSIT_INPUTS) revert InvalidInputsLength();
        if (
            address(uint160(uint256(publicInputs[DEPOSIT_ASSET]))) !=
            address(WETH)
        ) revert AssetNotWeth();
        uint256 value = uint256(publicInputs[DEPOSIT_VALUE]);
        if (msg.value != value) revert ValueMismatch();

        WETH.deposit{value: value}();
        IERC20(address(WETH)).forceApprove(DARK_POOL, value);
        IDarkPool(DARK_POOL).deposit(proof, publicInputs);
    }

    /// @notice Withdraws WETH to this router and pays it out to `payee` as ether.
    /// @dev Layout as `DarkPool.withdraw`: [0] value; [1] recipient; [2] intent hash; [7] asset.
    function withdrawETH(
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        address payable payee
    ) external nonReentrant {
        if (payee == address(0)) revert ZeroAddress();
        if (publicInputs.length != WITHDRAW_INPUTS)
            revert InvalidInputsLength();
        if (
            address(uint160(uint256(publicInputs[WITHDRAW_RECIPIENT]))) !=
            address(this)
        ) revert InvalidProofRecipient();
        if (
            address(uint160(uint256(publicInputs[WITHDRAW_ASSET]))) !=
            address(WETH)
        ) revert AssetNotWeth();
        uint256 intent = unwrapIntent(payee);
        if (uint256(publicInputs[WITHDRAW_INTENT]) != intent)
            revert IntentMismatch();

        uint256 before = WETH.balanceOf(address(this));
        _pulling = true;
        _pullIntent = intent;
        IDarkPool(DARK_POOL).withdraw(proof, publicInputs);
        _pulling = false;
        _pullIntent = 0;
        uint256 received = WETH.balanceOf(address(this)) - before;

        if (received == 0) return;
        WETH.withdraw(received);
        (bool sent, ) = payee.call{value: received}("");
        if (!sent) revert EtherTransferFailed(payee, received);
    }

    /// @inheritdoc IWithdrawRecipient
    function acceptWithdraw(
        bytes32,
        uint256 intentHash
    ) external view returns (bytes4) {
        if (msg.sender != DARK_POOL) revert NotTheDarkPool();
        if (!_pulling) revert NoPullInProgress();
        if (intentHash != _pullIntent) revert IntentMismatch();
        return IWithdrawRecipient.acceptWithdraw.selector;
    }
}
