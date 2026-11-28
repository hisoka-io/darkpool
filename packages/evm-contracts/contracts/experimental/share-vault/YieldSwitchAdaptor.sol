// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC4626} from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IWithdrawRecipient} from "../../interfaces/IWithdrawRecipient.sol";

interface IYieldPool {
    function deposit(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external;

    function withdraw(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external;

    function publicTransfer(
        uint256 ownerX,
        uint256 ownerY,
        address asset,
        uint256 value,
        uint256 timelock,
        uint256 salt
    ) external;
}

/**
 * @title YieldSwitchAdaptor
 * @notice Moves value between a plain note and a share-vault note inside the pool, and enters the pool straight
 *         into shares. No fee. The switch amount and the asset pair are public; who switched is not.
 * @dev Switch: the user's withdraw proof names this contract and binds the switch terms through the withdraw
 *      layout's intent hash [2]. The measured vault output returns through a public memo to a one-time key the
 *      user claims later, so the output is exact without knowing the vault rate at proving time. Curation gates
 *      entry only: switching out of a delisted vault stays open. The adaptor holds nothing between calls.
 */
contract YieldSwitchAdaptor is
    ReentrancyGuard,
    IWithdrawRecipient,
    Ownable2Step
{
    using SafeERC20 for IERC20;

    error ZeroAddress();
    error VaultNotListed(address vault);
    error VaultNeverListed(address vault);
    error VaultAlreadyListed(address vault);
    error InvalidProofRecipient(address recipient);
    error AssetMismatch(address expected, address actual);
    error ZeroAmount();
    error IntentExpired(uint256 deadline);
    error DeadlineTooFar(uint256 deadline, uint256 latest);
    error ZeroSlippageBound();
    error SlippageExceeded(uint256 amountOut, uint256 minOut);
    error AssetsAboveMax(uint256 assets, uint256 maxAssets);
    error DepositLayoutMismatch(uint256 inputs);
    error DepositMismatch(address asset, uint256 value);
    error NotTheDarkPool(address caller);
    error NoPullInProgress();
    error IntentMismatch(uint256 expected, uint256 actual);
    error ResidualBalance(address token, uint256 before, uint256 afterCall);

    event VaultListed(address indexed vault);
    event VaultDelisted(address indexed vault);

    enum Listing {
        Unknown,
        Listed,
        Delisted
    }

    enum Direction {
        ToYield,
        ToPlain
    }

    struct OneTimeOwner {
        uint256 ownerX;
        uint256 ownerY;
    }

    struct Switch {
        address vault;
        Direction direction;
        uint256 minOut;
        OneTimeOwner recipient;
        uint256 salt;
    }

    uint256 internal constant BN254_P =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant SWITCH_VERSION = 1;
    uint256 public constant MAX_INTENT_LIFETIME = 1 hours;
    uint256 private constant DEPOSIT_INPUTS = 13;
    uint256 private constant DEPOSIT_VALUE = 4;
    uint256 private constant DEPOSIT_ASSET = 5;
    uint256 private constant WITHDRAW_VALUE = 0;
    uint256 private constant WITHDRAW_RECIPIENT = 1;
    uint256 private constant WITHDRAW_INTENT = 2;
    uint256 private constant WITHDRAW_ASSET = 7;

    IYieldPool public immutable DARK_POOL;
    mapping(address vault => Listing) public listing;

    uint256 private _pullIntent;
    bool private _pulling;

    constructor(IYieldPool darkPool, address owner_) Ownable(owner_) {
        if (address(darkPool) == address(0)) revert ZeroAddress();
        DARK_POOL = darkPool;
    }

    function listVault(address vault) external onlyOwner {
        if (vault == address(0)) revert ZeroAddress();
        if (listing[vault] == Listing.Listed) revert VaultAlreadyListed(vault);
        listing[vault] = Listing.Listed;
        emit VaultListed(vault);
    }

    /// @notice Stop new entries into `vault`. Switching out of it stays open forever.
    function delistVault(address vault) external onlyOwner {
        if (listing[vault] != Listing.Listed) revert VaultNotListed(vault);
        listing[vault] = Listing.Delisted;
        emit VaultDelisted(vault);
    }

    /// @inheritdoc IWithdrawRecipient
    function acceptWithdraw(
        bytes32,
        uint256 intentHash
    ) external view returns (bytes4) {
        if (msg.sender != address(DARK_POOL)) revert NotTheDarkPool(msg.sender);
        if (!_pulling) revert NoPullInProgress();
        if (intentHash != _pullIntent)
            revert IntentMismatch(_pullIntent, intentHash);
        return IWithdrawRecipient.acceptWithdraw.selector;
    }

    /// @notice The field element a switch proof must carry as its withdraw intent hash.
    function intentHashOf(
        Switch calldata s,
        uint256 deadline
    ) public view returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encode(
                        SWITCH_VERSION,
                        block.chainid,
                        address(this),
                        s.vault,
                        s.direction,
                        s.minOut,
                        s.recipient.ownerX,
                        s.recipient.ownerY,
                        s.salt,
                        deadline
                    )
                )
            ) % BN254_P;
    }

    /// @notice Spend a note into the vault (ToYield) or out of it (ToPlain); the measured output becomes a
    ///         public memo for `s.recipient`, claimed into a fresh note with a public_claim proof.
    function executeSwitch(
        bytes calldata proof,
        bytes32[] memory publicInputs,
        Switch calldata s,
        uint256 deadline
    ) external nonReentrant returns (uint256 amountOut) {
        (address inAsset, address outAsset) = _checkSwitch(
            publicInputs,
            s,
            deadline
        );
        uint256 inBefore = IERC20(inAsset).balanceOf(address(this));
        uint256 outBefore = IERC20(outAsset).balanceOf(address(this));
        // The intent hash overwrites [2], so a relayer that alters any switch term makes the proof fail.
        uint256 intentHash = intentHashOf(s, deadline);
        publicInputs[WITHDRAW_INTENT] = bytes32(intentHash);
        _pull(proof, publicInputs, intentHash);
        amountOut = _convertAndReturn(
            s,
            uint256(publicInputs[WITHDRAW_VALUE]),
            outAsset,
            outBefore
        );
        _requireBalance(inAsset, inBefore);
        _requireBalance(outAsset, outBefore);
    }

    /// @notice Shield straight into shares: pull exactly `previewMint(shares)` underlying from the caller, mint
    ///         `shares`, and deposit them with a deposit proof whose note value is `shares` of `vault`.
    function depositToYield(
        address vault,
        uint256 shares,
        uint256 maxAssets,
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external nonReentrant returns (uint256 assets) {
        if (listing[vault] != Listing.Listed) revert VaultNotListed(vault);
        if (publicInputs.length != DEPOSIT_INPUTS)
            revert DepositLayoutMismatch(publicInputs.length);
        address noteAsset = address(
            uint160(uint256(publicInputs[DEPOSIT_ASSET]))
        );
        uint256 noteValue = uint256(publicInputs[DEPOSIT_VALUE]);
        if (noteAsset != vault || noteValue != shares)
            revert DepositMismatch(noteAsset, noteValue);

        IERC20 underlying = IERC20(IERC4626(vault).asset());
        uint256 underlyingBefore = underlying.balanceOf(address(this));
        uint256 sharesBefore = IERC20(vault).balanceOf(address(this));

        assets = IERC4626(vault).previewMint(shares);
        if (assets > maxAssets) revert AssetsAboveMax(assets, maxAssets);
        underlying.safeTransferFrom(msg.sender, address(this), assets);
        underlying.forceApprove(vault, assets);
        IERC4626(vault).mint(shares, address(this));

        IERC20(vault).forceApprove(address(DARK_POOL), shares);
        DARK_POOL.deposit(proof, publicInputs);

        _requireBalance(address(underlying), underlyingBefore);
        _requireBalance(vault, sharesBefore);
    }

    function _checkSwitch(
        bytes32[] memory publicInputs,
        Switch calldata s,
        uint256 deadline
    ) private view returns (address inAsset, address outAsset) {
        if (block.timestamp > deadline) revert IntentExpired(deadline);
        if (deadline > block.timestamp + MAX_INTENT_LIFETIME)
            revert DeadlineTooFar(
                deadline,
                block.timestamp + MAX_INTENT_LIFETIME
            );
        if (s.minOut == 0) revert ZeroSlippageBound();
        Listing state = listing[s.vault];
        if (s.direction == Direction.ToYield && state != Listing.Listed)
            revert VaultNotListed(s.vault);
        if (state == Listing.Unknown) revert VaultNeverListed(s.vault);

        address recipient = address(
            uint160(uint256(publicInputs[WITHDRAW_RECIPIENT]))
        );
        if (recipient != address(this)) revert InvalidProofRecipient(recipient);
        if (uint256(publicInputs[WITHDRAW_VALUE]) == 0) revert ZeroAmount();

        address underlying = IERC4626(s.vault).asset();
        (inAsset, outAsset) = s.direction == Direction.ToYield
            ? (underlying, s.vault)
            : (s.vault, underlying);
        address withdrawn = address(
            uint160(uint256(publicInputs[WITHDRAW_ASSET]))
        );
        if (withdrawn != inAsset) revert AssetMismatch(inAsset, withdrawn);
    }

    function _pull(
        bytes calldata proof,
        bytes32[] memory publicInputs,
        uint256 intentHash
    ) private {
        _pulling = true;
        _pullIntent = intentHash;
        DARK_POOL.withdraw(proof, publicInputs);
        _pulling = false;
        _pullIntent = 0;
    }

    /// @dev The output is measured as a balance delta, never taken from the vault's return value.
    function _convertAndReturn(
        Switch calldata s,
        uint256 amountIn,
        address outAsset,
        uint256 outBefore
    ) private returns (uint256 amountOut) {
        IERC4626 vault = IERC4626(s.vault);
        if (s.direction == Direction.ToYield) {
            IERC20(vault.asset()).forceApprove(s.vault, amountIn);
            vault.deposit(amountIn, address(this));
        } else {
            vault.redeem(amountIn, address(this), address(this));
        }
        amountOut = IERC20(outAsset).balanceOf(address(this)) - outBefore;
        if (amountOut < s.minOut) revert SlippageExceeded(amountOut, s.minOut);

        IERC20(outAsset).forceApprove(address(DARK_POOL), amountOut);
        DARK_POOL.publicTransfer(
            s.recipient.ownerX,
            s.recipient.ownerY,
            outAsset,
            amountOut,
            0,
            s.salt
        );
    }

    function _requireBalance(address token, uint256 expected) private view {
        uint256 actual = IERC20(token).balanceOf(address(this));
        if (actual != expected) revert ResidualBalance(token, expected, actual);
    }
}
