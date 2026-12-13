// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "./interfaces/IAccount.sol";
import {PackedUserOperation} from "./interfaces/IEntryPoint.sol";
import {XOnePQVerifierLib} from "./XOnePQVerifierLib.sol";

/// @title XOnePQAccount
/// @notice ERC-4337 v0.8 smart account whose owner is a post-quantum public key.
/// @dev The account stores the keccak256 hash of the owner key, not the key. Each operation
/// carries the key and the signature in `userOp.signature` as `abi.encode(bytes publicKey, bytes
/// signature)`; the account checks the key against the stored hash and then verifies the
/// signature over `userOpHash` with an xOneRS precompile (0x0113 ML-DSA-65, 0x0115
/// SLH-DSA-SHA2-128s). The three fixed fields are immutables, so validation reads no storage.
/// Unaudited demo code for a devnet; do not use it with real funds.
contract XOnePQAccount is IAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;

    /// @notice One call of an `executeBatch`.
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    address public immutable entryPoint;
    uint8 public immutable scheme;
    bytes32 public immutable ownerPubKeyHash;

    error NotEntryPoint();
    error UnsupportedScheme(uint8 scheme);
    error CallFailed(uint256 index, bytes reason);

    event Executed(address indexed target, uint256 value, bytes data);

    constructor(address entryPoint_, uint8 scheme_, bytes32 ownerPubKeyHash_) {
        if (!XOnePQVerifierLib.isSupported(scheme_)) revert UnsupportedScheme(scheme_);
        entryPoint = entryPoint_;
        scheme = scheme_;
        ownerPubKeyHash = ownerPubKeyHash_;
    }

    receive() external payable {}

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        _;
    }

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        validationData = _validateSignature(userOp.signature, userOpHash);
        if (missingAccountFunds != 0) {
            // The EntryPoint checks its own deposit after this call, so the result is not needed.
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            paid;
        }
    }

    /// @notice Run one call from the account. Only the EntryPoint may call it.
    function execute(address dest, uint256 value, bytes calldata func) external onlyEntryPoint {
        _call(0, dest, value, func);
    }

    /// @notice Run several calls in order; one failure reverts the whole batch.
    function executeBatch(Call[] calldata calls) external onlyEntryPoint {
        for (uint256 i = 0; i < calls.length; i++) {
            _call(i, calls[i].target, calls[i].value, calls[i].data);
        }
    }

    function _call(uint256 index, address target, uint256 value, bytes calldata data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(index, ret);
        emit Executed(target, value, data);
    }

    function _validateSignature(bytes calldata packed, bytes32 userOpHash) internal view returns (uint256) {
        // abi.decode reverts on a bad offset or length, which EntryPoint reports as AA23
        // (validation reverted). ERC-4337 asks for SIG_VALIDATION_FAILED on a bad signature, so
        // the two dynamic fields are bounds-checked by hand and any malformed input fails.
        (bool ok, bytes calldata publicKey, bytes calldata signature) = _unpack(packed);
        if (!ok) return SIG_VALIDATION_FAILED;
        if (keccak256(publicKey) != ownerPubKeyHash) return SIG_VALIDATION_FAILED;
        bool valid = XOnePQVerifierLib.verify(scheme, publicKey, signature, abi.encodePacked(userOpHash));
        return valid ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    /// @dev Reads abi.encode(bytes, bytes) without reverting. Returns ok = false when an offset
    /// or length points outside `packed`.
    function _unpack(bytes calldata packed)
        internal
        pure
        returns (bool ok, bytes calldata first, bytes calldata second)
    {
        first = packed[0:0];
        second = packed[0:0];
        // Two offsets and two lengths are the smallest well-formed encoding.
        if (packed.length < 128) return (false, first, second);
        bool ok1;
        bool ok2;
        (ok1, first) = _field(packed, uint256(bytes32(packed[0:32])));
        (ok2, second) = _field(packed, uint256(bytes32(packed[32:64])));
        return (ok1 && ok2, first, second);
    }

    function _field(bytes calldata packed, uint256 offset) private pure returns (bool, bytes calldata) {
        if (offset > packed.length - 32) return (false, packed[0:0]);
        uint256 len = uint256(bytes32(packed[offset:offset + 32]));
        if (len > packed.length - offset - 32) return (false, packed[0:0]);
        return (true, packed[offset + 32:offset + 32 + len]);
    }
}
