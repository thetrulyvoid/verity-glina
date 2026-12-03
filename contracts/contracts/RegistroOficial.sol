// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @notice Commits the hash of an off-chain registry. Entry revocation lives in that document.
///         Revoking a version here withdraws the whole snapshot.
contract RegistroOficial is AccessControl {
    bytes32 public constant PUBLISHER_ROLE = keccak256("PUBLISHER_ROLE");
    bytes32 public constant SIGNER_ROLE = keccak256("SIGNER_ROLE");
    uint256 public constant MAX_REASON_BYTES = 280;

    struct Record {
        bytes32 registryHash;
        uint64 validUntil;
        address signer;
        bool exists;
        bool revoked;
        string revokeReason;
    }

    struct RegistryView {
        uint64 version;
        bytes32 registryHash;
        uint64 validUntil;
        address signer;
        bool exists;
        bool revoked;
        string revokeReason;
    }

    uint64 public latestVersion;
    mapping(uint64 => Record) private records;

    event RegistryPublished(
        uint64 indexed version,
        bytes32 registryHash,
        uint64 validUntil,
        address indexed signer,
        address indexed publisher
    );
    event RegistryRevoked(uint64 indexed version, string reason, address indexed revoker);

    error ZeroAddress();
    error InvalidVersion();
    error InvalidHash();
    error InvalidValidity();
    error VersionAlreadyPublished(uint64 version);
    error VersionNotFound(uint64 version);
    error AlreadyRevoked(uint64 version);
    error InvalidReason();
    error SignerNotAllowed(address signer);

    constructor(address admin) {
        if (admin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(PUBLISHER_ROLE, admin);
        _grantRole(SIGNER_ROLE, admin);
    }

    function publish(
        uint64 version,
        bytes32 registryHash,
        uint64 validUntil,
        address signer
    ) external onlyRole(PUBLISHER_ROLE) {
        if (version == 0) revert InvalidVersion();
        if (registryHash == bytes32(0)) revert InvalidHash();
        if (validUntil == 0) revert InvalidValidity();
        if (signer == address(0)) revert ZeroAddress();
        if (!hasRole(SIGNER_ROLE, signer)) revert SignerNotAllowed(signer);
        if (records[version].exists) revert VersionAlreadyPublished(version);

        records[version] = Record({
            registryHash: registryHash,
            validUntil: validUntil,
            signer: signer,
            exists: true,
            revoked: false,
            revokeReason: ""
        });
        if (version > latestVersion) {
            latestVersion = version;
        }
        emit RegistryPublished(version, registryHash, validUntil, signer, msg.sender);
    }

    function revoke(uint64 version, string calldata reason) external onlyRole(PUBLISHER_ROLE) {
        Record storage record = records[version];
        if (!record.exists) revert VersionNotFound(version);
        if (record.revoked) revert AlreadyRevoked(version);
        uint256 length = bytes(reason).length;
        if (length == 0 || length > MAX_REASON_BYTES) revert InvalidReason();

        record.revoked = true;
        record.revokeReason = reason;
        emit RegistryRevoked(version, reason, msg.sender);
    }

    function latest() external view returns (RegistryView memory) {
        return get(latestVersion);
    }

    function get(uint64 version) public view returns (RegistryView memory) {
        Record storage record = records[version];
        return RegistryView({
            version: version,
            registryHash: record.registryHash,
            validUntil: record.validUntil,
            signer: record.signer,
            exists: record.exists,
            revoked: record.revoked,
            revokeReason: record.revokeReason
        });
    }
}
