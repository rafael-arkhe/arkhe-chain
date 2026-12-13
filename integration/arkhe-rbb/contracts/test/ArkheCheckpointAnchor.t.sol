// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {ArkheCheckpointAnchor, IArkheRegistry} from "../ArkheCheckpointAnchor.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertData) external;
}

contract MockArkheRegistry is IArkheRegistry {
    struct Org {
        address operator;
        uint8 power;
        bool active;
    }

    struct Keyset {
        bytes32 edKeyId;
        bytes32 mlKeyId;
        uint64 validFrom;
        uint64 validUntil;
        bool active;
    }

    mapping(bytes32 => Org) private _orgs;
    mapping(bytes32 => mapping(uint64 => Keyset)) private _keysets;

    function setOrganization(bytes32 orgId, address operator, uint8 power, bool active) external {
        _orgs[orgId] = Org(operator, power, active);
    }

    function setKeyset(
        bytes32 orgId,
        uint64 version,
        bytes32 edKeyId,
        bytes32 mlKeyId,
        uint64 validFrom,
        uint64 validUntil,
        bool active
    ) external {
        _keysets[orgId][version] = Keyset(edKeyId, mlKeyId, validFrom, validUntil, active);
    }

    function organization(bytes32 orgId) external view returns (address operator, uint8 power, bool active) {
        Org memory o = _orgs[orgId];
        return (o.operator, o.power, o.active);
    }

    function keyset(bytes32 orgId, uint64 version)
        external
        view
        returns (bytes32 edKeyId, bytes32 mlKeyId, uint64 validFrom, uint64 validUntil, bool active)
    {
        Keyset memory k = _keysets[orgId][version];
        return (k.edKeyId, k.mlKeyId, k.validFrom, k.validUntil, k.active);
    }
}

/// @notice Testes unitários Foundry para `ArkheCheckpointAnchor`.
contract ArkheCheckpointAnchorTest {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant GENESIS = keccak256("arkhe-rbb-genesis");
    bytes32 private constant ORG_ID = keccak256("org-1");
    bytes32 private constant STREAM_ID = keccak256("stream-1");
    bytes32 private constant MMR_PROFILE = keccak256("arkhe-mmr@1");
    bytes32 private constant SOURCE_NET = keccak256("arkhe-mainnet");
    bytes32 private constant POLICY = keccak256("policy-v1");
    bytes32 private constant ED_KEY_ID = keccak256("ed25519-key-1");
    bytes32 private constant ML_KEY_ID = keccak256("mldsa65-key-1");
    address private constant OPERATOR = address(0x1001);
    address private constant ATTACKER = address(0x2002);

    MockArkheRegistry private registry;
    ArkheCheckpointAnchor private anchor;

    function setUp() public {
        VM.warp(1_700_000_000);
        registry = new MockArkheRegistry();
        registry.setOrganization(ORG_ID, OPERATOR, 2, true);
        registry.setKeyset(ORG_ID, 1, ED_KEY_ID, ML_KEY_ID, 1_600_000_000, 1_800_000_000, true);
        anchor = new ArkheCheckpointAnchor(address(registry), GENESIS);
        anchor.configureStream(ORG_ID, STREAM_ID, MMR_PROFILE, SOURCE_NET, POLICY, 1);
    }

    function _validHeader(uint64 sequence, bytes32 prevId, uint64 firstLeaf, uint64 batchLeaves)
        internal
        view
        returns (ArkheCheckpointAnchor.Header memory h)
    {
        h = ArkheCheckpointAnchor.Header({
            protocol_version: 3,
            profile_id: 1,
            anchor_chain_id: block.chainid,
            anchor_genesis_hash: GENESIS,
            registry_address: address(registry),
            anchor_address: address(anchor),
            org_id: ORG_ID,
            power: 2,
            stream_id: STREAM_ID,
            sequence: sequence,
            prev_checkpoint_id: prevId,
            first_leaf_index: firstLeaf,
            batch_leaf_count: batchLeaves,
            total_leaf_count: firstLeaf + batchLeaves,
            mmr_root: keccak256(abi.encodePacked("root", sequence)),
            batch_manifest_digest: keccak256(abi.encodePacked("manifest", sequence)),
            policy_digest: POLICY,
            declared_signed_at: uint64(block.timestamp),
            source_kind: 1,
            source_network_id: SOURCE_NET,
            source_manifest_digest: bytes32(0),
            ed25519_key_id: ED_KEY_ID,
            mldsa_key_id: ML_KEY_ID,
            keyset_version: 1,
            prev_present: sequence > 1,
            source_manifest_present: false,
            mmr_profile_digest: MMR_PROFILE
        });
    }

    function testRecordSequentialAndIdempotentRetry() public {
        bytes memory edSig = new bytes(64);
        bytes memory mlSig = new bytes(2420);

        ArkheCheckpointAnchor.Header memory h1 = _validHeader(1, bytes32(0), 0, 10);
        VM.prank(OPERATOR);
        bytes32 id1 = anchor.record(h1, edSig, mlSig);
        require(id1 == anchor.checkpointId(h1), "id1 mismatch");

        // Retry idempotente com o mesmo envelope deve retornar o mesmo id.
        VM.prank(OPERATOR);
        bytes32 retryId1 = anchor.record(h1, edSig, mlSig);
        require(retryId1 == id1, "idempotent retry mismatch");

        // Sequência 2 encadeada à sequência 1.
        ArkheCheckpointAnchor.Header memory h2 = _validHeader(2, id1, 10, 5);
        VM.prank(OPERATOR);
        bytes32 id2 = anchor.record(h2, edSig, mlSig);
        require(id2 == anchor.checkpointId(h2), "id2 mismatch");
    }

    function testUnauthorizedOperatorReverts() public {
        bytes memory edSig = new bytes(64);
        bytes memory mlSig = new bytes(2420);
        ArkheCheckpointAnchor.Header memory h1 = _validHeader(1, bytes32(0), 0, 10);

        VM.prank(ATTACKER);
        VM.expectRevert(ArkheCheckpointAnchor.Unauthorized.selector);
        anchor.record(h1, edSig, mlSig);
    }

    function testPausedStreamReverts() public {
        bytes32 streamKey = anchor.streamKey(ORG_ID, STREAM_ID);
        anchor.pauseStream(streamKey, true);

        bytes memory edSig = new bytes(64);
        bytes memory mlSig = new bytes(2420);
        ArkheCheckpointAnchor.Header memory h1 = _validHeader(1, bytes32(0), 0, 10);

        VM.prank(OPERATOR);
        VM.expectRevert(ArkheCheckpointAnchor.StreamInactive.selector);
        anchor.record(h1, edSig, mlSig);
    }

    function testSequenceConflictReverts() public {
        bytes memory edSig = new bytes(64);
        bytes memory mlSig = new bytes(2420);
        ArkheCheckpointAnchor.Header memory h1 = _validHeader(1, bytes32(0), 0, 10);
        VM.prank(OPERATOR);
        anchor.record(h1, edSig, mlSig);

        // Mesmo número de sequência com mmr_root diferente deve falhar fechado.
        h1.mmr_root = keccak256("conflicting-root");
        VM.prank(OPERATOR);
        VM.expectRevert(ArkheCheckpointAnchor.SequenceConflict.selector);
        anchor.record(h1, edSig, mlSig);
    }
}
