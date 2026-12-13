// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {WorkerCheckpointAnchor} from "../src/WorkerCheckpointAnchor.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
}

contract WorkerCheckpointAnchorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant WORKER = keccak256("quasar-worker-1");
    address private constant SUBMITTER = address(0x5005);
    address private constant ATTACKER = address(0x6006);

    WorkerCheckpointAnchor private anchorContract;

    function setUp() public {
        anchorContract = new WorkerCheckpointAnchor(WORKER, SUBMITTER);
    }

    function testConstructorRejectsZeroArgs() public {
        vm.expectRevert(WorkerCheckpointAnchor.Invalid.selector);
        new WorkerCheckpointAnchor(bytes32(0), SUBMITTER);

        vm.expectRevert(WorkerCheckpointAnchor.Invalid.selector);
        new WorkerCheckpointAnchor(WORKER, address(0));
    }

    function testSequentialAnchorIdempotencyAndAuth() public {
        bytes32 core1 = keccak256("core-1");
        bytes32 auth1 = keccak256("auth-1");

        // Unauthorized caller fails closed.
        vm.prank(ATTACKER);
        vm.expectRevert(WorkerCheckpointAnchor.Unauthorized.selector);
        anchorContract.anchor(1, bytes32(0), core1, auth1);

        // First checkpoint succeeds.
        vm.prank(SUBMITTER);
        assert(anchorContract.anchor(1, bytes32(0), core1, auth1));
        bytes32 id1 = anchorContract.checkpointId();
        assert(anchorContract.sequence() == 1);
        assert(anchorContract.coreCommit() == core1);
        assert(anchorContract.authorizationHead() == auth1);

        // Exact replay is idempotent.
        vm.prank(SUBMITTER);
        assert(!anchorContract.anchor(1, bytes32(0), core1, auth1));

        // Wrong previous link reverts.
        vm.prank(SUBMITTER);
        vm.expectRevert(WorkerCheckpointAnchor.Link.selector);
        anchorContract.anchor(2, bytes32(0), keccak256("core-2"), keccak256("auth-2"));

        // Valid second checkpoint advances sequence and head.
        vm.prank(SUBMITTER);
        assert(anchorContract.anchor(2, id1, keccak256("core-2"), keccak256("auth-2")));
        assert(anchorContract.sequence() == 2);
    }
}
