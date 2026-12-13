// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AfirAnchor} from "../src/AfirAnchor.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function warp(uint256) external;
}

contract AfirAnchorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant GOV = address(0x1001);
    address private constant SUBMITTER = address(0x2002);
    address private constant OTHER = address(0x3003);
    bytes32 private constant DEVICE = keccak256("device-1");

    AfirAnchor private anchor;

    function setUp() public {
        anchor = new AfirAnchor(GOV);
    }

    function testConstructorRejectsZeroGovernance() public {
        vm.expectRevert(AfirAnchor.ZeroAddress.selector);
        new AfirAnchor(address(0));
    }

    function testBindAndAnchorLifecycle() public {
        vm.prank(GOV);
        anchor.bindDevice(DEVICE, SUBMITTER);
        assert(anchor.submitterOf(DEVICE) == SUBMITTER);

        // Re-binding fails closed.
        vm.prank(GOV);
        vm.expectRevert(AfirAnchor.AlreadyBound.selector);
        anchor.bindDevice(DEVICE, OTHER);

        // Unauthorized caller cannot anchor.
        bytes32 ckpt1 = keccak256("ckpt-1");
        bytes32 root1 = keccak256("root-1");
        vm.prank(OTHER);
        vm.expectRevert(AfirAnchor.Unauthorized.selector);
        anchor.anchor(DEVICE, ckpt1, bytes32(0), root1, 1);

        // Valid first anchor.
        vm.warp(1_700_000_000);
        vm.prank(SUBMITTER);
        bool created = anchor.anchor(DEVICE, ckpt1, bytes32(0), root1, 1);
        assert(created);

        // Exact replay is idempotent (returns false).
        vm.prank(SUBMITTER);
        bool replayed = anchor.anchor(DEVICE, ckpt1, bytes32(0), root1, 1);
        assert(!replayed);

        // Conflicting payload for same checkpointId reverts.
        vm.prank(SUBMITTER);
        vm.expectRevert(AfirAnchor.Conflict.selector);
        anchor.anchor(DEVICE, ckpt1, bytes32(0), keccak256("root-evil"), 1);

        // Broken chain link reverts.
        bytes32 ckpt2 = keccak256("ckpt-2");
        vm.prank(SUBMITTER);
        vm.expectRevert(AfirAnchor.Link.selector);
        anchor.anchor(DEVICE, ckpt2, bytes32(0), keccak256("root-2"), 2);

        // Non-monotonic mmrSize reverts.
        vm.prank(SUBMITTER);
        vm.expectRevert(AfirAnchor.Size.selector);
        anchor.anchor(DEVICE, ckpt2, ckpt1, keccak256("root-2"), 1);

        // Monotonic linked checkpoint succeeds.
        vm.prank(SUBMITTER);
        assert(anchor.anchor(DEVICE, ckpt2, ckpt1, keccak256("root-2"), 2));
        (bytes32 headId, uint64 headSize) = anchor.heads(DEVICE);
        assert(headId == ckpt2 && headSize == 2);
    }
}
