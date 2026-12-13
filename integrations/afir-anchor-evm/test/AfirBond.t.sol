// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AfirBond, IRiscZeroVerifier} from "../src/AfirBond.sol";

interface Vm {
    function prank(address) external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function expectRevert(bytes4) external;
}

contract MockRiscZeroVerifier is IRiscZeroVerifier {
    bool public shouldReject;

    function setReject(bool value) external {
        shouldReject = value;
    }

    function verify(bytes calldata, bytes32, bytes32) external view override {
        require(!shouldReject, "INVALID_PROOF");
    }
}

contract AfirBondTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant BONDER = address(0xA001);
    address private constant CHALLENGER = address(0xB002);
    bytes32 private constant IMAGE_ID = keccak256("afir-slash-guest");
    bytes32 private constant DEVICE = keccak256("device-bond-1");
    bytes32 private constant KEY_DIGEST = keccak256("device-key-1");

    MockRiscZeroVerifier private verifier;
    AfirBond private bondContract;

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        bondContract = new AfirBond(address(verifier), IMAGE_ID, 1 ether, 7 days, 2_500);
        vm.deal(BONDER, 10 ether);
    }

    function testBondUnbondAndWithdraw() public {
        vm.prank(BONDER);
        bondContract.bond{value: 2 ether}(DEVICE, KEY_DIGEST);

        vm.warp(1_000);
        vm.prank(BONDER);
        bondContract.requestUnbond(DEVICE);

        vm.prank(BONDER);
        vm.expectRevert(AfirBond.TooEarly.selector);
        bondContract.withdraw(DEVICE);

        vm.warp(1_000 + 7 days);
        uint256 beforeBal = BONDER.balance;
        vm.prank(BONDER);
        bondContract.withdraw(DEVICE);
        assert(BONDER.balance == beforeBal + 2 ether);
    }

    function testSlashPaysChallengerAndPreventsWithdraw() public {
        vm.prank(BONDER);
        bondContract.bond{value: 4 ether}(DEVICE, KEY_DIGEST);

        bytes memory journal =
            abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-a"), keccak256("ckpt-b"));
        uint256 beforeChallenger = CHALLENGER.balance;

        vm.prank(CHALLENGER);
        bondContract.slash(hex"deadbeef", journal);

        // 25% of 4 ether = 1 ether paid to challenger; 3 ether locked.
        assert(CHALLENGER.balance == beforeChallenger + 1 ether);
        (, , uint256 amount, , bool slashed) = bondContract.bonds(DEVICE);
        assert(slashed && amount == 0);

        // Subsequent unbond fails closed.
        vm.prank(BONDER);
        vm.expectRevert(AfirBond.AlreadySlashed.selector);
        bondContract.requestUnbond(DEVICE);
    }
}
