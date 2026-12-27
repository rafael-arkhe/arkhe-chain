// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AfirBond, IAfirBond, IRiscZeroVerifier} from "../src/AfirBond.sol";

interface Vm {
    function prank(address) external;
    function deal(address, uint256) external;
    function warp(uint256) external;
    function roll(uint256) external;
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

contract RevertingTreasury {
    receive() external payable {
        revert("NO_ETH");
    }
}

contract AfirBondTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant BONDER = address(0xA001);
    address private constant CHALLENGER = address(0xB002);
    address private constant ATTACKER = address(0xE003);
    address private constant TREASURY = address(0x7EA5);
    bytes32 private constant IMAGE_ID = keccak256("afir-slash-guest");
    bytes32 private constant DEVICE = keccak256("device-bond-1");
    bytes32 private constant KEY_DIGEST = keccak256("device-key-1");

    MockRiscZeroVerifier private verifier;
    AfirBond private bondContract;

    function setUp() public {
        verifier = new MockRiscZeroVerifier();
        bondContract = new AfirBond(address(verifier), IMAGE_ID, 1 ether, 7 days, 2_500, TREASURY);
        vm.deal(BONDER, 10 ether);
    }

    function _commitAndRoll(address challenger, bytes memory journal, bytes32 salt) internal returns (bytes32) {
        bytes32 commitHash = keccak256(abi.encode(challenger, sha256(journal), salt));
        vm.prank(challenger);
        bondContract.commitSlash(commitHash);
        vm.roll(block.number + bondContract.MIN_COMMIT_DELAY());
        return commitHash;
    }

    function testBondUnbondAndWithdraw() public {
        vm.prank(BONDER);
        bondContract.bond{value: 2 ether}(DEVICE, KEY_DIGEST);

        vm.warp(1_000);
        vm.prank(BONDER);
        bondContract.requestUnbond(DEVICE);

        vm.prank(BONDER);
        vm.expectRevert(IAfirBond.TooEarly.selector);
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

        bytes memory journal = abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-a"), keccak256("ckpt-b"));
        bytes32 salt = keccak256("honest-salt-1");
        uint256 beforeChallenger = CHALLENGER.balance;

        vm.roll(100);
        _commitAndRoll(CHALLENGER, journal, salt);

        vm.prank(CHALLENGER);
        bondContract.slash(hex"deadbeef", journal, salt);

        // 25% of 4 ether = 1 ether paid to challenger; 3 ether routed to claimableTreasury.
        assert(CHALLENGER.balance == beforeChallenger + 1 ether);
        assert(bondContract.claimableTreasury() == 3 ether);
        (,, uint256 amount,, bool slashed) = bondContract.bonds(DEVICE);
        assert(slashed && amount == 0);

        // Subsequent unbond fails closed.
        vm.prank(BONDER);
        vm.expectRevert(IAfirBond.AlreadySlashed.selector);
        bondContract.requestUnbond(DEVICE);
    }

    function test_slash_frontrun_blocked_by_commit_reveal() public {
        vm.prank(BONDER);
        bondContract.bond{value: 4 ether}(DEVICE, KEY_DIGEST);

        bytes memory journal = abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-a"), keccak256("ckpt-b"));
        bytes32 honestSalt = keccak256("honest-salt-frontrun");

        // Desafiante honesto publica o commit vinculado ao proprio msg.sender.
        vm.roll(100);
        bytes32 honestCommit = keccak256(abi.encode(CHALLENGER, sha256(journal), honestSalt));
        vm.prank(CHALLENGER);
        bondContract.commitSlash(honestCommit);

        // Nem o proprio desafiante pode revelar antes de MIN_COMMIT_DELAY blocos.
        vm.roll(100 + bondContract.MIN_COMMIT_DELAY() - 1);
        vm.prank(CHALLENGER);
        vm.expectRevert(IAfirBond.CommitTooRecent.selector);
        bondContract.slash(hex"deadbeef", journal, honestSalt);

        // Apos MIN_COMMIT_DELAY, um atacante no mempool copia (seal, journal, salt) sem commit proprio.
        vm.roll(100 + bondContract.MIN_COMMIT_DELAY());
        vm.prank(ATTACKER);
        vm.expectRevert(IAfirBond.CommitMissing.selector);
        bondContract.slash(hex"deadbeef", journal, honestSalt);

        // Mesmo que o atacante faça commit no mesmo bloco do reveal, MIN_COMMIT_DELAY bloqueia o front-run.
        bytes32 attackerSalt = keccak256("attacker-salt");
        bytes32 attackerCommit = keccak256(abi.encode(ATTACKER, sha256(journal), attackerSalt));
        vm.prank(ATTACKER);
        bondContract.commitSlash(attackerCommit);

        vm.prank(ATTACKER);
        vm.expectRevert(IAfirBond.CommitTooRecent.selector);
        bondContract.slash(hex"deadbeef", journal, attackerSalt);

        // O desafiante honesto conclui o slash e recebe a recompensa.
        uint256 beforeChallenger = CHALLENGER.balance;
        vm.prank(CHALLENGER);
        bondContract.slash(hex"deadbeef", journal, honestSalt);
        assert(CHALLENGER.balance == beforeChallenger + 1 ether);
    }

    function test_slashed_locked_funds_routed_to_treasury_pull() public {
        vm.prank(BONDER);
        bondContract.bond{value: 4 ether}(DEVICE, KEY_DIGEST);

        bytes memory journal = abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-1"), keccak256("ckpt-2"));
        bytes32 salt = keccak256("treasury-salt");

        vm.roll(200);
        _commitAndRoll(CHALLENGER, journal, salt);

        vm.prank(CHALLENGER);
        bondContract.slash(hex"deadbeef", journal, salt);

        assert(bondContract.claimableTreasury() == 3 ether);
        uint256 beforeTreasury = TREASURY.balance;

        vm.prank(TREASURY);
        bondContract.withdrawTreasury();

        assert(TREASURY.balance == beforeTreasury + 3 ether);
        assert(bondContract.claimableTreasury() == 0);
        assert(address(bondContract).balance == 0);

        // Segundo saque sem saldo acumulado falha fechado.
        vm.prank(TREASURY);
        vm.expectRevert(IAfirBond.NothingToWithdraw.selector);
        bondContract.withdrawTreasury();
    }

    function test_constructor_rejects_unbounded_unbonding_period() public {
        uint64 maxPeriod = bondContract.MAX_UNBONDING_PERIOD();

        vm.expectRevert(IAfirBond.Period.selector);
        new AfirBond(address(verifier), IMAGE_ID, 1 ether, maxPeriod + 1, 2_500, TREASURY);

        vm.expectRevert(IAfirBond.Period.selector);
        new AfirBond(address(verifier), IMAGE_ID, 1 ether, type(uint64).max, 2_500, TREASURY);

        vm.expectRevert(IAfirBond.Period.selector);
        new AfirBond(address(verifier), IMAGE_ID, 1 ether, 0, 2_500, TREASURY);

        vm.expectRevert(IAfirBond.ZeroAddress.selector);
        new AfirBond(address(verifier), IMAGE_ID, 1 ether, maxPeriod, 2_500, address(0));

        // Limite exato MAX_UNBONDING_PERIOD e aceito.
        AfirBond bounded = new AfirBond(address(verifier), IMAGE_ID, 1 ether, maxPeriod, 2_500, TREASURY);
        assert(bounded.unbondingPeriod() == maxPeriod);
        assert(bounded.treasury() == TREASURY);
    }

    function test_slash_rejects_expired_commit_and_allows_recommit() public {
        vm.prank(BONDER);
        bondContract.bond{value: 4 ether}(DEVICE, KEY_DIGEST);

        bytes memory journal = abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-exp-1"), keccak256("ckpt-exp-2"));
        bytes32 salt = keccak256("exp-salt");
        bytes32 commitHash = keccak256(abi.encode(CHALLENGER, sha256(journal), salt));

        vm.roll(300);
        vm.prank(CHALLENGER);
        bondContract.commitSlash(commitHash);

        // Sobrescrita antes da expiracao falha fechado.
        vm.prank(CHALLENGER);
        vm.expectRevert(IAfirBond.CommitExists.selector);
        bondContract.commitSlash(commitHash);

        // Apos MAX_COMMIT_AGE, o reveal e rejeitado por expiracao.
        vm.roll(300 + bondContract.MAX_COMMIT_AGE() + 1);
        vm.prank(CHALLENGER);
        vm.expectRevert(IAfirBond.CommitExpired.selector);
        bondContract.slash(hex"deadbeef", journal, salt);

        // Apos expirar, o desafiante pode refazer o commit e concluir o slash.
        _commitAndRoll(CHALLENGER, journal, salt);
        vm.prank(CHALLENGER);
        bondContract.slash(hex"deadbeef", journal, salt);
        assert(bondContract.claimableTreasury() == 3 ether);
    }

    function test_slashing_succeeds_even_if_treasury_reverts() public {
        RevertingTreasury badTreasury = new RevertingTreasury();
        AfirBond isolated = new AfirBond(address(verifier), IMAGE_ID, 1 ether, 7 days, 2_500, address(badTreasury));

        vm.prank(BONDER);
        isolated.bond{value: 4 ether}(DEVICE, KEY_DIGEST);

        bytes memory journal = abi.encode(DEVICE, KEY_DIGEST, keccak256("ckpt-rev-1"), keccak256("ckpt-rev-2"));
        bytes32 salt = keccak256("rev-salt");
        bytes32 commitHash = keccak256(abi.encode(CHALLENGER, sha256(journal), salt));

        vm.roll(400);
        vm.prank(CHALLENGER);
        isolated.commitSlash(commitHash);
        vm.roll(400 + isolated.MIN_COMMIT_DELAY());

        // Mesmo com treasury revertendo ETH, slash() conclui sem DoS graças ao pull-withdrawal.
        vm.prank(CHALLENGER);
        isolated.slash(hex"deadbeef", journal, salt);
        assert(isolated.claimableTreasury() == 3 ether);

        // O saque para a treasury que reverte falha de forma isolada sem bloquear o slashing.
        vm.expectRevert(IAfirBond.TransferFailed.selector);
        isolated.withdrawTreasury();
    }
}
