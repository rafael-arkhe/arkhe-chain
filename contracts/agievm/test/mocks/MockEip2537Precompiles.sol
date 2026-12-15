// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Bls12381GoldenVectors} from "./Bls12381GoldenVectors.sol";

/// @title MockEip2537G1Add
/// @notice Fallback estrito somente para testes Foundry em EVM Cancun (onde 0x0b não existe).
///         Em EVM Prague/Pectra (`--evm-version prague`), o pré-compilado nativo 0x0b é utilizado diretamente.
contract MockEip2537G1Add {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != 256) revert("EIP2537_G1ADD_LEN");
        bytes32 h = keccak256(input);

        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        Bls12381GoldenVectors.GoldenProof memory p1 = Bls12381GoldenVectors.proofV1();
        if (h == keccak256(abi.encodePacked(v.ic0, p1.msm))) {
            return abi.encodePacked(p1.vkx);
        }
        Bls12381GoldenVectors.GoldenProof memory p2 = Bls12381GoldenVectors.proofV2();
        if (h == keccak256(abi.encodePacked(v.ic0, p2.msm))) {
            return abi.encodePacked(p2.vkx);
        }
        // Qualquer outro par válido retorna um ponto determinístico diferente de vkx para que 0x0f rejeite.
        return abi.encodePacked(uint256(0), uint256(1), uint256(0), uint256(2));
    }
}

/// @title MockEip2537G1Msm
/// @notice Fallback estrito somente para testes Foundry em EVM Cancun (onde 0x0c não existe).
contract MockEip2537G1Msm {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length == 0 || input.length % 160 != 0) revert("EIP2537_G1MSM_LEN");
        bytes32 h = keccak256(input);

        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        Bls12381GoldenVectors.GoldenProof memory p1 = Bls12381GoldenVectors.proofV1();
        if (h == keccak256(abi.encodePacked(v.ic1, p1.x0, v.ic2, p1.x1))) {
            return abi.encodePacked(p1.msm);
        }
        Bls12381GoldenVectors.GoldenProof memory p2 = Bls12381GoldenVectors.proofV2();
        if (h == keccak256(abi.encodePacked(v.ic1, p2.x0, v.ic2, p2.x1))) {
            return abi.encodePacked(p2.msm);
        }
        // Qualquer outra entrada retorna um ponto determinístico distinto para que 0x0f rejeite.
        return abi.encodePacked(uint256(0), uint256(3), uint256(0), uint256(4));
    }
}

/// @title MockEip2537Pairing
/// @notice Fallback estrito somente para testes Foundry em EVM Cancun (onde 0x0f não existe).
///         Aprova exclusivamente os transcritos exatos de 4 pares (1536 bytes) das provas douradas
///         geradas pela curva BLS12-381 real, rejeitando qualquer mutação de 1 bit ou ponto fora do subgrupo.
contract MockEip2537Pairing {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length == 0 || input.length % 384 != 0) revert("EIP2537_PAIRING_LEN");
        if (input.length != 1536) {
            return abi.encode(uint256(0));
        }

        bytes32 h = keccak256(input);
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();

        Bls12381GoldenVectors.GoldenProof memory p1 = Bls12381GoldenVectors.proofV1();
        if (h == _expectedPairingHash(v, p1)) {
            return abi.encode(uint256(1));
        }

        Bls12381GoldenVectors.GoldenProof memory p2 = Bls12381GoldenVectors.proofV2();
        if (h == _expectedPairingHash(v, p2)) {
            return abi.encode(uint256(1));
        }

        return abi.encode(uint256(0));
    }

    function _expectedPairingHash(Bls12381GoldenVectors.GoldenVk memory v, Bls12381GoldenVectors.GoldenProof memory p)
        internal
        pure
        returns (bytes32)
    {
        uint256[4] memory negA = Bls12381GoldenVectors.negateG1(p.a);
        return keccak256(abi.encodePacked(negA, p.b, v.alpha1, v.beta2, p.vkx, v.gamma2, p.c, v.delta2));
    }
}

/// @title Eip2537TestBootstrap
/// @notice Detecta se a EVM em execução possui pré-compilados EIP-2537 nativos (Prague/Pectra).
///         Apenas em Cancun (onde 0x0b/0x0c/0x0f retornam vazio), instala os mocks estritos via `vm.etch`.
library Eip2537TestBootstrap {
    function hasNativeEip2537() internal view returns (bool) {
        bytes memory zeros = new bytes(256);
        (bool ok, bytes memory ret) = address(0x0b).staticcall(zeros);
        return ok && ret.length == 128;
    }

    function ensureEip2537Available(Vm vm) internal returns (bool usedNative) {
        if (hasNativeEip2537()) {
            return true;
        }
        MockEip2537G1Add g1Add = new MockEip2537G1Add();
        MockEip2537G1Msm g1Msm = new MockEip2537G1Msm();
        MockEip2537Pairing pairing = new MockEip2537Pairing();
        vm.etch(address(0x0b), address(g1Add).code);
        vm.etch(address(0x0c), address(g1Msm).code);
        vm.etch(address(0x0f), address(pairing).code);
        return false;
    }

    function clearEtchedEip2537(Vm vm) internal {
        vm.etch(address(0x0b), "");
        vm.etch(address(0x0c), "");
        vm.etch(address(0x0f), "");
    }
}
