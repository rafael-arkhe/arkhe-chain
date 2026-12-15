// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title Bls12381GoldenVectors
/// @notice Vetores dourados BLS12-381 Groth16 matematicamente válidos no formato EIP-2537 (Fp de 64 bytes)
///         exclusivamente para testes Foundry.
library Bls12381GoldenVectors {
    bytes32 internal constant BLS_IMAGE_ID = keccak256("arkhe-bls12-381-image-v1");
    bytes32 internal constant PQ_IMAGE_ID = keccak256("arkhe-pq-stark-image-v1");

    // Ordem do campo base Fp da curva BLS12-381 dividida em (FP_HI, FP_LO).
    uint256 internal constant FP_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant FP_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    uint256 internal constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    struct GoldenVk {
        uint256[4] alpha1;
        uint256[8] beta2;
        uint256[8] gamma2;
        uint256[8] delta2;
        uint256[4] ic0;
        uint256[4] ic1;
        uint256[4] ic2;
    }

    struct GoldenProof {
        uint256[4] a;
        uint256[8] b;
        uint256[4] c;
        uint256[4] msm;
        uint256[4] vkx;
        bytes32 x0;
        bytes32 x1;
    }

    function vk() internal pure returns (GoldenVk memory v) {
        v.alpha1 = [
            uint256(0x1928f3beb93519eecf0145da903b40a4),
            uint256(0xc97dca00b21f12ac0df3be9116ef2ef27b2ae6bcd4c5bc2d54ef5a70627efcb7),
            uint256(0x108dadbaa4b636445639d5ae3089b3c4),
            uint256(0x3a8a1d47818edd1839d7383959a41c10fdc66849cfa1b08c5a11ec7e28981a1c)
        ];
        v.beta2 = [
            uint256(0x09303f04d568e289a35102b6df883d5e),
            uint256(0xd620355c0eb5d02236718cdaf99fba6e19ef5cee2996268eb9a53ae1ee09bce3),
            uint256(0x0190be857d602284393305bfe0a29e29),
            uint256(0xa6982ed3f04ccaabafb7e59cdc7eda85c22bc3e8690355c7a0fb7590ae40f1b0),
            uint256(0x16efd497a0c5c6b59a1fdf2b590eb67a),
            uint256(0x7da8cbe72f49084e7050783ff12a783cad1859e1a0b0ec8ff784c70361767033),
            uint256(0x17a957ea4d53f4fc8412cb015ae91b38),
            uint256(0x445cdb3e7078d875c465c941e0d9a852c78d90b31b6b6010efe8bd5117e83163)
        ];
        v.gamma2 = [
            uint256(0x152110e866f1a6e8c5348f6e005dbd93),
            uint256(0xde671b7d0fbfa04d6614bcdd27a3cb2a70f0deacb3608ba95226268481a0be7c),
            uint256(0x0bf78a97086750eb166986ed8e428ca1),
            uint256(0xd23ae3bbf8b2ee67451d7dd84445311e8bc8ab558b0bc008199f577195fc39b7),
            uint256(0x0845be51ad0d708657bfb0da8eec64cd),
            uint256(0x7779c50d90b59a3ac6a2045cad0561d654af9a84dd105cea5409d2adf286b561),
            uint256(0x0a298f69fd652551e12219252baacab1),
            uint256(0x01768fc6651309450e49c7d3bb52b7547f218d12de64961aa7f059025b8e0cb5)
        ];
        v.delta2 = [
            uint256(0x0ef786ebdcda12e142a32f091307f2fe),
            uint256(0xdf52f6c36beb278b0007a03ad81bf9fee3710a04928e43e541d02c9be44722e8),
            uint256(0x0d05ceb0be53d2624a796a7a033aec59),
            uint256(0xd9463c18d672c451ec4f2e679daef882cab7d8dd88789065156a1340ca9d4265),
            uint256(0x118ed350274bc45e63eaaa4b8ddf119b),
            uint256(0x3bf38418b5b9748597edfc456d9bc3e864ec7283426e840fd29fa84e7d89c934),
            uint256(0x1594b866a28946b6d444bf0481558812),
            uint256(0x769ea3222f5dfc961ca33e78e0ea62ee8ba63fd1ece9cc3e315abfa96d536944)
        ];
        v.ic0 = [
            uint256(0x09ece308f9d1f0131765212deca99697),
            uint256(0xb112d61f9be9a5f1f3780a51335b3ff981747a0b2ca2179b96d2c0c9024e5224),
            uint256(0x032b80d3a6f5b09f8a84623389c5f80c),
            uint256(0xa69a0cddabc3097f9d9c27310fd43be6e745256c634af45ca3473b0590ae30d1)
        ];
        v.ic1 = [
            uint256(0x10e7791fb972fe014159aa33a98622da),
            uint256(0x3cdc98ff707965e536d8636b5fcc5ac7a91a8c46e59a00dca575af0f18fb13dc),
            uint256(0x16ba437edcc6551e30c10512367494bf),
            uint256(0xb6b01cc6681e8a4c3cd2501832ab5c4abc40b4578b85cbaffbf0bcd70d67c6e2)
        ];
        v.ic2 = [
            uint256(0x1271205227c7aa27f45f20b3ba380dfe),
            uint256(0xa8b51efae91fd32e552774c99e2a1237aa59c0c43f52aad99bba3783ea2f36a4),
            uint256(0x1407ffc2c1a2fe3b00d1f91e1f4febcd),
            uint256(0xa31004f7c301075c9031c55dd3dfa8104b156a6a3b7017fccd27f81c2af222ef)
        ];
    }

    function icArray() internal pure returns (uint256[4][] memory ic) {
        GoldenVk memory v = vk();
        ic = new uint256[4][](3);
        ic[0] = v.ic0;
        ic[1] = v.ic1;
        ic[2] = v.ic2;
    }

    /// @notice Vetor dourado 1 (x0 = 0x123456789abcdef0, x1 = 10).
    function proofV1() internal pure returns (GoldenProof memory p) {
        p.x0 = bytes32(uint256(0x123456789abcdef0));
        p.x1 = bytes32(uint256(10));
        p.a = [
            uint256(0x0263ed07e8595771a6bb4de35526ac3d),
            uint256(0x1b35676cb02f84cd88f36e73858a9bc26c9e68a6fcafd668dc6c92ed79eac210),
            uint256(0x1256fc8413ed32c660a187aa9be11e80),
            uint256(0x9eb6f9d4726c4b9efd265a641cdf874f74bde7400f06fec19c26abc6b6b865ca)
        ];
        p.b = [
            uint256(0x131747485cce9a5c32837a964b8c0689),
            uint256(0xff70cb4702c6520f2220ab95192d73ae9508c5b998ffb0be40520926846ce3f1),
            uint256(0x101e147f8bd7682b47b3a6cc0c552c26),
            uint256(0xce90b9ce0daef21f7f634b3360483afa14a11e6745e7de01a35c65b396a1a127),
            uint256(0x090ca61ed16c4c1e80acfef736eea2db),
            uint256(0x0d7425d9110cb53e6c4a2aa3f8a59ee6c60bdce8df5825011066d44bef84d296),
            uint256(0x028207394adcbf30250ac21a8f1db628),
            uint256(0x3580bc5e39159930552e5edb25e6215c66b6450296edc80dbc3a2acd125dab16)
        ];
        p.c = [
            uint256(0x0515e7f61ca0470e165a44d247a23f17),
            uint256(0xf24bf6e37185467bedb7981c1003ea70bbec875703f793dd8d11e56afa7f74ba),
            uint256(0x01dfd30b4605d102581cb1f55fbb833d),
            uint256(0x4b3882935176c03dbecbb45e1c6b8adc3cc9632e0c9161c8ec23fd2582d9b8f0)
        ];
        p.msm = [
            uint256(0x189494c382653f35b5f763352cc62f9b),
            uint256(0xa5963a643a6d15edfbf0a84075a67c929b10a8d2e94a7e31014307d7e31b6380),
            uint256(0x1287e076d4122951b144ef8e21564fd3),
            uint256(0xe9aa986524280681fa16456a7195f1b925f4b59e32dcc24d0c36ef47cba2cd00)
        ];
        p.vkx = [
            uint256(0x1141164fdcfcc37cae7f04dbcc3968aa),
            uint256(0x54de47c420f54a48b7b62383d065b23c058b533ff87a7f8794b21d2da3e0a712),
            uint256(0x13433a3f5eef17612e0d1c8826983ea6),
            uint256(0x30f3e5395d70247e6aea5156a16dc144eb8e66e482032f31700305dd134bf698)
        ];
    }

    /// @notice Vetor dourado 2 (x0 = 42, x1 = 100).
    function proofV2() internal pure returns (GoldenProof memory p) {
        p.x0 = bytes32(uint256(42));
        p.x1 = bytes32(uint256(100));
        p.a = [
            uint256(0x09e5def5ce90cb1770dd95d50c48e4f2),
            uint256(0x80cc4fd2662c52509c2d36578c8133250f9a943a815fc7b32addaf323e7cff73),
            uint256(0x14b1ccf3eb7c3d8bd18e9aaceba1a246),
            uint256(0xa72be23c6ebfd5e71dbb62b58e0d4a26906b912989a06a362aae0e30f863237c)
        ];
        p.b = [
            uint256(0x0924dc101eeb2cc39ceaca84826b7995),
            uint256(0x4842ce35aff65ae5e60e396b7dc20bfc77670c9798bf89181f0f02a09f6b481c),
            uint256(0x073770d14fe028d8d821c1c6b357cceb),
            uint256(0xc8d28b24abd941e9f13628bb65aea48c33a11f24c842e819db9c6b98726f1b63),
            uint256(0x0ae970f938b205aac6ac52dec6d5055e),
            uint256(0x4f8bbc50c5f97211b200f8d82422031e86dfb1d7859c0ce1505c6734d435cee7),
            uint256(0x11d8ff152b5c5ece4a8e42691538d70d),
            uint256(0x6dc459e525d494160464459700a81f26ba55831a1c3b6d42ab36f6e9b8ad40c9)
        ];
        p.c = [
            uint256(0x0f207bd83dad262dd9de867748094f71),
            uint256(0x41dade78704eca74a71fd9cfc9136b5278d934db83f4f3908d7a3de84d583fc9),
            uint256(0x004d43ba2c265e4ee4226914494268ff),
            uint256(0x0946dbbef86c99125e2b899c0ff616ebd43d9258333f04499794fbd347411364)
        ];
        p.msm = [
            uint256(0x01198c4a9bfd7ae9b223938127d65199),
            uint256(0x57c54025544e0a7b2591e5b83a21b424e8949990fb2ca0303f71f6f1cab7c047),
            uint256(0x194a6f0f8a618d80217db11f415adefe),
            uint256(0x9d5743856ac869e2ce99affae60b8b9270153968109e4642eb937c49c14620f0)
        ];
        p.vkx = [
            uint256(0x0d6d8c8646847e41ab79bd3f96cf57eb),
            uint256(0x1575b260d999128cd445ecc846218b1469a70a943ae500b9cb1eb3237714ab12),
            uint256(0x1926f5689584e45a56e34e3566337910),
            uint256(0xc3c5c233a6131c88704c2bacda2b6bb6d3e617c18848c265b7a4469fa450138b)
        ];
    }

    /// @notice Ponto G1 sobre y^2 = x^3 + 4 (x = 4), porém FORA do subgrupo de ordem prima r.
    function offSubgroupG1() internal pure returns (uint256[4] memory) {
        return [
            uint256(0),
            uint256(4),
            uint256(0x0a989badd40d6212b33cffc3f3763e9b),
            uint256(0xc760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c)
        ];
    }

    function negateG1(uint256[4] memory p) internal pure returns (uint256[4] memory neg) {
        neg[0] = p[0];
        neg[1] = p[1];
        if (p[2] == 0 && p[3] == 0) {
            return neg;
        }
        if (p[3] <= FP_LO) {
            neg[3] = FP_LO - p[3];
            neg[2] = FP_HI - p[2];
        } else {
            unchecked {
                neg[3] = FP_LO - p[3];
                neg[2] = FP_HI - p[2] - 1;
            }
        }
    }

    function encodeEnvelope(bytes32 imageId, GoldenProof memory p) internal pure returns (bytes memory) {
        return abi.encode(imageId, p.a, p.b, p.c);
    }

    function publicInputs(GoldenProof memory p) internal pure returns (bytes32[] memory inputs) {
        inputs = new bytes32[](2);
        inputs[0] = p.x0;
        inputs[1] = p.x1;
    }
}
