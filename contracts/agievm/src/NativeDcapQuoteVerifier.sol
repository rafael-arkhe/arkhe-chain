// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IDcapQuoteVerifier} from "./IDcapQuoteVerifier.sol";
import {INativeDcapCollateralRegistry} from "./INativeDcapCollateralRegistry.sol";
import {IP256StylusVerifier} from "./IP256StylusVerifier.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title NativeDcapQuoteVerifier
/// @notice Verificador nativo on-chain de citações Intel SGX/TDX DCAP (v3 e v4) usando `P256Verifier` / `IP256StylusVerifier`.
/// @dev Elimina a dependência de implantações externas da Automata em redes AGIEVM customizadas:
///      1. Analisa cabeçalhos DCAP v3 (SGX) e v4 (SGX/TDX), bloqueia modo DEBUG, valida medições
///         (`MRENCLAVE`/`MRSIGNER` em SGX; `keccak256` sobre 48 bytes de `MRTD`/`MRSIGNERSEAM` em TDX),
///         identidade do `qeReport` sob governança e vínculo criptográfico (`sha256(attKey || qeAuthData)`);
///      2. Normaliza assinaturas ECDSA-P256 (`0 < s < P256_N` -> `low-s`) antes de invocar `IP256StylusVerifier`
///         ou `P256Verifier` (mantendo `low-s` estrito nos verificadores subjacentes);
///      3. Valida cadeia X.509 DER (2 ou 3 certificados: PCK Leaf -> [CA Intermediária] -> Intel Root CA)
///         incluindo `issuer`/`subject`, janela `validity` (`UTCTime`/`GeneralizedTime`) e `BasicConstraints`,
///         extrai FMSPC da extensão Intel SGX (`1.2.840.113741.1.13.1.4`) e impõe colateral sob governança.
contract NativeDcapQuoteVerifier is IDcapQuoteVerifier, INativeDcapCollateralRegistry {
    uint16 internal constant QUOTE_VERSION_3 = 3;
    uint16 internal constant QUOTE_VERSION_4 = 4;
    uint16 internal constant ATT_KEY_TYPE_ECDSA_P256 = 2;
    uint32 internal constant TEE_TYPE_SGX = 0x00000000;
    uint32 internal constant TEE_TYPE_TDX = 0x00000081;
    uint16 internal constant CERT_DATA_TYPE_QE_REPORT = 6;

    bytes16 internal constant INTEL_QE_VENDOR_ID = 0x939a7233f79c4ca9940a0db3957f0607;

    uint256 internal constant HEADER_LEN = 48;
    uint256 internal constant SGX_REPORT_BODY_LEN = 384;
    uint256 internal constant TDX_REPORT_BODY_LEN = 584;
    uint256 internal constant QE_REPORT_LEN = 384;

    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;
    uint256 internal constant STYLUS_P256_GAS_CAP = 1_500_000;

    // TLV DER do OID Intel SGX FMSPC: 1.2.840.113741.1.13.1.4 (06 0a 2a 86 48 86 f8 4d 01 0d 01 04)
    bytes12 internal constant INTEL_SGX_FMSPC_OID_TLV = 0x060a2a864886f84d010d0104;
    // Valor DER do OID BasicConstraints: 2.5.29.19 (55 1d 13)
    bytes3 internal constant BASIC_CONSTRAINTS_OID_VAL = 0x551d13;
    uint8 internal constant SGX_FLAGS_DEBUG_MASK = 0x02;
    uint8 internal constant TDX_ATTR_DEBUG_MASK = 0x01;

    struct ParsedQuote {
        uint32 teeType;
        uint256 bodyEnd;
        uint256 sigDataOffset;
        uint256 qeReportOffset;
        uint256 qeReportSigOffset;
        uint256 qeAuthDataOffset;
        uint256 qeAuthDataLen;
        uint256 certDataOffset;
        uint256 certDataLen;
    }

    struct ParsedCert {
        uint256 tbsOffset;
        uint256 tbsLen;
        bytes32 pubQx;
        bytes32 pubQy;
        bytes32 sigR;
        bytes32 sigS;
        bytes32 issuerHash;
        bytes32 subjectHash;
        uint64 notBefore;
        uint64 notAfter;
        bool isCa;
        uint256 nextOffset;
    }

    address public override governance;
    address public override p256Verifier;
    address public override stylusP256Verifier;

    mapping(bytes32 => RootCaKey) private _rootCaKeys;
    mapping(bytes32 => RevocationRecord) private _pckRevocations;
    mapping(bytes6 => TcbRecord) private _fmspcTcbRecords;
    mapping(uint32 => QeIdentityPolicy) private _qeIdentityPolicies;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, address p256Verifier_, address stylusP256Verifier_) {
        if (governance_ == address(0) || p256Verifier_ == address(0)) revert ZeroAddress();
        governance = governance_;
        p256Verifier = p256Verifier_;
        stylusP256Verifier = stylusP256Verifier_;
        emit GovernanceUpdated(address(0), governance_);
        emit P256VerifiersUpdated(p256Verifier_, stylusP256Verifier_);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function setGovernance(address newGovernance) external override onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function setP256Verifiers(address p256Verifier_, address stylusVerifier_) external override onlyGovernance {
        if (p256Verifier_ == address(0)) revert ZeroAddress();
        p256Verifier = p256Verifier_;
        stylusP256Verifier = stylusVerifier_;
        emit P256VerifiersUpdated(p256Verifier_, stylusVerifier_);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function pinRootCaKey(bytes32 qx, bytes32 qy, uint64 expiresAt, bool active) external override onlyGovernance {
        if (qx == bytes32(0) || qy == bytes32(0)) revert InvalidPublicKey();
        if (active && expiresAt <= block.timestamp) revert InvalidExpiry();
        bytes32 keyId = keccak256(abi.encodePacked(qx, qy));
        _rootCaKeys[keyId] = RootCaKey({qx: qx, qy: qy, expiresAt: expiresAt, active: active});
        emit RootCaKeyPinned(keyId, qx, qy, expiresAt, active);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function isRootCaKeyValid(bytes32 qx, bytes32 qy) public view override returns (bool) {
        if (qx == bytes32(0) || qy == bytes32(0)) {
            return false;
        }
        bytes32 keyId = keccak256(abi.encodePacked(qx, qy));
        RootCaKey storage rec = _rootCaKeys[keyId];
        return rec.active && rec.qx == qx && rec.qy == qy && block.timestamp <= rec.expiresAt;
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function setPckRevocation(bytes32 pckKeyHash, bool revoked, uint64 expiresAt) external override onlyGovernance {
        if (pckKeyHash == bytes32(0)) revert InvalidPublicKey();
        if (revoked && expiresAt != 0 && expiresAt <= block.timestamp) revert InvalidExpiry();
        _pckRevocations[pckKeyHash] = RevocationRecord({
            revokedAt: revoked ? uint64(block.timestamp) : 0, expiresAt: expiresAt, revoked: revoked
        });
        emit PckRevocationUpdated(pckKeyHash, revoked, expiresAt);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function isPckRevoked(bytes32 pckKeyHash) public view override returns (bool) {
        RevocationRecord storage rec = _pckRevocations[pckKeyHash];
        if (!rec.revoked) {
            return false;
        }
        return rec.expiresAt == 0 || block.timestamp <= rec.expiresAt;
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function setFmspcTcbStatus(bytes6 fmspc, bytes32 tcbStatusHash, uint64 expiresAt, bool active)
        external
        override
        onlyGovernance
    {
        if (fmspc == bytes6(0)) revert InvalidFmspc();
        if (active) {
            if (tcbStatusHash == bytes32(0)) revert InvalidTcbStatus();
            if (expiresAt <= block.timestamp) revert InvalidExpiry();
        }
        _fmspcTcbRecords[fmspc] = TcbRecord({tcbStatusHash: tcbStatusHash, expiresAt: expiresAt, active: active});
        emit FmspcTcbStatusUpdated(fmspc, tcbStatusHash, expiresAt, active);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function getFmspcTcbStatus(bytes6 fmspc)
        public
        view
        override
        returns (bool valid, bytes32 tcbStatusHash, uint64 expiresAt)
    {
        TcbRecord storage rec = _fmspcTcbRecords[fmspc];
        if (!rec.active || rec.tcbStatusHash == bytes32(0) || block.timestamp > rec.expiresAt) {
            return (false, bytes32(0), rec.expiresAt);
        }
        return (true, rec.tcbStatusHash, rec.expiresAt);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function setQeIdentityPolicy(
        uint32 teeType,
        bytes32 mrsigner,
        uint16 isvprodid,
        uint16 minIsvsvn,
        uint64 expiresAt,
        bool active
    ) external override onlyGovernance {
        if (teeType != TEE_TYPE_SGX && teeType != TEE_TYPE_TDX) revert InvalidTeeType();
        if (active) {
            if (mrsigner == bytes32(0)) revert InvalidQeIdentity();
            if (expiresAt <= block.timestamp) revert InvalidExpiry();
        }
        _qeIdentityPolicies[teeType] = QeIdentityPolicy({
            mrsigner: mrsigner, isvprodid: isvprodid, minIsvsvn: minIsvsvn, expiresAt: expiresAt, active: active
        });
        emit QeIdentityPolicyUpdated(teeType, mrsigner, isvprodid, minIsvsvn, expiresAt, active);
    }

    /// @inheritdoc INativeDcapCollateralRegistry
    function getQeIdentityPolicy(uint32 teeType)
        public
        view
        override
        returns (bool valid, bytes32 mrsigner, uint16 isvprodid, uint16 minIsvsvn, uint64 expiresAt)
    {
        QeIdentityPolicy storage rec = _qeIdentityPolicies[teeType];
        if (!rec.active || rec.mrsigner == bytes32(0) || block.timestamp > rec.expiresAt) {
            return (false, bytes32(0), 0, 0, rec.expiresAt);
        }
        return (true, rec.mrsigner, rec.isvprodid, rec.minIsvsvn, rec.expiresAt);
    }

    /// @inheritdoc IDcapQuoteVerifier
    function verifyQuote(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) external view override returns (bool valid, bytes32 tcbStatusHash) {
        if (
            rawQuote.length < HEADER_LEN + SGX_REPORT_BODY_LEN + 4 || expectedReportDataHead == bytes32(0)
                || expectedMrEnclave == bytes32(0) || expectedMrSigner == bytes32(0)
        ) {
            return (false, bytes32(0));
        }

        (bool parsedOk, ParsedQuote memory q) =
            _parseQuoteStructure(rawQuote, expectedReportDataHead, expectedMrEnclave, expectedMrSigner);
        if (!parsedOk) {
            return (false, bytes32(0));
        }

        // 1. Verifica assinatura ECDSA-P256 da citação sobre SHA-256(header || reportBody) usando a chave de atestação.
        bytes32 quoteR = _readBytes32(rawQuote, q.sigDataOffset);
        bytes32 quoteS = _readBytes32(rawQuote, q.sigDataOffset + 32);
        bytes32 attQx = _readBytes32(rawQuote, q.sigDataOffset + 64);
        bytes32 attQy = _readBytes32(rawQuote, q.sigDataOffset + 96);

        if (!_verifyP256(sha256(rawQuote[0:q.bodyEnd]), quoteR, quoteS, attQx, attQy)) {
            return (false, bytes32(0));
        }

        // 2. Verifica vínculo do QE Report: reportData[0..32] == SHA-256(attKey || qeAuthData) e reportData[32..64] == 0.
        bytes32 expectedQeReportDataHead =
            sha256(abi.encodePacked(attQx, attQy, rawQuote[q.qeAuthDataOffset:q.qeAuthDataOffset + q.qeAuthDataLen]));
        bytes32 qeReportDataHead = _readBytes32(rawQuote, q.qeReportOffset + 320);
        bytes32 qeReportDataTail = _readBytes32(rawQuote, q.qeReportOffset + 352);
        if (qeReportDataHead != expectedQeReportDataHead || qeReportDataTail != bytes32(0)) {
            return (false, bytes32(0));
        }

        // 2b. Valida identidade do QE Report contra política sob governança (MRSIGNER, ISVPRODID, ISVSVN, non-DEBUG).
        if (!_verifyQeIdentity(rawQuote, q.teeType, q.qeReportOffset)) {
            return (false, bytes32(0));
        }

        // 3. Analisa e verifica cadeia de certificados X.509 DER (PCK Leaf -> [CA Intermediária] -> Intel Root CA).
        (bool chainOk, bytes32 pckQx, bytes32 pckQy, bytes6 fmspc) =
            _verifyCertChainAndExtractFmspc(rawQuote, q.certDataOffset, q.certDataLen);
        if (!chainOk) {
            return (false, bytes32(0));
        }

        // 4. Verifica revogação da chave PCK Leaf e status TCB vigente do FMSPC.
        if (isPckRevoked(keccak256(abi.encodePacked(pckQx, pckQy)))) {
            return (false, bytes32(0));
        }

        (bool tcbValid, bytes32 resolvedTcbStatusHash,) = getFmspcTcbStatus(fmspc);
        if (!tcbValid) {
            return (false, bytes32(0));
        }

        // 5. Verifica assinatura ECDSA-P256 do QE Report pela chave pública do certificado PCK Leaf.
        bytes32 qeSigR = _readBytes32(rawQuote, q.qeReportSigOffset);
        bytes32 qeSigS = _readBytes32(rawQuote, q.qeReportSigOffset + 32);
        bytes32 qeReportHash = sha256(rawQuote[q.qeReportOffset:q.qeReportOffset + QE_REPORT_LEN]);
        if (!_verifyP256(qeReportHash, qeSigR, qeSigS, pckQx, pckQy)) {
            return (false, bytes32(0));
        }

        return (true, resolvedTcbStatusHash);
    }

    function _parseQuoteStructure(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) internal pure returns (bool ok, ParsedQuote memory q) {
        uint16 version = _readUint16LE(rawQuote, 0);
        uint16 attKeyType = _readUint16LE(rawQuote, 2);
        uint32 teeType = _readUint32LE(rawQuote, 4);
        bytes16 qeVendorId = _readBytes16(rawQuote, 12);

        if (attKeyType != ATT_KEY_TYPE_ECDSA_P256 || qeVendorId != INTEL_QE_VENDOR_ID) {
            return (false, q);
        }

        if (version == QUOTE_VERSION_3) {
            if (teeType != TEE_TYPE_SGX) {
                return (false, q);
            }
            q.bodyEnd = HEADER_LEN + SGX_REPORT_BODY_LEN;
        } else if (version == QUOTE_VERSION_4) {
            if (teeType == TEE_TYPE_SGX) {
                q.bodyEnd = HEADER_LEN + SGX_REPORT_BODY_LEN;
            } else if (teeType == TEE_TYPE_TDX) {
                q.bodyEnd = HEADER_LEN + TDX_REPORT_BODY_LEN;
            } else {
                return (false, q);
            }
        } else {
            return (false, q);
        }
        q.teeType = teeType;

        if (rawQuote.length < q.bodyEnd + 4) {
            return (false, q);
        }

        // Verifica bit DEBUG, medições do enclave/TD e reportData[0..32].
        if (teeType == TEE_TYPE_SGX) {
            // Rejeita enclave SGX compilado em modo DEBUG (attributes em HEADER_LEN + 48, bit 1 = 0x02).
            if ((uint8(rawQuote[HEADER_LEN + 48]) & SGX_FLAGS_DEBUG_MASK) != 0) {
                return (false, q);
            }
            if (
                _readBytes32(rawQuote, HEADER_LEN + 64) != expectedMrEnclave
                    || _readBytes32(rawQuote, HEADER_LEN + 128) != expectedMrSigner
                    || _readBytes32(rawQuote, HEADER_LEN + 320) != expectedReportDataHead
            ) {
                return (false, q);
            }
        } else {
            // Rejeita TD TDX em modo DEBUG (td_attributes em HEADER_LEN + 120, bit 0 = 0x01).
            if ((uint8(rawQuote[HEADER_LEN + 120]) & TDX_ATTR_DEBUG_MASK) != 0) {
                return (false, q);
            }
            // TDX 1.0: preserva os 48 bytes integrais de MRTD (+136..+184) e MRSIGNERSEAM (+64..+112) via keccak256.
            if (
                keccak256(rawQuote[HEADER_LEN + 136:HEADER_LEN + 184]) != expectedMrEnclave
                    || keccak256(rawQuote[HEADER_LEN + 64:HEADER_LEN + 112]) != expectedMrSigner
                    || _readBytes32(rawQuote, HEADER_LEN + 520) != expectedReportDataHead
            ) {
                return (false, q);
            }
        }

        uint256 sigDataLen = _readUint32LE(rawQuote, q.bodyEnd);
        q.sigDataOffset = q.bodyEnd + 4;
        if (q.sigDataOffset + sigDataLen != rawQuote.length) {
            return (false, q);
        }

        uint256 cursor = q.sigDataOffset + 128; // após quoteSignature(64) + attKey(64)
        if (version == QUOTE_VERSION_4) {
            if (cursor + 6 > rawQuote.length) {
                return (false, q);
            }
            uint16 outerCertType = _readUint16LE(rawQuote, cursor);
            uint256 outerCertSize = _readUint32LE(rawQuote, cursor + 2);
            cursor += 6;
            if (outerCertType != CERT_DATA_TYPE_QE_REPORT || cursor + outerCertSize != rawQuote.length) {
                return (false, q);
            }
        }

        // qeReport(384) + qeReportSig(64) + qeAuthDataSize(2)
        if (cursor + QE_REPORT_LEN + 64 + 2 > rawQuote.length) {
            return (false, q);
        }
        q.qeReportOffset = cursor;
        q.qeReportSigOffset = cursor + QE_REPORT_LEN;
        uint256 authSizeOffset = q.qeReportSigOffset + 64;
        q.qeAuthDataLen = _readUint16LE(rawQuote, authSizeOffset);
        q.qeAuthDataOffset = authSizeOffset + 2;

        uint256 certHeaderOffset = q.qeAuthDataOffset + q.qeAuthDataLen;
        if (certHeaderOffset + 6 > rawQuote.length) {
            return (false, q);
        }
        q.certDataLen = _readUint32LE(rawQuote, certHeaderOffset + 2);
        q.certDataOffset = certHeaderOffset + 6;
        if (q.certDataLen == 0 || q.certDataOffset + q.certDataLen != rawQuote.length) {
            return (false, q);
        }

        return (true, q);
    }

    function _verifyQeIdentity(bytes calldata rawQuote, uint32 teeType, uint256 qeReportOffset)
        internal
        view
        returns (bool)
    {
        (bool policyValid, bytes32 expectedMrSigner, uint16 expectedIsvProdId, uint16 minIsvSvn,) =
            getQeIdentityPolicy(teeType);
        if (!policyValid) {
            return false;
        }
        if ((uint8(rawQuote[qeReportOffset + 48]) & SGX_FLAGS_DEBUG_MASK) != 0) {
            return false;
        }
        if (_readBytes32(rawQuote, qeReportOffset + 128) != expectedMrSigner) {
            return false;
        }
        if (_readUint16LE(rawQuote, qeReportOffset + 256) != expectedIsvProdId) {
            return false;
        }
        if (_readUint16LE(rawQuote, qeReportOffset + 258) < minIsvSvn) {
            return false;
        }
        return true;
    }

    function _verifyCertChainAndExtractFmspc(bytes calldata rawQuote, uint256 certDataOffset, uint256 certDataLen)
        internal
        view
        returns (bool ok, bytes32 pckQx, bytes32 pckQy, bytes6 fmspc)
    {
        uint256 certEnd = certDataOffset + certDataLen;
        (bool c1Ok, ParsedCert memory leaf) = _parseDerX509Cert(rawQuote, certDataOffset, certEnd);
        if (!c1Ok || leaf.nextOffset >= certEnd) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        // Certificado PCK folha não pode possuir CA:TRUE e deve estar vigente.
        if (leaf.isCa || block.timestamp < leaf.notBefore || block.timestamp > leaf.notAfter) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }

        (bool fmspcOk, bytes6 extractedFmspc) = _extractFmspc(rawQuote, leaf.tbsOffset, leaf.tbsLen);
        if (!fmspcOk || extractedFmspc == bytes6(0)) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }

        (bool c2Ok, ParsedCert memory second) = _parseDerX509Cert(rawQuote, leaf.nextOffset, certEnd);
        if (!c2Ok) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        // Emissor da folha deve possuir CA:TRUE, subject == leaf.issuer e estar vigente.
        if (
            !second.isCa || leaf.issuerHash != second.subjectHash || block.timestamp < second.notBefore
                || block.timestamp > second.notAfter
        ) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }

        if (second.nextOffset == certEnd) {
            // Cadeia de 2 certificados: PCK Leaf -> Intel Root CA.
            if (!isRootCaKeyValid(second.pubQx, second.pubQy)) {
                return (false, bytes32(0), bytes32(0), bytes6(0));
            }
            if (!_verifyP256(
                    sha256(rawQuote[leaf.tbsOffset:leaf.tbsOffset + leaf.tbsLen]),
                    leaf.sigR,
                    leaf.sigS,
                    second.pubQx,
                    second.pubQy
                )) {
                return (false, bytes32(0), bytes32(0), bytes6(0));
            }
            return (true, leaf.pubQx, leaf.pubQy, extractedFmspc);
        }

        // Cadeia de 3 certificados: PCK Leaf -> CA Intermediária -> Intel Root CA.
        (bool c3Ok, ParsedCert memory root) = _parseDerX509Cert(rawQuote, second.nextOffset, certEnd);
        if (!c3Ok || root.nextOffset != certEnd) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        if (
            !root.isCa || second.issuerHash != root.subjectHash || block.timestamp < root.notBefore
                || block.timestamp > root.notAfter
        ) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        if (!isRootCaKeyValid(root.pubQx, root.pubQy)) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        if (!_verifyP256(
                sha256(rawQuote[leaf.tbsOffset:leaf.tbsOffset + leaf.tbsLen]),
                leaf.sigR,
                leaf.sigS,
                second.pubQx,
                second.pubQy
            )) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }
        if (!_verifyP256(
                sha256(rawQuote[second.tbsOffset:second.tbsOffset + second.tbsLen]),
                second.sigR,
                second.sigS,
                root.pubQx,
                root.pubQy
            )) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }

        return (true, leaf.pubQx, leaf.pubQy, extractedFmspc);
    }

    function _parseDerX509Cert(bytes calldata data, uint256 offset, uint256 limit)
        internal
        pure
        returns (bool ok, ParsedCert memory cert)
    {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        (bool seqOk, uint256 certValOff, uint256 certValLen, uint256 certNext) = _readDerTlv(data, offset, limit, 0x30);
        if (!seqOk) {
            return (false, cert);
        }
        cert.nextOffset = certNext;
        uint256 certEnd = certValOff + certValLen;

        // 1. tbsCertificate (SEQUENCE)
        (bool tbsOk, uint256 tbsValOff, uint256 tbsValLen, uint256 afterTbs) =
            _readDerTlv(data, certValOff, certEnd, 0x30);
        if (!tbsOk) {
            return (false, cert);
        }
        cert.tbsOffset = certValOff;
        cert.tbsLen = afterTbs - certValOff;

        // Extrai chave pública P-256, issuer, subject, validity e BasicConstraints de tbsCertificate.
        if (!_extractP256PubKeyFromTbs(data, tbsValOff, tbsValOff + tbsValLen, cert)) {
            return (false, cert);
        }

        // 2. signatureAlgorithm (SEQUENCE)
        (bool algOk,,, uint256 afterAlg) = _readDerTlv(data, afterTbs, certEnd, 0x30);
        if (!algOk) {
            return (false, cert);
        }

        // 3. signatureValue (BIT STRING contendo DER SEQUENCE { INTEGER r, INTEGER s })
        (bool bitOk, uint256 bitValOff, uint256 bitValLen, uint256 afterBit) =
            _readDerTlv(data, afterAlg, certEnd, 0x03);
        if (!bitOk || afterBit != certEnd || bitValLen < 8 || data[bitValOff] != 0x00) {
            return (false, cert);
        }

        (bool sigOk, bytes32 sigR, bytes32 sigS) = _parseDerEcdsaSignature(data, bitValOff + 1, bitValOff + bitValLen);
        if (!sigOk) {
            return (false, cert);
        }
        cert.sigR = sigR;
        cert.sigS = sigS;
        return (true, cert);
    }

    function _extractP256PubKeyFromTbs(bytes calldata data, uint256 offset, uint256 end, ParsedCert memory cert)
        internal
        pure
        returns (bool ok)
    {
        uint256 cursor = offset;
        // [0] version opcional (tag 0xA0)
        if (cursor < end && data[cursor] == 0xA0) {
            (bool vOk,,, uint256 nextV) = _readDerTlv(data, cursor, end, 0xA0);
            if (!vOk) return false;
            cursor = nextV;
        }
        // serialNumber (INTEGER 0x02)
        (bool serOk,,, uint256 afterSer) = _readDerTlv(data, cursor, end, 0x02);
        if (!serOk) return false;
        cursor = afterSer;

        // signature (AlgorithmIdentifier SEQUENCE 0x30)
        (bool sigAlgOk,,, uint256 afterSigAlg) = _readDerTlv(data, cursor, end, 0x30);
        if (!sigAlgOk) return false;
        cursor = afterSigAlg;

        // issuer (Name SEQUENCE 0x30)
        (bool issOk,,, uint256 afterIss) = _readDerTlv(data, cursor, end, 0x30);
        if (!issOk) return false;
        cert.issuerHash = keccak256(data[cursor:afterIss]);
        cursor = afterIss;

        // validity (Validity SEQUENCE { notBefore Time, notAfter Time })
        (bool valOk, uint256 valOff, uint256 valLen, uint256 afterVal) = _readDerTlv(data, cursor, end, 0x30);
        if (!valOk) return false;
        (bool timeOk, uint64 notBefore, uint64 notAfter) = _parseValidity(data, valOff, valOff + valLen);
        if (!timeOk) return false;
        cert.notBefore = notBefore;
        cert.notAfter = notAfter;
        cursor = afterVal;

        // subject (Name SEQUENCE 0x30)
        (bool subOk,,, uint256 afterSub) = _readDerTlv(data, cursor, end, 0x30);
        if (!subOk) return false;
        cert.subjectHash = keccak256(data[cursor:afterSub]);
        cursor = afterSub;

        // subjectPublicKeyInfo (SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING })
        (bool spkiOk, uint256 spkiValOff, uint256 spkiValLen, uint256 afterSpki) = _readDerTlv(data, cursor, end, 0x30);
        if (!spkiOk) return false;
        uint256 spkiEnd = spkiValOff + spkiValLen;

        (bool spkiAlgOk,,, uint256 afterSpkiAlg) = _readDerTlv(data, spkiValOff, spkiEnd, 0x30);
        if (!spkiAlgOk) return false;

        (bool pkBitOk, uint256 pkBitOff, uint256 pkBitLen, uint256 afterPkBit) =
            _readDerTlv(data, afterSpkiAlg, spkiEnd, 0x03);
        if (!pkBitOk || afterPkBit != spkiEnd || pkBitLen != 66) {
            return false;
        }
        // BIT STRING: 0x00 (0 unused bits) || 0x04 (uncompressed point) || qx(32) || qy(32)
        if (data[pkBitOff] != 0x00 || data[pkBitOff + 1] != 0x04) {
            return false;
        }
        cert.pubQx = _readBytes32(data, pkBitOff + 2);
        cert.pubQy = _readBytes32(data, pkBitOff + 34);
        cursor = afterSpki;

        // Campos opcionais de TBSCertificate: [1] issuerUniqueID (0x81), [2] subjectUniqueID (0x82), [3] extensions (0xA3)
        if (cursor < end && data[cursor] == 0x81) {
            (bool u1Ok,,, uint256 nextU1) = _readDerTlv(data, cursor, end, 0x81);
            if (!u1Ok) return false;
            cursor = nextU1;
        }
        if (cursor < end && data[cursor] == 0x82) {
            (bool u2Ok,,, uint256 nextU2) = _readDerTlv(data, cursor, end, 0x82);
            if (!u2Ok) return false;
            cursor = nextU2;
        }
        if (cursor < end && data[cursor] == 0xA3) {
            (bool extWrapOk, uint256 extWrapOff, uint256 extWrapLen, uint256 nextExtWrap) =
                _readDerTlv(data, cursor, end, 0xA3);
            if (!extWrapOk) return false;
            (bool bcOk, bool isCa) = _parseExtensionsBasicConstraints(data, extWrapOff, extWrapOff + extWrapLen);
            if (!bcOk) return false;
            cert.isCa = isCa;
            cursor = nextExtWrap;
        }

        return cursor == end;
    }

    function _parseValidity(bytes calldata data, uint256 offset, uint256 end)
        internal
        pure
        returns (bool ok, uint64 notBefore, uint64 notAfter)
    {
        (bool nbOk, uint64 nb, uint256 afterNb) = _parseAsn1Time(data, offset, end);
        if (!nbOk) return (false, 0, 0);
        (bool naOk, uint64 na, uint256 afterNa) = _parseAsn1Time(data, afterNb, end);
        if (!naOk || afterNa != end || nb > na) return (false, 0, 0);
        return (true, nb, na);
    }

    function _parseAsn1Time(bytes calldata data, uint256 offset, uint256 limit)
        internal
        pure
        returns (bool ok, uint64 timestamp, uint256 nextOffset)
    {
        if (offset + 2 > limit) return (false, 0, 0);
        uint8 tag = uint8(data[offset]);
        uint256 valOff;
        uint256 valLen;
        if (tag == 0x17) {
            // UTCTime: YYMMDDHHMMSSZ (13 bytes)
            (ok, valOff, valLen, nextOffset) = _readDerTlv(data, offset, limit, 0x17);
            if (!ok || valLen != 13 || data[valOff + 12] != 0x5A) return (false, 0, 0);
            (bool yOk, uint256 yy) = _parseTwoDigits(data, valOff);
            if (!yOk) return (false, 0, 0);
            uint256 year = yy >= 50 ? 1900 + yy : 2000 + yy;
            return _parseCalendarTail(data, valOff + 2, year, nextOffset);
        } else if (tag == 0x18) {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
            (ok, valOff, valLen, nextOffset) = _readDerTlv(data, offset, limit, 0x18);
            if (!ok || valLen != 15 || data[valOff + 14] != 0x5A) return (false, 0, 0);
            (bool yHiOk, uint256 yHi) = _parseTwoDigits(data, valOff);
            (bool yLoOk, uint256 yLo) = _parseTwoDigits(data, valOff + 2);
            if (!yHiOk || !yLoOk) return (false, 0, 0);
            uint256 year = yHi * 100 + yLo;
            return _parseCalendarTail(data, valOff + 4, year, nextOffset);
        }
        return (false, 0, 0);
    }

    function _parseCalendarTail(bytes calldata data, uint256 offset, uint256 year, uint256 nextOffset)
        internal
        pure
        returns (bool ok, uint64 timestamp, uint256 outNext)
    {
        if (year < 1970) return (false, 0, 0);
        (bool mOk, uint256 month) = _parseTwoDigits(data, offset);
        (bool dOk, uint256 day) = _parseTwoDigits(data, offset + 2);
        (bool hOk, uint256 hour) = _parseTwoDigits(data, offset + 4);
        (bool minOk, uint256 minute) = _parseTwoDigits(data, offset + 6);
        (bool sOk, uint256 second) = _parseTwoDigits(data, offset + 8);
        if (!mOk || !dOk || !hOk || !minOk || !sOk) return (false, 0, 0);
        if (month == 0 || month > 12 || hour > 23 || minute > 59 || second > 59) return (false, 0, 0);
        uint256 maxDay = _daysInMonth(year, month);
        if (day == 0 || day > maxDay) return (false, 0, 0);

        // Conversão exata de data civil para dias desde 1970-01-01 (algoritmo de Howard Hinnant).
        uint256 yAdj = month <= 2 ? year - 1 : year;
        uint256 era = yAdj / 400;
        uint256 yoe = yAdj % 400;
        uint256 mAdj = month > 2 ? month - 3 : month + 9;
        uint256 doy = (153 * mAdj + 2) / 5 + day - 1;
        uint256 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        // forge-lint: disable-next-line(divide-before-multiply)
        uint256 daysSinceEpoch = era * 146097 + doe - 719468;
        uint256 ts = daysSinceEpoch * 86400 + hour * 3600 + minute * 60 + second;
        if (ts > type(uint64).max) return (false, 0, 0);
        // Conversão segura para uint64 garantida pela verificação de limite acima.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (true, uint64(ts), nextOffset);
    }

    function _parseTwoDigits(bytes calldata data, uint256 offset) internal pure returns (bool ok, uint256 val) {
        uint8 d0 = uint8(data[offset]);
        uint8 d1 = uint8(data[offset + 1]);
        if (d0 < 0x30 || d0 > 0x39 || d1 < 0x30 || d1 > 0x39) {
            return (false, 0);
        }
        return (true, uint256(d0 - 0x30) * 10 + uint256(d1 - 0x30));
    }

    function _daysInMonth(uint256 year, uint256 month) internal pure returns (uint256) {
        if (month == 2) {
            bool isLeap = (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0));
            return isLeap ? 29 : 28;
        }
        if (month == 4 || month == 6 || month == 9 || month == 11) {
            return 30;
        }
        return 31;
    }

    function _parseExtensionsBasicConstraints(bytes calldata data, uint256 offset, uint256 end)
        internal
        pure
        returns (bool ok, bool isCa)
    {
        (bool seqOk, uint256 seqOff, uint256 seqLen, uint256 seqNext) = _readDerTlv(data, offset, end, 0x30);
        if (!seqOk || seqNext != end) return (false, false);

        uint256 cursor = seqOff;
        uint256 seqEnd = seqOff + seqLen;
        bool seenBasicConstraints = false;

        while (cursor < seqEnd) {
            (bool extOk, uint256 extOff, uint256 extLen, uint256 nextExt) = _readDerTlv(data, cursor, seqEnd, 0x30);
            if (!extOk) return (false, false);
            uint256 extEnd = extOff + extLen;

            (bool oidOk, uint256 oidOff, uint256 oidLen, uint256 extCursor) = _readDerTlv(data, extOff, extEnd, 0x06);
            if (!oidOk) return (false, false);

            // Campo `critical BOOLEAN DEFAULT FALSE` opcional (tag 0x01)
            if (extCursor < extEnd && data[extCursor] == 0x01) {
                (bool critOk,, uint256 critLen, uint256 afterCrit) = _readDerTlv(data, extCursor, extEnd, 0x01);
                if (!critOk || critLen != 1) return (false, false);
                extCursor = afterCrit;
            }

            (bool valOk, uint256 valOff, uint256 valLen, uint256 afterVal) = _readDerTlv(data, extCursor, extEnd, 0x04);
            if (!valOk || afterVal != extEnd) return (false, false);

            if (oidLen == 3 && bytes3(data[oidOff:oidOff + 3]) == BASIC_CONSTRAINTS_OID_VAL) {
                if (seenBasicConstraints) return (false, false);
                seenBasicConstraints = true;
                (bool bcOk, bool parsedCa) = _parseBasicConstraintsValue(data, valOff, valOff + valLen);
                if (!bcOk) return (false, false);
                isCa = parsedCa;
            }

            cursor = nextExt;
        }

        return (true, isCa);
    }

    function _parseBasicConstraintsValue(bytes calldata data, uint256 offset, uint256 end)
        internal
        pure
        returns (bool ok, bool isCa)
    {
        // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }
        (bool seqOk, uint256 seqOff, uint256 seqLen, uint256 seqNext) = _readDerTlv(data, offset, end, 0x30);
        if (!seqOk || seqNext != end) return (false, false);

        uint256 cursor = seqOff;
        uint256 seqEnd = seqOff + seqLen;
        if (cursor == seqEnd) {
            return (true, false);
        }

        if (data[cursor] == 0x01) {
            (bool boolOk, uint256 boolOff, uint256 boolLen, uint256 afterBool) = _readDerTlv(data, cursor, seqEnd, 0x01);
            if (!boolOk || boolLen != 1) return (false, false);
            uint8 rawBool = uint8(data[boolOff]);
            if (rawBool == 0xFF) {
                isCa = true;
            } else if (rawBool == 0x00) {
                isCa = false;
            } else {
                return (false, false);
            }
            cursor = afterBool;
        }

        if (cursor < seqEnd) {
            // pathLenConstraint opcional (INTEGER 0x02)
            (bool pathOk,,, uint256 afterPath) = _readDerTlv(data, cursor, seqEnd, 0x02);
            if (!pathOk || afterPath != seqEnd) return (false, false);
        }

        return (true, isCa);
    }

    function _parseDerEcdsaSignature(bytes calldata data, uint256 offset, uint256 end)
        internal
        pure
        returns (bool ok, bytes32 r, bytes32 s)
    {
        (bool seqOk, uint256 seqOff, uint256 seqLen, uint256 seqNext) = _readDerTlv(data, offset, end, 0x30);
        if (!seqOk || seqNext != end) {
            return (false, bytes32(0), bytes32(0));
        }
        uint256 seqEnd = seqOff + seqLen;

        (bool rOk, uint256 rOff, uint256 rLen, uint256 afterR) = _readDerTlv(data, seqOff, seqEnd, 0x02);
        if (!rOk) return (false, bytes32(0), bytes32(0));
        (bool rBytesOk, bytes32 rVal) = _derIntToBytes32(data, rOff, rLen);
        if (!rBytesOk) return (false, bytes32(0), bytes32(0));

        (bool sOk, uint256 sOff, uint256 sLen, uint256 afterS) = _readDerTlv(data, afterR, seqEnd, 0x02);
        if (!sOk || afterS != seqEnd) return (false, bytes32(0), bytes32(0));
        (bool sBytesOk, bytes32 sVal) = _derIntToBytes32(data, sOff, sLen);
        if (!sBytesOk) return (false, bytes32(0), bytes32(0));

        return (true, rVal, sVal);
    }

    function _extractFmspc(bytes calldata data, uint256 tbsOffset, uint256 tbsLen)
        internal
        pure
        returns (bool ok, bytes6 fmspc)
    {
        // Procura TLV do OID 1.2.840.113741.1.13.1.4 (12 bytes) seguido por OCTET STRING de 6 bytes (0x04 0x06 <fmspc>).
        if (tbsLen < 20) {
            return (false, bytes6(0));
        }
        uint256 end = tbsOffset + tbsLen - 20;
        for (uint256 i = tbsOffset; i <= end; i++) {
            if (data[i] == 0x06 && data[i + 1] == 0x0a) {
                bytes12 candidate = bytes12(data[i:i + 12]);
                if (candidate == INTEL_SGX_FMSPC_OID_TLV && data[i + 12] == 0x04 && data[i + 13] == 0x06) {
                    return (true, bytes6(data[i + 14:i + 20]));
                }
            }
        }
        return (false, bytes6(0));
    }

    function _verifyP256(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy)
        internal
        view
        returns (bool)
    {
        uint256 rVal = uint256(r);
        uint256 sVal = uint256(s);
        if (rVal == 0 || rVal >= P256_N || sVal == 0 || sVal >= P256_N) {
            return false;
        }
        // Normaliza high-s de hardware Intel DCAP para low-s antes de invocar P256Verifier / IP256StylusVerifier.
        bytes32 sNorm = bytes32(sVal > P256_HALF_N ? P256_N - sVal : sVal);

        address stylus = stylusP256Verifier;
        if (stylus != address(0)) {
            if (stylus.code.length == 0) {
                return false;
            }
            bytes memory stylusCalldata =
                abi.encodeWithSelector(IP256StylusVerifier.verify.selector, messageHash, r, sNorm, qx, qy);
            bool stylusOk;
            uint256 retSize;
            uint256 word = 0;
            assembly ("memory-safe") {
                stylusOk := staticcall(
                    STYLUS_P256_GAS_CAP,
                    stylus,
                    add(stylusCalldata, 0x20),
                    mload(stylusCalldata),
                    0x00,
                    0x20
                )
                retSize := returndatasize()
                if eq(retSize, 0x20) {
                    word := mload(0x00)
                }
            }
            return stylusOk && retSize == 32 && word == 1;
        }

        address verifier = p256Verifier;
        if (verifier == address(0) || verifier.code.length == 0) {
            return false;
        }
        try ISignatureVerifier(verifier)
            .verify(
                messageHash, abi.encodePacked(r, sNorm), abi.encodePacked(qx, qy), ReasonCodes.SCHEME_P256_SECP256R1
            ) returns (
            bool valid, bytes32
        ) {
            return valid;
        } catch {
            return false;
        }
    }

    function _readDerTlv(bytes calldata data, uint256 offset, uint256 limit, uint8 expectedTag)
        internal
        pure
        returns (bool ok, uint256 valOffset, uint256 valLen, uint256 nextOffset)
    {
        if (offset + 2 > limit || uint8(data[offset]) != expectedTag) {
            return (false, 0, 0, 0);
        }
        uint8 firstLen = uint8(data[offset + 1]);
        if (firstLen < 0x80) {
            valOffset = offset + 2;
            valLen = firstLen;
        } else if (firstLen == 0x81) {
            if (offset + 3 > limit) return (false, 0, 0, 0);
            valOffset = offset + 3;
            valLen = uint8(data[offset + 2]);
        } else if (firstLen == 0x82) {
            if (offset + 4 > limit) return (false, 0, 0, 0);
            valOffset = offset + 4;
            valLen = (uint256(uint8(data[offset + 2])) << 8) | uint256(uint8(data[offset + 3]));
        } else {
            return (false, 0, 0, 0);
        }
        nextOffset = valOffset + valLen;
        if (nextOffset > limit) {
            return (false, 0, 0, 0);
        }
        return (true, valOffset, valLen, nextOffset);
    }

    function _derIntToBytes32(bytes calldata data, uint256 offset, uint256 len)
        internal
        pure
        returns (bool ok, bytes32 out)
    {
        if (len == 0 || len > 33) {
            return (false, bytes32(0));
        }
        if (len == 33) {
            if (data[offset] != 0x00) {
                return (false, bytes32(0));
            }
            offset += 1;
            len = 32;
        }
        uint256 acc = 0;
        for (uint256 i = 0; i < len; i++) {
            acc = (acc << 8) | uint256(uint8(data[offset + i]));
        }
        return (true, bytes32(acc));
    }

    function _readUint16LE(bytes calldata data, uint256 offset) internal pure returns (uint16) {
        return uint16(uint8(data[offset])) | (uint16(uint8(data[offset + 1])) << 8);
    }

    function _readUint32LE(bytes calldata data, uint256 offset) internal pure returns (uint32) {
        return uint32(uint8(data[offset])) | (uint32(uint8(data[offset + 1])) << 8)
            | (uint32(uint8(data[offset + 2])) << 16) | (uint32(uint8(data[offset + 3])) << 24);
    }

    function _readBytes16(bytes calldata data, uint256 offset) internal pure returns (bytes16) {
        return bytes16(data[offset:offset + 16]);
    }

    function _readBytes32(bytes calldata data, uint256 offset) internal pure returns (bytes32 val) {
        assembly {
            val := calldataload(add(data.offset, offset))
        }
    }
}
