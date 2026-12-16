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
///      1. Analisa cabeçalhos DCAP v3 (SGX) e v4 (SGX/TDX), corpos de relatório (`reportData`, `mrEnclave`, `mrSigner`)
///         e vínculo criptográfico do `qeReport` (`sha256(attKey || qeAuthData)`);
///      2. Verifica todas as assinaturas ECDSA-P256 (low-s estrito) via `IP256StylusVerifier` (quando configurado)
///         ou `P256Verifier` (pré-compilado RIP-7212 `0x0100` com fallback em Solidity puro);
///      3. Valida cadeia X.509 DER (2 ou 3 certificados: PCK Leaf -> [CA Intermediária] -> Intel Root CA),
///         extrai FMSPC da extensão Intel SGX (`1.2.840.113741.1.13.1.4`) e impõe colateral sob governança
///         com expiração estrita (Root CA fixada, revogação de chave PCK e mapeamento FMSPC -> status TCB).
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

    struct ParsedQuote {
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
        uint256 nextOffset;
    }

    address public override governance;
    address public override p256Verifier;
    address public override stylusP256Verifier;

    mapping(bytes32 => RootCaKey) private _rootCaKeys;
    mapping(bytes32 => RevocationRecord) private _pckRevocations;
    mapping(bytes6 => TcbRecord) private _fmspcTcbRecords;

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

        if (rawQuote.length < q.bodyEnd + 4) {
            return (false, q);
        }

        // Verifica medições do enclave/TD e reportData[0..32].
        if (teeType == TEE_TYPE_SGX) {
            if (
                _readBytes32(rawQuote, HEADER_LEN + 64) != expectedMrEnclave
                    || _readBytes32(rawQuote, HEADER_LEN + 128) != expectedMrSigner
                    || _readBytes32(rawQuote, HEADER_LEN + 320) != expectedReportDataHead
            ) {
                return (false, q);
            }
        } else {
            // TDX 1.0: mrSignerSeam[0..32] em +64, mrTd[0..32] em +136, reportData[0..32] em +520.
            if (
                _readBytes32(rawQuote, HEADER_LEN + 136) != expectedMrEnclave
                    || _readBytes32(rawQuote, HEADER_LEN + 64) != expectedMrSigner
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

        (bool fmspcOk, bytes6 extractedFmspc) = _extractFmspc(rawQuote, leaf.tbsOffset, leaf.tbsLen);
        if (!fmspcOk || extractedFmspc == bytes6(0)) {
            return (false, bytes32(0), bytes32(0), bytes6(0));
        }

        (bool c2Ok, ParsedCert memory second) = _parseDerX509Cert(rawQuote, leaf.nextOffset, certEnd);
        if (!c2Ok) {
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

        // Extrai chave pública P-256 não comprimida do subjectPublicKeyInfo dentro de tbsCertificate.
        (bool pubOk, bytes32 qx, bytes32 qy) = _extractP256PubKeyFromTbs(data, tbsValOff, tbsValOff + tbsValLen);
        if (!pubOk) {
            return (false, cert);
        }
        cert.pubQx = qx;
        cert.pubQy = qy;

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

    function _extractP256PubKeyFromTbs(bytes calldata data, uint256 offset, uint256 end)
        internal
        pure
        returns (bool ok, bytes32 qx, bytes32 qy)
    {
        uint256 cursor = offset;
        // [0] version opcional (tag 0xA0)
        if (cursor < end && data[cursor] == 0xA0) {
            (bool vOk,,, uint256 nextV) = _readDerTlv(data, cursor, end, 0xA0);
            if (!vOk) return (false, bytes32(0), bytes32(0));
            cursor = nextV;
        }
        // Pula: serialNumber(0x02), signature(0x30), issuer(0x30), validity(0x30), subject(0x30)
        uint8[5] memory tags = [uint8(0x02), uint8(0x30), uint8(0x30), uint8(0x30), uint8(0x30)];
        for (uint256 i = 0; i < 5; i++) {
            (bool skipOk,,, uint256 nextOff) = _readDerTlv(data, cursor, end, tags[i]);
            if (!skipOk) return (false, bytes32(0), bytes32(0));
            cursor = nextOff;
        }

        // subjectPublicKeyInfo (SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING })
        (bool spkiOk, uint256 spkiValOff, uint256 spkiValLen,) = _readDerTlv(data, cursor, end, 0x30);
        if (!spkiOk) return (false, bytes32(0), bytes32(0));
        uint256 spkiEnd = spkiValOff + spkiValLen;

        (bool spkiAlgOk,,, uint256 afterSpkiAlg) = _readDerTlv(data, spkiValOff, spkiEnd, 0x30);
        if (!spkiAlgOk) return (false, bytes32(0), bytes32(0));

        (bool pkBitOk, uint256 pkBitOff, uint256 pkBitLen, uint256 afterPkBit) =
            _readDerTlv(data, afterSpkiAlg, spkiEnd, 0x03);
        if (!pkBitOk || afterPkBit != spkiEnd || pkBitLen != 66) {
            return (false, bytes32(0), bytes32(0));
        }
        // BIT STRING: 0x00 (0 unused bits) || 0x04 (uncompressed point) || qx(32) || qy(32)
        if (data[pkBitOff] != 0x00 || data[pkBitOff + 1] != 0x04) {
            return (false, bytes32(0), bytes32(0));
        }
        return (true, _readBytes32(data, pkBitOff + 2), _readBytes32(data, pkBitOff + 34));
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
        if (rVal == 0 || rVal >= P256_N || sVal == 0 || sVal > P256_HALF_N) {
            return false;
        }

        address stylus = stylusP256Verifier;
        if (stylus != address(0)) {
            if (stylus.code.length == 0) {
                return false;
            }
            bytes memory stylusCalldata =
                abi.encodeWithSelector(IP256StylusVerifier.verify.selector, messageHash, r, s, qx, qy);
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
                messageHash, abi.encodePacked(r, s), abi.encodePacked(qx, qy), ReasonCodes.SCHEME_P256_SECP256R1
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
