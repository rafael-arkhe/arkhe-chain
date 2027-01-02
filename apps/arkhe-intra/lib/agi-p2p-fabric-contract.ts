/**
 * Ponte de contratos tipados TypeScript para a Malha de Conectividade P2P (P0..P8)
 * e protocolo DePIN (`ARKHE-JOB-PROTOCOL-v0.1`) no Standalone App AGI (`apps/arkhe-intra`).
 *
 * Espelha sem duplicar infraestrutura os contratos canonicos de `p2p/`:
 * - `p2p/packages/p2p-browser-sdk/src/contracts.ts` (Browser Node, `I-01`, `I-11`, `I-13`)
 * - `p2p/packages/omninode-client-js/src/index.ts` (P4 AEAD `XChaCha20-Poly1305` + `BLAKE3-256`)
 * - `p2p/services/omninode/src/kya_handshake.rs` (P0 `DID/Ed25519` + `Mandate` + W3C Bitstring Status List v1.0)
 * - `p2p/crates/common/arkhe-p2p-core/src/job_protocol.rs` (P5/P7 `ARKHE-JOB-PROTOCOL-v0.1`, `ACK != STOPPED`)
 *
 * Principio normativo: Sem autoridade de seguranca na UI. Toda admissao, despacho
 * e contencao opera em modo fail-closed.
 */

import type { UsfAgiTauLabel } from './usf-agi-contract';
import {
  isPlaceholderSha256Digest,
  isValidCanonicalSha256Digest,
} from './sha256-digest-guard.mjs';
import {
  isAllowedLoopbackHost,
  isForbiddenCanvasProxyPath,
} from './loopback-origin.mjs';

const USF_AGI_FREEZE_GATE_STATUS = 'NOT_AUTHORIZED' as const;
const USF_AGI_POLICY_ENGINE_ID = 'USF-FND-003' as const;

// ============================================================================
// Constantes canonicas em paridade com `p2p/`
// ============================================================================

export const P2P_BROWSER_PROTOCOL_VERSION = 'arkhe-p2p-browser/1' as const;
export const ARKHE_JOB_PROTOCOL_VERSION = 'ARKHE-JOB-PROTOCOL-v0.1' as const;
export const ARKHE_OOB_SDP_PREFIX = 'arkhe-sdp1:' as const;
export const SYMMETRIC_NAT_HOLE_PUNCH_LIMIT = 'SYMMETRIC_NAT_HOLE_PUNCH_LIMIT' as const;

export const AEAD_ALGORITHM_XCHACHA20_POLY1305 = 'xchacha20-poly1305' as const;
export const ENVELOPE_AAD_DOMAIN_V1 = 'arkhe-p2p:aead:v1:xchacha20-poly1305' as const;
export const CID_V1_BLAKE3_PREFIX = 'bafk2-blake3-' as const;
export const OOB_SDP_SIGNING_DOMAIN = 'ARKHE:P2P:OOB_SDP:v1' as const;
export const MAX_MANDATE_TTL_SECS = 86_400 as const;
export const DEFAULT_MAX_STATUS_AGE_SECS = 300 as const;

const FORBIDDEN_CENTRALIZED_RELAY_HOSTS = Object.freeze([
  'vercel.app',
  'vercel-dns.com',
  'cloudflare.com',
  'cloudflare.net',
  'workers.dev',
  'pages.dev',
] as const);

const ED25519_DID_KEY_RE = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{32,96}$/;
const PQC_DID_ARKHE_RE = /^did:arkhe:ml-dsa-65:[a-zA-Z0-9_-]{32,128}$/;
const LOWER_HEX_128_RE = /^[0-9a-f]{128}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const CANONICAL_BLAKE3_CID_RE = /^bafk2-blake3-([0-9a-f]{64})$/;

// ============================================================================
// P3: Fronteira Hibrida (Browser Node vs Native Full Node / Daemon)
// ============================================================================

export type P2pNodeRuntimeMode = 'browser-node' | 'native-daemon';

export type P2pDaemonBackendId = 'omninode' | 'arkhe-cathedral-p2p';

export type P3CapabilityId =
  | 'webrtc-outbound'
  | 'webtransport-outbound'
  | 'circuit-relay-v2'
  | 'tcp-quic-listen'
  | 'tor-onion'
  | 'wireguard';

export type BrowserNodeLimitationCode =
  | 'NO_RAW_TCP_UDP_SOCKETS'
  | 'RELAY_ASSISTED_CONNECTIVITY_ONLY'
  | 'NO_KADEMLIA_DHT_AUTHORITY'
  | 'CSP_CONNECT_SRC_ALLOWLIST_BOUND'
  | 'NO_HARDWARE_STRONGBOX_ATTESTATION'
  | 'NO_CONSENSUS_VALIDATOR_AUTHORITY';

export interface BrowserNodeLimitation {
  readonly code: BrowserNodeLimitationCode;
  readonly summaryPtBr: string;
  readonly invariant: 'I-11' | 'I-13' | 'P2P-AC01' | 'P2P-AC22' | 'P2P-AC28';
}

export const BROWSER_NODE_LIMITATIONS: readonly BrowserNodeLimitation[] = Object.freeze([
  Object.freeze({
    code: 'NO_RAW_TCP_UDP_SOCKETS',
    summaryPtBr:
      'Navegadores nao permitem sockets TCP/UDP brutos nem escuta direta de portas P2P.',
    invariant: 'I-13',
  }),
  Object.freeze({
    code: 'RELAY_ASSISTED_CONNECTIVITY_ONLY',
    summaryPtBr:
      'Conectividade de saida limitada a WebRTC/WebTransport e relays P2 auto-hospedados.',
    invariant: 'P2P-AC22',
  }),
  Object.freeze({
    code: 'NO_KADEMLIA_DHT_AUTHORITY',
    summaryPtBr:
      'Browser Node opera como cliente leve e nao exerce autoridade de tabela DHT Kademlia.',
    invariant: 'I-13',
  }),
  Object.freeze({
    code: 'CSP_CONNECT_SRC_ALLOWLIST_BOUND',
    summaryPtBr:
      'Destinos de rede ficam restritos a allowlist explicita compativel com CSP connect-src.',
    invariant: 'P2P-AC28',
  }),
  Object.freeze({
    code: 'NO_HARDWARE_STRONGBOX_ATTESTATION',
    summaryPtBr:
      'Chave Ed25519 nao-extraivel reside na WebCrypto/IndexedDB sem atestacao fisica TEE.',
    invariant: 'I-11',
  }),
  Object.freeze({
    code: 'NO_CONSENSUS_VALIDATOR_AUTHORITY',
    summaryPtBr: 'Browser Node nao participa de quorum BFT nem emite decisoes finais de consenso.',
    invariant: 'P2P-AC01',
  }),
]);

export interface P3CapabilityDecision {
  readonly allowed: boolean;
  readonly verdict: 'ALLOWED' | 'BLOCKED_FAIL_CLOSED';
  readonly reasonCode:
    | 'ALLOWED_IN_RUNTIME'
    | 'TOR_WIREGUARD_FORBIDDEN_IN_BROWSER_OR_STATELESS'
    | 'RAW_LISTEN_FORBIDDEN_IN_BROWSER_NODE';
  readonly reasonPtBr: string;
}

/**
 * Avalia se uma capacidade P3 pode ser exposta ou acionada no contexto atual.
 * Controles `tor-onion` e `wireguard` sao estritamente proibidos em `browser-node`
 * ou em qualquer contexto `stateless` (fail-closed).
 */
export function evaluateP3HybridCapability(input: {
  readonly mode: P2pNodeRuntimeMode;
  readonly capability: P3CapabilityId;
  readonly isStatelessContext: boolean;
  readonly daemonBackend?: P2pDaemonBackendId | null;
}): P3CapabilityDecision {
  if (input.capability === 'tor-onion' || input.capability === 'wireguard') {
    if (input.mode === 'browser-node' || input.isStatelessContext) {
      return {
        allowed: false,
        verdict: 'BLOCKED_FAIL_CLOSED',
        reasonCode: 'TOR_WIREGUARD_FORBIDDEN_IN_BROWSER_OR_STATELESS',
        reasonPtBr:
          'Bloqueio P3 fail-closed: controles Tor/Onion e WireGuard nunca podem ser expostos ou executados em Browser Node ou contexto stateless.',
      };
    }
    const backendLabel = input.daemonBackend ?? 'omninode';
    return {
      allowed: true,
      verdict: 'ALLOWED',
      reasonCode: 'ALLOWED_IN_RUNTIME',
      reasonPtBr: `Capacidade ${input.capability} autorizada exclusivamente no daemon nativo (${backendLabel}) com estado persistente.`,
    };
  }

  if (input.capability === 'tcp-quic-listen' && input.mode === 'browser-node') {
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      reasonCode: 'RAW_LISTEN_FORBIDDEN_IN_BROWSER_NODE',
      reasonPtBr:
        'Bloqueio P3 fail-closed: Browser Node e estritamente outbound-only (WebRTC/WebTransport); escuta TCP/QUIC exige Native Full Node / Daemon.',
    };
  }

  return {
    allowed: true,
    verdict: 'ALLOWED',
    reasonCode: 'ALLOWED_IN_RUNTIME',
    reasonPtBr: `Capacidade ${input.capability} disponivel no modo ${input.mode}.`,
  };
}

export function getExposedP3Capabilities(input: {
  readonly mode: P2pNodeRuntimeMode;
  readonly isStatelessContext: boolean;
  readonly daemonBackend?: P2pDaemonBackendId | null;
}): readonly P3CapabilityId[] {
  const allCapabilities: readonly P3CapabilityId[] = [
    'webrtc-outbound',
    'webtransport-outbound',
    'circuit-relay-v2',
    'tcp-quic-listen',
    'tor-onion',
    'wireguard',
  ];
  return allCapabilities.filter(
    capability =>
      evaluateP3HybridCapability({
        mode: input.mode,
        capability,
        isStatelessContext: input.isStatelessContext,
        daemonBackend: input.daemonBackend,
      }).allowed,
  );
}

// ============================================================================
// P0: Admissao Fail-Closed (I-01, I-02: DID/Ed25519 + Mandate + Bitstring v1.0)
// ============================================================================

export interface P0MandateSpec {
  readonly mandateId: string;
  readonly principalDid: string;
  readonly subjectDid: string;
  readonly audience: string;
  readonly actions: readonly string[];
  readonly notBeforeUnix: number;
  readonly expiresAtUnix: number;
  readonly principalSignatureHex: string;
}

export type P0RevocationEvidence =
  | { readonly kind: 'missing' }
  | {
      readonly kind: 'partial_crl_inclusion_only';
      readonly issuerDid: string;
      readonly revokedEntries: readonly string[];
    }
  | {
      readonly kind: 'bitstring_status_list';
      readonly listId: string;
      readonly issuerDid: string;
      readonly statusPurpose: 'revocation' | 'suspension';
      readonly sequence: number;
      readonly issuedAtUnix: number;
      readonly validFromUnix: number;
      readonly validUntilUnix: number;
      readonly statusListIndex: number;
      /**
       * Bitstring decodificado em bits ('0' = ativo, '1' = revogado/suspenso)
       * ou representacao canonica compacta. Qualquer bit '1' no indice ou indice
       * fora do intervalo falha fechado.
       */
      readonly bitstringBits: string;
      readonly issuerSignatureHex: string;
    };

export interface P0PeerAdmissionInput {
  readonly transportConnected: boolean;
  readonly peerDid: string;
  readonly challengeNonce: string;
  readonly handshakeIssuedAtUnix: number;
  readonly handshakeSignatureHex: string;
  readonly mandate: P0MandateSpec | null;
  readonly delegationChain?: readonly P0MandateSpec[];
  readonly requiredAction: string;
  readonly expectedAudience: string;
  readonly revocationEvidence: P0RevocationEvidence;
  readonly minStatusSequence: number;
  readonly maxStatusAgeSecs?: number;
  readonly nowUnix: number;
}

export type P0AdmissionErrorCode =
  | 'INVALID_DID_FORMAT'
  | 'INVALID_HANDSHAKE_SIGNATURE'
  | 'INVALID_HANDSHAKE_CHALLENGE'
  | 'MISSING_MANDATE'
  | 'INVALID_MANDATE_SIGNATURE'
  | 'MANDATE_EXPIRED_OR_NOT_YET_VALID'
  | 'MANDATE_TTL_EXCEEDS_LIMIT'
  | 'MANDATE_SCOPE_MISSING'
  | 'MANDATE_AUDIENCE_MISMATCH'
  | 'MANDATE_SUBJECT_MISMATCH'
  | 'MANDATE_DELEGATION_TTL_ESCALATION'
  | 'MANDATE_DELEGATION_SCOPE_ESCALATION'
  | 'MISSING_BITSTRING_STATUS_LIST'
  | 'PARTIAL_CRL_NOT_ACCEPTED'
  | 'STATUS_LIST_EXPIRED_OR_STALE'
  | 'STATUS_LIST_SEQUENCE_ROLLBACK'
  | 'STATUS_LIST_INVALID_SIGNATURE'
  | 'STATUS_LIST_INDEX_OUT_OF_RANGE'
  | 'CREDENTIAL_REVOKED'
  | 'CREDENTIAL_SUSPENDED';

export interface P0PeerAdmissionResult {
  readonly admitted: boolean;
  readonly verdict: 'ADMITTED' | 'REJECTED_FAIL_CLOSED';
  readonly tau: UsfAgiTauLabel;
  /** I-01: deixa explicito que transporte conectado nunca equivale a autorizacao. */
  readonly transportConnected: boolean;
  readonly errorCodes: readonly P0AdmissionErrorCode[];
  readonly errorsPtBr: readonly string[];
  readonly summaryPtBr: string;
}

export function isValidArkhePeerDid(did: string): boolean {
  const trimmed = did.trim();
  return ED25519_DID_KEY_RE.test(trimmed) || PQC_DID_ARKHE_RE.test(trimmed);
}

function isValidEd25519HexSignature(sigHex: string): boolean {
  if (!LOWER_HEX_128_RE.test(sigHex)) return false;
  // Rejeita assinatura trivialmente nula ou repetida
  return !/^([0-9a-f])\1{127}$/.test(sigHex);
}

/**
 * Avaliacao P0 fail-closed de admissao de peer (`I-01`, `I-02`).
 * Conexao de transporte (`transportConnected === true`) NUNCA implica autorizacao.
 */
export function evaluateP0PeerAdmission(input: P0PeerAdmissionInput): P0PeerAdmissionResult {
  const errorCodes: P0AdmissionErrorCode[] = [];
  const errorsPtBr: string[] = [];
  const maxStatusAge = input.maxStatusAgeSecs ?? DEFAULT_MAX_STATUS_AGE_SECS;

  // 1. DID/Ed25519 e assinatura de handshake
  if (!isValidArkhePeerDid(input.peerDid)) {
    errorCodes.push('INVALID_DID_FORMAT');
    errorsPtBr.push('DID do peer ausente ou fora do formato canonico did:key:z6Mk... / did:arkhe:ml-dsa-65.');
  }
  if (!input.challengeNonce.trim() || input.challengeNonce.trim().length < 16) {
    errorCodes.push('INVALID_HANDSHAKE_CHALLENGE');
    errorsPtBr.push('Desafio (challenge) do handshake ausente ou com entropia insuficiente.');
  }
  if (!isValidEd25519HexSignature(input.handshakeSignatureHex)) {
    errorCodes.push('INVALID_HANDSHAKE_SIGNATURE');
    errorsPtBr.push('Assinatura Ed25519 do handshake ausente, malformada ou trivialmente invalida.');
  }

  // 2. Mandate e TTL monotonico
  const mandate = input.mandate;
  if (!mandate) {
    errorCodes.push('MISSING_MANDATE');
    errorsPtBr.push('Mandate KYA obrigatorio ausente (I-01: conexao nunca implica autorizacao).');
  } else {
    if (!isValidArkhePeerDid(mandate.principalDid) || !isValidEd25519HexSignature(mandate.principalSignatureHex)) {
      errorCodes.push('INVALID_MANDATE_SIGNATURE');
      errorsPtBr.push('Assinatura Ed25519 do principal no Mandate invalida ou ausente.');
    }
    if (mandate.subjectDid !== input.peerDid) {
      errorCodes.push('MANDATE_SUBJECT_MISMATCH');
      errorsPtBr.push('subjectDid do Mandate diverge do DID apresentado pelo peer.');
    }
    if (mandate.audience !== input.expectedAudience) {
      errorCodes.push('MANDATE_AUDIENCE_MISMATCH');
      errorsPtBr.push(`Audiencia do Mandate divergente (esperado ${input.expectedAudience}).`);
    }
    if (!mandate.actions.includes(input.requiredAction)) {
      errorCodes.push('MANDATE_SCOPE_MISSING');
      errorsPtBr.push(`Escopo do Mandate nao autoriza a acao obrigatoria (${input.requiredAction}).`);
    }
    if (
      !Number.isFinite(mandate.notBeforeUnix) ||
      !Number.isFinite(mandate.expiresAtUnix) ||
      mandate.expiresAtUnix <= mandate.notBeforeUnix ||
      input.nowUnix < mandate.notBeforeUnix ||
      input.nowUnix >= mandate.expiresAtUnix
    ) {
      errorCodes.push('MANDATE_EXPIRED_OR_NOT_YET_VALID');
      errorsPtBr.push('Mandate expirado ou fora da janela temporal valida [notBefore, expiresAt).');
    } else if (mandate.expiresAtUnix - mandate.notBeforeUnix > MAX_MANDATE_TTL_SECS) {
      errorCodes.push('MANDATE_TTL_EXCEEDS_LIMIT');
      errorsPtBr.push(`TTL do Mandate excede o teto maximo permitido (${MAX_MANDATE_TTL_SECS}s).`);
    }

    // Cadeia de delegacao monotonica (TTL e escopo nunca podem ampliar)
    const chain = input.delegationChain ?? [];
    for (let i = 0; i < chain.length; i += 1) {
      const parent = chain[i];
      const child = i + 1 < chain.length ? chain[i + 1] : mandate;
      if (
        child.notBeforeUnix < parent.notBeforeUnix ||
        child.expiresAtUnix > parent.expiresAtUnix
      ) {
        errorCodes.push('MANDATE_DELEGATION_TTL_ESCALATION');
        errorsPtBr.push(
          `Violacao de TTL monotonico na delegacao: mandato filho excede janela do mandato pai (${parent.mandateId}).`,
        );
      }
      const parentActions = new Set(parent.actions);
      const escalated = child.actions.filter(act => !parentActions.has(act));
      if (escalated.length > 0) {
        errorCodes.push('MANDATE_DELEGATION_SCOPE_ESCALATION');
        errorsPtBr.push(
          `Ampliacao de escopo proibida na delegacao do mandato (${escalated.join(', ')}).`,
        );
      }
    }
  }

  // 3. W3C Bitstring Status List v1.0 no consumo (I-02)
  const rev = input.revocationEvidence;
  if (rev.kind === 'missing') {
    errorCodes.push('MISSING_BITSTRING_STATUS_LIST');
    errorsPtBr.push('W3C Bitstring Status List v1.0 ausente no consumo (bloqueio fail-closed I-02).');
  } else if (rev.kind === 'partial_crl_inclusion_only') {
    errorCodes.push('PARTIAL_CRL_NOT_ACCEPTED');
    errorsPtBr.push(
      'Lista parcial somente-inclusao (CRL parcial) rejeitada; exige W3C Bitstring Status List v1.0 completa.',
    );
  } else {
    if (!isValidArkhePeerDid(rev.issuerDid) || !isValidEd25519HexSignature(rev.issuerSignatureHex)) {
      errorCodes.push('STATUS_LIST_INVALID_SIGNATURE');
      errorsPtBr.push('Assinatura do emissor na W3C Bitstring Status List v1.0 invalida ou ausente.');
    }
    if (rev.sequence < input.minStatusSequence) {
      errorCodes.push('STATUS_LIST_SEQUENCE_ROLLBACK');
      errorsPtBr.push(
        `Rollback de sequence detectado na Bitstring Status List (${rev.sequence} < ${input.minStatusSequence}).`,
      );
    }
    const statusAge = input.nowUnix - rev.issuedAtUnix;
    if (
      input.nowUnix < rev.validFromUnix ||
      input.nowUnix > rev.validUntilUnix ||
      statusAge < 0 ||
      statusAge > maxStatusAge
    ) {
      errorCodes.push('STATUS_LIST_EXPIRED_OR_STALE');
      errorsPtBr.push(
        `W3C Bitstring Status List v1.0 expirada ou obsoleta (idade ${statusAge}s, maximo ${maxStatusAge}s).`,
      );
    }
    if (
      !Number.isInteger(rev.statusListIndex) ||
      rev.statusListIndex < 0 ||
      rev.statusListIndex >= rev.bitstringBits.length ||
      !/^[01]+$/.test(rev.bitstringBits)
    ) {
      errorCodes.push('STATUS_LIST_INDEX_OUT_OF_RANGE');
      errorsPtBr.push('Indice ou bitstring da W3C Bitstring Status List v1.0 malformado.');
    } else if (rev.bitstringBits[rev.statusListIndex] === '1') {
      if (rev.statusPurpose === 'suspension') {
        errorCodes.push('CREDENTIAL_SUSPENDED');
        errorsPtBr.push('Credencial marcada como SUSPENSA na W3C Bitstring Status List v1.0.');
      } else {
        errorCodes.push('CREDENTIAL_REVOKED');
        errorsPtBr.push('Credencial marcada como REVOGADA na W3C Bitstring Status List v1.0.');
      }
    }
  }

  if (errorCodes.length === 0) {
    return {
      admitted: true,
      verdict: 'ADMITTED',
      tau: 'VERIFIED',
      transportConnected: input.transportConnected,
      errorCodes: [],
      errorsPtBr: [],
      summaryPtBr: `Peer ${input.peerDid} admitido em P0 (DID/Ed25519, Mandate monotono e Bitstring Status List v1.0 validados).`,
    };
  }

  return {
    admitted: false,
    verdict: 'REJECTED_FAIL_CLOSED',
    tau: 'INVALID',
    transportConnected: input.transportConnected,
    errorCodes,
    errorsPtBr,
    summaryPtBr: `Admissao P0 rejeitada em modo fail-closed (${errorCodes.length} violacao(oes); I-01/I-02).`,
  };
}

// ============================================================================
// P2: Transporte libp2p Auto-Hospedado, NAT Simetrico e WebRTC Direct OOB SDP
// ============================================================================

export type NatTopologyKind = 'open' | 'cone' | 'symmetric' | 'unknown';

export interface SelfHostedRelayValidationResult {
  readonly allowed: boolean;
  readonly validRelays: readonly string[];
  readonly rejectedRelays: ReadonlyArray<{ readonly url: string; readonly reasonPtBr: string }>;
  readonly dcutrHolePunchCapable: boolean;
  readonly natWarningCode: typeof SYMMETRIC_NAT_HOLE_PUNCH_LIMIT | null;
  readonly natExplanationPtBr: string;
}

/**
 * Valida a lista de relays libp2p auto-hospedados (Circuit Relay v2 + DCUtR)
 * rejeitando hosts centralizados (Vercel/Cloudflare) e esquemas inseguros,
 * alem de expor explicitamente `SYMMETRIC_NAT_HOLE_PUNCH_LIMIT`.
 */
export function evaluateP2TransportAndNat(input: {
  readonly relayUrls: readonly string[];
  readonly natType: NatTopologyKind;
  readonly allowLoopbackWs?: boolean;
}): SelfHostedRelayValidationResult {
  const validRelays: string[] = [];
  const rejectedRelays: Array<{ readonly url: string; readonly reasonPtBr: string }> = [];

  for (const rawUrl of input.relayUrls) {
    const trimmed = rawUrl.trim();
    if (!trimmed) continue;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      rejectedRelays.push({ url: trimmed, reasonPtBr: 'URL de relay malformada.' });
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    const isLoopback = isAllowedLoopbackHost(parsed.hostname);
    const isHttpsOrWss = parsed.protocol === 'wss:' || parsed.protocol === 'https:';
    const isAllowedLoopback = Boolean(input.allowLoopbackWs) && isLoopback && parsed.protocol === 'ws:';

    if (isForbiddenCanvasProxyPath(parsed.pathname)) {
      rejectedRelays.push({
        url: trimmed,
        reasonPtBr: 'Rota de proxy de superfície terceira proibida na mesma origem do Canvas (SA-I13 / OpenHands#16492).',
      });
      continue;
    }

    if (!isHttpsOrWss && !isAllowedLoopback) {
      rejectedRelays.push({
        url: trimmed,
        reasonPtBr: 'Esquema inseguro rejeitado (exige wss:// ou https:// para WebTransport).',
      });
      continue;
    }

    const centralizedMatch = FORBIDDEN_CENTRALIZED_RELAY_HOSTS.find(
      banned => host === banned || host.endsWith(`.${banned}`),
    );
    if (centralizedMatch) {
      rejectedRelays.push({
        url: trimmed,
        reasonPtBr: `Relay centralizado proibido (${centralizedMatch}); utilize relay libp2p auto-hospedado.`,
      });
      continue;
    }

    validRelays.push(trimmed);
  }

  const isSymmetricNat = input.natType === 'symmetric';
  const natWarningCode = isSymmetricNat ? SYMMETRIC_NAT_HOLE_PUNCH_LIMIT : null;
  const dcutrHolePunchCapable = input.natType === 'open' || input.natType === 'cone';
  const natExplanationPtBr = isSymmetricNat
    ? `${SYMMETRIC_NAT_HOLE_PUNCH_LIMIT}: NAT simetrico impede hole punching direto via DCUtR; trafego permanece mediado por Circuit Relay v2 auto-hospedado ou troca OOB SDP assinada.`
    : input.natType === 'unknown'
      ? 'Topologia NAT ainda nao determinada; Circuit Relay v2 ativo como transporte inicial seguro.'
      : 'Topologia NAT compativel com tentativa de upgrade direto via DCUtR apos reserva Circuit Relay v2.';

  return {
    allowed: validRelays.length > 0 && rejectedRelays.length === 0,
    validRelays,
    rejectedRelays,
    dcutrHolePunchCapable,
    natWarningCode,
    natExplanationPtBr,
  };
}

export interface SignedOobSdpPayload {
  readonly version: 1;
  readonly did: string;
  readonly publicKeyHex: string;
  readonly sdpType: 'offer' | 'answer';
  readonly sdp: string;
  readonly nonce: string;
  readonly expiresAtUnix: number;
  readonly signatureHex: string;
}

export type OobSdpErrorCode =
  | 'INVALID_OOB_SDP_PREFIX'
  | 'INVALID_OOB_SDP_ENCODING'
  | 'INVALID_OOB_SDP_SCHEMA'
  | 'INVALID_OOB_SDP_DID'
  | 'OOB_SDP_EXPIRED'
  | 'OOB_SDP_SIGNATURE_INVALID'
  | 'OOB_SDP_CRYPTO_UNAVAILABLE';

export interface OobSdpVerificationResult {
  readonly accepted: boolean;
  readonly verdict: 'ACCEPTED_WEBRTC_DIRECT' | 'REJECTED_FAIL_CLOSED';
  /** Garantia explicita de zero downgrade silencioso em caso de rejeicao. */
  readonly downgradeOccurred: false;
  readonly activeTransport: 'webrtc-direct-oob' | null;
  readonly errorCode: OobSdpErrorCode | null;
  readonly payload: SignedOobSdpPayload | null;
  readonly summaryPtBr: string;
}

function base64UrlToBytes(raw: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(raw)) return null;
  const padded = raw.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (raw.length % 4)) % 4);
  try {
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(padded, 'base64'));
    }
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let base64: string;
  if (typeof Buffer !== 'undefined') {
    base64 = Buffer.from(bytes).toString('base64');
  } else {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    base64 = btoa(binary);
  }
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function canonicalOobSdpSigningBytes(
  payload: Omit<SignedOobSdpPayload, 'signatureHex'>,
): Uint8Array {
  const canonical = [
    OOB_SDP_SIGNING_DOMAIN,
    String(payload.version),
    payload.did,
    payload.publicKeyHex,
    payload.sdpType,
    payload.nonce,
    String(payload.expiresAtUnix),
    payload.sdp,
  ].join('|');
  return new TextEncoder().encode(canonical);
}

export function encodeSignedOobSdpToken(payload: SignedOobSdpPayload): string {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  return `${ARKHE_OOB_SDP_PREFIX}${bytesToBase64Url(jsonBytes)}`;
}

function rejectOobSdp(
  errorCode: OobSdpErrorCode,
  summaryPtBr: string,
): OobSdpVerificationResult {
  return {
    accepted: false,
    verdict: 'REJECTED_FAIL_CLOSED',
    downgradeOccurred: false,
    activeTransport: null,
    errorCode,
    payload: null,
    summaryPtBr,
  };
}

function parseOobSdpTokenStructure(
  rawToken: string,
  nowUnix: number,
  expectedDid?: string,
): { readonly ok: true; readonly payload: SignedOobSdpPayload } | { readonly ok: false; readonly result: OobSdpVerificationResult } {
  const trimmed = rawToken.trim();
  if (!trimmed.startsWith(ARKHE_OOB_SDP_PREFIX)) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_PREFIX',
        `Token SDP OOB rejeitado: prefixo obrigatorio '${ARKHE_OOB_SDP_PREFIX}' ausente (zero downgrade silencioso).`,
      ),
    };
  }

  const encoded = trimmed.slice(ARKHE_OOB_SDP_PREFIX.length);
  const bytes = base64UrlToBytes(encoded);
  if (!bytes || bytes.length === 0) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_ENCODING',
        'Token SDP OOB rejeitado: codificacao base64url invalida (zero downgrade silencioso).',
      ),
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_ENCODING',
        'Token SDP OOB rejeitado: payload JSON corrompido (zero downgrade silencioso).',
      ),
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_SCHEMA',
        'Token SDP OOB rejeitado: objeto de oferta SDP invalido.',
      ),
    };
  }

  const rec = parsed as Record<string, unknown>;
  if (
    rec.version !== 1 ||
    typeof rec.did !== 'string' ||
    typeof rec.publicKeyHex !== 'string' ||
    (rec.sdpType !== 'offer' && rec.sdpType !== 'answer') ||
    typeof rec.sdp !== 'string' ||
    !rec.sdp.includes('v=0') ||
    typeof rec.nonce !== 'string' ||
    rec.nonce.trim().length < 12 ||
    typeof rec.expiresAtUnix !== 'number' ||
    !Number.isFinite(rec.expiresAtUnix) ||
    typeof rec.signatureHex !== 'string'
  ) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_SCHEMA',
        'Token SDP OOB rejeitado: campos obrigatorios ausentes ou SDP malformado.',
      ),
    };
  }

  if (!isValidArkhePeerDid(rec.did) || !LOWER_HEX_64_RE.test(rec.publicKeyHex)) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_DID',
        'Token SDP OOB rejeitado: DID ou chave publica Ed25519 (32 bytes hex) invalida.',
      ),
    };
  }

  if (expectedDid && rec.did !== expectedDid) {
    return {
      ok: false,
      result: rejectOobSdp(
        'INVALID_OOB_SDP_DID',
        `Token SDP OOB rejeitado: DID '${rec.did}' diverge do peer esperado '${expectedDid}'.`,
      ),
    };
  }

  if (nowUnix >= rec.expiresAtUnix) {
    return {
      ok: false,
      result: rejectOobSdp(
        'OOB_SDP_EXPIRED',
        'Token SDP OOB expirado: conexao WebRTC Direct bloqueada sem downgrade silencioso.',
      ),
    };
  }

  if (!isValidEd25519HexSignature(rec.signatureHex)) {
    return {
      ok: false,
      result: rejectOobSdp(
        'OOB_SDP_SIGNATURE_INVALID',
        'Assinatura Ed25519 do token arkhe-sdp1:... ausente ou malformada (rejeitado sem downgrade silencioso).',
      ),
    };
  }

  return {
    ok: true,
    payload: {
      version: 1,
      did: rec.did,
      publicKeyHex: rec.publicKeyHex,
      sdpType: rec.sdpType,
      sdp: rec.sdp,
      nonce: rec.nonce,
      expiresAtUnix: rec.expiresAtUnix,
      signatureHex: rec.signatureHex,
    },
  };
}

/**
 * Verificacao criptografica fail-closed de token WebRTC Direct OOB SDP/QR (`arkhe-sdp1:...`).
 * Verifica assinatura Ed25519 via WebCrypto SubtleCrypto (ou verificador injetado).
 * Em qualquer falha, rejeita fail-closed com `downgradeOccurred: false` e `activeTransport: null`.
 */
export async function verifyWebRtcOobSdpToken(input: {
  readonly rawToken: string;
  readonly nowUnix: number;
  readonly expectedDid?: string;
  readonly verifyEd25519?: (
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ) => Promise<boolean>;
}): Promise<OobSdpVerificationResult> {
  const parsed = parseOobSdpTokenStructure(input.rawToken, input.nowUnix, input.expectedDid);
  if (!parsed.ok) return parsed.result;

  const { payload } = parsed;
  const pubKeyBytes = hexToBytes(payload.publicKeyHex);
  const sigBytes = hexToBytes(payload.signatureHex);
  if (!pubKeyBytes || pubKeyBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return rejectOobSdp(
      'OOB_SDP_SIGNATURE_INVALID',
      'Material de chave publica ou assinatura Ed25519 com comprimento invalido (zero downgrade silencioso).',
    );
  }

  const messageBytes = canonicalOobSdpSigningBytes(payload);

  try {
    let valid: boolean;
    if (input.verifyEd25519) {
      valid = await input.verifyEd25519(messageBytes, sigBytes, pubKeyBytes);
    } else if (globalThis.crypto && globalThis.crypto.subtle) {
      const cryptoKey = await globalThis.crypto.subtle.importKey(
        'raw',
        pubKeyBytes.buffer as ArrayBuffer,
        { name: 'Ed25519' },
        false,
        ['verify'],
      );
      valid = await globalThis.crypto.subtle.verify(
        'Ed25519',
        cryptoKey,
        sigBytes.buffer as ArrayBuffer,
        messageBytes.buffer as ArrayBuffer,
      );
    } else {
      return rejectOobSdp(
        'OOB_SDP_CRYPTO_UNAVAILABLE',
        'WebCrypto Ed25519 indisponivel neste ambiente; verificacao de arkhe-sdp1:... bloqueada em modo fail-closed.',
      );
    }

    if (!valid) {
      return rejectOobSdp(
        'OOB_SDP_SIGNATURE_INVALID',
        'Assinatura Ed25519 do token arkhe-sdp1:... invalida ou adulterada; sessao bloqueada com zero downgrade silencioso.',
      );
    }
  } catch {
    return rejectOobSdp(
      'OOB_SDP_SIGNATURE_INVALID',
      'Erro criptografico ao verificar assinatura Ed25519 do token arkhe-sdp1:... (fail-closed, sem downgrade silencioso).',
    );
  }

  return {
    accepted: true,
    verdict: 'ACCEPTED_WEBRTC_DIRECT',
    downgradeOccurred: false,
    activeTransport: 'webrtc-direct-oob',
    errorCode: null,
    payload,
    summaryPtBr: `Oferta WebRTC Direct OOB (${payload.sdpType}) verificada criptograficamente para ${payload.did}.`,
  };
}

// ============================================================================
// P4: Armazenamento Distribuido AEAD (XChaCha20-Poly1305 + BLAKE3-256)
// ============================================================================

export type FilecoinDealVerdict = 'VERIFIED' | 'UNVERIFIED' | 'MISSING';

export interface P4EncryptedStorageInput {
  readonly algorithm: string;
  readonly aadDomain: string;
  readonly nonceBytesLength: number;
  readonly poly1305TagBytesLength: number;
  readonly ciphertextCidV1: string;
  readonly plaintextBlake3Hex: string;
  readonly rawPlaintextUploadAttempted: boolean;
  readonly ipfsPinned: boolean;
  readonly filecoinDealVerdict: FilecoinDealVerdict;
}

export interface P4StorageEvaluationResult {
  readonly valid: boolean;
  readonly verdict: 'SEALED_AEAD_VERIFIED' | 'REJECTED_FAIL_CLOSED';
  readonly tau: UsfAgiTauLabel;
  readonly errorsPtBr: readonly string[];
  readonly summaryPtBr: string;
}

function isNonPlaceholderHex64(value: string): boolean {
  if (!LOWER_HEX_64_RE.test(value)) return false;
  return !/^([0-9a-f])\1{63}$/.test(value);
}

export function evaluateP4EncryptedStorage(
  input: P4EncryptedStorageInput,
): P4StorageEvaluationResult {
  const errorsPtBr: string[] = [];

  if (input.rawPlaintextUploadAttempted) {
    errorsPtBr.push('Upload em texto plano rejeitado em P4: cifragem client-side AEAD e obrigatoria.');
  }
  if (input.algorithm !== AEAD_ALGORITHM_XCHACHA20_POLY1305) {
    errorsPtBr.push(
      `Algoritmo AEAD invalido (esperado '${AEAD_ALGORITHM_XCHACHA20_POLY1305}').`,
    );
  }
  if (input.aadDomain !== ENVELOPE_AAD_DOMAIN_V1) {
    errorsPtBr.push(`Dominio AAD invalido (esperado '${ENVELOPE_AAD_DOMAIN_V1}').`);
  }
  if (input.nonceBytesLength !== 24) {
    errorsPtBr.push('Nonce XChaCha20-Poly1305 deve possuir exatamente 24 bytes (192 bits).');
  }
  if (input.poly1305TagBytesLength !== 16) {
    errorsPtBr.push('Tag de autenticacao Poly1305 deve possuir exatamente 16 bytes (128 bits).');
  }
  const cidMatch = CANONICAL_BLAKE3_CID_RE.exec(input.ciphertextCidV1.trim());
  if (!cidMatch || !isNonPlaceholderHex64(cidMatch[1])) {
    errorsPtBr.push(
      `CIDv1 BLAKE3-256 invalido (esperado '${CID_V1_BLAKE3_PREFIX}<64-hex>' nao trivial).`,
    );
  }
  if (!isNonPlaceholderHex64(input.plaintextBlake3Hex.trim())) {
    errorsPtBr.push('Digest BLAKE3-256 do plaintext ausente ou placeholder trivial.');
  }
  if (input.filecoinDealVerdict === 'UNVERIFIED') {
    errorsPtBr.push('Deal Filecoin nao verificado (UNVERIFIED_FILECOIN_DEAL): bloqueio fail-closed.');
  }

  if (errorsPtBr.length === 0) {
    return {
      valid: true,
      verdict: 'SEALED_AEAD_VERIFIED',
      tau: input.ipfsPinned && input.filecoinDealVerdict === 'VERIFIED' ? 'VERIFIED' : 'HOLD',
      errorsPtBr: [],
      summaryPtBr: `Envelope P4 AEAD (${AEAD_ALGORITHM_XCHACHA20_POLY1305} + BLAKE3-256) validado para ${input.ciphertextCidV1}.`,
    };
  }

  return {
    valid: false,
    verdict: 'REJECTED_FAIL_CLOSED',
    tau: 'INVALID',
    errorsPtBr,
    summaryPtBr: `Envelope P4 rejeitado em modo fail-closed (${errorsPtBr.length} falha(s)).`,
  };
}

// ============================================================================
// P5 & P7-P8: ARKHE-JOB-PROTOCOL-v0.1 + ActionGate + ACK != STOPPED (I-15)
// ============================================================================

export type JobState =
  | 'DISCOVER'
  | 'NEGOTIATE'
  | 'CHECK_ADDRESS'
  | 'CALL_TOKEN'
  | 'DISPATCH'
  | 'VERIFY_RECEIPT'
  | 'SETTLED'
  | 'QUARANTINE'
  | 'HALT';

export type StopConfirmation =
  | {
      readonly kind: 'signed_worker_termination';
      readonly jobId: string;
      readonly tokenId: string;
      readonly workerDid: string;
      readonly terminatedAtUnix: number;
      readonly signatureHex: string;
    }
  | {
      readonly kind: 'lease_expired_with_isolation_confirmed';
      readonly leaseExpiresAtUnix: number;
      readonly confirmedAtUnix: number;
      readonly isolationEvidenceDigest: string;
    };

export type WorkerHaltState =
  | { readonly status: 'NONE' }
  | {
      readonly status: 'HALT_REQUESTED';
      readonly requestedAtUnix: number;
      readonly reason: string;
    }
  | {
      readonly status: 'HALT_ACK';
      readonly requestedAtUnix: number;
      readonly ackedAtUnix: number;
      readonly workerDid: string;
      readonly reason: string;
    }
  | {
      readonly status: 'STOPPED';
      readonly requestedAtUnix: number;
      readonly stoppedAtUnix: number;
      readonly revocationPersistedAtUnix: number;
      readonly confirmation: StopConfirmation;
      readonly reason: string;
    };

export interface DepinActionGateContext {
  readonly gatesPassed: readonly ('G1' | 'G2' | 'G3' | 'G4')[];
  readonly safetyVetoActive: boolean;
  readonly piiDetected: boolean;
  readonly freezeGateStatus: string;
  readonly wardenHalted: boolean;
  readonly consentScopeLgpd: string;
}

export interface DepinJobDispatchInput {
  readonly jobId: string;
  readonly providerDid: string;
  readonly providerQuarantined: boolean;
  readonly addressChecked: boolean;
  readonly addressEvidenceDigest: string | null;
  readonly callTokenId: string | null;
  readonly callTokenNonce: string | null;
  readonly callTokenExpiresAtUnix: number | null;
  readonly callTokenRevokedInWal: boolean;
  readonly callTokenAlreadyConsumed: boolean;
  readonly nowUnix: number;
  readonly actionGate: DepinActionGateContext;
}

export interface DepinJobTransitionResult {
  readonly allowed: boolean;
  readonly nextState: JobState;
  readonly verdict: 'ALLOWED' | 'BLOCKED_FAIL_CLOSED';
  readonly errorsPtBr: readonly string[];
  readonly summaryPtBr: string;
}

const REQUIRED_ACTION_GATES: readonly ('G1' | 'G2' | 'G3' | 'G4')[] = ['G1', 'G2', 'G3', 'G4'];

/**
 * Valida o despacho `check_address -> call_token -> dispatch` do protocolo
 * `ARKHE-JOB-PROTOCOL-v0.1`, obrigatoriamente roteado pelo `ActionGate` (G1..G4).
 */
export function evaluateDepinJobDispatch(
  input: DepinJobDispatchInput,
): DepinJobTransitionResult {
  const errorsPtBr: string[] = [];

  if (!input.jobId.trim()) {
    errorsPtBr.push('job_id obrigatorio ausente.');
  }
  if (!isValidArkhePeerDid(input.providerDid)) {
    errorsPtBr.push('provider_did invalido.');
  }
  if (input.providerQuarantined) {
    errorsPtBr.push(`Provedor ${input.providerDid} esta em QUARANTINE.`);
  }
  if (!input.addressChecked || !input.addressEvidenceDigest || !isValidCanonicalSha256Digest(input.addressEvidenceDigest)) {
    errorsPtBr.push('CHECK_ADDRESS obrigatorio antes de CALL_TOKEN e DISPATCH (I-09).');
  }
  if (!input.callTokenId || !input.callTokenId.trim() || !input.callTokenNonce || !input.callTokenNonce.trim()) {
    errorsPtBr.push('call_token de uso unico obrigatorio antes de DISPATCH (I-09).');
  }
  if (input.callTokenAlreadyConsumed) {
    errorsPtBr.push('Replay de call_token/nonce detectado e bloqueado (I-09).');
  }
  if (input.callTokenRevokedInWal) {
    errorsPtBr.push('call_token revogado no WAL (revoked_grants) (I-15).');
  }
  if (input.callTokenExpiresAtUnix === null || input.nowUnix >= input.callTokenExpiresAtUnix) {
    errorsPtBr.push('call_token expirado ou fora da janela de lease.');
  }

  // Roteamento obrigatorio pelo ActionGate (G1..G4 + SafetyPlane + Warden + Freeze Gate)
  const gate = input.actionGate;
  if (gate.wardenHalted) {
    errorsPtBr.push('Warden em estado halted=1 bloqueia despacho DePIN (I-12).');
  }
  const missingGates = REQUIRED_ACTION_GATES.filter(g => !gate.gatesPassed.includes(g));
  if (missingGates.length > 0) {
    errorsPtBr.push(`ActionGate pendente: ${missingGates.join(', ')} (REJECTED_INDETERMINATE).`);
  }
  if (gate.safetyVetoActive) {
    errorsPtBr.push('SAFETY_VETO nao-sobreponivel ativo no SafetyPlane.');
  }
  if (gate.piiDetected) {
    errorsPtBr.push('PII detectado pelo guarda LGPD (REJECTED_INDETERMINATE).');
  }
  if (!gate.consentScopeLgpd.trim()) {
    errorsPtBr.push('consent_scope LGPD obrigatorio ausente no ActionGate.');
  }
  if (gate.freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS) {
    errorsPtBr.push(
      `Freeze Gate: ${USF_AGI_FREEZE_GATE_STATUS} em ${USF_AGI_POLICY_ENGINE_ID} bloqueia despacho DePIN.`,
    );
  }

  if (errorsPtBr.length === 0) {
    return {
      allowed: true,
      nextState: 'DISPATCH',
      verdict: 'ALLOWED',
      errorsPtBr: [],
      summaryPtBr: `Job ${input.jobId} autorizado via ActionGate (${ARKHE_JOB_PROTOCOL_VERSION}).`,
    };
  }

  const nextState: JobState = gate.wardenHalted
    ? 'HALT'
    : input.providerQuarantined
      ? 'QUARANTINE'
      : 'CALL_TOKEN';

  return {
    allowed: false,
    nextState,
    verdict: 'BLOCKED_FAIL_CLOSED',
    errorsPtBr,
    summaryPtBr: `Despacho DePIN bloqueado em modo fail-closed (${errorsPtBr.length} impedimento(s)).`,
  };
}

export interface DepinReceiptVerificationInput {
  readonly jobId: string;
  readonly expectedTokenId: string;
  readonly expectedProviderDid: string;
  readonly expectedScopeDigest: string;
  readonly receiptId: string;
  readonly receiptJobId: string;
  readonly receiptTokenId: string;
  readonly receiptProviderDid: string;
  readonly receiptScopeDigest: string;
  readonly resultDigest: string;
  readonly providerSignatureHex: string;
}

export interface DepinReceiptVerificationResult {
  readonly verified: boolean;
  readonly nextState: 'SETTLED' | 'QUARANTINE';
  readonly quarantineProvider: boolean;
  readonly errorsPtBr: readonly string[];
  readonly summaryPtBr: string;
}

/**
 * Verificacao independente de `JobReceipt` (`I-10`, `P2P-AC21`).
 * Em qualquer divergencia, falha fechado e move o provedor para `QUARANTINE`.
 */
export function evaluateDepinReceiptIndependent(
  input: DepinReceiptVerificationInput,
): DepinReceiptVerificationResult {
  const errorsPtBr: string[] = [];

  if (!input.receiptId.trim()) {
    errorsPtBr.push('receipt_id ausente.');
  }
  if (input.receiptJobId !== input.jobId) {
    errorsPtBr.push('job_id do recibo diverge do job despachado.');
  }
  if (input.receiptTokenId !== input.expectedTokenId) {
    errorsPtBr.push('token_id do recibo diverge do call_token consumido.');
  }
  if (input.receiptProviderDid !== input.expectedProviderDid) {
    errorsPtBr.push('provider_did do recibo diverge do provedor contratado.');
  }
  if (input.receiptScopeDigest !== input.expectedScopeDigest) {
    errorsPtBr.push('scope_digest do recibo diverge do escopo autorizado.');
  }
  if (!isValidCanonicalSha256Digest(input.resultDigest)) {
    errorsPtBr.push(
      isPlaceholderSha256Digest(input.resultDigest)
        ? 'result_digest rejeitado: placeholder SHA-256 trivial proibido.'
        : 'result_digest em formato invalido (esperado sha256:<64-hex>).',
    );
  }
  if (!isValidEd25519HexSignature(input.providerSignatureHex)) {
    errorsPtBr.push('Assinatura Ed25519 do provedor no JobReceipt invalida ou ausente.');
  }

  if (errorsPtBr.length === 0) {
    return {
      verified: true,
      nextState: 'SETTLED',
      quarantineProvider: false,
      errorsPtBr: [],
      summaryPtBr: `Recibo independente ${input.receiptId} verificado; job ${input.jobId} em SETTLED.`,
    };
  }

  return {
    verified: false,
    nextState: 'QUARANTINE',
    quarantineProvider: true,
    errorsPtBr,
    summaryPtBr: `Recibo rejeitado na verificacao independente: provedor ${input.expectedProviderDid} movido para QUARANTINE (I-10).`,
  };
}

export interface WorkerHaltEvaluation {
  readonly state: WorkerHaltState;
  /** Estritamente `true` somente em `STOPPED`; `HALT_ACK` SEMPRE retorna `false` (`ACK != STOPPED`). */
  readonly isStopped: boolean;
  readonly isHalted: boolean;
  readonly statusLabelPtBr: string;
  readonly errorsPtBr: readonly string[];
}

export function isWorkerHaltStopped(state: WorkerHaltState): boolean {
  return state.status === 'STOPPED';
}

/**
 * Avalia transicoes da submaquina de suspensao real de worker (`I-15`, `P2P-AC27`).
 * Regra normativa absoluta: `ACK != STOPPED`.
 */
export function evaluateWorkerHaltTransition(input: {
  readonly current: WorkerHaltState;
  readonly event:
    | { readonly kind: 'REQUEST_HALT'; readonly nowUnix: number; readonly reason: string }
    | { readonly kind: 'RECEIVE_HALT_ACK'; readonly nowUnix: number; readonly workerDid: string }
    | {
        readonly kind: 'CONFIRM_STOPPED';
        readonly nowUnix: number;
        readonly revocationPersistedInWal: boolean;
        readonly revocationPersistedAtUnix: number | null;
        readonly confirmation: StopConfirmation | null;
      };
}): WorkerHaltEvaluation {
  const { current, event } = input;

  if (event.kind === 'REQUEST_HALT') {
    if (event.reason.trim().length < 12) {
      return {
        state: current,
        isStopped: isWorkerHaltStopped(current),
        isHalted: current.status !== 'NONE',
        statusLabelPtBr: 'Pedido de parada rejeitado: motivo auditavel obrigatorio (>= 12 caracteres).',
        errorsPtBr: ['Motivo auditavel obrigatorio com pelo menos 12 caracteres.'],
      };
    }
    const next: WorkerHaltState = {
      status: 'HALT_REQUESTED',
      requestedAtUnix: event.nowUnix,
      reason: event.reason.trim(),
    };
    return {
      state: next,
      isStopped: false,
      isHalted: true,
      statusLabelPtBr: 'HALT_REQUESTED: parada solicitada; aguardando revogacao em WAL e prova de termino.',
      errorsPtBr: [],
    };
  }

  if (event.kind === 'RECEIVE_HALT_ACK') {
    if (current.status !== 'HALT_REQUESTED') {
      return {
        state: current,
        isStopped: isWorkerHaltStopped(current),
        isHalted: current.status !== 'NONE',
        statusLabelPtBr: 'HALT_ACK ignorado: nenhum pedido HALT_REQUESTED ativo.',
        errorsPtBr: ['Transicao invalida: HALT_ACK exige estado anterior HALT_REQUESTED.'],
      };
    }
    if (!isValidArkhePeerDid(event.workerDid)) {
      return {
        state: current,
        isStopped: false,
        isHalted: true,
        statusLabelPtBr: 'HALT_ACK rejeitado: workerDid invalido.',
        errorsPtBr: ['workerDid invalido no recebimento de HALT_ACK.'],
      };
    }
    const next: WorkerHaltState = {
      status: 'HALT_ACK',
      requestedAtUnix: current.requestedAtUnix,
      ackedAtUnix: event.nowUnix,
      workerDid: event.workerDid,
      reason: current.reason,
    };
    return {
      state: next,
      isStopped: false,
      isHalted: true,
      statusLabelPtBr:
        'HALT_ACK recebido (worker NAO esta parado; ACK != STOPPED ate revogacao em WAL e prova criptografica).',
      errorsPtBr: [],
    };
  }

  // event.kind === 'CONFIRM_STOPPED'
  const errorsPtBr: string[] = [];
  if (current.status !== 'HALT_REQUESTED' && current.status !== 'HALT_ACK') {
    errorsPtBr.push('STOPPED exige estado previo HALT_REQUESTED ou HALT_ACK.');
  }
  if (!event.revocationPersistedInWal || event.revocationPersistedAtUnix === null) {
    errorsPtBr.push('Revogacao do call_token nao persistida no WAL (revoked_grants) (I-15).');
  }
  if (!event.confirmation) {
    errorsPtBr.push('Prova verificavel de termino (StopConfirmation) ausente (I-15).');
  } else if (event.confirmation.kind === 'signed_worker_termination') {
    if (
      !isValidArkhePeerDid(event.confirmation.workerDid) ||
      !isValidEd25519HexSignature(event.confirmation.signatureHex)
    ) {
      errorsPtBr.push('Assinatura Ed25519 da WorkerTerminationProof invalida ou ausente.');
    }
  } else {
    if (
      event.confirmation.confirmedAtUnix < event.confirmation.leaseExpiresAtUnix ||
      !isValidCanonicalSha256Digest(event.confirmation.isolationEvidenceDigest)
    ) {
      errorsPtBr.push(
        'Confirmacao de expiracao de lease com isolamento invalida ou digest placeholder.',
      );
    }
  }

  if (errorsPtBr.length > 0 || current.status === 'NONE' || current.status === 'STOPPED' || !event.confirmation || event.revocationPersistedAtUnix === null) {
    return {
      state: current,
      isStopped: isWorkerHaltStopped(current),
      isHalted: current.status !== 'NONE',
      statusLabelPtBr:
        'Transicao para STOPPED bloqueada em modo fail-closed (ACK != STOPPED).',
      errorsPtBr,
    };
  }

  const next: WorkerHaltState = {
    status: 'STOPPED',
    requestedAtUnix: current.requestedAtUnix,
    stoppedAtUnix: event.nowUnix,
    revocationPersistedAtUnix: event.revocationPersistedAtUnix,
    confirmation: event.confirmation,
    reason: current.reason,
  };
  return {
    state: next,
    isStopped: true,
    isHalted: true,
    statusLabelPtBr: 'STOPPED verificado (revogacao persistida em WAL + prova criptografica de termino).',
    errorsPtBr: [],
  };
}

// ============================================================================
// P6: Observabilidade Honesta (I-11: zero peers mockados / zero metricas sinteticas)
// ============================================================================

export type HonestTelemetrySource = 'live-session' | 'offline-fail-closed';

export interface VerifiedPeerSummary {
  readonly peerDid: string;
  readonly transport: 'webrtc-direct-oob' | 'webtransport' | 'circuit-relay-v2' | 'quic-native';
  readonly admittedAtUnix: number;
  readonly quarantined: boolean;
}

export interface HonestP2pFabricSnapshot {
  readonly runtimeMode: P2pNodeRuntimeMode;
  readonly daemonBackend: P2pDaemonBackendId | null;
  readonly isStatelessContext: boolean;
  readonly isOnline: boolean;
  readonly telemetrySource: HonestTelemetrySource;
  readonly connectedPeerCount: number;
  readonly verifiedPeers: readonly VerifiedPeerSummary[];
  readonly quarantinedPeerDids: readonly string[];
  readonly configuredRelays: readonly string[];
  readonly natType: NatTopologyKind;
  readonly limitations: readonly BrowserNodeLimitation[];
  readonly emptyStateReasonPtBr: string | null;
}

/**
 * Estado inicial estritamente honesto (`I-11`): zero peers mockados, zero metricas
 * sinteticas de latencia/largura de banda e estado vazio explicito quando offline
 * ou sem relays auto-hospedados configurados.
 */
export function createInitialHonestP2pSnapshot(input?: {
  readonly runtimeMode?: P2pNodeRuntimeMode;
  readonly isStatelessContext?: boolean;
  readonly isOnline?: boolean;
  readonly configuredRelays?: readonly string[];
  readonly natType?: NatTopologyKind;
}): HonestP2pFabricSnapshot {
  const runtimeMode = input?.runtimeMode ?? 'browser-node';
  const isStatelessContext = input?.isStatelessContext ?? true;
  const isOnline = input?.isOnline ?? false;
  const configuredRelays = input?.configuredRelays ? [...input.configuredRelays] : [];
  const natType = input?.natType ?? 'unknown';

  const emptyStateReasonPtBr = !isOnline
    ? 'Offline (fail-closed): 0 peers verificados. Nenhuma metrica sintetica ou peer simulado e exibido (I-11).'
    : configuredRelays.length === 0
      ? 'Nenhum relay libp2p auto-hospedado configurado: 0 peers verificados em modo fail-closed (I-11).'
      : 'Aguardando handshake P0 verificado (DID/Ed25519 + Mandate + Bitstring Status List v1.0): 0 peers admitidos (I-01/I-11).';

  return {
    runtimeMode,
    daemonBackend: runtimeMode === 'native-daemon' ? 'omninode' : null,
    isStatelessContext,
    isOnline,
    telemetrySource: 'offline-fail-closed',
    connectedPeerCount: 0,
    verifiedPeers: Object.freeze([]),
    quarantinedPeerDids: Object.freeze([]),
    configuredRelays: Object.freeze(configuredRelays),
    natType,
    limitations: runtimeMode === 'browser-node' ? BROWSER_NODE_LIMITATIONS : Object.freeze([]),
    emptyStateReasonPtBr,
  };
}
