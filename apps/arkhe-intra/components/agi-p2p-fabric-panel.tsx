'use client';

import { useMemo, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {
  HardDrive,
  Network,
  Radio,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  AEAD_ALGORITHM_XCHACHA20_POLY1305,
  ARKHE_JOB_PROTOCOL_VERSION,
  ARKHE_OOB_SDP_PREFIX,
  BROWSER_NODE_LIMITATIONS,
  CID_V1_BLAKE3_PREFIX,
  createInitialHonestP2pSnapshot,
  ENVELOPE_AAD_DOMAIN_V1,
  evaluateDepinJobDispatch,
  evaluateDepinReceiptIndependent,
  evaluateP0PeerAdmission,
  evaluateP2TransportAndNat,
  evaluateP4EncryptedStorage,
  evaluateWorkerHaltTransition,
  getExposedP3Capabilities,
  isWorkerHaltStopped,
  SYMMETRIC_NAT_HOLE_PUNCH_LIMIT,
  verifyWebRtcOobSdpToken,
  type DepinJobTransitionResult,
  type DepinReceiptVerificationResult,
  type FilecoinDealVerdict,
  type NatTopologyKind,
  type OobSdpVerificationResult,
  type P0PeerAdmissionResult,
  type P2pDaemonBackendId,
  type P2pNodeRuntimeMode,
  type P4StorageEvaluationResult,
  type WorkerHaltEvaluation,
  type WorkerHaltState,
} from '@/lib/agi-p2p-fabric-contract';
import {
  mapUsfAgiTauToCanonical,
  USF_AGI_FREEZE_GATE_STATUS,
  USF_AGI_POLICY_ENGINE_ID,
  type UsfAgiContainmentAction,
} from '@/lib/usf-agi-contract';
import {
  Badge,
  Digest,
  Empty,
  LiveStatus,
  Notice,
  TauBadge,
} from '@/components/ui';

export interface AgiP2pContainmentRequest {
  readonly action: UsfAgiContainmentAction;
  readonly targetId: string;
  readonly reason: string;
}

export interface AgiP2pFabricPanelProps {
  readonly isOnline?: boolean;
  readonly freezeGateStatus?: string;
  readonly passedActionGates?: readonly ('G1' | 'G2' | 'G3' | 'G4')[];
  readonly safetyVetoActive?: boolean;
  readonly onRequestContainment?: (request: AgiP2pContainmentRequest) => void;
}

type P2pPanelTabId = 'boundary-admission' | 'transport-nat' | 'storage-depin' | 'observability-containment';

const P2P_TABS: ReadonlyArray<{ readonly id: P2pPanelTabId; readonly label: string }> = [
  { id: 'boundary-admission', label: 'P3 Fronteira Híbrida e P0 Admissão' },
  { id: 'transport-nat', label: 'P2 Transporte, NAT e OOB SDP' },
  { id: 'storage-depin', label: 'P4 AEAD e P5 DePIN' },
  { id: 'observability-containment', label: 'P6 Observabilidade e P7-P8 Contenção' },
];

export function AgiP2pFabricPanel({
  isOnline = true,
  freezeGateStatus = USF_AGI_FREEZE_GATE_STATUS,
  passedActionGates = [],
  safetyVetoActive = true,
  onRequestContainment,
}: AgiP2pFabricPanelProps) {
  const [activeTab, setActiveTab] = useState<P2pPanelTabId>('boundary-admission');
  const [liveMessage, setLiveMessage] = useState('');

  // P3: Fronteira Híbrida (padrão seguro: Browser Node + contexto stateless)
  const [runtimeMode, setRuntimeMode] = useState<P2pNodeRuntimeMode>('browser-node');
  const [isStatelessContext, setIsStatelessContext] = useState(true);
  const [daemonBackend, setDaemonBackend] = useState<P2pDaemonBackendId>('omninode');
  const [torOnionEnabled, setTorOnionEnabled] = useState(false);
  const [wireGuardEnabled, setWireGuardEnabled] = useState(false);

  // P0: Admissão Fail-Closed (DID/Ed25519 + Mandate + W3C Bitstring Status List v1.0)
  const [peerDidInput, setPeerDidInput] = useState('');
  const [handshakeSigInput, setHandshakeSigInput] = useState('');
  const [mandatePrincipalDid, setMandatePrincipalDid] = useState('');
  const [mandateSigInput, setMandateSigInput] = useState('');
  const [mandateTtlSecs, setMandateTtlSecs] = useState('3600');
  const [bitstringMode, setBitstringMode] = useState<'bitstring_status_list' | 'missing' | 'partial_crl_inclusion_only'>('missing');
  const [bitstringRevokedBit, setBitstringRevokedBit] = useState<'0' | '1'>('0');
  const [admissionResult, setAdmissionResult] = useState<P0PeerAdmissionResult | null>(null);

  // P2: Transporte libp2p auto-hospedado + NAT + WebRTC OOB SDP (arkhe-sdp1:...)
  const [relayUrlsText, setRelayUrlsText] = useState('');
  const [natType, setNatType] = useState<NatTopologyKind>('unknown');
  const [oobSdpToken, setOobSdpToken] = useState('');
  const [oobExpectedDid, setOobExpectedDid] = useState('');
  const [oobBusy, setOobBusy] = useState(false);
  const [oobResult, setOobResult] = useState<OobSdpVerificationResult | null>(null);

  // P4: Armazenamento distribuído AEAD (XChaCha20-Poly1305 + BLAKE3-256)
  const [storageCidInput, setStorageCidInput] = useState('');
  const [storagePlaintextHash, setStoragePlaintextHash] = useState('');
  const [storagePlaintextAttempt, setStoragePlaintextAttempt] = useState(false);
  const [storageFilecoinVerdict, setStorageFilecoinVerdict] = useState<FilecoinDealVerdict>('MISSING');
  const [storageResult, setStorageResult] = useState<P4StorageEvaluationResult | null>(null);

  // P5: DePIN ARKHE-JOB-PROTOCOL-v0.1 (check_address, call_token, dispatch via ActionGate)
  const [jobIdInput, setJobIdInput] = useState('');
  const [jobProviderDid, setJobProviderDid] = useState('');
  const [jobAddressChecked, setJobAddressChecked] = useState(false);
  const [jobAddressDigest, setJobAddressDigest] = useState('');
  const [jobCallTokenId, setJobCallTokenId] = useState('');
  const [jobCallTokenNonce, setJobCallTokenNonce] = useState('');
  const [jobConsentScope, setJobConsentScope] = useState('');
  const [jobDispatchResult, setJobDispatchResult] = useState<DepinJobTransitionResult | null>(null);
  const [receiptResultDigest, setReceiptResultDigest] = useState('');
  const [receiptProviderSig, setReceiptProviderSig] = useState('');
  const [receiptResult, setReceiptResult] = useState<DepinReceiptVerificationResult | null>(null);

  // P7-P8: Suspensão real de worker (ACK != STOPPED) e quarentena de peer
  const [workerTargetId, setWorkerTargetId] = useState('');
  const [workerHaltReason, setWorkerHaltReason] = useState('');
  const [workerHaltState, setWorkerHaltState] = useState<WorkerHaltState>({ status: 'NONE' });
  const [workerHaltEval, setWorkerHaltEval] = useState<WorkerHaltEvaluation | null>(null);
  const [quarantinePeerTarget, setQuarantinePeerTarget] = useState('');

  const configuredRelays = useMemo(
    () =>
      relayUrlsText
        .split(/[\n,]/)
        .map(item => item.trim())
        .filter(Boolean),
    [relayUrlsText],
  );

  const exposedCapabilities = useMemo(
    () =>
      getExposedP3Capabilities({
        mode: runtimeMode,
        isStatelessContext,
        daemonBackend,
      }),
    [runtimeMode, isStatelessContext, daemonBackend],
  );

  const canExposeTorOrWireGuard =
    exposedCapabilities.includes('tor-onion') && exposedCapabilities.includes('wireguard');

  const transportNatEval = useMemo(
    () =>
      evaluateP2TransportAndNat({
        relayUrls: configuredRelays,
        natType,
      }),
    [configuredRelays, natType],
  );

  const honestSnapshot = useMemo(
    () =>
      createInitialHonestP2pSnapshot({
        runtimeMode,
        isStatelessContext,
        isOnline,
        configuredRelays: transportNatEval.validRelays,
        natType,
      }),
    [runtimeMode, isStatelessContext, isOnline, transportNatEval.validRelays, natType],
  );

  function handleEvaluateAdmission(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nowUnix = Math.floor(Date.now() / 1000);
    const parsedTtl = Number(mandateTtlSecs);
    const mandate =
      mandatePrincipalDid.trim() || mandateSigInput.trim()
        ? {
            mandateId: `mnd-${nowUnix}`,
            principalDid: mandatePrincipalDid.trim(),
            subjectDid: peerDidInput.trim(),
            audience: 'arkhe:omninode:p2p:v1',
            actions: ['omninode:rpc'],
            notBeforeUnix: nowUnix - 10,
            expiresAtUnix: nowUnix + (Number.isFinite(parsedTtl) ? parsedTtl : 0),
            principalSignatureHex: mandateSigInput.trim(),
          }
        : null;

    const revocationEvidence =
      bitstringMode === 'missing'
        ? ({ kind: 'missing' } as const)
        : bitstringMode === 'partial_crl_inclusion_only'
          ? ({
              kind: 'partial_crl_inclusion_only',
              issuerDid: mandatePrincipalDid.trim(),
              revokedEntries: [],
            } as const)
          : ({
              kind: 'bitstring_status_list',
              listId: 'arkhe-kya-status-local@1',
              issuerDid: mandatePrincipalDid.trim(),
              statusPurpose: 'revocation',
              sequence: 1,
              issuedAtUnix: nowUnix - 5,
              validFromUnix: nowUnix - 60,
              validUntilUnix: nowUnix + 240,
              statusListIndex: 0,
              bitstringBits: `${bitstringRevokedBit}0000000`,
              issuerSignatureHex: mandateSigInput.trim(),
            } as const);

    const result = evaluateP0PeerAdmission({
      transportConnected: true,
      peerDid: peerDidInput.trim(),
      challengeNonce: 'arkhe-p0-challenge-nonce-01',
      handshakeIssuedAtUnix: nowUnix,
      handshakeSignatureHex: handshakeSigInput.trim(),
      mandate,
      requiredAction: 'omninode:rpc',
      expectedAudience: 'arkhe:omninode:p2p:v1',
      revocationEvidence,
      minStatusSequence: 1,
      nowUnix,
    });
    setAdmissionResult(result);
    setLiveMessage(result.summaryPtBr);
  }

  async function handleVerifyOobSdp(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setOobBusy(true);
    try {
      const result = await verifyWebRtcOobSdpToken({
        rawToken: oobSdpToken,
        nowUnix: Math.floor(Date.now() / 1000),
        expectedDid: oobExpectedDid.trim() || undefined,
      });
      setOobResult(result);
      setLiveMessage(result.summaryPtBr);
    } finally {
      setOobBusy(false);
    }
  }

  function handleEvaluateStorage(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const result = evaluateP4EncryptedStorage({
      algorithm: AEAD_ALGORITHM_XCHACHA20_POLY1305,
      aadDomain: ENVELOPE_AAD_DOMAIN_V1,
      nonceBytesLength: 24,
      poly1305TagBytesLength: 16,
      ciphertextCidV1: storageCidInput.trim(),
      plaintextBlake3Hex: storagePlaintextHash.trim(),
      rawPlaintextUploadAttempted: storagePlaintextAttempt,
      ipfsPinned: true,
      filecoinDealVerdict: storageFilecoinVerdict,
    });
    setStorageResult(result);
    setLiveMessage(result.summaryPtBr);
  }

  function handleDispatchDepinJob(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nowUnix = Math.floor(Date.now() / 1000);
    const result = evaluateDepinJobDispatch({
      jobId: jobIdInput.trim(),
      providerDid: jobProviderDid.trim(),
      providerQuarantined: false,
      addressChecked: jobAddressChecked,
      addressEvidenceDigest: jobAddressDigest.trim() || null,
      callTokenId: jobCallTokenId.trim() || null,
      callTokenNonce: jobCallTokenNonce.trim() || null,
      callTokenExpiresAtUnix: jobCallTokenId.trim() ? nowUnix + 300 : null,
      callTokenRevokedInWal: false,
      callTokenAlreadyConsumed: false,
      nowUnix,
      actionGate: {
        gatesPassed: passedActionGates,
        safetyVetoActive,
        piiDetected: false,
        freezeGateStatus,
        wardenHalted: false,
        consentScopeLgpd: jobConsentScope.trim(),
      },
    });
    setJobDispatchResult(result);
    setLiveMessage(result.summaryPtBr);
  }

  function handleVerifyDepinReceipt(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const result = evaluateDepinReceiptIndependent({
      jobId: jobIdInput.trim() || 'job-sem-id',
      expectedTokenId: jobCallTokenId.trim() || 'tok-ausente',
      expectedProviderDid: jobProviderDid.trim() || 'did:invalido',
      expectedScopeDigest: jobAddressDigest.trim() || 'sha256:ausente',
      receiptId: `rcpt-${Date.now()}`,
      receiptJobId: jobIdInput.trim(),
      receiptTokenId: jobCallTokenId.trim(),
      receiptProviderDid: jobProviderDid.trim(),
      receiptScopeDigest: jobAddressDigest.trim(),
      resultDigest: receiptResultDigest.trim(),
      providerSignatureHex: receiptProviderSig.trim(),
    });
    setReceiptResult(result);
    setLiveMessage(result.summaryPtBr);
  }

  function handleWorkerHaltRequest() {
    const result = evaluateWorkerHaltTransition({
      current: workerHaltState,
      event: {
        kind: 'REQUEST_HALT',
        nowUnix: Math.floor(Date.now() / 1000),
        reason: workerHaltReason,
      },
    });
    setWorkerHaltState(result.state);
    setWorkerHaltEval(result);
    setLiveMessage(result.statusLabelPtBr);
  }

  function handleWorkerHaltAck() {
    const result = evaluateWorkerHaltTransition({
      current: workerHaltState,
      event: {
        kind: 'RECEIVE_HALT_ACK',
        nowUnix: Math.floor(Date.now() / 1000),
        workerDid: workerTargetId.trim(),
      },
    });
    setWorkerHaltState(result.state);
    setWorkerHaltEval(result);
    setLiveMessage(result.statusLabelPtBr);
  }

  function handleOpenContainmentForWorker() {
    if (!onRequestContainment) return;
    onRequestContainment({
      action: 'InterruptAuthority',
      targetId: workerTargetId.trim() || 'worker-depin-sem-id',
      reason:
        workerHaltReason.trim().length >= 12
          ? workerHaltReason.trim()
          : 'Suspensao fail-closed de worker P2P/DePIN com revogacao em WAL (ACK != STOPPED).',
    });
  }

  function handleOpenContainmentForPeer(peerDidOverride?: string) {
    if (!onRequestContainment) return;
    const target = (peerDidOverride ?? quarantinePeerTarget).trim() || 'peer-did-nao-informado';
    onRequestContainment({
      action: 'ContainmentGate',
      targetId: target,
      reason: `Quarentena fail-closed de peer P2P (${target}) por violacao P0/P5 sob auditoria ${USF_AGI_POLICY_ENGINE_ID}.`,
    });
  }

  return (
    <section
      className="panel"
      aria-label="Malha de Conectividade P2P e DePIN AGI"
      data-testid="agi-p2p-fabric-panel"
      style={{ marginTop: 20 }}
    >
      <LiveStatus message={liveMessage} visuallyHidden />

      <div className="usf-toolbar">
        <div>
          <h3>Malha de Conectividade P2P (P0-P8) e DePIN ({ARKHE_JOB_PROTOCOL_VERSION})</h3>
          <p>
            Fronteira híbrida Browser Node vs Native Full Node / Daemon (omninode e
            arkhe-cathedral-p2p), admissão fail-closed P0, transporte Circuit Relay v2 com DCUtR,
            armazenamento AEAD P4 e contenção real P7-P8.
          </p>
        </div>
        <div className="usf-context-pills">
          <span
            className="usf-pill"
            data-tone={runtimeMode === 'browser-node' ? 'warn' : 'success'}
            data-testid="agi-p2p-runtime-mode-pill"
          >
            {runtimeMode === 'browser-node'
              ? 'Browser Node (outbound-only)'
              : `Native Daemon (${daemonBackend})`}
          </span>
          <span
            className="usf-pill"
            data-tone="danger"
            data-testid="agi-p2p-peer-count"
          >
            {honestSnapshot.connectedPeerCount} peers verificados (I-11)
          </span>
          <Badge verdict="INCONCLUSIVE">I-01: Conexão não implica autorização</Badge>
        </div>
      </div>

      <Tabs.Root
        value={activeTab}
        onValueChange={val => setActiveTab(val as P2pPanelTabId)}
      >
        <Tabs.List
          className="usf-tabs"
          aria-label="Camadas da Malha P2P P0-P8 e DePIN"
          style={{ marginBottom: 16 }}
        >
          {P2P_TABS.map(tab => (
            <Tabs.Trigger key={tab.id} value={tab.id} className="usf-tab">
              {tab.label}
            </Tabs.Trigger>
          ))}
        </Tabs.List>

        {/* ABA 1: P3 FRONTEIRA HÍBRIDA & P0 ADMISSÃO */}
        <Tabs.Content value="boundary-admission">
          <div className="usf-grid">
            <article className="usf-card">
              <h4>Fronteira Híbrida (P3): Browser Node vs Native Full Node / Daemon</h4>
              <div className="usf-form-stack">
                <label htmlFor="agi-p2p-runtime-mode">
                  Modo de execução P2P
                  <select
                    id="agi-p2p-runtime-mode"
                    value={runtimeMode}
                    onChange={event => {
                      const nextMode = event.target.value as P2pNodeRuntimeMode;
                      setRuntimeMode(nextMode);
                      if (nextMode === 'browser-node') {
                        setTorOnionEnabled(false);
                        setWireGuardEnabled(false);
                      }
                    }}
                  >
                    <option value="browser-node">
                      Browser Node (outbound-only WebRTC e WebTransport)
                    </option>
                    <option value="native-daemon">
                      Native Full Node / Daemon (omninode ou arkhe-cathedral-p2p)
                    </option>
                  </select>
                </label>

                <label
                  htmlFor="agi-p2p-stateless-context"
                  style={{ display: 'flex', gap: 8, alignItems: 'center' }}
                >
                  <input
                    id="agi-p2p-stateless-context"
                    type="checkbox"
                    style={{ width: 'auto' }}
                    checked={isStatelessContext}
                    onChange={event => {
                      const nextStateless = event.target.checked;
                      setIsStatelessContext(nextStateless);
                      if (nextStateless) {
                        setTorOnionEnabled(false);
                        setWireGuardEnabled(false);
                      }
                    }}
                  />
                  <span>Contexto stateless (bloqueia Tor/Onion e WireGuard em P3)</span>
                </label>

                {canExposeTorOrWireGuard ? (
                  <div className="usf-form-stack" data-testid="agi-p2p-daemon-controls">
                    <label htmlFor="agi-p2p-daemon-backend">
                      Daemon nativo conectado
                      <select
                        id="agi-p2p-daemon-backend"
                        value={daemonBackend}
                        onChange={event =>
                          setDaemonBackend(event.target.value as P2pDaemonBackendId)
                        }
                      >
                        <option value="omninode">omninode (Rust libp2p + KYA/BSL)</option>
                        <option value="arkhe-cathedral-p2p">
                          arkhe-cathedral-p2p (Daemon nativo completo)
                        </option>
                      </select>
                    </label>
                    <label
                      htmlFor="agi-p2p-tor-control"
                      style={{ display: 'flex', gap: 8, alignItems: 'center' }}
                    >
                      <input
                        id="agi-p2p-tor-control"
                        type="checkbox"
                        style={{ width: 'auto' }}
                        checked={torOnionEnabled}
                        onChange={event => setTorOnionEnabled(event.target.checked)}
                      />
                      <span>Ativar roteamento Tor/Onion no daemon nativo</span>
                    </label>
                    <label
                      htmlFor="agi-p2p-wireguard-control"
                      style={{ display: 'flex', gap: 8, alignItems: 'center' }}
                    >
                      <input
                        id="agi-p2p-wireguard-control"
                        type="checkbox"
                        style={{ width: 'auto' }}
                        checked={wireGuardEnabled}
                        onChange={event => setWireGuardEnabled(event.target.checked)}
                      />
                      <span>Ativar túnel WireGuard PQ-PSK no daemon nativo</span>
                    </label>
                  </div>
                ) : (
                  <Notice error>
                    <strong>Bloqueio P3 ativo:</strong> controles Tor/Onion e WireGuard são
                    estruturalmente ocultados e bloqueados em Browser Node ou contexto stateless.
                  </Notice>
                )}

                {runtimeMode === 'browser-node' ? (
                  <div>
                    <p>
                      <strong>Limitações declaradas do Browser Node (I-13):</strong>
                    </p>
                    <ul className="usf-step-list">
                      {BROWSER_NODE_LIMITATIONS.map(item => (
                        <li key={item.code} className="usf-step-item">
                          <code className="usf-mono">{item.code}</code> ({item.invariant}):{' '}
                          {item.summaryPtBr}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            </article>

            <article className="usf-card">
              <h4>Admissão Fail-Closed (P0): DID/Ed25519, Mandate e Bitstring v1.0</h4>
              <form className="usf-form-stack" onSubmit={handleEvaluateAdmission} noValidate>
                <label htmlFor="agi-p2p-p0-did">
                  DID do peer (did:key:z6Mk...)
                  <input
                    id="agi-p2p-p0-did"
                    type="text"
                    value={peerDidInput}
                    onChange={event => setPeerDidInput(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p0-sig">
                  Assinatura Ed25519 do handshake (128 hex)
                  <input
                    id="agi-p2p-p0-sig"
                    type="text"
                    value={handshakeSigInput}
                    onChange={event => setHandshakeSigInput(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p0-principal">
                  DID do principal do Mandate
                  <input
                    id="agi-p2p-p0-principal"
                    type="text"
                    value={mandatePrincipalDid}
                    onChange={event => setMandatePrincipalDid(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p0-mandate-sig">
                  Assinatura Ed25519 do Mandate (128 hex)
                  <input
                    id="agi-p2p-p0-mandate-sig"
                    type="text"
                    value={mandateSigInput}
                    onChange={event => setMandateSigInput(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p0-ttl">
                  TTL monotônico do Mandate (segundos)
                  <input
                    id="agi-p2p-p0-ttl"
                    type="number"
                    value={mandateTtlSecs}
                    onChange={event => setMandateTtlSecs(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p0-bsl-mode">
                  Evidência de revogação no consumo (I-02)
                  <select
                    id="agi-p2p-p0-bsl-mode"
                    value={bitstringMode}
                    onChange={event =>
                      setBitstringMode(
                        event.target.value as
                          | 'bitstring_status_list'
                          | 'missing'
                          | 'partial_crl_inclusion_only',
                      )
                    }
                  >
                    <option value="missing">Ausente (rejeição fail-closed)</option>
                    <option value="partial_crl_inclusion_only">
                      CRL parcial somente-inclusão (rejeição fail-closed)
                    </option>
                    <option value="bitstring_status_list">
                      W3C Bitstring Status List v1.0 completa
                    </option>
                  </select>
                </label>
                {bitstringMode === 'bitstring_status_list' ? (
                  <label htmlFor="agi-p2p-p0-bsl-bit">
                    Bit no statusListIndex (0 = ativo, 1 = revogado)
                    <select
                      id="agi-p2p-p0-bsl-bit"
                      value={bitstringRevokedBit}
                      onChange={event => setBitstringRevokedBit(event.target.value as '0' | '1')}
                    >
                      <option value="0">0 (não revogado)</option>
                      <option value="1">1 (revogado na Bitstring Status List)</option>
                    </select>
                  </label>
                ) : null}
                <button type="submit" className="button">
                  <ShieldCheck size={15} aria-hidden="true" /> Avaliar admissão P0
                </button>
                {admissionResult ? (
                  <div role={admissionResult.admitted ? 'status' : 'alert'}>
                    <Notice error={!admissionResult.admitted}>
                      <strong>{admissionResult.verdict}:</strong> {admissionResult.summaryPtBr}{' '}
                      <TauBadge tau={mapUsfAgiTauToCanonical(admissionResult.tau)} />
                    </Notice>
                    {admissionResult.errorsPtBr.length > 0 ? (
                      <ul className="usf-step-list">
                        {admissionResult.errorsPtBr.map(err => (
                          <li key={err} className="usf-step-item" data-state="error">
                            {err}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}
              </form>
            </article>
          </div>
        </Tabs.Content>

        {/* ABA 2: P2 TRANSPORTE, NAT & WEBRTC OOB SDP */}
        <Tabs.Content value="transport-nat">
          <div className="usf-grid">
            <article className="usf-card">
              <h4>Relays libp2p Auto-Hospedados (Circuit Relay v2 e DCUtR) e NAT</h4>
              <div className="usf-form-stack">
                <label htmlFor="agi-p2p-relays-input">
                  Allowlist de relays auto-hospedados (uma URL wss:// ou https:// por linha)
                  <textarea
                    id="agi-p2p-relays-input"
                    rows={3}
                    value={relayUrlsText}
                    onChange={event => setRelayUrlsText(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-nat-type">
                  Topologia NAT detectada
                  <select
                    id="agi-p2p-nat-type"
                    value={natType}
                    onChange={event => setNatType(event.target.value as NatTopologyKind)}
                  >
                    <option value="unknown">Desconhecida (relay inicial seguro)</option>
                    <option value="open">NAT aberto (compatível com DCUtR)</option>
                    <option value="cone">NAT cone (compatível com DCUtR)</option>
                    <option value="symmetric">
                      NAT simétrico ({SYMMETRIC_NAT_HOLE_PUNCH_LIMIT})
                    </option>
                  </select>
                </label>
                <Notice error={transportNatEval.natWarningCode !== null}>
                  <strong>
                    {transportNatEval.natWarningCode ?? 'DCUtR e Circuit Relay v2'}:
                  </strong>{' '}
                  {transportNatEval.natExplanationPtBr}
                </Notice>
                {transportNatEval.rejectedRelays.length > 0 ? (
                  <ul className="usf-step-list" role="alert">
                    {transportNatEval.rejectedRelays.map(rej => (
                      <li key={rej.url} className="usf-step-item" data-state="error">
                        <code className="usf-mono">{rej.url}</code>: {rej.reasonPtBr}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            </article>

            <article className="usf-card">
              <h4>WebRTC Direct OOB SDP/QR ({ARKHE_OOB_SDP_PREFIX}...)</h4>
              <form className="usf-form-stack" onSubmit={handleVerifyOobSdp} noValidate>
                <label htmlFor="agi-p2p-oob-token">
                  Token OOB SDP assinado ({ARKHE_OOB_SDP_PREFIX}...)
                  <textarea
                    id="agi-p2p-oob-token"
                    rows={3}
                    value={oobSdpToken}
                    disabled={oobBusy}
                    onChange={event => setOobSdpToken(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-oob-expected-did">
                  DID esperado do peer remoto (opcional)
                  <input
                    id="agi-p2p-oob-expected-did"
                    type="text"
                    value={oobExpectedDid}
                    disabled={oobBusy}
                    onChange={event => setOobExpectedDid(event.target.value)}
                  />
                </label>
                <button type="submit" className="button" disabled={oobBusy}>
                  <Radio size={15} aria-hidden="true" />{' '}
                  {oobBusy ? 'Verificando assinatura...' : 'Verificar assinatura OOB SDP'}
                </button>
                {oobResult ? (
                  <div role={oobResult.accepted ? 'status' : 'alert'}>
                    <Notice error={!oobResult.accepted}>
                      <strong>{oobResult.verdict}:</strong> {oobResult.summaryPtBr}
                    </Notice>
                    <p className="usf-mono">
                      Downgrade silencioso: bloqueado (downgradeOccurred ={' '}
                      {String(oobResult.downgradeOccurred)}, transporte ={' '}
                      {oobResult.activeTransport ?? 'nenhum'}).
                    </p>
                  </div>
                ) : null}
              </form>
            </article>
          </div>
        </Tabs.Content>

        {/* ABA 3: P4 ARMAZENAMENTO AEAD & P5 DEPIN */}
        <Tabs.Content value="storage-depin">
          <div className="usf-grid">
            <article className="usf-card">
              <h4>Armazenamento Distribuído (P4): AEAD Client-Side IPFS e Filecoin</h4>
              <form className="usf-form-stack" onSubmit={handleEvaluateStorage} noValidate>
                <dl className="usf-dl">
                  <div>
                    <dt>Algoritmo AEAD</dt>
                    <dd className="usf-mono">{AEAD_ALGORITHM_XCHACHA20_POLY1305}</dd>
                  </div>
                  <div>
                    <dt>Domínio AAD</dt>
                    <dd className="usf-mono">{ENVELOPE_AAD_DOMAIN_V1}</dd>
                  </div>
                </dl>
                <label htmlFor="agi-p2p-p4-cid">
                  CIDv1 BLAKE3-256 ({CID_V1_BLAKE3_PREFIX}...)
                  <input
                    id="agi-p2p-p4-cid"
                    type="text"
                    value={storageCidInput}
                    onChange={event => setStorageCidInput(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p4-plaintext-hash">
                  Digest BLAKE3-256 do plaintext (64 hex)
                  <input
                    id="agi-p2p-p4-plaintext-hash"
                    type="text"
                    value={storagePlaintextHash}
                    onChange={event => setStoragePlaintextHash(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p4-filecoin">
                  Veredito do deal Filecoin
                  <select
                    id="agi-p2p-p4-filecoin"
                    value={storageFilecoinVerdict}
                    onChange={event =>
                      setStorageFilecoinVerdict(event.target.value as FilecoinDealVerdict)
                    }
                  >
                    <option value="MISSING">Ausente (somente IPFS pinado)</option>
                    <option value="VERIFIED">Verificado (prova de inclusão confirmada)</option>
                    <option value="UNVERIFIED">
                      Não verificado (UNVERIFIED_FILECOIN_DEAL)
                    </option>
                  </select>
                </label>
                <label
                  htmlFor="agi-p2p-p4-plaintext-attempt"
                  style={{ display: 'flex', gap: 8, alignItems: 'center' }}
                >
                  <input
                    id="agi-p2p-p4-plaintext-attempt"
                    type="checkbox"
                    style={{ width: 'auto' }}
                    checked={storagePlaintextAttempt}
                    onChange={event => setStoragePlaintextAttempt(event.target.checked)}
                  />
                  <span>Simular tentativa de upload em texto plano (deve falhar fechado)</span>
                </label>
                <button type="submit" className="button">
                  <HardDrive size={15} aria-hidden="true" /> Validar envelope AEAD P4
                </button>
                {storageResult ? (
                  <div role={storageResult.valid ? 'status' : 'alert'}>
                    <Notice error={!storageResult.valid}>
                      <strong>{storageResult.verdict}:</strong> {storageResult.summaryPtBr}{' '}
                      <TauBadge tau={mapUsfAgiTauToCanonical(storageResult.tau)} />
                    </Notice>
                    {storageResult.errorsPtBr.length > 0 ? (
                      <ul className="usf-step-list">
                        {storageResult.errorsPtBr.map(err => (
                          <li key={err} className="usf-step-item" data-state="error">
                            {err}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}
              </form>
            </article>

            <article className="usf-card">
              <h4>DePIN (P5): {ARKHE_JOB_PROTOCOL_VERSION} via ActionGate</h4>
              <form className="usf-form-stack" onSubmit={handleDispatchDepinJob} noValidate>
                <label htmlFor="agi-p2p-p5-job-id">
                  Identificador do job (job_id)
                  <input
                    id="agi-p2p-p5-job-id"
                    type="text"
                    value={jobIdInput}
                    onChange={event => setJobIdInput(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p5-provider">
                  DID do provedor DePIN
                  <input
                    id="agi-p2p-p5-provider"
                    type="text"
                    value={jobProviderDid}
                    onChange={event => setJobProviderDid(event.target.value)}
                  />
                </label>
                <label
                  htmlFor="agi-p2p-p5-check-address"
                  style={{ display: 'flex', gap: 8, alignItems: 'center' }}
                >
                  <input
                    id="agi-p2p-p5-check-address"
                    type="checkbox"
                    style={{ width: 'auto' }}
                    checked={jobAddressChecked}
                    onChange={event => setJobAddressChecked(event.target.checked)}
                  />
                  <span>Etapa check_address concluída com evidência SHA-256</span>
                </label>
                <label htmlFor="agi-p2p-p5-address-digest">
                  Digest SHA-256 de check_address (sha256:64hex)
                  <input
                    id="agi-p2p-p5-address-digest"
                    type="text"
                    value={jobAddressDigest}
                    onChange={event => setJobAddressDigest(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p5-token-id">
                  call_token (token_id de uso único)
                  <input
                    id="agi-p2p-p5-token-id"
                    type="text"
                    value={jobCallTokenId}
                    onChange={event => setJobCallTokenId(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p5-token-nonce">
                  Nonce do call_token
                  <input
                    id="agi-p2p-p5-token-nonce"
                    type="text"
                    value={jobCallTokenNonce}
                    onChange={event => setJobCallTokenNonce(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p5-consent">
                  consent_scope LGPD para o ActionGate
                  <input
                    id="agi-p2p-p5-consent"
                    type="text"
                    value={jobConsentScope}
                    onChange={event => setJobConsentScope(event.target.value)}
                  />
                </label>
                <button type="submit" className="button">
                  <Network size={15} aria-hidden="true" /> Validar despacho via ActionGate
                </button>
                {jobDispatchResult ? (
                  <div role={jobDispatchResult.allowed ? 'status' : 'alert'}>
                    <Notice error={!jobDispatchResult.allowed}>
                      <strong>{jobDispatchResult.verdict} ({jobDispatchResult.nextState}):</strong>{' '}
                      {jobDispatchResult.summaryPtBr}
                    </Notice>
                    {jobDispatchResult.errorsPtBr.length > 0 ? (
                      <ul className="usf-step-list">
                        {jobDispatchResult.errorsPtBr.map(err => (
                          <li key={err} className="usf-step-item" data-state="error">
                            {err}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}
              </form>

              <form
                className="usf-form-stack"
                onSubmit={handleVerifyDepinReceipt}
                noValidate
                style={{ marginTop: 16 }}
              >
                <label htmlFor="agi-p2p-p5-result-digest">
                  Digest SHA-256 do resultado do recibo (verificação independente)
                  <input
                    id="agi-p2p-p5-result-digest"
                    type="text"
                    value={receiptResultDigest}
                    onChange={event => setReceiptResultDigest(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-p5-receipt-sig">
                  Assinatura Ed25519 do provedor no JobReceipt (128 hex)
                  <input
                    id="agi-p2p-p5-receipt-sig"
                    type="text"
                    value={receiptProviderSig}
                    onChange={event => setReceiptProviderSig(event.target.value)}
                  />
                </label>
                <button type="submit" className="button secondary">
                  Verificar JobReceipt de forma independente
                </button>
                {receiptResult ? (
                  <div role={receiptResult.verified ? 'status' : 'alert'}>
                    <Notice error={!receiptResult.verified}>
                      <strong>{receiptResult.nextState}:</strong> {receiptResult.summaryPtBr}
                    </Notice>
                    {receiptResult.quarantineProvider && onRequestContainment ? (
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() => handleOpenContainmentForPeer(jobProviderDid)}
                      >
                        <ShieldAlert size={15} aria-hidden="true" /> Enviar provedor para
                        agi-containment-control
                      </button>
                    ) : null}
                  </div>
                ) : null}
              </form>
            </article>
          </div>
        </Tabs.Content>

        {/* ABA 4: P6 OBSERVABILIDADE HONESTA & P7-P8 CONTENÇÃO */}
        <Tabs.Content value="observability-containment">
          <div className="usf-grid">
            <article className="usf-card">
              <h4>Observabilidade Honesta (P6, I-11)</h4>
              <dl className="usf-dl">
                <div>
                  <dt>Fonte de telemetria</dt>
                  <dd className="usf-mono">{honestSnapshot.telemetrySource}</dd>
                </div>
                <div>
                  <dt>Peers verificados</dt>
                  <dd className="usf-mono">{honestSnapshot.connectedPeerCount}</dd>
                </div>
                <div>
                  <dt>Relays auto-hospedados válidos</dt>
                  <dd className="usf-mono">{honestSnapshot.configuredRelays.length}</dd>
                </div>
              </dl>
              {honestSnapshot.verifiedPeers.length === 0 ? (
                <Empty title="Nenhum peer P2P verificado">
                  {honestSnapshot.emptyStateReasonPtBr ??
                    'Estado vazio explícito (I-11): zero peers mockados ou métricas sintéticas.'}
                </Empty>
              ) : (
                <ul className="usf-step-list">
                  {honestSnapshot.verifiedPeers.map(peer => (
                    <li key={peer.peerDid} className="usf-step-item">
                      <Digest value={peer.peerDid} compact /> ({peer.transport})
                    </li>
                  ))}
                </ul>
              )}
            </article>

            <article className="usf-card">
              <h4>Contenção Real (P7-P8): Suspensão de Worker (ACK != STOPPED) e Quarentena</h4>
              <div className="usf-form-stack">
                <dl className="usf-dl">
                  <div>
                    <dt>Estado da parada do worker</dt>
                    <dd className="usf-mono" data-testid="agi-p2p-worker-halt-status">
                      {workerHaltState.status}
                    </dd>
                  </div>
                  <div>
                    <dt>Worker confirmado como STOPPED</dt>
                    <dd className="usf-mono" data-testid="agi-p2p-worker-is-stopped">
                      {isWorkerHaltStopped(workerHaltState)
                        ? 'SIM (STOPPED verificado)'
                        : 'NÃO (ACK != STOPPED)'}
                    </dd>
                  </div>
                </dl>
                <label htmlFor="agi-p2p-worker-target">
                  DID do worker ou identificador do job
                  <input
                    id="agi-p2p-worker-target"
                    type="text"
                    value={workerTargetId}
                    onChange={event => setWorkerTargetId(event.target.value)}
                  />
                </label>
                <label htmlFor="agi-p2p-worker-reason">
                  Motivo auditável para suspensão (mínimo de 12 caracteres)
                  <input
                    id="agi-p2p-worker-reason"
                    type="text"
                    value={workerHaltReason}
                    onChange={event => setWorkerHaltReason(event.target.value)}
                  />
                </label>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    onClick={handleWorkerHaltRequest}
                  >
                    Solicitar HALT_REQUESTED
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    onClick={handleWorkerHaltAck}
                  >
                    Registrar HALT_ACK (não para worker)
                  </button>
                  <button
                    type="button"
                    className="button"
                    onClick={handleOpenContainmentForWorker}
                  >
                    <ShieldAlert size={15} aria-hidden="true" /> Suspender via
                    agi-containment-control
                  </button>
                </div>
                {workerHaltEval ? (
                  <Notice error={workerHaltEval.errorsPtBr.length > 0 || !workerHaltEval.isStopped}>
                    {workerHaltEval.statusLabelPtBr}
                  </Notice>
                ) : null}

                <label htmlFor="agi-p2p-quarantine-peer">
                  DID do peer para quarentena imediata
                  <input
                    id="agi-p2p-quarantine-peer"
                    type="text"
                    value={quarantinePeerTarget}
                    onChange={event => setQuarantinePeerTarget(event.target.value)}
                  />
                </label>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => handleOpenContainmentForPeer()}
                >
                  <ShieldAlert size={15} aria-hidden="true" /> Quarentenar peer via
                  agi-containment-control
                </button>
              </div>
            </article>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </section>
  );
}
