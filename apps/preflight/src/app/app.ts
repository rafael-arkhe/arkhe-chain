import {ChangeDetectionStrategy, Component, DestroyRef, computed, inject, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheLedger,
  GoldenVectorResult,
  PreflightCheck,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from './models/arkhe.types';
import {SOLANA_CLUSTERS, SolanaCluster} from './models/solana.types';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {SolanaWeb3Service} from './services/solana-web3.service';
import {I18nService} from './services/i18n.service';
import {HealthService} from './services/health.service';
import {buildSampleScenarios, SampleScenario} from './services/sample-ledgers';
import {base58Encode} from './services/crypto-utils';
import {PreflightHeaderComponent} from './components/preflight-header/preflight-header.component';
import {
  PipelineRailComponent,
  PipelineStepId,
  PipelineStepStatus
} from './components/pipeline-rail/pipeline-rail.component';
import {ArtifactSetupStepComponent} from './components/artifact-setup-step/artifact-setup-step.component';
import {IntegrityMatrixStepComponent} from './components/integrity-matrix-step/integrity-matrix-step.component';
import {SolanaAnchorStepComponent} from './components/solana-anchor-step/solana-anchor-step.component';
import {ExportReportStepComponent} from './components/export-report-step/export-report-step.component';
import {CheckInspectorDrawerComponent} from './components/check-inspector-drawer/check-inspector-drawer.component';

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  imports: [
    MatIconModule,
    PreflightHeaderComponent,
    PipelineRailComponent,
    ArtifactSetupStepComponent,
    IntegrityMatrixStepComponent,
    SolanaAnchorStepComponent,
    ExportReportStepComponent,
    CheckInspectorDrawerComponent
  ],
  templateUrl: './app.html',
  styleUrl: './app.css'
})
export class App {
  private readonly verifier = inject(ArkheVerifierService);
  private readonly destroyRef = inject(DestroyRef);
  readonly solanaService = inject(SolanaWeb3Service);
  readonly i18n = inject(I18nService);
  readonly healthService = inject(HealthService);

  // Solana signals
  readonly solanaCluster = this.solanaService.selectedCluster;
  readonly solanaWallet = this.solanaService.walletState;
  readonly anchorProgress = this.solanaService.anchorProgress;
  readonly inspectedTx = this.solanaService.inspectedTx;
  readonly isInspectingTx = this.solanaService.isInspecting;
  readonly rpcLatencyMs = this.solanaService.rpcLatencyMs;
  readonly inspectSearchSignature = signal<string>('');
  readonly availableClusters = Object.values(SOLANA_CLUSTERS);

  // Scenarios repository
  readonly scenarios = signal<SampleScenario[]>(buildSampleScenarios());
  readonly selectedScenarioId = signal<string>('valid-release');

  // Four-step pipeline navigation & policy configuration
  readonly activeStep = signal<PipelineStepId>('matrix');
  readonly mode = signal<VerificationMode>('release');
  readonly requireTrustPolicy = signal<'none' | TrustPolicy>('none');
  readonly online = signal<boolean>(false);
  readonly solanaRpcUrl = signal<string>('https://api.devnet.solana.com');

  // Ledger state
  readonly currentLedger = signal<ArkheLedger>(this.scenarios()[0].ledger);
  readonly rawJsonString = signal<string>(JSON.stringify(this.scenarios()[0].ledger, null, 2));
  readonly jsonError = signal<string | null>(null);

  // Audio payloads & worker-backed SHA-256 digests
  readonly audioAName = signal<string>(this.scenarios()[0].audioAName);
  readonly audioBName = signal<string>(this.scenarios()[0].audioBName);
  readonly audioABytes = signal<Uint8Array | null>(this.scenarios()[0].audioABytes);
  readonly audioBBytes = signal<Uint8Array | null>(this.scenarios()[0].audioBBytes);
  readonly audioAComputedSha = signal<string>('—');
  readonly audioBComputedSha = signal<string>('—');

  private audioAId: string | null = null;
  private audioBId: string | null = null;
  private audioARegisteredRef: Uint8Array | null = null;
  private audioBRegisteredRef: Uint8Array | null = null;
  private audioASeq = 0;
  private audioBSeq = 0;
  private audioARegistration: Promise<void> | null = null;
  private audioBRegistration: Promise<void> | null = null;
  private verificationRequestId = 0;
  private jsonVerifyTimer: ReturnType<typeof setTimeout> | null = null;

  // Audio playback state
  private audioContext: AudioContext | null = null;
  private currentAudioSource: AudioBufferSourceNode | null = null;
  readonly currentlyPlaying = signal<'A' | 'B' | null>(null);

  // C2PA verified objects
  readonly c2paAVerified = signal<{integrity: string; signature: string; hard_binding: string; trust: string}>(
    this.scenarios()[0].c2paAVerified
  );
  readonly c2paBVerified = signal<{integrity: string; signature: string; hard_binding: string; trust: string}>(
    this.scenarios()[0].c2paBVerified
  );

  // Verification results & fail-closed exception state
  readonly verificationReport = signal<PreflightVerificationReport | null>(null);
  readonly verificationError = signal<string | null>(null);
  readonly verificationErrorDetail = signal<string | null>(null);
  readonly isVerifying = signal<boolean>(false);
  readonly goldenVectors = signal<GoldenVectorResult[]>(this.verifier.runGoldenVectors());
  readonly copyNotification = signal<string | null>(null);

  // Slide-over check inspector drawer
  readonly selectedCheck = signal<PreflightCheck | null>(null);

  // Matrix filters
  readonly matrixFilter = signal<string>('all');
  readonly matrixSearchQuery = signal<string>('');

  // Computed Metrics
  readonly filteredChecks = computed(() => {
    const report = this.verificationReport();
    if (!report) return [];
    let list = report.checks;
    const f = this.matrixFilter();
    if (f === 'fail') list = list.filter(c => c.result === 'FAIL');
    else if (f === 'pass') list = list.filter(c => c.result === 'PASS');
    else if (f === 'warn') list = list.filter(c => c.result === 'WARN');
    else if (f !== 'all') list = list.filter(c => c.category === f);

    const q = this.matrixSearchQuery().toLowerCase().trim();
    if (q) {
      list = list.filter(
        c =>
          c.id.toLowerCase().includes(q) ||
          c.name.toLowerCase().includes(q) ||
          c.detail.toLowerCase().includes(q)
      );
    }
    return list;
  });

  readonly passCount = computed(() => this.verificationReport()?.checks.filter(c => c.result === 'PASS').length ?? 0);
  readonly failCount = computed(() => this.verificationReport()?.checks.filter(c => c.result === 'FAIL').length ?? 0);
  readonly warnCount = computed(() => this.verificationReport()?.checks.filter(c => c.result === 'WARN').length ?? 0);

  readonly audioASizeKb = computed(() => {
    const bytes = this.audioABytes();
    return bytes ? (bytes.length / 1024).toFixed(1) : '0';
  });

  readonly audioBSizeKb = computed(() => {
    const bytes = this.audioBBytes();
    return bytes ? (bytes.length / 1024).toFixed(1) : '0';
  });

  readonly rpcFailureMessage = computed<string | null>(() => {
    const txErr = this.inspectedTx()?.error;
    if (txErr) return txErr;
    const anchorErr = this.anchorProgress().error;
    if (anchorErr) return anchorErr;
    const solanaCheck = this.verificationReport()?.checks.find(c => c.id === 'I5' && c.result === 'FAIL');
    if (solanaCheck) return solanaCheck.detail || 'Falha na consulta RPC Solana (I5).';
    return null;
  });

  readonly topAlertBanner = computed<{message: string; detail: string | null; kind: 'verification' | 'rpc'} | null>(() => {
    const verErr = this.verificationError();
    if (verErr) {
      return {
        message: `Erro na verificação fail-closed: ${verErr}`,
        detail: this.verificationErrorDetail(),
        kind: 'verification'
      };
    }
    const rpcErr = this.rpcFailureMessage();
    if (rpcErr) {
      return {
        message: 'Erro de verificação RPC: inspeção sintética desativada',
        detail: rpcErr,
        kind: 'rpc'
      };
    }
    return null;
  });

  readonly pipelineSteps = computed<PipelineStepStatus[]>(() => {
    const hasJsonErr = Boolean(this.jsonError());
    const verErr = Boolean(this.verificationError());
    const fails = this.failCount();
    const warns = this.warnCount();
    const passes = this.passCount();
    const rpcErr = Boolean(this.rpcFailureMessage());
    const inspected = this.inspectedTx();
    const anchorDone =
      this.anchorProgress().step === 'completed' || Boolean(inspected?.found && inspected?.commitmentMatches);
    const report = this.verificationReport();
    const versionTag = this.healthService.versionTag();

    return [
      {
        id: 'setup',
        label: '1. Carregar Artefato',
        badge: hasJsonErr ? 'Erro JSON' : 'PASS',
        tone: hasJsonErr ? 'fail' : 'pass'
      },
      {
        id: 'matrix',
        label: '2. Integridade I1-I15b',
        badge: verErr
          ? 'Erro'
          : fails > 0
            ? `${fails} ${fails === 1 ? 'Falha' : 'Falhas'}`
            : warns > 0
              ? `${warns} ${warns === 1 ? 'Alerta' : 'Alertas'}`
              : passes > 0
                ? 'PASS'
                : 'Pendente',
        tone: verErr || fails > 0 ? 'fail' : warns > 0 ? 'warn' : passes > 0 ? 'pass' : 'pending'
      },
      {
        id: 'solana',
        label: '3. Ancoragem Solana',
        badge: rpcErr ? 'Erro RPC' : anchorDone ? 'Finalizada' : 'Pendente',
        tone: rpcErr ? 'fail' : anchorDone ? 'pass' : 'pending'
      },
      {
        id: 'export',
        label: `4. Exportar Relatório ${versionTag}`,
        badge: !report ? 'Pendente' : report.overallStatus === 'PASS' ? 'Pronto' : 'Pendente',
        tone: !report ? 'pending' : report.overallStatus === 'PASS' ? 'pass' : 'pending'
      }
    ];
  });

  readonly inspectedExplorerUrl = computed(() => {
    const tx = this.inspectedTx();
    return tx?.found ? this.solanaService.getExplorerUrl(tx.signature) : null;
  });

  readonly cliOutput = computed(() => this.generateCliOutput());

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.clearJsonVerifyTimer();
      this.stopAudio();
      this.verifier.releaseAudio(this.audioAId);
      this.verifier.releaseAudio(this.audioBId);
      this.audioAId = null;
      this.audioBId = null;
    });

    this.trackAudioRegistration('A', this.audioABytes());
    this.trackAudioRegistration('B', this.audioBBytes());
    void this.executeVerification();
  }

  // --- Navigation & Policy Actions ---

  setStep(step: PipelineStepId): void {
    this.activeStep.set(step);
  }

  setMode(m: VerificationMode): void {
    this.mode.set(m);
    void this.executeVerification();
  }

  setRequireTrustPolicy(p: 'none' | TrustPolicy): void {
    this.requireTrustPolicy.set(p);
    void this.executeVerification();
  }

  toggleArtifactTrustPolicy(): void {
    this.clearJsonVerifyTimer();
    const current = this.currentLedger();
    const nextPolicy: TrustPolicy = current.trust_policy === 'signer_trusted' ? 'integrity_only' : 'signer_trusted';
    const cloned = JSON.parse(JSON.stringify(current)) as ArkheLedger;
    cloned.trust_policy = nextPolicy;
    cloned.content_hash = this.verifier.computeContentHash(cloned);
    this.currentLedger.set(cloned);
    this.rawJsonString.set(JSON.stringify(cloned, null, 2));
    void this.executeVerification();
    this.showToast(`Política do artefato alterada para: ${nextPolicy}`);
  }

  toggleOnline(): void {
    this.online.update(v => !v);
    void this.executeVerification();
  }

  selectScenario(id: string): void {
    const found = this.scenarios().find(s => s.id === id);
    if (!found) return;
    this.clearJsonVerifyTimer();
    this.stopAudio();
    this.selectedScenarioId.set(id);
    this.currentLedger.set(found.ledger);
    this.rawJsonString.set(JSON.stringify(found.ledger, null, 2));
    this.jsonError.set(null);
    this.audioABytes.set(found.audioABytes);
    this.audioBBytes.set(found.audioBBytes);
    this.audioAName.set(found.audioAName);
    this.audioBName.set(found.audioBName);
    this.c2paAVerified.set(found.c2paAVerified);
    this.c2paBVerified.set(found.c2paBVerified);
    this.selectedCheck.set(null);
    this.trackAudioRegistration('A', found.audioABytes);
    this.trackAudioRegistration('B', found.audioBBytes);
    void this.executeVerification();
  }

  async executeVerification(): Promise<void> {
    const requestId = ++this.verificationRequestId;
    this.isVerifying.set(true);
    this.verificationError.set(null);
    this.verificationErrorDetail.set(null);
    try {
      if (this.audioARegistration || this.audioBRegistration) {
        await Promise.all([this.audioARegistration, this.audioBRegistration]);
        if (requestId !== this.verificationRequestId) return;
      }

      const selectedReq = this.requireTrustPolicy();
      const reqPolicy: TrustPolicy | null = selectedReq === 'none' ? null : selectedReq;
      const rep = await this.verifier.runPreflightVerification({
        ledger: this.currentLedger(),
        mode: this.mode(),
        trustPolicy: this.currentLedger().trust_policy,
        requireTrustPolicy: reqPolicy,
        audioAId: this.audioAId,
        audioBId: this.audioBId,
        c2paAVerified: this.c2paAVerified(),
        c2paBVerified: this.c2paBVerified(),
        online: this.online(),
        solanaRpcUrl: this.solanaRpcUrl()
      });
      if (requestId !== this.verificationRequestId) return;
      this.verificationReport.set(rep);
      const open = this.selectedCheck();
      if (open) {
        const refreshed =
          rep.checks.find(c => c.id === open.id && c.name === open.name) ||
          rep.checks.find(c => c.id === open.id) ||
          null;
        this.selectedCheck.set(refreshed);
      }
    } catch (e: unknown) {
      if (requestId !== this.verificationRequestId) return;
      const message = e instanceof Error ? e.message : String(e || 'Exceção desconhecida ao executar verificação.');
      const detail = e instanceof Error && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : message;
      this.verificationError.set(message);
      this.verificationErrorDetail.set(detail);
      this.verificationReport.set(null);
    } finally {
      if (requestId === this.verificationRequestId) {
        this.isVerifying.set(false);
      }
    }
  }

  retryTopAlert(): void {
    const alert = this.topAlertBanner();
    if (!alert) return;
    if (alert.kind === 'rpc' && this.inspectedTx()?.error) {
      void this.runInspectTransaction(this.inspectedTx()?.signature);
    } else {
      void this.executeVerification();
    }
  }

  // --- Audio Actions ---

  async playAudio(target: 'A' | 'B'): Promise<void> {
    if (this.currentlyPlaying() === target) {
      this.stopAudio();
      return;
    }
    this.stopAudio();
    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!bytes || typeof window === 'undefined') return;
    try {
      const AudioCtx =
        window.AudioContext || (window as unknown as {webkitAudioContext: typeof AudioContext}).webkitAudioContext;
      if (!AudioCtx) {
        this.showToast('Web Audio API não suportada neste navegador.');
        return;
      }
      if (!this.audioContext || this.audioContext.state === 'closed') {
        this.audioContext = new AudioCtx();
      }
      if (this.audioContext.state === 'suspended') {
        await this.audioContext.resume();
      }
      const arrayBuffer = new ArrayBuffer(bytes.byteLength);
      new Uint8Array(arrayBuffer).set(bytes);
      const audioBuffer = await this.audioContext.decodeAudioData(arrayBuffer);
      const source = this.audioContext.createBufferSource();
      source.buffer = audioBuffer;
      source.connect(this.audioContext.destination);
      this.currentAudioSource = source;
      this.currentlyPlaying.set(target);
      source.onended = () => this.stopAudio();
      source.start(0);
    } catch {
      this.showToast('Falha na reprodução do áudio WAV.');
      this.stopAudio();
    }
  }

  stopAudio(): void {
    if (this.currentAudioSource) {
      try {
        this.currentAudioSource.stop();
      } catch {
        // Ignored
      }
      this.currentAudioSource = null;
    }
    this.currentlyPlaying.set(null);
  }

  downloadWav(target: 'A' | 'B'): void {
    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    const name = target === 'A' ? this.audioAName() : this.audioBName();
    if (!bytes || typeof document === 'undefined') return;

    const arrayBuffer = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(arrayBuffer).set(bytes);
    const blob = new Blob([arrayBuffer], {type: 'audio/wav'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    this.showToast(`Download iniciado: ${name}`);
  }

  async handleAudioFileUpload(payload: {target: 'A' | 'B'; event: Event}): Promise<void>;
  async handleAudioFileUpload(target: 'A' | 'B', event: Event): Promise<void>;
  async handleAudioFileUpload(
    targetOrPayload: 'A' | 'B' | {target: 'A' | 'B'; event: Event},
    maybeEvent?: Event
  ): Promise<void> {
    const target = typeof targetOrPayload === 'string' ? targetOrPayload : targetOrPayload.target;
    const event = typeof targetOrPayload === 'string' ? maybeEvent! : targetOrPayload.event;
    const input = event.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (target === 'A') {
      this.audioABytes.set(bytes);
      this.audioAName.set(file.name);
    } else {
      this.audioBBytes.set(bytes);
      this.audioBName.set(file.name);
    }
    this.trackAudioRegistration(target, bytes);
    void this.executeVerification();
    this.showToast(`Áudio ${target} importado: ${file.name}`);
  }

  setAudioToMatchTarget(target: 'A' | 'B'): void {
    const scn = this.scenarios().find(s => s.id === this.selectedScenarioId());
    if (!scn) return;
    const bytes = target === 'A' ? scn.audioABytes : scn.audioBBytes;
    if (target === 'A') this.audioABytes.set(bytes);
    else this.audioBBytes.set(bytes);
    this.trackAudioRegistration(target, bytes);
    void this.executeVerification();
    this.showToast(`Áudio ${target} restaurado para o padrão do cenário.`);
  }

  tamperAudio(target: 'A' | 'B'): void {
    const existing = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!existing) return;
    const tampered = new Uint8Array(existing.length + 4);
    tampered.set(existing, 0);
    tampered.set([0xde, 0xad, 0xbe, 0xef], existing.length);
    if (target === 'A') this.audioABytes.set(tampered);
    else this.audioBBytes.set(tampered);
    this.trackAudioRegistration(target, tampered);
    void this.executeVerification();
    this.showToast(`Áudio ${target} corrompido (dispara falha em I1${target.toLowerCase()}).`);
  }

  // --- C2PA & JSON Actions ---

  toggleC2paIntegrity(target: 'A' | 'B'): void {
    const updater = (c: {integrity: string; signature: string; hard_binding: string; trust: string}) => ({
      ...c,
      integrity: c.integrity === 'valid' ? 'invalid' : 'valid'
    });
    if (target === 'A') this.c2paAVerified.update(updater);
    else this.c2paBVerified.update(updater);
    void this.executeVerification();
  }

  toggleC2paTrust(target: 'A' | 'B'): void {
    const updater = (c: {integrity: string; signature: string; hard_binding: string; trust: string}) => ({
      ...c,
      trust: c.trust === 'trusted' ? 'untrusted_self_signed' : 'trusted'
    });
    if (target === 'A') this.c2paAVerified.update(updater);
    else this.c2paBVerified.update(updater);
    void this.executeVerification();
  }

  onJsonEditorChange(val: string): void {
    this.rawJsonString.set(val);
    this.clearJsonVerifyTimer();
    try {
      const parsed = JSON.parse(val) as ArkheLedger;
      this.currentLedger.set(parsed);
      this.jsonError.set(null);
      this.jsonVerifyTimer = setTimeout(() => {
        this.jsonVerifyTimer = null;
        void this.executeVerification();
      }, 250);
    } catch (e: unknown) {
      this.jsonError.set((e as Error)?.message || 'JSON inválido');
    }
  }

  formatJson(): void {
    try {
      const parsed = JSON.parse(this.rawJsonString());
      this.rawJsonString.set(JSON.stringify(parsed, null, 2));
      this.jsonError.set(null);
    } catch (e: unknown) {
      this.jsonError.set((e as Error)?.message || 'JSON inválido');
    }
  }

  recalculateContentHash(): void {
    this.clearJsonVerifyTimer();
    try {
      const cloned = JSON.parse(this.rawJsonString()) as ArkheLedger;
      const updatedHash = this.verifier.computeContentHash(cloned);
      cloned.content_hash = updatedHash;
      if (cloned.anchor) {
        cloned.envelope_hash = this.verifier.computeEnvelopeHash(
          updatedHash,
          cloned.anchor,
          cloned.c2pa || null,
          cloned.trust_policy,
          cloned.trust_context
        );
        if (cloned.anchor.mmr_root && this.verifier.isHex64(cloned.anchor.mmr_root)) {
          const commitmentBytes = this.verifier.computeAnchorCommitment(updatedHash, cloned.anchor.mmr_root);
          cloned.anchor.anchor_commitment = base58Encode(commitmentBytes);
        }
      }
      this.currentLedger.set(cloned);
      this.rawJsonString.set(JSON.stringify(cloned, null, 2));
      this.jsonError.set(null);
      void this.executeVerification();
      this.showToast('Hashes canônicos RFC 8785 recalculados com sucesso!');
    } catch (e: unknown) {
      this.jsonError.set((e as Error)?.message || 'Falha ao recalcular hashes');
    }
  }

  // --- Solana Actions ---

  switchSolanaCluster(c: SolanaCluster): void {
    this.solanaService.setCluster(c);
    this.solanaRpcUrl.set(this.solanaService.getRpcUrl());
    this.showToast(`Cluster alterado para ${SOLANA_CLUSTERS[c]?.name || c}`);
  }

  async connectPhantomOrSolflare(): Promise<void> {
    try {
      await this.solanaService.connectInjectedWallet();
      this.showToast('Carteira Web3 conectada com sucesso!');
    } catch (e: unknown) {
      this.showToast(e instanceof Error ? e.message : 'Erro ao conectar carteira.');
    }
  }

  async generateEphemeralWallet(): Promise<void> {
    try {
      await this.solanaService.generateNewEphemeralWallet();
      this.showToast('Carteira Ed25519 criada. Saldo consultado na rede.');
    } catch (e: unknown) {
      this.showToast(e instanceof Error ? e.message : 'Não foi possível criar a carteira.');
    }
  }

  disconnectSolanaWallet(): void {
    this.solanaService.disconnectWallet();
    this.showToast('Carteira desconectada.');
  }

  async requestSolAirdrop(): Promise<void> {
    try {
      this.showToast('Solicitando 1 SOL de airdrop na rede de testes...');
      await this.solanaService.requestAirdrop();
      this.showToast('Airdrop de 1 SOL creditado com sucesso!');
    } catch (e: unknown) {
      this.showToast(e instanceof Error ? e.message : 'Falha no airdrop.');
    }
  }

  async executeAnchorToSolana(): Promise<void> {
    const ledger = this.currentLedger();
    if (!ledger.anchor?.mmr_root) {
      this.showToast('Erro: mmr_root ausente no ledger.');
      return;
    }
    try {
      const contentHash = this.verifier.computeContentHash(ledger);
      const res = await this.solanaService.anchorToSolana(contentHash, ledger.anchor.mmr_root);
      const updated = JSON.parse(JSON.stringify(ledger)) as ArkheLedger;
      if (updated.anchor) {
        updated.anchor.tx_signature = res.signature;
        updated.anchor.chain = `solana:${this.solanaCluster()}`;
        updated.anchor.timestamp = new Date(res.blockTime * 1000).toISOString();
        updated.anchor.anchor_commitment = res.commitment;
        updated.envelope_hash = this.verifier.computeEnvelopeHash(
          contentHash,
          updated.anchor,
          updated.c2pa || null,
          updated.trust_policy,
          updated.trust_context || null
        );
      }
      this.currentLedger.set(updated);
      this.rawJsonString.set(JSON.stringify(updated, null, 2));
      this.inspectSearchSignature.set(res.signature);
      await this.solanaService.inspectTransaction(res.signature, res.commitment, updated.generated_at);
      await this.executeVerification();
      this.showToast(`Ancoragem concluída! Assinatura: ${res.signature.slice(0, 12)}…`);
    } catch (e: unknown) {
      this.showToast(e instanceof Error ? e.message : 'Falha ao ancorar na Solana.');
    }
  }

  async runInspectTransaction(sig?: string): Promise<void> {
    const targetSig = (sig || this.inspectSearchSignature() || this.currentLedger().anchor?.tx_signature || '').trim();
    if (!targetSig) {
      this.showToast('Informe uma assinatura de transação válida.');
      return;
    }
    this.inspectSearchSignature.set(targetSig);
    await this.solanaService.inspectTransaction(
      targetSig,
      this.currentLedger().anchor?.anchor_commitment,
      this.currentLedger().generated_at
    );
  }

  // --- Export & Clipboard ---

  generateCliOutput(): string {
    const rep = this.verificationReport();
    if (!rep) return 'Nenhum relatório de verificação gerado.';
    const versionTag = this.healthService.versionTag();
    const dateLabel = this.healthService.releaseDateFormatted();

    const lines: string[] = [
      '═'.repeat(74),
      `ARKHE PREFLIGHT ${versionTag} — MODO ${rep.mode.toUpperCase()} (${dateLabel})`,
      '═'.repeat(74),
      `Online: ${this.online()} | RPC: ${this.solanaRpcUrl()}`
    ];
    if (rep.requireTrustPolicy) {
      lines.push(`--require-trust-policy: ${rep.requireTrustPolicy}`);
    }
    lines.push(`trust_policy (artefato): ${this.currentLedger().trust_policy}`);
    lines.push(`Tempo de execução: ${rep.executionTimeMs.toFixed(2)} ms`, '', 'DIAGNÓSTICOS:');

    for (const c of rep.checks) {
      const icon = c.result === 'PASS' ? '✓' : c.result === 'FAIL' ? '✗' : c.result === 'WARN' ? '⚠' : '○';
      lines.push(`  ${icon} [${c.severity.padEnd(9)}] ${c.id.padEnd(5)}: ${c.name.padEnd(20)} — ${c.result}`);
      if (c.detail) lines.push(`      └─ ${c.detail}`);
    }
    lines.push('', '═'.repeat(74));
    if (rep.overallStatus === 'FAIL') {
      lines.push(`RESULTADO GERAL: ✗ FAIL (${rep.hardFailures.length} falhas duras)`);
    } else {
      lines.push(`RESULTADO GERAL: ✓ PASS (${rep.mode.toUpperCase()}) — Aprovado para Release`);
    }
    lines.push('═'.repeat(74));
    return lines.join('\n');
  }

  copyText(text: string, label: string): void {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    this.showToast(`${label} copiado!`);
  }

  downloadPythonScript(): void {
    if (typeof window !== 'undefined') {
      window.location.href = '/api/script/download';
    }
  }

  downloadLedgerJson(): void {
    if (typeof document === 'undefined') return;
    const versionTag = this.healthService.versionTag();
    const slug = this.currentLedger().target_a.title.slice(0, 10).toLowerCase().replace(/[^a-z0-9]/g, '_');
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(this.rawJsonString());
    const a = document.createElement('a');
    a.setAttribute('href', dataStr);
    a.setAttribute('download', `arkhe_ledger_${slug}_${versionTag}.json`);
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // --- Private Helpers ---

  private clearJsonVerifyTimer(): void {
    if (this.jsonVerifyTimer !== null) {
      clearTimeout(this.jsonVerifyTimer);
      this.jsonVerifyTimer = null;
    }
  }

  private trackAudioRegistration(target: 'A' | 'B', bytes: Uint8Array | null): void {
    const alreadyRegistered =
      target === 'A'
        ? bytes !== null && bytes === this.audioARegisteredRef && this.audioAId !== null
        : bytes !== null && bytes === this.audioBRegisteredRef && this.audioBId !== null;
    if (alreadyRegistered) {
      return;
    }

    const registration = this.registerAudioBuffer(target, bytes);
    if (target === 'A') {
      this.audioARegistration = registration;
      void registration.finally(() => {
        if (this.audioARegistration === registration) {
          this.audioARegistration = null;
        }
      });
    } else {
      this.audioBRegistration = registration;
      void registration.finally(() => {
        if (this.audioBRegistration === registration) {
          this.audioBRegistration = null;
        }
      });
    }
  }

  private async registerAudioBuffer(target: 'A' | 'B', bytes: Uint8Array | null): Promise<void> {
    const seq = target === 'A' ? ++this.audioASeq : ++this.audioBSeq;
    const prevId = target === 'A' ? this.audioAId : this.audioBId;
    if (prevId) {
      this.verifier.releaseAudio(prevId);
      if (target === 'A') {
        this.audioAId = null;
        this.audioARegisteredRef = null;
      } else {
        this.audioBId = null;
        this.audioBRegisteredRef = null;
      }
    }

    if (!bytes) {
      if (target === 'A') {
        this.audioARegisteredRef = null;
        this.audioAComputedSha.set('—');
      } else {
        this.audioBRegisteredRef = null;
        this.audioBComputedSha.set('—');
      }
      return;
    }

    const result = await this.verifier.registerAudio(bytes);
    const currentSeq = target === 'A' ? this.audioASeq : this.audioBSeq;
    if (seq !== currentSeq) {
      this.verifier.releaseAudio(result.audioId);
      return;
    }

    if (target === 'A') {
      this.audioAId = result.audioId;
      this.audioARegisteredRef = bytes;
      this.audioAComputedSha.set(result.sha256);
    } else {
      this.audioBId = result.audioId;
      this.audioBRegisteredRef = bytes;
      this.audioBComputedSha.set(result.sha256);
    }
  }

  private showToast(msg: string): void {
    this.copyNotification.set(msg);
    setTimeout(() => this.copyNotification.set(null), 3000);
  }
}
