import {ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, inject, signal, viewChild, viewChildren} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheLedger,
  C2PAManifestDetail,
  GoldenVectorResult,
  JumbfScanResult,
  PreflightCheck,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from './models/arkhe.types';
import {ArkheVerifierService, RegisteredAudioResult} from './services/arkhe-verifier.service';
import {C2PAVerifiedStatus} from './services/preflight-verifier-core';
import {
  ClopperPearsonResult,
  IntakeMessage,
  LocalJumbfNotice,
  MmrEdgeVisual,
  MmrMountainResult,
  MmrNodeVisual,
  MmrSvgVisual
} from './models/tab-views.types';
import {SolanaWeb3Service} from './services/solana-web3.service';
import {I18nService} from './services/i18n.service';
import {SOLANA_CLUSTERS, SolanaCluster} from './models/solana.types';
import {buildSampleScenarios, SampleScenario} from './services/sample-ledgers';
import {clopperPearsonUpper, base58Encode} from './services/crypto-utils';
import {PREFLIGHT_VERSION} from './preflight-version';
import {CockpitTabComponent} from './components/cockpit-tab.component';
import {AudioTabComponent} from './components/audio-tab.component';
import {MatrixTabComponent} from './components/matrix-tab.component';
import {MmrTabComponent} from './components/mmr-tab.component';
import {C2paTabComponent} from './components/c2pa-tab.component';
import {SolanaTabComponent} from './components/solana-tab.component';
import {CalibrationTabComponent} from './components/calibration-tab.component';
import {SelftestTabComponent} from './components/selftest-tab.component';
import {EditorTabComponent} from './components/editor-tab.component';

export type {IntakeMessage, MmrEdgeVisual, MmrNodeVisual};

export type NavGroup = 'verification' | 'proofs' | 'solana' | 'tools';

export type NavTab = 
  | 'cockpit' 
  | 'audio' 
  | 'matrix' 
  | 'mmr' 
  | 'c2pa' 
  | 'solana' 
  | 'calibration' 
  | 'selftest' 
  | 'editor';

export const MAX_LOCAL_AUDIO_BYTES = 100 * 1024 * 1024; // 100 MB safe browser memory threshold
export const MAX_LOCAL_JSON_BYTES = 10 * 1024 * 1024;   // 10 MB safe JSON ledger threshold

const AUDIO_FILE_EXTENSIONS = new Set([
  '.wav',
  '.mp3',
  '.flac',
  '.ogg',
  '.m4a',
  '.aac',
  '.opus',
  '.webm',
  '.aiff',
  '.aif',
]);
@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  imports: [
    MatIconModule,
    CockpitTabComponent,
    AudioTabComponent,
    MatrixTabComponent,
    MmrTabComponent,
    C2paTabComponent,
    SolanaTabComponent,
    CalibrationTabComponent,
    SelftestTabComponent,
    EditorTabComponent
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
  host: {
    '(document:keydown.escape)': 'closeCheckModal()'
  }
})
export class App {
  private verifier = inject(ArkheVerifierService);
  private destroyRef = inject(DestroyRef);
  readonly solanaService = inject(SolanaWeb3Service);
  readonly i18n = inject(I18nService);
  readonly preflightVersion = PREFLIGHT_VERSION;

  // Web3 & Solana signals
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

  // Active configurations
  readonly activeTab = signal<NavTab>('cockpit');
  readonly activeGroup = computed<NavGroup>(() => {
    const tab = this.activeTab();
    if (tab === 'cockpit' || tab === 'matrix' || tab === 'audio') return 'verification';
    if (tab === 'mmr' || tab === 'c2pa') return 'proofs';
    if (tab === 'solana') return 'solana';
    return 'tools';
  });
  readonly mode = signal<VerificationMode>('release');
  readonly requireTrustPolicy = signal<'none' | TrustPolicy>('none');
  readonly online = signal<boolean>(false);
  readonly solanaRpcUrl = signal<string>('https://api.devnet.solana.com');

  // Version metadata synchronized with /api/health (defaults from shared PREFLIGHT_VERSION manifest)
  readonly appVersion = signal<string>(PREFLIGHT_VERSION.version);
  readonly releaseDate = signal<string>(PREFLIGHT_VERSION.releaseDateDisplay);

  // Ledger state
  readonly currentLedger = signal<ArkheLedger>(this.scenarios()[0].ledger);
  readonly rawJsonString = signal<string>(JSON.stringify(this.scenarios()[0].ledger, null, 2));
  readonly jsonError = signal<string | null>(null);
  readonly ledgerFileName = signal<string>(`arkhe_ledger_${PREFLIGHT_VERSION.versionTag.replace('.', '')}.json`);
  readonly ledgerSource = signal<'demo' | 'local'>('demo');

  // Audio payloads
  readonly audioAName = signal<string>(this.scenarios()[0].audioAName);
  readonly audioBName = signal<string>(this.scenarios()[0].audioBName);
  readonly audioABytes = signal<Uint8Array | null>(this.scenarios()[0].audioABytes);
  readonly audioBBytes = signal<Uint8Array | null>(this.scenarios()[0].audioBBytes);
  readonly audioAComputedSha = signal<string>('—');
  readonly audioBComputedSha = signal<string>('—');
  readonly audioASource = signal<'demo' | 'local'>('demo');
  readonly audioBSource = signal<'demo' | 'local'>('demo');
  readonly audioAJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioBJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioAIsLocalUpload = signal<boolean>(false);
  readonly audioBIsLocalUpload = signal<boolean>(false);
  readonly intakeAudioTarget = signal<'A' | 'B'>('A');

  // Landing intake & accessibility state
  readonly intakeMessages = signal<IntakeMessage[]>([]);
  readonly liveAnnouncement = signal<string>('');
  readonly scenariosExpanded = signal<boolean>(false);
  private intakeMessageSeq = 0;

  private audioAId: string | null = null;
  private audioBId: string | null = null;
  private audioARegisteredBytes: Uint8Array | null = null;
  private audioBRegisteredBytes: Uint8Array | null = null;
  private audioASeq = 0;
  private audioBSeq = 0;
  private audioARegistration: Promise<void> | null = null;
  private audioBRegistration: Promise<void> | null = null;

  // Audio playback state
  private audioContext: AudioContext | null = null;
  private currentAudioSource: AudioBufferSourceNode | null = null;
  readonly currentlyPlaying = signal<'A' | 'B' | null>(null);
  readonly audioPlayProgress = signal<number>(0);
  private playbackTimer: ReturnType<typeof setInterval> | null = null;

  // C2PA verified objects
  readonly c2paAVerified = signal<C2PAVerifiedStatus>(
    this.scenarios()[0].c2paAVerified
  );
  readonly c2paBVerified = signal<C2PAVerifiedStatus>(
    this.scenarios()[0].c2paBVerified
  );
  readonly c2paAManifestDetail = signal<C2PAManifestDetail | null>(
    this.scenarios()[0].c2paAVerified.manifestDetail ?? null
  );
  readonly c2paBManifestDetail = signal<C2PAManifestDetail | null>(
    this.scenarios()[0].c2paBVerified.manifestDetail ?? null
  );

  readonly localJumbfNotices = computed<LocalJumbfNotice[]>(() => {
    const notices: LocalJumbfNotice[] = [];
    if (this.audioAIsLocalUpload() && !this.c2paAManifestDetail()) {
      const scanA = this.audioAJumbfScan();
      if (scanA) {
        notices.push({
          target: 'A',
          fileName: this.audioAName(),
          scan: scanA,
          status: this.c2paAVerified()
        });
      }
    }
    if (this.audioBIsLocalUpload() && !this.c2paBManifestDetail()) {
      const scanB = this.audioBJumbfScan();
      if (scanB) {
        notices.push({
          target: 'B',
          fileName: this.audioBName(),
          scan: scanB,
          status: this.c2paBVerified()
        });
      }
    }
    return notices;
  });

  // Verification results
  readonly verificationReport = signal<PreflightVerificationReport | null>(null);
  readonly verificationError = signal<string | null>(null);
  readonly isVerifying = signal<boolean>(false);
  readonly goldenVectors = signal<GoldenVectorResult[]>(this.verifier.runGoldenVectors());
  readonly copyNotification = signal<string | null>(null);

  // Detail Modal / Inspector for Check
  readonly selectedCheck = signal<PreflightCheck | null>(null);
  readonly checkModalDialog = viewChild<ElementRef<HTMLElement>>('checkModalDialog');
  readonly groupTabButtons = viewChildren<ElementRef<HTMLButtonElement>>('groupTab');
  readonly navGroups: readonly NavGroup[] = ['verification', 'proofs', 'solana', 'tools'];
  private lastFocusedElement: HTMLElement | null = null;
  private lastTabByGroup: Record<NavGroup, NavTab> = {
    verification: 'cockpit',
    proofs: 'mmr',
    solana: 'solana',
    tools: 'editor'
  };

  // MMR Interactive Playground
  readonly calcLeafIndex = signal<number>(0);
  readonly calcLeafCount = signal<number>(7);

  // Clopper-Pearson Sandbox
  readonly cpTrials = signal<number>(100);
  readonly cpFailures = signal<number>(1);
  readonly cpAlpha = signal<number>(0.05);

  // Filter for Matrix checks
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
      list = list.filter(c => 
        c.id.toLowerCase().includes(q) || 
        c.name.toLowerCase().includes(q) || 
        c.detail.toLowerCase().includes(q)
      );
    }
    return list;
  });

  readonly passCount = computed(() => {
    const r = this.verificationReport();
    return r ? r.checks.filter(c => c.result === 'PASS').length : 0;
  });

  readonly failCount = computed(() => {
    const r = this.verificationReport();
    return r ? r.checks.filter(c => c.result === 'FAIL').length : 0;
  });

  readonly warnCount = computed(() => {
    const r = this.verificationReport();
    return r ? r.checks.filter(c => c.result === 'WARN').length : 0;
  });

  readonly notCheckedCount = computed(() => {
    const r = this.verificationReport();
    return r ? r.checks.filter(c => c.result === 'NOT_CHECKED').length : 0;
  });

  // Clopper-Pearson live calculation
  readonly cpUpperComputed = computed<ClopperPearsonResult>(() => {
    const k = this.cpFailures();
    const n = this.cpTrials();
    const alpha = this.cpAlpha();
    if (n <= 0 || k < 0 || k > n) return {upper: 0, percentage: '0.000', passesGate: false};
    const upper = clopperPearsonUpper(k, n, alpha);
    if (upper === null) {
      return {upper: 0, percentage: '0.000', passesGate: false};
    }
    return {
      upper,
      percentage: (upper * 100).toFixed(3),
      passesGate: upper <= 0.05
    };
  });

  treeLeavesForHeight(height: number | undefined): number {
    return height !== undefined && height >= 0 ? 1 << height : 0;
  }

  // MMR Mountain Calculation & Visual Tree
  readonly calcMountainResult = computed<MmrMountainResult>(() => {
    const idx = this.calcLeafIndex();
    const count = this.calcLeafCount();
    try {
      const [peakIndex, localIdx, height] = this.verifier.leafToMountain(idx, count);
      const directions = this.verifier.expectedDirections(localIdx, height);
      const bitLength = count.toString(2).length;
      const expHeights: number[] = [];
      for (let i = 0; i < bitLength; i++) {
        if ((count >> i) & 1) expHeights.push(i);
      }
      expHeights.sort((a, b) => b - a);

      return {
        valid: true,
        peakIndex,
        localIdx,
        height,
        directions,
        expHeights,
        error: null
      };
    } catch (e: unknown) {
      return {
        valid: false,
        peakIndex: 0,
        localIdx: 0,
        height: 0,
        directions: [],
        expHeights: [],
        error: String(e)
      };
    }
  });

  // Visual SVG Tree Nodes for MMR
  readonly mmrSvgVisual = computed<MmrSvgVisual>(() => {
    const count = this.calcLeafCount();
    const targetLeaf = this.calcLeafIndex();
    const nodes: MmrNodeVisual[] = [];
    const edges: MmrEdgeVisual[] = [];

    // Binary decomposition of count
    let remaining = count;
    let leafOffset = 0;
    let peakIndex = 0;
    let currentX = 40;
    const baseY = 240;

    while (remaining > 0) {
      const bitLen = Math.floor(Math.log2(remaining));
      const treeLeaves = 1 << bitLen;
      const height = bitLen;

      // Build balanced binary tree of height
      // Bottom leaves
      const leafXs: number[] = [];
      for (let i = 0; i < treeLeaves; i++) {
        const globalLeaf = leafOffset + i;
        const x = currentX + i * 44;
        leafXs.push(x);
        nodes.push({
          id: `leaf-${globalLeaf}`,
          label: `L${globalLeaf}`,
          x,
          y: baseY,
          height: 0,
          isPeak: height === 0,
          isInPath: globalLeaf === targetLeaf,
          isTargetLeaf: globalLeaf === targetLeaf
        });
      }

      // Internal nodes up to peak
      let prevLevelXs = leafXs;
      let prevLevelY = baseY;
      for (let h = 1; h <= height; h++) {
        const currentLevelXs: number[] = [];
        const levelY = baseY - h * 50;
        for (let j = 0; j < prevLevelXs.length; j += 2) {
          const parentX = (prevLevelXs[j] + prevLevelXs[j + 1]) / 2;
          currentLevelXs.push(parentX);
          const isPeak = h === height;
          nodes.push({
            id: `node-h${h}-p${peakIndex}-${j / 2}`,
            label: isPeak ? `Peak ${peakIndex} (H${h})` : `H${h}`,
            x: parentX,
            y: levelY,
            height: h,
            isPeak,
            isInPath: false,
            isTargetLeaf: false
          });
          edges.push({x1: prevLevelXs[j], y1: prevLevelY - 14, x2: parentX, y2: levelY + 14});
          edges.push({x1: prevLevelXs[j + 1], y1: prevLevelY - 14, x2: parentX, y2: levelY + 14});
        }
        prevLevelXs = currentLevelXs;
        prevLevelY = levelY;
      }

      currentX += treeLeaves * 44 + 30;
      leafOffset += treeLeaves;
      remaining -= treeLeaves;
      peakIndex++;
    }

    return {nodes, edges, width: Math.max(760, currentX + 60), height: 320};
  });

  // Audio waveforms computed points
  readonly audioAWaveformPoints = computed(() => {
    return this.generateWaveformPoints(this.audioABytes());
  });

  readonly audioBWaveformPoints = computed(() => {
    return this.generateWaveformPoints(this.audioBBytes());
  });

  private verificationRequestId = 0;
  private jsonVerifyTimer: ReturnType<typeof setTimeout> | null = null;

  readonly audioASizeKb = computed(() => {
    const bytes = this.audioABytes();
    return bytes ? (bytes.length / 1024).toFixed(1) : '0';
  });

  readonly audioBSizeKb = computed(() => {
    const bytes = this.audioBBytes();
    return bytes ? (bytes.length / 1024).toFixed(1) : '0';
  });

  readonly cliOutput = computed(() => this.generateCliOutput());

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.clearJsonVerifyTimer();
      this.verifier.releaseAudio(this.audioAId);
      this.verifier.releaseAudio(this.audioBId);
      this.audioAId = null;
      this.audioBId = null;
      this.audioARegisteredBytes = null;
      this.audioBRegisteredBytes = null;
    });
    this.audioARegistration = this.registerAudioBuffer('A', this.audioABytes());
    this.audioBRegistration = this.registerAudioBuffer('B', this.audioBBytes());
    void this.loadHealthMetadata();
    void this.executeVerification();
  }

  async loadHealthMetadata(): Promise<void> {
    if (typeof window === 'undefined' || typeof fetch !== 'function') return;
    try {
      const response = await fetch('/api/health');
      if (!response.ok) return;
      const data = (await response.json()) as {version?: string; releaseDate?: string};
      if (typeof data.version === 'string' && data.version.trim()) {
        this.appVersion.set(data.version.trim().replace(/^v/i, ''));
      }
      if (typeof data.releaseDate === 'string' && data.releaseDate.trim()) {
        this.releaseDate.set(this.formatReleaseDate(data.releaseDate.trim()));
      }
    } catch {
      // Preserve default v23 metadata when backend health endpoint is unreachable
    }
  }

  // --- Navigation & Mode Actions ---

  setGroup(group: NavGroup) {
    this.activeTab.set(this.lastTabByGroup[group]);
  }

  onGroupTabChange(group: string) {
    if (group === 'verification' || group === 'proofs' || group === 'solana' || group === 'tools') {
      this.setGroup(group);
    }
  }

  toggleScenariosExpanded() {
    this.scenariosExpanded.update(v => !v);
  }

  dismissIntakeMessage(id: string) {
    this.intakeMessages.update(list => list.filter(item => item.id !== id));
  }

  formatShortSha(sha: string): string {
    if (!sha || sha === '—' || sha.length <= 18) return sha || '—';
    return `${sha.slice(0, 8)}...${sha.slice(-8)}`;
  }

  formatC2paBadge(status: C2PAVerifiedStatus): {label: string; tone: 'pass' | 'warn' | 'fail'} {
    if (
      status.integrity === 'missing' ||
      status.integrity === 'missing_manifest' ||
      status.signature === 'missing' ||
      status.signature === 'missing_manifest'
    ) {
      return {label: 'C2PA Ausente', tone: 'warn'};
    }
    if (status.integrity === 'structural_only' || status.integrity === 'scanning') {
      return {label: 'JUMBF Estrutural (CLI)', tone: 'warn'};
    }
    if (status.integrity === 'valid' && status.signature === 'valid' && status.hard_binding === 'match') {
      if (status.trust === 'trusted') {
        return {label: 'C2PA Válido (Confiável)', tone: 'pass'};
      }
      return {label: 'C2PA Válido (Não Confiável)', tone: 'warn'};
    }
    return {label: 'C2PA Inválido', tone: 'fail'};
  }
  onGroupTabKeydown(event: KeyboardEvent, currentGroup: NavGroup) {
    const currentIndex = this.navGroups.indexOf(currentGroup);
    if (currentIndex === -1) return;

    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') {
      nextIndex = (currentIndex + 1) % this.navGroups.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (currentIndex - 1 + this.navGroups.length) % this.navGroups.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = this.navGroups.length - 1;
    }

    if (nextIndex === null) return;
    event.preventDefault();
    const nextGroup = this.navGroups[nextIndex];
    this.setGroup(nextGroup);
    this.groupTabButtons()[nextIndex]?.nativeElement.focus();
  }

  setTab(tab: NavTab) {
    this.activeTab.set(tab);
    const group: NavGroup =
      tab === 'cockpit' || tab === 'matrix' || tab === 'audio'
        ? 'verification'
        : tab === 'mmr' || tab === 'c2pa'
          ? 'proofs'
          : tab === 'solana'
            ? 'solana'
            : 'tools';
    this.lastTabByGroup[group] = tab;
  }

  setMode(m: VerificationMode) {
    this.mode.set(m);
    this.executeVerification();
  }

  setRequireTrustPolicy(p: 'none' | TrustPolicy) {
    this.requireTrustPolicy.set(p);
    this.executeVerification();
  }

  onTrustPolicyChange(value: string) {
    if (value === 'signer_trusted' || value === 'integrity_only' || value === 'none') {
      this.setRequireTrustPolicy(value);
    }
  }

  dismissVerificationError() {
    this.verificationError.set(null);
  }

  openCheckModal(check: PreflightCheck) {
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      this.lastFocusedElement = document.activeElement;
    }
    this.selectedCheck.set(check);
    setTimeout(() => {
      const dialog = this.checkModalDialog()?.nativeElement;
      if (!dialog) return;
      const focusable = dialog.querySelector<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      );
      (focusable ?? dialog).focus();
    }, 0);
  }

  closeCheckModal() {
    this.selectedCheck.set(null);
    const trigger = this.lastFocusedElement;
    this.lastFocusedElement = null;
    if (trigger && typeof trigger.focus === 'function') {
      setTimeout(() => trigger.focus(), 0);
    }
  }

  onEscapeKey() {
    if (this.selectedCheck()) {
      this.closeCheckModal();
    }
  }

  onModalKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      this.closeCheckModal();
      return;
    }
    if (event.key !== 'Tab') return;
    const dialog = this.checkModalDialog()?.nativeElement;
    if (!dialog) return;
    const focusables = Array.from(
      dialog.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )
    );
    if (focusables.length === 0) {
      event.preventDefault();
      dialog.focus();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    if (event.shiftKey) {
      if (active === first || !dialog.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !dialog.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }

  toggleArtifactTrustPolicy() {
    this.clearJsonVerifyTimer();
    const current = this.currentLedger();
    const nextPolicy: TrustPolicy = current.trust_policy === 'signer_trusted' ? 'integrity_only' : 'signer_trusted';
    const cloned = JSON.parse(JSON.stringify(current));
    cloned.trust_policy = nextPolicy;
    cloned.content_hash = this.verifier.computeContentHash(cloned);
    this.currentLedger.set(cloned);
    this.rawJsonString.set(JSON.stringify(cloned, null, 2));
    this.executeVerification();
    this.showToast(`Política do artefato alterada para: ${nextPolicy}`);
  }

  toggleOnline() {
    this.online.update(v => !v);
    this.executeVerification();
  }

  selectScenario(id: string) {
    const found = this.scenarios().find(s => s.id === id);
    if (!found) return;
    this.clearJsonVerifyTimer();
    this.stopAudio();
    this.selectedScenarioId.set(id);
    this.currentLedger.set(found.ledger);
    this.rawJsonString.set(JSON.stringify(found.ledger, null, 2));
    this.jsonError.set(null);
    this.ledgerFileName.set(`arkhe_ledger_${found.id}.json`);
    this.ledgerSource.set('demo');
    this.audioASource.set('demo');
    this.audioBSource.set('demo');
    this.intakeMessages.set([]);
    this.audioABytes.set(found.audioABytes);
    this.audioBBytes.set(found.audioBBytes);
    this.audioAName.set(found.audioAName);
    this.audioBName.set(found.audioBName);
    this.audioAIsLocalUpload.set(false);
    this.audioBIsLocalUpload.set(false);
    this.audioAJumbfScan.set(null);
    this.audioBJumbfScan.set(null);
    this.c2paAVerified.set(found.c2paAVerified);
    this.c2paBVerified.set(found.c2paBVerified);
    this.c2paAManifestDetail.set(found.c2paAVerified.manifestDetail ?? null);
    this.c2paBManifestDetail.set(found.c2paBVerified.manifestDetail ?? null);
    this.audioARegistration = this.registerAudioBuffer('A', found.audioABytes, 'demo');
    this.audioBRegistration = this.registerAudioBuffer('B', found.audioBBytes, 'demo');
    void this.executeVerification();
  }

  retryTopAlert() {
    void this.executeVerification();
  }

  async executeVerification() {
    const requestId = ++this.verificationRequestId;
    this.isVerifying.set(true);
    this.verificationError.set(null);
    try {
      if (this.audioARegistration || this.audioBRegistration) {
        await Promise.all([this.audioARegistration, this.audioBRegistration]);
        if (requestId !== this.verificationRequestId) return;
      }

      const selectedReq = this.requireTrustPolicy();
      const reqPolicy: TrustPolicy | null = selectedReq === 'none' ? null : selectedReq;
      const audioA = this.audioABytes() || undefined;
      const audioB = this.audioBBytes() || undefined;
      const rep = await this.verifier.runPreflightVerification({
        ledger: this.currentLedger(),
        mode: this.mode(),
        trustPolicy: this.currentLedger().trust_policy,
        requireTrustPolicy: reqPolicy,
        audioAId: this.audioAId,
        audioBId: this.audioBId,
        audioABytes: audioA,
        audioBBytes: audioB,
        c2paAVerified: this.c2paAVerified(),
        c2paBVerified: this.c2paBVerified(),
        online: this.online(),
        solanaRpcUrl: this.solanaRpcUrl()
      });
      if (requestId !== this.verificationRequestId) {
        return;
      }
      this.verificationReport.set(rep);
    } catch (e: unknown) {
      if (requestId === this.verificationRequestId) {
        console.error('Verification failure:', e);
        const msg = e instanceof Error ? e.message : 'Falha inesperada durante a verificação preflight.';
        this.verificationError.set(msg);
      }
    } finally {
      if (requestId === this.verificationRequestId) {
        this.isVerifying.set(false);
      }
    }
  }

  // --- Audio Player & Sound Synthesis ---

  async playAudio(target: 'A' | 'B') {
    if (this.currentlyPlaying() === target) {
      this.stopAudio();
      return;
    }

    this.stopAudio();

    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!bytes) {
      this.showToast('Nenhum dado de áudio carregado.');
      return;
    }

    try {
      if (typeof window === 'undefined') return;
      const AudioCtx = window.AudioContext || (window as unknown as {webkitAudioContext: typeof AudioContext}).webkitAudioContext;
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

      // Clone array buffer for decoding
      const arrayBuffer = new ArrayBuffer(bytes.byteLength);
      new Uint8Array(arrayBuffer).set(bytes);
      const audioBuffer = await this.audioContext.decodeAudioData(arrayBuffer);

      const source = this.audioContext.createBufferSource();
      source.buffer = audioBuffer;
      source.connect(this.audioContext.destination);

      this.currentAudioSource = source;
      this.currentlyPlaying.set(target);
      this.audioPlayProgress.set(0);

      const duration = audioBuffer.duration;
      const startTime = this.audioContext.currentTime;

      this.playbackTimer = setInterval(() => {
        if (!this.audioContext) return;
        const elapsed = this.audioContext.currentTime - startTime;
        const progress = Math.min(100, (elapsed / duration) * 100);
        this.audioPlayProgress.set(progress);
        if (elapsed >= duration) {
          this.stopAudio();
        }
      }, 50);

      source.onended = () => {
        this.stopAudio();
      };

      source.start(0);
    } catch (e: unknown) {
      console.error('Playback error:', e);
      this.showToast('Falha na reprodução do áudio WAV.');
      this.stopAudio();
    }
  }

  stopAudio() {
    if (this.playbackTimer) {
      clearInterval(this.playbackTimer);
      this.playbackTimer = null;
    }
    if (this.currentAudioSource) {
      try {
        this.currentAudioSource.stop();
      } catch {
        // Ignored
      }
      this.currentAudioSource = null;
    }
    this.currentlyPlaying.set(null);
    this.audioPlayProgress.set(0);
  }

  downloadWav(target: 'A' | 'B') {
    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    const name = target === 'A' ? this.audioAName() : this.audioBName();
    if (!bytes) return;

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

  async handleAudioFileUpload(target: 'A' | 'B', event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    await this.handleIntakeFiles([input.files[0]], target);
  }

  async handleAudioFilesDrop(target: 'A' | 'B', files: File[]) {
    if (!files || files.length === 0) return;
    await this.handleIntakeFiles([files[0]], target);
  }

  handleUnsupportedIntakeFiles(fileNames: string[]) {
    if (!fileNames.length) return;
    this.intakeMessages.update(list => [
      ...list,
      this.createIntakeMessage(
        'error',
        'Tipo de arquivo não suportado',
        `Formato não suportado ignorado: ${fileNames.join(', ')}. Use áudio (.wav, .mp3, .flac, .ogg, .m4a) ou Ledger JSON (.json).`
      ),
    ]);
    this.showToast(`Formato não suportado ignorado: ${fileNames.join(', ')}. Use áudio ou JSON.`);
  }

  async importLedgerJsonFile(file: File): Promise<boolean> {
    this.clearJsonVerifyTimer();
    try {
      const rawText = await this.readFileAsText(file);
      const {parsed, error} = this.verifier.parseJsonRejectingDuplicates(rawText);
      if (error) {
        this.jsonError.set(`Erro ao importar ${file.name}: ${error}`);
        this.showToast(`Ledger JSON rejeitado (${file.name}): ${error}`);
        return false;
      }

      if (!this.isValidArkheLedgerCandidate(parsed)) {
        const msg = 'Estrutura de Ledger Arkhe inválida (campos target_a e target_b obrigatórios).';
        this.jsonError.set(msg);
        this.showToast(msg);
        return false;
      }

      this.currentLedger.set(parsed);
      this.rawJsonString.set(JSON.stringify(parsed, null, 2));
      this.jsonError.set(null);
      this.ledgerFileName.set(file.name);
      this.ledgerSource.set('local');
      void this.executeVerification();
      this.showToast(`Ledger JSON importado: ${file.name}`);
      return true;
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha ao ler arquivo JSON.';
      this.jsonError.set(msg);
      this.showToast(`Falha ao importar JSON: ${msg}`);
      return false;
    }
  }

  async handleIntakeFiles(files: File[], explicitSlot?: 'A' | 'B' | 'ledger'): Promise<void> {
    if (!files || files.length === 0) return;

    const messages: IntakeMessage[] = [];
    const jsonFiles: File[] = [];
    const audioFiles: File[] = [];

    for (const file of files) {
      const kind = this.classifyIntakeFile(file);
      if (kind === 'unsupported') {
        messages.push(this.createIntakeMessage(
          'error',
          'Tipo de arquivo não suportado',
          `O arquivo "${file.name}" não é um áudio suportado (.wav, .mp3, .flac, .ogg, .m4a) nem um Ledger JSON (.json).`
        ));
        continue;
      }

      if (explicitSlot === 'ledger' && kind !== 'json') {
        messages.push(this.createIntakeMessage(
          'error',
          'Formato incompatível para Ledger JSON',
          `O arquivo "${file.name}" não é um arquivo .json válido.`
        ));
        continue;
      }

      if ((explicitSlot === 'A' || explicitSlot === 'B') && kind !== 'audio') {
        messages.push(this.createIntakeMessage(
          'error',
          `Formato incompatível para Alvo ${explicitSlot}`,
          `O arquivo "${file.name}" não é um arquivo de áudio suportado.`
        ));
        continue;
      }

      const maxBytes = kind === 'json' ? MAX_LOCAL_JSON_BYTES : MAX_LOCAL_AUDIO_BYTES;
      if (typeof file.size === 'number' && file.size > maxBytes) {
        const limitMb = Math.round(maxBytes / (1024 * 1024));
        messages.push(this.createIntakeMessage(
          'error',
          'Arquivo excede o limite de memória local',
          `"${file.name}" excede o limite seguro de ${limitMb} MB para processamento offline no navegador.`
        ));
        continue;
      }

      if (kind === 'json') {
        jsonFiles.push(file);
      } else {
        audioFiles.push(file);
      }
    }

    let stateChanged = false;
    const summaryParts: string[] = [];

    // 1. Process JSON ledger files first so SHA-256 auto-routing matches the newly imported ledger
    for (const jsonFile of jsonFiles) {
      const rawText = await this.readFileAsText(jsonFile);
      const {parsed, error} = this.verifier.parseJsonRejectingDuplicates(rawText);
      if (error || !parsed) {
        messages.push(this.createIntakeMessage(
          'error',
          `Falha ao importar Ledger JSON (${jsonFile.name})`,
          error
            ? `Erro de validação JSON: ${error}. O estado válido anterior foi preservado.`
            : 'O arquivo JSON não pôde ser interpretado. O estado válido anterior foi preservado.'
        ));
        continue;
      }

      if (!this.isValidArkheLedgerCandidate(parsed)) {
        messages.push(this.createIntakeMessage(
          'error',
          `Estrutura de Ledger Arkhe inválida (${jsonFile.name})`,
          'O JSON deve conter target_a, target_b, schema_version e trust_policy. O estado válido anterior foi preservado.'
        ));
        continue;
      }

      this.clearJsonVerifyTimer();
      this.currentLedger.set(parsed);
      this.rawJsonString.set(JSON.stringify(parsed, null, 2));
      this.jsonError.set(null);
      this.ledgerFileName.set(jsonFile.name);
      this.ledgerSource.set('local');
      stateChanged = true;
      summaryParts.push(`Ledger ${jsonFile.name}`);
    }

    // 2. Process audio files inside the Web Worker (SHA-256 + WASM C2PA parsing + JUMBF scan)
    if ((explicitSlot === 'A' || explicitSlot === 'B') && audioFiles.length > 0) {
      const audioFile = audioFiles[0];
      try {
        const arrayBuffer = await audioFile.arrayBuffer();
        const bytes = new Uint8Array(arrayBuffer);
        if (explicitSlot === 'A') {
          this.audioABytes.set(bytes);
          this.audioAName.set(audioFile.name);
          this.audioASource.set('local');
          this.audioAIsLocalUpload.set(true);
          this.audioAJumbfScan.set(null);
          this.audioARegistration = this.registerAudioBuffer('A', bytes, 'local', audioFile.name);
        } else {
          this.audioBBytes.set(bytes);
          this.audioBName.set(audioFile.name);
          this.audioBSource.set('local');
          this.audioBIsLocalUpload.set(true);
          this.audioBJumbfScan.set(null);
          this.audioBRegistration = this.registerAudioBuffer('B', bytes, 'local', audioFile.name);
        }
        stateChanged = true;
        summaryParts.push(`Alvo ${explicitSlot}: ${audioFile.name}`);
      } catch (err: unknown) {
        const detail = err instanceof Error ? err.message : String(err);
        messages.push(this.createIntakeMessage(
          'error',
          `Falha ao processar áudio (${audioFile.name})`,
          detail
        ));
      }

      this.intakeMessages.set(messages);
      if (stateChanged) {
        void this.executeVerification();
        const summary = `Importado localmente: ${summaryParts.join(' · ')}`;
        this.liveAnnouncement.set(summary);
        this.showToast(summary);
      } else if (messages.length > 0) {
        this.liveAnnouncement.set(messages[0].title);
      }
      return;
    }

    interface PreparedAudio {
      file: File;
      bytes: Uint8Array;
      reg: RegisteredAudioResult;
    }

    const preparedAudios: PreparedAudio[] = [];
    for (const audioFile of audioFiles) {
      try {
        const arrayBuffer = await audioFile.arrayBuffer();
        const bytes = new Uint8Array(arrayBuffer);
        const reg = await this.verifier.registerAudio(bytes);
        preparedAudios.push({file: audioFile, bytes, reg});
      } catch (err: unknown) {
        const detail = err instanceof Error ? err.message : String(err);
        messages.push(this.createIntakeMessage(
          'error',
          `Falha ao processar áudio (${audioFile.name})`,
          detail
        ));
      }
    }

    const assignedSlots = new Set<'A' | 'B'>();
    const unmatchedAudios: PreparedAudio[] = [];
    const ledger = this.currentLedger();

    for (const item of preparedAudios) {
      if (item.reg.sha256 === ledger.target_a?.sha256 && !assignedSlots.has('A')) {
        this.applyRegisteredLocalAudio('A', item.file.name, item.bytes, item.reg, messages);
        assignedSlots.add('A');
        stateChanged = true;
        summaryParts.push(`Alvo A (SHA-256 match): ${item.file.name}`);
      } else if (item.reg.sha256 === ledger.target_b?.sha256 && !assignedSlots.has('B')) {
        this.applyRegisteredLocalAudio('B', item.file.name, item.bytes, item.reg, messages);
        assignedSlots.add('B');
        stateChanged = true;
        summaryParts.push(`Alvo B (SHA-256 match): ${item.file.name}`);
      } else {
        unmatchedAudios.push(item);
      }
    }

    for (const item of unmatchedAudios) {
      const defaultSlot = this.intakeAudioTarget();
      const slot: 'A' | 'B' = !assignedSlots.has(defaultSlot)
        ? defaultSlot
        : !assignedSlots.has('A')
          ? 'A'
          : !assignedSlots.has('B')
            ? 'B'
            : 'A';
      this.applyRegisteredLocalAudio(slot, item.file.name, item.bytes, item.reg, messages);
      assignedSlots.add(slot);
      stateChanged = true;
      summaryParts.push(`Alvo ${slot}: ${item.file.name}`);
    }

    this.intakeMessages.set(messages);

    if (stateChanged) {
      await this.executeVerification();
      const summary = `Importado localmente: ${summaryParts.join(' · ')}`;
      this.liveAnnouncement.set(summary);
      this.showToast(summary);
    } else if (messages.length > 0) {
      this.liveAnnouncement.set(messages[0].title);
    }
  }

  setAudioToMatchTarget(target: 'A' | 'B') {
    const scn = this.scenarios().find(s => s.id === this.selectedScenarioId());
    if (scn) {
      const bytes = target === 'A' ? scn.audioABytes : scn.audioBBytes;
      if (target === 'A') {
        this.audioASource.set('demo');
        this.audioAName.set(scn.audioAName);
        this.audioABytes.set(bytes);
        this.audioAIsLocalUpload.set(false);
        this.audioAJumbfScan.set(null);
        this.c2paAVerified.set(scn.c2paAVerified);
        this.c2paAManifestDetail.set(scn.c2paAVerified.manifestDetail ?? null);
        this.audioARegistration = this.registerAudioBuffer('A', bytes, 'demo');
      } else {
        this.audioBSource.set('demo');
        this.audioBName.set(scn.audioBName);
        this.audioBBytes.set(bytes);
        this.audioBIsLocalUpload.set(false);
        this.audioBJumbfScan.set(null);
        this.c2paBVerified.set(scn.c2paBVerified);
        this.c2paBManifestDetail.set(scn.c2paBVerified.manifestDetail ?? null);
        this.audioBRegistration = this.registerAudioBuffer('B', bytes, 'demo');
      }
      void this.executeVerification();
      this.showToast(`Áudio ${target} restaurado para o padrão do cenário.`);
    }
  }

  tamperAudio(target: 'A' | 'B') {
    const existing = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!existing) return;
    const tampered = new Uint8Array(existing.length + 4);
    tampered.set(existing, 0);
    tampered.set([0xde, 0xad, 0xbe, 0xef], existing.length);

    if (target === 'A') {
      this.audioABytes.set(tampered);
      this.audioARegistration = this.registerAudioBuffer('A', tampered);
    } else {
      this.audioBBytes.set(tampered);
      this.audioBRegistration = this.registerAudioBuffer('B', tampered);
    }

    void this.executeVerification();
    this.showToast(`Áudio ${target} corrompido com bytes de injeção (dispara falha em I1${target.toLowerCase()}).`);
  }

  // --- C2PA State Manipulations (Demo Scenarios Only) ---

  toggleC2paIntegrity(target: 'A' | 'B') {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') {
      this.showToast('Alternância manual de C2PA disponível apenas em cenários de demonstração.');
      return;
    }
    if (target === 'A') {
      this.c2paAVerified.update(c => ({
        ...c,
        integrity: c.integrity === 'valid' ? 'invalid' : 'valid'
      }));
    } else {
      this.c2paBVerified.update(c => ({
        ...c,
        integrity: c.integrity === 'valid' ? 'invalid' : 'valid'
      }));
    }
    this.executeVerification();
    this.showToast(`Integridade de C2PA ${target} alternada.`);
  }

  toggleC2paTrust(target: 'A' | 'B') {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') {
      this.showToast('Alternância manual de C2PA disponível apenas em cenários de demonstração.');
      return;
    }
    if (target === 'A') {
      this.c2paAVerified.update(c => ({
        ...c,
        trust: c.trust === 'trusted' ? 'untrusted_self_signed' : 'trusted'
      }));
    } else {
      this.c2paBVerified.update(c => ({
        ...c,
        trust: c.trust === 'trusted' ? 'untrusted_self_signed' : 'trusted'
      }));
    }
    this.executeVerification();
    this.showToast(`Status de confiança de C2PA ${target} alternado.`);
  }

  // --- JSON Ledger Studio & Recalculation ---

  onJsonEditorChange(val: string) {
    this.rawJsonString.set(val);
    this.clearJsonVerifyTimer();
    try {
      const parsed = JSON.parse(val);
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

  formatJson() {
    try {
      const parsed = JSON.parse(this.rawJsonString());
      this.rawJsonString.set(JSON.stringify(parsed, null, 2));
      this.jsonError.set(null);
    } catch (e: unknown) {
      this.jsonError.set((e as Error)?.message || 'JSON inválido');
    }
  }

  recalculateContentHash() {
    this.clearJsonVerifyTimer();
    try {
      const cloned = JSON.parse(this.rawJsonString());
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
      this.executeVerification();
      this.showToast(`Hashes canônicos RFC 8785 recalculados com sucesso!`);
    } catch (e: unknown) {
      this.jsonError.set((e as Error)?.message || 'Falha ao recalcular hashes');
    }
  }

  // --- Terminal Output Generation ---

  generateCliOutput(): string {
    const rep = this.verificationReport();
    if (!rep) return 'Nenhum relatório de verificação gerado.';

    const lines: string[] = [];
    lines.push('═'.repeat(74));
    lines.push(`ARKHE PREFLIGHT v${this.appVersion()} — MODO ${rep.mode.toUpperCase()} (${this.releaseDate()})`);
    lines.push('═'.repeat(74));
    lines.push(`Online: ${this.online()} | RPC: ${this.solanaRpcUrl()}`);
    if (rep.requireTrustPolicy) {
      lines.push(`--require-trust-policy: ${rep.requireTrustPolicy}`);
    }
    lines.push(`trust_policy (artefato): ${this.currentLedger().trust_policy}`);
    lines.push(`Tempo de execução: ${rep.executionTimeMs.toFixed(2)} ms`);
    lines.push('');
    lines.push('DIAGNÓSTICOS:');

    for (const c of rep.checks) {
      const icon = c.result === 'PASS' ? '✓' : c.result === 'FAIL' ? '✗' : c.result === 'WARN' ? '⚠' : '○';
      lines.push(`  ${icon} [${c.severity.padEnd(9)}] ${c.id.padEnd(5)}: ${c.name.padEnd(20)} — ${c.result}`);
      if (c.detail) {
        lines.push(`      └─ ${c.detail}`);
      }
    }

    lines.push('');
    if (rep.overallStatus === 'FAIL') {
      lines.push('═'.repeat(74));
      lines.push(`RESULTADO GERAL: ✗ FAIL (${rep.hardFailures.length} falhas duras)`);
      lines.push('═'.repeat(74));
      for (const hf of rep.hardFailures) {
        lines.push(`  ✗ ${hf.id}: ${hf.name}`);
        if (hf.detail) lines.push(`      └─ ${hf.detail}`);
      }
      if (rep.mode === 'release' && rep.releaseIssues.length > 0) {
        lines.push('─'.repeat(74));
        lines.push(`PORTÕES DE RELEASE BLOQUEADOS (${rep.releaseIssues.length}):`);
        for (const issue of rep.releaseIssues) {
          lines.push(`  ✗ ${issue}`);
        }
      }
    } else {
      lines.push('═'.repeat(74));
      lines.push(`RESULTADO GERAL: ✓ PASS (${rep.mode.toUpperCase()}) — Aprovado para Release`);
      lines.push('═'.repeat(74));
      if (rep.contentHash) lines.push(`  content_hash: ${rep.contentHash}`);
      if (rep.txSignature) lines.push(`  tx_signature: ${rep.txSignature}`);
      if (rep.blockTime) lines.push(`  block_time:   ${rep.blockTime}`);
    }

    return lines.join('\n');
  }

  copyCliText() {
    const text = this.generateCliOutput();
    navigator.clipboard.writeText(text);
    this.showToast('Saída do terminal CLI copiada!');
  }

  copyText(text: string, label: string) {
    navigator.clipboard.writeText(text);
    this.showToast(`${label} copiado!`);
  }

  downloadPythonScript() {
    window.location.href = '/api/script/download';
  }

  downloadLedgerJson() {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(this.rawJsonString());
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `arkhe_ledger_${this.currentLedger().target_a.title.slice(0, 10).toLowerCase().replace(/[^a-z0-9]/g, '_')}_v${this.appVersion()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  }

  updateMmrCalcLeaf(val: string) {
    const n = parseInt(val, 10);
    if (!isNaN(n) && n >= 0) {
      this.calcLeafIndex.set(n);
    }
  }

  updateMmrCalcCount(val: string) {
    const n = parseInt(val, 10);
    if (!isNaN(n) && n >= 1) {
      this.calcLeafCount.set(n);
    }
  }

  updateCpTrials(val: string) {
    const n = parseInt(val, 10);
    if (!isNaN(n) && n > 0) this.cpTrials.set(n);
  }

  updateCpFailures(val: string) {
    const k = parseInt(val, 10);
    if (!isNaN(k) && k >= 0) this.cpFailures.set(k);
  }

  // --- Web3 & Solana Actions ---

  switchSolanaCluster(c: SolanaCluster) {
    this.solanaService.setCluster(c);
    this.solanaRpcUrl.set(this.solanaService.getRpcUrl());
    this.showToast(`Cluster alterado para ${SOLANA_CLUSTERS[c]?.name || c}`);
  }

  async connectPhantomOrSolflare() {
    try {
      await this.solanaService.connectInjectedWallet();
      this.showToast('Carteira Web3 conectada com sucesso!');
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Erro ao conectar carteira';
      this.showToast(msg);
    }
  }

  async generateEphemeralWallet() {
    try { await this.solanaService.generateNewEphemeralWallet(); this.showToast('Carteira Ed25519 criada. Saldo consultado na rede.'); }
    catch (error) { this.showToast(error instanceof Error ? error.message : 'Não foi possível criar a carteira.'); }
  }

  disconnectSolanaWallet() {
    this.solanaService.disconnectWallet();
    this.showToast('Carteira desconectada.');
  }

  async requestSolAirdrop() {
    try {
      this.showToast('Solicitando 1 SOL de airdrop na Devnet...');
      await this.solanaService.requestAirdrop();
      this.showToast('Airdrop de 1 SOL creditado com sucesso!');
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha no airdrop';
      this.showToast(msg);
    }
  }

  async executeAnchorToSolana() {
    const ledger = this.currentLedger();
    if (!ledger.anchor?.mmr_root) {
      this.showToast('Erro: mmr_root ausente no ledger.');
      return;
    }

    try {
      // Recompute content_hash first to ensure consistency
      const contentHash = this.verifier.computeContentHash(ledger);
      const res = await this.solanaService.anchorToSolana(contentHash, ledger.anchor.mmr_root);

      // Update current ledger with on-chain anchor data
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

      // Automatically inspect transaction
      await this.solanaService.inspectTransaction(res.signature, res.commitment, updated.generated_at);

      this.executeVerification();
      this.showToast(`Ancoragem concluída! Assinatura: ${res.signature.slice(0, 12)}…`);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha ao ancorar na Solana';
      this.showToast(msg);
    }
  }

  async runInspectTransaction(sig?: string) {
    const targetSig = (sig || this.inspectSearchSignature() || this.currentLedger().anchor?.tx_signature || '').trim();
    if (!targetSig) {
      this.showToast('Informe uma assinatura de transação válida.');
      return;
    }
    this.inspectSearchSignature.set(targetSig);
    const expCommitment = this.currentLedger().anchor?.anchor_commitment;
    const genAt = this.currentLedger().generated_at;
    await this.solanaService.inspectTransaction(targetSig, expCommitment, genAt);
  }

  prefillInspector(sig: string) {
    this.inspectSearchSignature.set(sig);
    this.runInspectTransaction(sig);
  }

  // --- Private Helpers ---

  private createIntakeMessage(
    severity: IntakeMessage['severity'],
    title: string,
    detail: string
  ): IntakeMessage {
    return {
      id: `intake-msg-${++this.intakeMessageSeq}`,
      severity,
      title,
      detail,
    };
  }

  private classifyIntakeFile(file: File): 'json' | 'audio' | 'unsupported' {
    const name = (file.name || '').toLowerCase();
    const type = (file.type || '').toLowerCase();

    if (name.endsWith('.json') || type === 'application/json' || type === 'text/json') {
      return 'json';
    }
    if (type.startsWith('audio/')) {
      return 'audio';
    }
    const dotIdx = name.lastIndexOf('.');
    if (dotIdx !== -1 && AUDIO_FILE_EXTENSIONS.has(name.slice(dotIdx))) {
      return 'audio';
    }
    return 'unsupported';
  }

  private async readFileAsText(file: File): Promise<string> {
    if (typeof file.text === 'function') {
      return file.text();
    }
    const buffer = await file.arrayBuffer();
    return new TextDecoder('utf-8').decode(new Uint8Array(buffer));
  }

  private isValidArkheLedgerCandidate(value: unknown): value is ArkheLedger {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return false;
    }
    const candidate = value as Record<string, unknown>;
    return (
      typeof candidate['schema_version'] === 'string' &&
      typeof candidate['trust_policy'] === 'string' &&
      typeof candidate['target_a'] === 'object' &&
      candidate['target_a'] !== null &&
      typeof candidate['target_b'] === 'object' &&
      candidate['target_b'] !== null
    );
  }

  private resolveLocalC2paState(
    target: 'A' | 'B',
    reg: RegisteredAudioResult
  ): {status: C2PAVerifiedStatus; detail: C2PAManifestDetail | null} {
    if (reg.hasC2paManifest) {
      return {
        status: {
          integrity: reg.c2paStatus.integrity,
          signature: reg.c2paStatus.signature,
          hard_binding: reg.c2paStatus.hard_binding,
          trust: reg.c2paStatus.trust ?? 'missing',
        },
        detail: reg.c2paManifestDetail,
      };
    }

    return {
      status: this.buildStructuralC2paStatus(target, reg.jumbfScan, reg.sha256),
      detail: null,
    };
  }

  private applyRegisteredLocalAudio(
    target: 'A' | 'B',
    fileName: string,
    bytes: Uint8Array,
    reg: RegisteredAudioResult,
    messages: IntakeMessage[]
  ): void {
    const prevId = target === 'A' ? this.audioAId : this.audioBId;
    if (prevId && prevId !== reg.audioId) {
      this.verifier.releaseAudio(prevId);
    }

    const {status, detail} = this.resolveLocalC2paState(target, reg);

    if (target === 'A') {
      this.audioASeq++;
      this.audioARegistration = null;
      this.audioAId = reg.audioId;
      this.audioARegisteredBytes = bytes;
      this.audioABytes.set(bytes);
      this.audioAName.set(fileName);
      this.audioAComputedSha.set(reg.sha256);
      this.audioASource.set('local');
      this.audioAIsLocalUpload.set(true);
      this.audioAJumbfScan.set(reg.jumbfScan);
      this.c2paAVerified.set(status);
      this.c2paAManifestDetail.set(detail);
    } else {
      this.audioBSeq++;
      this.audioBRegistration = null;
      this.audioBId = reg.audioId;
      this.audioBRegisteredBytes = bytes;
      this.audioBBytes.set(bytes);
      this.audioBName.set(fileName);
      this.audioBComputedSha.set(reg.sha256);
      this.audioBSource.set('local');
      this.audioBIsLocalUpload.set(true);
      this.audioBJumbfScan.set(reg.jumbfScan);
      this.c2paBVerified.set(status);
      this.c2paBManifestDetail.set(detail);
    }

    if (reg.c2paError) {
      messages.push(this.createIntakeMessage(
        'error',
        `Erro no Manifesto C2PA de Alvo ${target} (${fileName})`,
        reg.c2paError
      ));
    } else if (!reg.hasC2paManifest && !reg.jumbfScan.detected) {
      messages.push(this.createIntakeMessage(
        'warning',
        `Manifesto C2PA ausente em Alvo ${target} (${fileName})`,
        `Nenhum superbox JUMBF C2PA 2.4 foi encontrado neste áudio. Os cheques I10v${target} e I10c refletem status ausente.`
      ));
    }
  }

  private buildStructuralC2paStatus(
    target: 'A' | 'B',
    scan: JumbfScanResult,
    computedSha: string
  ): C2PAVerifiedStatus {
    if (!scan.detected) {
      return {
        integrity: 'missing_manifest',
        signature: 'missing_manifest',
        hard_binding: 'missing_manifest',
        trust: 'missing_manifest',
        source: 'browser_jumbf_scan',
        jumbf: scan
      };
    }

    const ledger = this.currentLedger();
    const declaredSha = target === 'A' ? ledger.target_a.sha256 : ledger.target_b.sha256;
    const declaredC2paSha =
      target === 'A'
        ? ledger.c2pa?.a?.manifestDetail?.hardBindingSha256
        : ledger.c2pa?.b?.manifestDetail?.hardBindingSha256;

    let hardBinding = 'not_checked';
    if (scan.hardBindingDigestHex) {
      const digest = scan.hardBindingDigestHex.toLowerCase();
      if (
        digest === computedSha.toLowerCase() ||
        digest === declaredSha.toLowerCase() ||
        (declaredC2paSha && digest === declaredC2paSha.toLowerCase())
      ) {
        hardBinding = 'match';
      } else {
        hardBinding = 'mismatch';
      }
    }

    return {
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: hardBinding,
      trust: 'not_checked_cli_required',
      source: 'browser_jumbf_scan',
      jumbf: scan
    };
  }

  private registerAudioBuffer(
    target: 'A' | 'B',
    bytes: Uint8Array | null,
    source: 'demo' | 'local' = 'demo',
    fileName?: string
  ): Promise<void> | null {
    const existingId = target === 'A' ? this.audioAId : this.audioBId;
    const existingBytes = target === 'A' ? this.audioARegisteredBytes : this.audioBRegisteredBytes;
    if (bytes && existingId && existingBytes === bytes && source === 'demo') {
      return null;
    }

    const seq = target === 'A' ? ++this.audioASeq : ++this.audioBSeq;
    const prevId = target === 'A' ? this.audioAId : this.audioBId;
    if (prevId) {
      this.verifier.releaseAudio(prevId);
      if (target === 'A') {
        this.audioAId = null;
        this.audioARegisteredBytes = null;
      } else {
        this.audioBId = null;
        this.audioBRegisteredBytes = null;
      }
    }

    if (!bytes) {
      if (target === 'A') {
        this.audioAComputedSha.set('—');
        this.audioAJumbfScan.set(null);
      } else {
        this.audioBComputedSha.set('—');
        this.audioBJumbfScan.set(null);
      }
      return null;
    }

    const task = (async () => {
      const result = await this.verifier.registerAudio(bytes);
      const currentSeq = target === 'A' ? this.audioASeq : this.audioBSeq;
      if (seq !== currentSeq) {
        this.verifier.releaseAudio(result.audioId);
        return;
      }

      if (target === 'A') {
        this.audioAId = result.audioId;
        this.audioARegisteredBytes = bytes;
        this.audioAComputedSha.set(result.sha256);
        this.audioAJumbfScan.set(result.jumbfScan);
      } else {
        this.audioBId = result.audioId;
        this.audioBRegisteredBytes = bytes;
        this.audioBComputedSha.set(result.sha256);
        this.audioBJumbfScan.set(result.jumbfScan);
      }

      if (source === 'local') {
        const {status, detail} = this.resolveLocalC2paState(target, result);
        if (target === 'A') {
          this.c2paAVerified.set(status);
          this.c2paAManifestDetail.set(detail);
        } else {
          this.c2paBVerified.set(status);
          this.c2paBManifestDetail.set(detail);
        }
        const labelName = fileName || (target === 'A' ? this.audioAName() : this.audioBName());
        if (result.c2paError) {
          this.intakeMessages.update(list => [
            ...list,
            this.createIntakeMessage(
              'error',
              `Erro no Manifesto C2PA de Alvo ${target} (${labelName})`,
              result.c2paError!
            ),
          ]);
        } else if (!result.hasC2paManifest && !result.jumbfScan.detected) {
          this.intakeMessages.update(list => [
            ...list,
            this.createIntakeMessage(
              'warning',
              `Manifesto C2PA ausente em Alvo ${target} (${labelName})`,
              `Nenhum superbox JUMBF C2PA 2.4 foi encontrado neste áudio. Os cheques I10v${target} e I10c refletem status ausente.`
            ),
          ]);
        }
      }
    })().finally(() => {
      if (target === 'A' && this.audioARegistration === task) {
        this.audioARegistration = null;
      } else if (target === 'B' && this.audioBRegistration === task) {
        this.audioBRegistration = null;
      }
    });

    return task;
  }

  private clearJsonVerifyTimer() {
    if (this.jsonVerifyTimer !== null) {
      clearTimeout(this.jsonVerifyTimer);
      this.jsonVerifyTimer = null;
    }
  }

  private generateWaveformPoints(bytes: Uint8Array | null): number[] {
    if (!bytes || bytes.length <= 44) {
      return Array(64).fill(10);
    }
    const points: number[] = [];
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const numSamples = Math.floor((bytes.length - 44) / 2);
    const step = Math.max(1, Math.floor(numSamples / 64));

    for (let i = 0; i < 64; i++) {
      let maxAmp = 0;
      const start = 44 + i * step * 2;
      for (let s = 0; s < step && start + s * 2 + 1 < bytes.length; s += 4) {
        const val = Math.abs(view.getInt16(start + s * 2, true));
        if (val > maxAmp) maxAmp = val;
      }
      const normalizedHeight = Math.max(4, Math.min(48, Math.round((maxAmp / 32768) * 48)));
      points.push(normalizedHeight);
    }
    return points;
  }

  private formatReleaseDate(isoDate: string): string {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
    if (!match) return isoDate;
    const months = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez'];
    const year = match[1];
    const monthIdx = Number(match[2]) - 1;
    const day = Number(match[3]);
    if (monthIdx < 0 || monthIdx > 11 || Number.isNaN(day)) return isoDate;
    return `${day} ${months[monthIdx]} ${year}`;
  }

  private showToast(msg: string) {
    this.copyNotification.set(msg);
    setTimeout(() => {
      this.copyNotification.set(null);
    }, 3000);
  }
}
