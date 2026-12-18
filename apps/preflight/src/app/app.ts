import {ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, effect, inject, signal, viewChild} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {MatTabsModule} from '@angular/material/tabs';
import {ArkheCurrentPageDirective, ArkheToggleButtonDirective} from '@arkhe/preflight-a11y';
import {
  ArkheLedger,
  GoldenVectorResult,
  JumbfScanResult,
  PreflightCheck,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from './models/arkhe.types';
import {
  AudioComparativeMetricsView,
  AudioDeckMetadata,
  C2paInspectState,
  C2paVerifiedStatus,
  ClopperPearsonResult,
  LocalJumbfNotice,
  MmrEdgeVisual,
  MmrMountainResult,
  MmrNodeVisual,
  MmrSvgVisual
} from './models/tab-views.types';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {AudioMetricsDspResult} from './services/preflight-worker.protocol';
import {C2paInspectionStore} from './services/c2pa-inspection.store';
import {PreflightNotificationService} from './services/preflight-notification.service';
import {ReportExportFormat, ReportExportService} from './services/report-export.service';
import {SolanaInspectionStore} from './services/solana-inspection.store';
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
import {ToastHostComponent} from './components/toast-host.component';

export type {C2paInspectState, C2paVerifiedStatus, MmrEdgeVisual, MmrNodeVisual};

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

const MAX_AUDIO_UPLOAD_BYTES = 25 * 1024 * 1024;
export const MAX_LOCAL_AUDIO_BYTES = MAX_AUDIO_UPLOAD_BYTES;
const DSP_TARGET_SAMPLE_RATE = 16000;
const DSP_MAX_DURATION_SEC = 30;
const DSP_MAX_SAMPLES = DSP_TARGET_SAMPLE_RATE * DSP_MAX_DURATION_SEC;
const WAVEFORM_BAR_COUNT = 64;
const DEFAULT_WAVEFORM_POINTS: readonly number[] = Array<number>(WAVEFORM_BAR_COUNT).fill(10);
const DEMO_AUDIO_METADATA: AudioDeckMetadata = {
  mimeType: 'audio/wav',
  sampleRate: 44100,
  durationSec: 3.2,
  channels: 1,
};
@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  imports: [
    MatIconModule,
    MatTabsModule,
    ArkheCurrentPageDirective,
    ArkheToggleButtonDirective,
    CockpitTabComponent,
    AudioTabComponent,
    MatrixTabComponent,
    MmrTabComponent,
    C2paTabComponent,
    SolanaTabComponent,
    CalibrationTabComponent,
    SelftestTabComponent,
    EditorTabComponent,
    ToastHostComponent
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
  host: {
    '(document:keydown.escape)': 'closeCheckModal()'
  }
})
export class App {
  private verifier = inject(ArkheVerifierService);
  private reportExporter = inject(ReportExportService);
  private destroyRef = inject(DestroyRef);
  readonly c2paStore = inject(C2paInspectionStore);
  readonly notifications = inject(PreflightNotificationService);
  readonly solanaInspectionStore = inject(SolanaInspectionStore);
  readonly solanaService = inject(SolanaWeb3Service);
  readonly i18n = inject(I18nService);
  readonly preflightVersion = PREFLIGHT_VERSION;

  // Web3 & Solana signals
  readonly solanaCluster = this.solanaService.selectedCluster;
  readonly solanaWallet = this.solanaService.walletState;
  readonly anchorProgress = this.solanaService.anchorProgress;
  readonly inspectedTx = this.solanaInspectionStore.inspectedTx;
  readonly isInspectingTx = this.solanaInspectionStore.isInspecting;
  readonly rpcLatencyMs = this.solanaService.rpcLatencyMs;
  readonly inspectSearchSignature = this.solanaInspectionStore.searchSignature;
  readonly availableClusters = Object.values(SOLANA_CLUSTERS);

  // Scenarios repository
  readonly scenarios = signal<SampleScenario[]>(buildSampleScenarios());
  readonly selectedScenarioId = signal<string>('valid-release');

  // Active configurations
  readonly navGroups: readonly NavGroup[] = ['verification', 'proofs', 'solana', 'tools'];
  readonly activeTab = signal<NavTab>('cockpit');
  readonly activeGroup = computed<NavGroup>(() => {
    const tab = this.activeTab();
    if (tab === 'cockpit' || tab === 'matrix' || tab === 'audio') return 'verification';
    if (tab === 'mmr' || tab === 'c2pa') return 'proofs';
    if (tab === 'solana') return 'solana';
    return 'tools';
  });
  readonly activeGroupIndex = computed<number>(() => this.navGroups.indexOf(this.activeGroup()));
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
  readonly audioAMeta = signal<AudioDeckMetadata>(DEMO_AUDIO_METADATA);
  readonly audioBMeta = signal<AudioDeckMetadata>(DEMO_AUDIO_METADATA);
  readonly audioAComputedSha = signal<string>('—');
  readonly audioBComputedSha = signal<string>('—');
  readonly audioAJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioBJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioAIsLocalUpload = signal<boolean>(false);
  readonly audioBIsLocalUpload = signal<boolean>(false);
  readonly audioATampered = signal<boolean>(false);
  readonly audioBTampered = signal<boolean>(false);
  readonly audioASource = this.c2paStore.audioASource;
  readonly audioBSource = this.c2paStore.audioBSource;
  readonly intakeAudioTarget = signal<'A' | 'B'>('A');
  readonly intakeMessages = this.c2paStore.intakeMessages;
  readonly browserAudioMetrics = signal<AudioComparativeMetricsView | null>(null);
  private audioMetricsSeq = 0;
  readonly c2paBackendAvailable = this.c2paStore.c2paBackendAvailable;
  readonly c2paInstalledVersion = this.c2paStore.c2paInstalledVersion;
  readonly c2paBackendMessage = this.c2paStore.c2paBackendMessage;
  readonly c2paBackendRemediation = this.c2paStore.c2paBackendRemediation;
  readonly c2paVerifierName = this.c2paStore.c2paVerifierName;
  readonly c2paAInspectState = this.c2paStore.c2paAInspectState;
  readonly c2paBInspectState = this.c2paStore.c2paBInspectState;
  readonly activeInspectorTarget = this.c2paStore.activeInspectorTarget;
  readonly dropzoneError = this.c2paStore.dropzoneError;
  private userUploadedA = false;
  private userUploadedB = false;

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

  // C2PA verified objects (owned by C2paInspectionStore)
  readonly c2paAVerified = this.c2paStore.c2paAVerified;
  readonly c2paBVerified = this.c2paStore.c2paBVerified;
  readonly c2paAManifestDetail = this.c2paStore.c2paAManifestDetail;
  readonly c2paBManifestDetail = this.c2paStore.c2paBManifestDetail;

  readonly localJumbfNotices = computed<LocalJumbfNotice[]>(() => {
    const notices: LocalJumbfNotice[] = [];
    if (this.audioAIsLocalUpload()) {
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
    if (this.audioBIsLocalUpload()) {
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

  // Detail Modal / Inspector for Check
  readonly selectedCheck = signal<PreflightCheck | null>(null);
  readonly checkModalDialog = viewChild<ElementRef<HTMLElement>>('checkModalDialog');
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

  readonly verificationSummary = computed(() => {
    const checks = this.verificationReport()?.checks ?? [];
    let pass = 0;
    let fail = 0;
    let warn = 0;
    let notChecked = 0;
    for (const check of checks) {
      if (check.result === 'PASS') pass += 1;
      else if (check.result === 'FAIL') fail += 1;
      else if (check.result === 'WARN') warn += 1;
      else if (check.result === 'NOT_CHECKED') notChecked += 1;
    }
    return {
      total: checks.length,
      pass,
      fail,
      warn,
      notChecked
    };
  });

  readonly passCount = computed(() => this.verificationSummary().pass);

  readonly failCount = computed(() => this.verificationSummary().fail);

  readonly warnCount = computed(() => this.verificationSummary().warn);

  readonly notCheckedCount = computed(() => this.verificationSummary().notChecked);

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

  // Audio waveforms decoded PCM peak bars
  readonly audioAWaveformPoints = signal<readonly number[]>(DEFAULT_WAVEFORM_POINTS);
  readonly audioBWaveformPoints = signal<readonly number[]>(DEFAULT_WAVEFORM_POINTS);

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

  readonly ledgerSizeKb = computed(() => {
    const raw = this.rawJsonString();
    return (new TextEncoder().encode(raw).length / 1024).toFixed(1);
  });

  readonly activeInspectorStatus = this.c2paStore.activeVerifiedStatus;
  readonly activeInspectorManifest = this.c2paStore.activeManifestDetail;

  readonly activeInspectorSha = computed<string>(() =>
    this.activeInspectorTarget() === 'A' ? this.audioAComputedSha() : this.audioBComputedSha()
  );

  readonly activeInspectorState = this.c2paStore.activeInspectState;

  readonly i10ctxCheck = computed<PreflightCheck | null>(() => {
    const rep = this.verificationReport();
    if (!rep) return null;
    return rep.checks.find(c => c.id === 'I10ctx' || c.id.startsWith('I10ctx.')) ?? null;
  });

  readonly activeInspectorSignatureVerified = computed<boolean>(() => {
    if (!this.c2paBackendAvailable()) return false;
    const status = this.activeInspectorStatus();
    const baseOk = status.integrity === 'valid' && status.signature === 'valid' && status.hard_binding === 'match';
    if (this.currentLedger().trust_policy === 'signer_trusted') {
      return baseOk && status.trust === 'trusted';
    }
    return baseOk;
  });

  readonly readyArtifactsCount = computed<number>(() => {
    let count = 0;
    if (this.audioABytes()) count += 1;
    if (this.audioBBytes()) count += 1;
    if (!this.jsonError()) count += 1;
    return count;
  });

  readonly cliOutput = computed(() => this.generateCliOutput());

  readonly audioComparativeMetrics = computed<AudioComparativeMetricsView>(() => {
    const usesBrowserDsp =
      this.audioAIsLocalUpload() ||
      this.audioBIsLocalUpload() ||
      this.audioATampered() ||
      this.audioBTampered();

    if (usesBrowserDsp) {
      const localDecks: string[] = [];
      if (this.audioAIsLocalUpload() || this.audioASource() === 'local') localDecks.push('Deck A');
      if (this.audioBIsLocalUpload() || this.audioBSource() === 'local') localDecks.push('Deck B');
      const tamperedDecks: string[] = [];
      if (this.audioATampered()) tamperedDecks.push('Deck A (I1a)');
      if (this.audioBTampered()) tamperedDecks.push('Deck B (I1b)');

      const reasonParts: string[] = [];
      if (localDecks.length > 0) {
        reasonParts.push(`Áudio local carregado em ${localDecks.join(' e ')}`);
      }
      if (tamperedDecks.length > 0) {
        reasonParts.push(`SHA-256 divergente do ledger em ${tamperedDecks.join(' e ')}`);
      }
      const deckReason =
        reasonParts.length > 0
          ? `${reasonParts.join('. ')}.`
          : 'Os bytes locais divergem do ledger assinado.';

      const localView = this.browserAudioMetrics();
      if (localView) {
        if (localView.source === 'unmeasured') {
          return {
            ...localView,
            reason: localView.errorDetail ? `${deckReason} ${localView.errorDetail}` : deckReason,
          };
        }
        return localView;
      }
      return {
        source: 'analyzing',
        badgeLabel: 'Analisando PCM Local…',
        sourceLabel: 'Analisando',
        reason: deckReason,
        clapCosine: 'Não medido',
        pitchContourDtw: 'Não medido',
        harmonicChromaCorrelation: 'Não medido',
        rhythmOnsetIou: 'Não medido',
        melodicStatus: null,
        methodNote:
          'Aproximação PCM local em execução no Web Worker (16 kHz mono, até 30 s) — não equivale a embeddings neurais CLAP de servidor.',
        cards: [
          {id: 'rms', label: 'Distância de Energia RMS', value: '…', detail: 'Diferença de amplitude PCM local', tone: 'neutral'},
          {id: 'zcr', label: 'Delta de Cruzamento por Zero (ZCR)', value: '…', detail: 'Variação temporal de sinal PCM', tone: 'cyan'},
          {id: 'centroid', label: 'Cosseno do Centroide Espectral', value: '…', detail: 'Janelamento Hann · aproximação DSP local', tone: 'amber'},
          {id: 'chroma', label: 'Correlação Croma (12 bins)', value: '…', detail: 'Perfil cromático PCM local', tone: 'purple'},
        ],
        errorDetail: null,
      };
    }

    return this.buildLedgerAudioMetricsView(this.currentLedger());
  });

  readonly audioMetrics = this.audioComparativeMetrics;

  constructor() {
    this.c2paStore.resetBothToDemo(this.scenarios()[0]);

    let lastSettledSeq = this.c2paStore.inspectionSettledSeq();
    effect(() => {
      const seq = this.c2paStore.inspectionSettledSeq();
      if (seq !== lastSettledSeq) {
        lastSettledSeq = seq;
        void this.executeVerification();
      }
    });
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
    void this.c2paStore.probeBackendStatus();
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

  onGroupIndexChange(index: number) {
    const group = this.navGroups[index];
    if (group) {
      this.setGroup(group);
    }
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
    this.notifications.info(`Política do artefato alterada para: ${nextPolicy}`);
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
    this.c2paStore.resetBothToDemo(found);
    this.audioABytes.set(found.audioABytes);
    this.audioBBytes.set(found.audioBBytes);
    this.audioAName.set(found.audioAName);
    this.audioBName.set(found.audioBName);
    this.audioAMeta.set(DEMO_AUDIO_METADATA);
    this.audioBMeta.set(DEMO_AUDIO_METADATA);
    this.audioAWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
    this.audioBWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
    this.audioAIsLocalUpload.set(false);
    this.audioBIsLocalUpload.set(false);
    this.audioATampered.set(false);
    this.audioBTampered.set(false);
    this.intakeAudioTarget.set('A');
    this.audioMetricsSeq++;
    this.browserAudioMetrics.set(null);
    this.audioAJumbfScan.set(null);
    this.audioBJumbfScan.set(null);
    this.audioASeq++;
    this.audioBSeq++;
    this.audioARegistration = this.registerAudioBuffer('A', found.audioABytes, false);
    this.audioBRegistration = this.registerAudioBuffer('B', found.audioBBytes, false);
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
        c2paVerifyAvailable: this.c2paBackendAvailable(),
        c2paInstalledVersion: this.c2paInstalledVersion(),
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
      this.notifications.warning('Nenhum dado de áudio carregado.');
      return;
    }

    try {
      if (typeof window === 'undefined') return;
      const AudioCtx = window.AudioContext || (window as unknown as {webkitAudioContext: typeof AudioContext}).webkitAudioContext;
      if (!AudioCtx) {
        this.notifications.error('Web Audio API não suportada neste navegador.');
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
      this.notifications.error('Falha na reprodução do áudio WAV.');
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

  downloadAudio(target: 'A' | 'B') {
    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    const name = target === 'A' ? this.audioAName() : this.audioBName();
    const meta = target === 'A' ? this.audioAMeta() : this.audioBMeta();
    if (!bytes) return;

    const mimeType = meta.mimeType || 'application/octet-stream';
    const arrayBuffer = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(arrayBuffer).set(bytes);
    const blob = new Blob([arrayBuffer], {type: mimeType});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    this.notifications.info(`Download iniciado: ${name}`);
  }

  async handleAudioFileUpload(target: 'A' | 'B', event: Event) {
    const input = event.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    await this.loadLocalAudioFile(target, input.files[0]);
  }

  async handleAudioFilesDrop(target: 'A' | 'B', files: File[]) {
    if (!files || files.length === 0) return;
    await this.loadLocalAudioFile(target, files[0]);
  }

  async handleIntakeFiles(files: File[]) {
    if (!files || files.length === 0) return;

    const jsonFiles: File[] = [];
    const audioFiles: File[] = [];

    for (const file of files) {
      const name = (file.name || '').toLowerCase();
      const type = (file.type || '').toLowerCase();
      if (name.endsWith('.json') || type === 'application/json' || type === 'text/json') {
        jsonFiles.push(file);
      } else {
        audioFiles.push(file);
      }
    }

    // Import JSON ledger first so subsequent audio SHA-256 / JUMBF checks compare against it
    for (const jf of jsonFiles) {
      await this.importLedgerJsonFile(jf);
    }

    if (audioFiles.length === 1) {
      const target = this.intakeAudioTarget();
      const loaded = await this.loadLocalAudioFile(target, audioFiles[0]);
      if (loaded && target === 'A') {
        this.intakeAudioTarget.set('B');
      }
    } else if (audioFiles.length >= 2) {
      await this.loadLocalAudioFile('A', audioFiles[0]);
      await this.loadLocalAudioFile('B', audioFiles[1]);
      this.intakeAudioTarget.set('A');
      if (audioFiles.length > 2) {
        const ignoredNames = audioFiles.slice(2).map(f => f.name || 'arquivo sem nome');
        const ignoredList = ignoredNames.join(', ');
        this.c2paStore.addIntakeMessage(
          'warning',
          `${ignoredNames.length} arquivo(s) de áudio extra(s) ignorado(s)`,
          `Apenas os 2 primeiros arquivos de áudio foram carregados (Alvo A e Alvo B). Arquivos ignorados: ${ignoredList}.`
        );
        this.notifications.warning(`Apenas 2 arquivos de áudio são suportados. Ignorados: ${ignoredList}.`);
      }
    }
  }

  handleUnsupportedIntakeFiles(fileNames: string[]) {
    if (!fileNames.length) return;
    this.notifications.warning(`Formato não suportado ignorado: ${fileNames.join(', ')}. Use áudio ou JSON.`);
  }

  async importLedgerJsonFile(file: File): Promise<boolean> {
    this.clearJsonVerifyTimer();
    try {
      const rawText = await file.text();
      const {parsed, error} = this.verifier.parseJsonRejectingDuplicates(rawText);
      if (error) {
        this.jsonError.set(`Erro ao importar ${file.name}: ${error}`);
        this.notifications.error(`Ledger JSON rejeitado (${file.name}): ${error}`);
        return false;
      }

      if (
        !parsed ||
        typeof parsed !== 'object' ||
        Array.isArray(parsed) ||
        !(parsed as Record<string, unknown>)['target_a'] ||
        !(parsed as Record<string, unknown>)['target_b']
      ) {
        const msg = 'Estrutura de Ledger Arkhe inválida (campos target_a e target_b obrigatórios).';
        this.jsonError.set(msg);
        this.notifications.error(msg);
        return false;
      }

      const ledger = parsed as ArkheLedger;
      this.currentLedger.set(ledger);
      this.rawJsonString.set(JSON.stringify(ledger, null, 2));
      this.jsonError.set(null);
      void this.executeVerification();
      this.notifications.success(`Ledger JSON importado: ${file.name}`);
      return true;
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha ao ler arquivo JSON.';
      this.jsonError.set(msg);
      this.notifications.error(`Falha ao importar JSON: ${msg}`);
      return false;
    }
  }

  async loadLocalAudioFile(target: 'A' | 'B', file: File): Promise<boolean> {
    if (file.size > MAX_AUDIO_UPLOAD_BYTES) {
      const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
      const msg = `Arquivo "${file.name}" (${sizeMb} MB) excede o limite de 25 MB.`;
      this.dropzoneError.set(msg);
      this.notifications.error(msg);
      return false;
    }

    this.browserAudioMetrics.set(null);
    const arrayBuffer = await file.arrayBuffer();
    const bytes = new Uint8Array(arrayBuffer);

    this.dropzoneError.set(null);
    const initialMeta: AudioDeckMetadata = {
      mimeType: this.inferAudioMimeType(file),
      sampleRate: null,
      durationSec: null,
      channels: null,
    };

    if (target === 'A') {
      this.userUploadedA = true;
      this.audioASource.set('local');
      this.audioABytes.set(bytes);
      this.audioAName.set(file.name);
      this.audioAMeta.set(initialMeta);
      this.audioAWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
      this.audioAIsLocalUpload.set(true);
      this.audioAJumbfScan.set(null);
    } else {
      this.userUploadedB = true;
      this.audioBSource.set('local');
      this.audioBBytes.set(bytes);
      this.audioBName.set(file.name);
      this.audioBMeta.set(initialMeta);
      this.audioBWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
      this.audioBIsLocalUpload.set(true);
      this.audioBJumbfScan.set(null);
    }

    // Delegate source tracking and abortable backend C2PA inspection to C2paInspectionStore
    void this.c2paStore.inspectLocalAudio(target, file, bytes, this.currentLedger().trust_policy);

    if (target === 'A') {
      this.audioATampered.set(false);
      this.audioARegistration = this.registerAudioBuffer('A', bytes, true);
    } else {
      this.audioBTampered.set(false);
      this.audioBRegistration = this.registerAudioBuffer('B', bytes, true);
    }
    void this.computeLocalAudioMetrics();
    void this.executeVerification();
    return true;
  }

  setAudioToMatchTarget(target: 'A' | 'B') {
    const scn = this.scenarios().find(s => s.id === this.selectedScenarioId());
    if (scn) {
      const bytes = target === 'A' ? scn.audioABytes : scn.audioBBytes;
      this.dropzoneError.set(null);
      if (target === 'A') {
        this.audioASeq++;
        this.audioASource.set('demo');
        this.audioABytes.set(bytes);
        this.audioAMeta.set(DEMO_AUDIO_METADATA);
        this.audioAWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
        this.audioAIsLocalUpload.set(false);
        this.audioATampered.set(false);
        this.audioAJumbfScan.set(null);
        this.audioAName.set(scn.audioAName);
        this.intakeAudioTarget.set('A');
        this.c2paStore.resetTargetToDemo('A', scn.audioAName, scn.c2paAVerified);
        this.audioARegistration = this.registerAudioBuffer('A', bytes, false);
      } else {
        this.audioBSeq++;
        this.audioBSource.set('demo');
        this.audioBBytes.set(bytes);
        this.audioBMeta.set(DEMO_AUDIO_METADATA);
        this.audioBWaveformPoints.set(DEFAULT_WAVEFORM_POINTS);
        this.audioBIsLocalUpload.set(false);
        this.audioBTampered.set(false);
        this.audioBJumbfScan.set(null);
        this.audioBName.set(scn.audioBName);
        this.c2paStore.resetTargetToDemo('B', scn.audioBName, scn.c2paBVerified);
        this.audioBRegistration = this.registerAudioBuffer('B', bytes, false);
      }
      if (
        !this.audioAIsLocalUpload() &&
        !this.audioBIsLocalUpload() &&
        !this.audioATampered() &&
        !this.audioBTampered()
      ) {
        this.audioMetricsSeq++;
        this.browserAudioMetrics.set(null);
      } else {
        this.browserAudioMetrics.set(null);
        void this.computeLocalAudioMetrics();
      }
      void this.executeVerification();
      this.notifications.info(`Áudio ${target} restaurado para o padrão do cenário.`);
    }
  }

  tamperAudio(target: 'A' | 'B') {
    const existing = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!existing) return;
    this.browserAudioMetrics.set(null);
    const tampered = new Uint8Array(existing.length + 4);
    tampered.set(existing, 0);
    tampered.set([0xde, 0xad, 0xbe, 0xef], existing.length);

    if (target === 'A') {
      this.audioATampered.set(true);
      this.audioABytes.set(tampered);
      this.audioAComputedSha.set('—');
      this.audioARegistration = this.registerAudioBuffer('A', tampered);
    } else {
      this.audioBTampered.set(true);
      this.audioBBytes.set(tampered);
      this.audioBComputedSha.set('—');
      this.audioBRegistration = this.registerAudioBuffer('B', tampered);
    }

    void this.computeLocalAudioMetrics();
    void this.executeVerification();
    this.notifications.warning(`Áudio ${target} corrompido com bytes de injeção (dispara falha em I1${target.toLowerCase()}).`);
  }

  // --- C2PA State Manipulations (Demo Scenarios Only) ---

  toggleC2paIntegrity(target: 'A' | 'B') {
    if (!this.c2paStore.toggleDemoIntegrity(target)) {
      this.notifications.warning('Alternância manual de C2PA disponível apenas em cenários de demonstração.');
      return;
    }
    this.executeVerification();
    this.notifications.info(`Integridade de C2PA ${target} alternada.`);
  }

  toggleC2paTrust(target: 'A' | 'B') {
    if (!this.c2paStore.toggleDemoTrust(target)) {
      this.notifications.warning('Alternância manual de C2PA disponível apenas em cenários de demonstração.');
      return;
    }
    this.executeVerification();
    this.notifications.info(`Status de confiança de C2PA ${target} alternado.`);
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
      this.notifications.success(`Hashes canônicos RFC 8785 recalculados com sucesso!`);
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
    this.notifications.success('Saída do terminal CLI copiada!');
  }

  copyText(text: string, label: string) {
    navigator.clipboard.writeText(text);
    this.notifications.success(`${label} copiado!`);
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

  exportVerificationReport(format: ReportExportFormat) {
    const report = this.verificationReport();
    if (!report) {
      this.notifications.warning('Nenhum relatório de verificação disponível para exportação.');
      return;
    }
    const fileName = this.reportExporter.buildFileName(
      format,
      this.currentLedger().target_a.title,
      this.appVersion(),
    );
    this.reportExporter.downloadReport(report, format, fileName);
    this.notifications.success(`Relatório ${format.toUpperCase()} exportado: ${fileName}`);
  }

  exportVerificationReportJson() {
    const report = this.verificationReport();
    if (!report) {
      this.notifications.warning('Nenhum relatório de verificação disponível para exportação.');
      return;
    }
    const fileName = this.reportExporter.downloadJsonReport({
      report,
      ledger: this.currentLedger(),
      audioMetrics: this.audioComparativeMetrics(),
      appVersion: this.appVersion(),
      audioAName: this.audioAName(),
      audioBName: this.audioBName(),
    });
    this.notifications.success(`Relatório JSON exportado: ${fileName}`);
  }

  exportVerificationReportCsv() {
    const report = this.verificationReport();
    if (!report) {
      this.notifications.warning('Nenhum relatório de verificação disponível para exportação.');
      return;
    }
    const fileName = this.reportExporter.downloadCsvReport({
      report,
      ledger: this.currentLedger(),
      audioMetrics: this.audioComparativeMetrics(),
      appVersion: this.appVersion(),
      audioAName: this.audioAName(),
      audioBName: this.audioBName(),
    });
    this.notifications.success(`Relatório CSV exportado: ${fileName}`);
  }

  printVerificationReport() {
    const report = this.verificationReport();
    if (!report) {
      this.notifications.warning('Nenhum relatório de verificação disponível para impressão.');
      return;
    }
    this.reportExporter.printReport({
      report,
      ledger: this.currentLedger(),
      audioMetrics: this.audioComparativeMetrics(),
      appVersion: this.appVersion(),
      audioAName: this.audioAName(),
      audioBName: this.audioBName(),
    });
  }

  async computeLocalAudioMetrics(): Promise<void> {
    const seq = ++this.audioMetricsSeq;
    const bytesA = this.audioABytes();
    const bytesB = this.audioBBytes();
    if (!bytesA || !bytesB) {
      this.browserAudioMetrics.set(
        this.buildUnmeasuredAudioMetricsView('Carregue ambos os arquivos de áudio (Alvo A e Alvo B) para calcular métricas comparativas.')
      );
      return;
    }

    try {
      const [resultA, resultB] = await Promise.allSettled([
        this.decodeToDownsampledMonoPcm(bytesA),
        this.decodeToDownsampledMonoPcm(bytesB),
      ]);
      if (seq !== this.audioMetricsSeq) return;

      if (resultA.status === 'fulfilled') {
        const decA = resultA.value;
        this.audioAMeta.update(prev => ({
          ...prev,
          sampleRate: decA.sampleRate,
          durationSec: decA.durationSec,
          channels: decA.channels,
        }));
        this.audioAWaveformPoints.set(decA.waveformPoints);
      }
      if (resultB.status === 'fulfilled') {
        const decB = resultB.value;
        this.audioBMeta.update(prev => ({
          ...prev,
          sampleRate: decB.sampleRate,
          durationSec: decB.durationSec,
          channels: decB.channels,
        }));
        this.audioBWaveformPoints.set(decB.waveformPoints);
      }

      if (resultA.status === 'rejected') throw resultA.reason;
      if (resultB.status === 'rejected') throw resultB.reason;

      const metrics = await this.verifier.computeAudioMetrics(
        resultA.value.pcm,
        resultB.value.pcm,
        DSP_TARGET_SAMPLE_RATE
      );
      if (seq !== this.audioMetricsSeq) return;

      this.browserAudioMetrics.set(this.buildBrowserDspAudioMetricsView(metrics));
    } catch (error: unknown) {
      if (seq !== this.audioMetricsSeq) return;
      const reason = error instanceof Error ? error.message : String(error);
      this.browserAudioMetrics.set(
        this.buildUnmeasuredAudioMetricsView(
          `Falha ao decodificar áudio via Web Audio API: ${reason}`
        )
      );
    }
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
    this.notifications.info(`Cluster alterado para ${SOLANA_CLUSTERS[c]?.name || c}`);
  }

  async connectPhantomOrSolflare() {
    try {
      await this.solanaService.connectInjectedWallet();
      this.notifications.success('Carteira Web3 conectada com sucesso!');
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Erro ao conectar carteira';
      this.notifications.error(msg);
    }
  }

  async generateEphemeralWallet() {
    try {
      await this.solanaService.generateNewEphemeralWallet();
      this.notifications.success('Carteira Ed25519 criada. Saldo consultado na rede.');
    } catch (error) {
      this.notifications.error(error instanceof Error ? error.message : 'Não foi possível criar a carteira.');
    }
  }

  disconnectSolanaWallet() {
    this.solanaService.disconnectWallet();
    this.notifications.info('Carteira desconectada.');
  }

  async requestSolAirdrop() {
    try {
      this.notifications.info('Solicitando 1 SOL de airdrop na Devnet...');
      await this.solanaService.requestAirdrop();
      this.notifications.success('Airdrop de 1 SOL creditado com sucesso!');
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha no airdrop';
      this.notifications.error(msg);
    }
  }

  async executeAnchorToSolana() {
    const ledger = this.currentLedger();
    if (!ledger.anchor?.mmr_root) {
      this.notifications.error('Erro: mmr_root ausente no ledger.');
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

      // Automatically inspect transaction via store
      await this.solanaInspectionStore.inspect(res.signature, res.commitment, updated.generated_at);

      this.executeVerification();
      this.notifications.success(`Ancoragem concluída! Assinatura: ${res.signature.slice(0, 12)}…`);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : 'Falha ao ancorar na Solana';
      this.notifications.error(msg);
    }
  }

  async runInspectTransaction(sig?: string) {
    const targetSig = (sig || this.inspectSearchSignature() || this.currentLedger().anchor?.tx_signature || '').trim();
    if (!targetSig) {
      this.notifications.warning('Informe uma assinatura de transação válida.');
      return;
    }
    const expCommitment = this.currentLedger().anchor?.anchor_commitment;
    const genAt = this.currentLedger().generated_at;
    await this.solanaInspectionStore.inspect(targetSig, expCommitment, genAt);
  }

  prefillInspector(sig: string) {
    this.solanaInspectionStore.setSearchSignature(sig);
    void this.runInspectTransaction(sig);
  }

  // --- Private Helpers ---

  private buildStructuralC2paStatus(
    target: 'A' | 'B',
    scan: JumbfScanResult,
    computedSha: string
  ): C2paVerifiedStatus {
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

  dismissDropzoneError() {
    this.c2paStore.dismissDropzoneError();
  }

  dismissC2paBackendNotice() {
    this.c2paStore.c2paBackendMessage.set(null);
    this.c2paStore.c2paBackendRemediation.set(null);
  }

  selectInspectorTarget(target: 'A' | 'B') {
    this.c2paStore.expandTargetDetail(target);
    this.setTab('c2pa');
  }

  async handleLandingFiles(files: File[]) {
    this.c2paStore.dismissDropzoneError();
    await this.handleIntakeFiles(files);
  }

  private registerAudioBuffer(
    target: 'A' | 'B',
    bytes: Uint8Array | null,
    isLocalUpload = false,
  ): Promise<void> | null {
    const source: 'demo' | 'local' = isLocalUpload ? 'local' : 'demo';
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
        if (isLocalUpload) {
          this.c2paStore.applyBrowserJumbfFallback(
            'A',
            this.buildStructuralC2paStatus('A', result.jumbfScan, result.sha256),
            result.c2paManifestDetail
          );
        }
      } else {
        this.audioBId = result.audioId;
        this.audioBRegisteredBytes = bytes;
        this.audioBComputedSha.set(result.sha256);
        this.audioBJumbfScan.set(result.jumbfScan);
        if (isLocalUpload) {
          this.c2paStore.applyBrowserJumbfFallback(
            'B',
            this.buildStructuralC2paStatus('B', result.jumbfScan, result.sha256),
            result.c2paManifestDetail
          );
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

  private inferAudioMimeType(file: File): string {
    const rawType = (file.type || '').trim();
    if (rawType) return rawType;
    const lower = (file.name || '').toLowerCase();
    if (lower.endsWith('.wav')) return 'audio/wav';
    if (lower.endsWith('.mp3')) return 'audio/mpeg';
    if (lower.endsWith('.flac')) return 'audio/flac';
    if (lower.endsWith('.m4a') || lower.endsWith('.mp4')) return 'audio/mp4';
    if (lower.endsWith('.ogg')) return 'audio/ogg';
    if (lower.endsWith('.opus')) return 'audio/opus';
    if (lower.endsWith('.aac')) return 'audio/aac';
    return 'application/octet-stream';
  }

  private computeWaveformBarsFromPcm(pcm: Float32Array): number[] {
    if (pcm.length === 0) {
      return [...DEFAULT_WAVEFORM_POINTS];
    }
    const points: number[] = [];
    const step = Math.max(1, Math.floor(pcm.length / WAVEFORM_BAR_COUNT));
    for (let i = 0; i < WAVEFORM_BAR_COUNT; i++) {
      const start = i * step;
      const end = i === WAVEFORM_BAR_COUNT - 1 ? pcm.length : Math.min(pcm.length, start + step);
      let maxAmp = 0;
      for (let s = start; s < end; s++) {
        const amp = Math.abs(pcm[s]);
        if (amp > maxAmp) maxAmp = amp;
      }
      points.push(Math.max(4, Math.min(48, Math.round(maxAmp * 48))));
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
  private buildLedgerAudioMetricsView(ledger: ArkheLedger): AudioComparativeMetricsView {
    const sim = ledger.similarity;
    const melodicSim = sim?.melodic?.similarity as Record<string, unknown> | undefined;
    const fmt = (val: unknown, digits = 3): string =>
      typeof val === 'number' && Number.isFinite(val) ? val.toFixed(digits) : '—';

    const clapCosine = fmt(sim?.clap_cosine, 4);
    const pitchContourDtw = fmt(melodicSim?.['pitch_contour_dtw'], 3);
    const harmonicChromaCorrelation = fmt(melodicSim?.['harmonic_chroma_correlation'], 3);
    const rhythmOnsetIou = fmt(melodicSim?.['rhythm_onset_iou'], 3);

    return {
      source: 'ledger',
      badgeLabel: 'Métricas do Ledger',
      sourceLabel: 'Fonte: Ledger',
      reason: null,
      clapCosine,
      pitchContourDtw,
      harmonicChromaCorrelation,
      rhythmOnsetIou,
      melodicStatus: sim?.melodic?.status ?? null,
      methodNote:
        'Valores declarados no ledger verificado (similaridade CLAP e contorno melódico de referência).',
      cards: [
        {
          id: 'clap_cosine',
          valueTestId: 'metric-clap-cosine',
          label: 'Similaridade Cosseno CLAP',
          value: clapCosine,
          detail: 'Embedding neural semântico (ledger)',
          tone: 'cyan',
        },
        {
          id: 'pitch_contour_dtw',
          valueTestId: 'metric-pitch-contour',
          label: 'Contorno Melódico (Pitch DTW)',
          value: pitchContourDtw,
          detail: 'Correlação F0 dinâmica (ledger)',
          tone: 'amber',
        },
        {
          id: 'harmonic_chroma_correlation',
          valueTestId: 'metric-harmonic-chroma',
          label: 'Correlação Harmônica (Chroma)',
          value: harmonicChromaCorrelation,
          detail: 'Perfil cromático de 12 classes (ledger)',
          tone: 'purple',
        },
        {
          id: 'rhythm_onset_iou',
          valueTestId: 'metric-rhythm-onset',
          label: 'Sobreposição Rítmica (Onset IoU)',
          value: rhythmOnsetIou,
          detail: 'Alinhamento de ataques rítmicos (ledger)',
          tone: 'emerald',
        },
      ],
      errorDetail: null,
    };
  }

  private buildBrowserDspAudioMetricsView(metrics: AudioMetricsDspResult): AudioComparativeMetricsView {
    return {
      source: 'browser_dsp',
      badgeLabel: 'DSP Local (Navegador)',
      sourceLabel: 'DSP Local (Navegador)',
      reason: null,
      melodicStatus: null,
      methodNote: `Aproximação PCM local calculada no Web Worker (${metrics.sampleRate / 1000} kHz mono, ${metrics.analyzedDurationSec} s analisados em ${metrics.computeTimeMs.toFixed(1)} ms) — não equivale a embeddings neurais CLAP de servidor.`,
      cards: [
        {
          id: 'rms_energy_distance',
          label: 'Distância de Energia RMS',
          value: metrics.rmsEnergyDistance.toFixed(4),
          detail: 'Diferença de amplitude PCM local',
          tone: 'neutral',
        },
        {
          id: 'zero_crossing_delta',
          label: 'Delta de Cruzamento por Zero',
          value: metrics.zeroCrossingDelta.toFixed(4),
          detail: 'Variação temporal ZCR (PCM local)',
          tone: 'cyan',
        },
        {
          id: 'spectral_centroid_cosine',
          label: 'Cosseno do Centroide Espectral',
          value: metrics.spectralCentroidCosine.toFixed(4),
          detail: 'Janela Hann · aproximação DSP local',
          tone: 'amber',
        },
        {
          id: 'chroma_correlation',
          label: 'Correlação Croma (12 bins)',
          value: metrics.chromaCorrelation.toFixed(4),
          detail: 'Perfil cromático PCM local (não CLAP)',
          tone: 'purple',
        },
      ],
      errorDetail: null,
    };
  }

  private buildUnmeasuredAudioMetricsView(errorDetail: string): AudioComparativeMetricsView {
    return {
      source: 'unmeasured',
      badgeLabel: 'Não Medido',
      sourceLabel: 'Não medido',
      reason: errorDetail,
      clapCosine: 'Não medido',
      pitchContourDtw: 'Não medido',
      harmonicChromaCorrelation: 'Não medido',
      rhythmOnsetIou: 'Não medido',
      melodicStatus: null,
      methodNote:
        'A análise DSP local PCM não pôde ser concluída para os arquivos carregados.',
      cards: [
        {id: 'rms_energy_distance', label: 'Distância de Energia RMS', value: '—', detail: 'Indisponível', tone: 'neutral'},
        {id: 'zero_crossing_delta', label: 'Delta de Cruzamento por Zero', value: '—', detail: 'Indisponível', tone: 'cyan'},
        {id: 'spectral_centroid_cosine', label: 'Cosseno do Centroide Espectral', value: '—', detail: 'Indisponível', tone: 'amber'},
        {id: 'chroma_correlation', label: 'Correlação Croma (12 bins)', value: '—', detail: 'Indisponível', tone: 'purple'},
      ],
      errorDetail,
    };
  }

  private async decodeToDownsampledMonoPcm(bytes: Uint8Array): Promise<{
    pcm: Float32Array;
    sampleRate: number;
    durationSec: number;
    channels: number;
    waveformPoints: number[];
  }> {
    if (typeof window === 'undefined') {
      throw new Error('Ambiente sem suporte a Web Audio API.');
    }
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as {webkitAudioContext?: typeof AudioContext}).webkitAudioContext;
    if (!AudioCtx) {
      throw new Error('Web Audio API indisponível neste navegador.');
    }
    if (!this.audioContext || this.audioContext.state === 'closed') {
      this.audioContext = new AudioCtx();
    }

    const arrayBuffer = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(arrayBuffer).set(bytes);
    const decoded = await this.audioContext.decodeAudioData(arrayBuffer);

    const srcRate = decoded.sampleRate > 0 ? decoded.sampleRate : DSP_TARGET_SAMPLE_RATE;
    const channelCount = Math.max(1, decoded.numberOfChannels || 1);
    const durationSec =
      Number.isFinite(decoded.duration) && decoded.duration > 0
        ? decoded.duration
        : decoded.length / srcRate;
    const maxSrcSamples = Math.min(decoded.length, Math.floor(srcRate * DSP_MAX_DURATION_SEC));

    const mono = new Float32Array(maxSrcSamples);
    if (typeof decoded.getChannelData === 'function') {
      for (let ch = 0; ch < channelCount; ch++) {
        const channelData = decoded.getChannelData(ch);
        const limit = Math.min(maxSrcSamples, channelData.length);
        for (let i = 0; i < limit; i++) {
          mono[i] += channelData[i] / channelCount;
        }
      }
    }

    const waveformPoints = this.computeWaveformBarsFromPcm(mono);

    let pcm: Float32Array;
    if (srcRate === DSP_TARGET_SAMPLE_RATE) {
      pcm = mono.length > DSP_MAX_SAMPLES ? mono.subarray(0, DSP_MAX_SAMPLES) : mono;
    } else {
      const targetLen = Math.min(
        DSP_MAX_SAMPLES,
        Math.max(1, Math.floor((mono.length * DSP_TARGET_SAMPLE_RATE) / srcRate))
      );
      const ratio = srcRate / DSP_TARGET_SAMPLE_RATE;
      const resampled = new Float32Array(targetLen);
      for (let i = 0; i < targetLen; i++) {
        const srcIdx = i * ratio;
        const idx0 = Math.floor(srcIdx);
        const idx1 = Math.min(mono.length - 1, idx0 + 1);
        const frac = srcIdx - idx0;
        resampled[i] = mono[idx0] * (1 - frac) + mono[idx1] * frac;
      }
      pcm = resampled;
    }

    return {
      pcm,
      sampleRate: srcRate,
      durationSec,
      channels: channelCount,
      waveformPoints,
    };
  }
}
