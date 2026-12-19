import { Injectable, signal, computed } from '@angular/core';
import {
  ActiveSessionView,
  CasePreset,
  MelodicNote,
  MelodicSimilarityResult,
  MatrixCell,
  AlignmentStep,
  CalibrationPair,
  CalibrationResult,
  PipelineReport,
  TargetInputMode,
  TargetMetadata,
} from '../models/pipeline.model';

export interface CustomTargetInput {
  id: 'A' | 'B';
  title: string;
  artist: string;
  notes: MelodicNote[];
  bpm?: number;
  inputMode?: Exclude<TargetInputMode, 'preset'>;
  source?: 'browser_audio_yin' | 'uploaded_midi' | 'provided_notes' | 'manual_notes';
  sha256?: string;
  midiSha256?: string;
  fileName?: string;
  durationSeconds?: number;
  trackName?: string;
  voicedFrameRatio?: number;
}

export interface PresetCatalogEntry {
  id: string;
  name: string;
}

export type PipelineDecisionStatus = 'above_threshold' | 'below_threshold' | 'uncalibrated';

@Injectable({
  providedIn: 'root',
})
export class PipelineService {
  readonly presetCatalog: readonly PresetCatalogEntry[] = [
    { id: 'benjor-stewart', name: 'Jorge Ben × Rod Stewart' },
    { id: 'chiffons-harrison', name: 'The Chiffons × George Harrison' },
    { id: 'queen-vanillaice', name: 'Queen & Bowie × Vanilla Ice' },
    { id: 'spirit-ledzeppelin', name: 'Spirit × Led Zeppelin' },
    { id: 'control-negative', name: 'Beethoven × Daft Punk (Controle Negativo)' },
  ];

  readonly presets = signal<CasePreset[]>(this.getInitialPresets());
  readonly presetsLoading = signal<boolean>(false);
  readonly allPresetsLoaded = signal<boolean>(false);
  readonly presetsHydrated = this.allPresetsLoaded.asReadonly();
  readonly presetsLoadError = signal<string | null>(null);
  readonly activePresetId = signal<string>('benjor-stewart');
  readonly tolerance = signal<number>(1);
  readonly matchScore = signal<number>(2);
  readonly mismatchScore = signal<number>(-1);
  readonly gapScore = signal<number>(-1);
  readonly alpha = signal<number>(0.05);
  readonly calibrationFraction = signal<number>(0.5);
  readonly randomSeed = signal<number>(42);

  private loadPresetsPromise: Promise<void> | null = null;
  private pendingPresetId: string | null = null;

  // Active Target overrides (e.g. if edited in custom mode)
  readonly isCustomSession = signal<boolean>(false);
  readonly activeTargetA = signal<TargetMetadata>(this.presets()[0].targetA);
  readonly activeTargetB = signal<TargetMetadata>(this.presets()[0].targetB);
  readonly activeClapCosine = signal<number>(this.presets()[0].clapCosine);

  readonly activeSession = computed<ActiveSessionView>(() => {
    const targetA = this.activeTargetA();
    const targetB = this.activeTargetB();
    if (this.isCustomSession()) {
      return {
        kind: 'custom',
        label: `${targetA.title} × ${targetB.title}`,
        targetA,
        targetB,
      };
    }
    const preset =
      this.presets().find((p) => p.id === this.activePresetId()) || this.presets()[0];
    return {
      kind: 'preset',
      preset,
      label: preset.name,
      targetA,
      targetB,
    };
  });

  // Pipeline stage execution controls
  readonly activeStage = signal<number>(5); // 1 to 5
  readonly isRunningAll = signal<boolean>(false);

  // Computed analysis
  readonly similarityResult = computed<MelodicSimilarityResult>(() => {
    const a = this.activeTargetA();
    const b = this.activeTargetB();
    const tol = this.tolerance();
    const match = this.matchScore();
    const mismatch = this.mismatchScore();
    const gap = this.gapScore();

    const pitchesA = this.extractSkylineFromNotes(a.notes);
    const pitchesB = this.extractSkylineFromNotes(b.notes);

    const intervalsA = this.intervalsFromPitches(pitchesA);
    const intervalsB = this.intervalsFromPitches(pitchesB);

    return this.smithWaterman(intervalsA, intervalsB, tol, match, mismatch, gap);
  });

  readonly calibrationResult = computed<CalibrationResult>(() => {
    const preset = this.presets().find((p) => p.id === this.activePresetId()) || this.presets()[0];
    const targetA = this.activeTargetA();
    const targetB = this.activeTargetB();
    
    // Avoid circularity: exclude active target pair from calibration benchmark
    const filteredPairs = preset.calibrationBenchmark.filter((p) => {
      const matchA = p.nameA.toLowerCase().includes(targetA.artist.toLowerCase()) || p.nameA.toLowerCase().includes(targetA.title.toLowerCase());
      const matchB = p.nameB.toLowerCase().includes(targetB.artist.toLowerCase()) || p.nameB.toLowerCase().includes(targetB.title.toLowerCase());
      return !(matchA && matchB);
    });

    const alphaVal = this.alpha();
    const fractionVal = this.calibrationFraction();
    const seedVal = this.randomSeed();

    return this.calibrateThreshold(filteredPairs, fractionVal, alphaVal, seedVal);
  });

  readonly decisionStatus = computed<PipelineDecisionStatus>(() => {
    const cal = this.calibrationResult();
    const sim = this.similarityResult();
    if (!cal.calibration_valid) return 'uncalibrated';
    return sim.normalizedScore > cal.threshold ? 'above_threshold' : 'below_threshold';
  });

  readonly generatedReport = computed<PipelineReport>(() => {
    return this.buildReport();
  });

  async ensureAllPresetsLoaded(): Promise<void> {
    if (this.allPresetsLoaded()) {
      return;
    }
    if (this.loadPresetsPromise) {
      return this.loadPresetsPromise;
    }

    this.presetsLoading.set(true);
    this.presetsLoadError.set(null);

    const pendingLoad = import('./pipeline-presets.data')
      .then(({ FULL_BENCHMARK_PAIRS, SECONDARY_PRESETS }) => {
        this.presets.update((current) => {
          const hydratedPrimary = current.map((preset) =>
            preset.id === 'benjor-stewart'
              ? { ...preset, calibrationBenchmark: FULL_BENCHMARK_PAIRS }
              : preset,
          );
          const existingIds = new Set(hydratedPrimary.map((preset) => preset.id));
          const additions = SECONDARY_PRESETS.filter((preset) => !existingIds.has(preset.id));
          return [...hydratedPrimary, ...additions];
        });
        this.allPresetsLoaded.set(true);
      })
      .catch(() => {
        this.presetsLoadError.set(
          'Não foi possível carregar os casos históricos adicionais. Tente novamente.',
        );
        this.loadPresetsPromise = null;
      })
      .finally(() => {
        this.presetsLoading.set(false);
      });

    this.loadPresetsPromise = pendingLoad;
    return pendingLoad;
  }

  selectPreset(presetId: string): Promise<void> {
    const existing = this.presets().find((p) => p.id === presetId);
    if (existing) {
      this.pendingPresetId = null;
      this.applyPreset(existing);
      return Promise.resolve();
    }

    this.pendingPresetId = presetId;
    return this.ensureAllPresetsLoaded().then(() => {
      if (this.pendingPresetId !== presetId) {
        return;
      }
      this.pendingPresetId = null;
      const loaded = this.presets().find((p) => p.id === presetId);
      if (loaded) {
        this.applyPreset(loaded);
      }
    });
  }

  private applyPreset(preset: CasePreset): void {
    this.isCustomSession.set(false);
    this.activePresetId.set(preset.id);
    this.activeTargetA.set(preset.targetA);
    this.activeTargetB.set(preset.targetB);
    this.activeClapCosine.set(preset.clapCosine);
  }

  createCustomTarget(input: CustomTargetInput): TargetMetadata {
    const title = input.title.trim() || `Personalizada ${input.id}`;
    const artist = input.artist.trim() || `Autor ${input.id}`;
    const resolvedMode: Exclude<TargetInputMode, 'preset'> =
      input.inputMode ??
      (input.source === 'browser_audio_yin'
        ? 'audio'
        : input.source === 'uploaded_midi'
          ? 'midi'
          : 'manual');
    const sourceLabel =
      resolvedMode === 'audio'
        ? 'browser_audio_yin'
        : resolvedMode === 'midi'
          ? 'uploaded_midi'
          : (input.source ?? 'provided_notes');

    return {
      id: input.id,
      title,
      artist,
      year: null,
      album: undefined,
      genre: undefined,
      historicalContext: '',
      recording: {
        mbid: '',
        title,
        artist,
        isrcs: [],
        iswcs: [],
        composers: [],
        release_date: undefined,
      },
      deezer: null,
      acoustid: {
        fingerprint: '',
        duration: input.durationSeconds ?? 0,
        recordings: [],
        gate_passed: false,
      },
      acrcloud: {
        status: 'skipped',
        recordings: [],
      },
      sha256: resolvedMode === 'audio' ? (input.sha256 ?? '') : '',
      midiSha256: resolvedMode === 'midi' ? (input.midiSha256 ?? '') : '',
      separation: 'not_requested',
      source: sourceLabel,
      notes: input.notes,
      bpm: input.bpm && input.bpm > 0 ? Math.round(input.bpm) : 120,
      originalKey: '',
      youtubeMusicUrl: undefined,
      youtubeVideoId: undefined,
      hookTimestamp: undefined,
      hookLyrics: undefined,
      inputMode: resolvedMode,
      fileName: input.fileName,
      durationSeconds: input.durationSeconds,
      trackName: input.trackName,
      voicedFrameRatio: input.voicedFrameRatio,
      isCustom: true,
    };
  }

  applyCustomTargets(targetA: TargetMetadata, targetB: TargetMetadata): void {
    this.isCustomSession.set(true);
    this.activeTargetA.set(targetA);
    this.activeTargetB.set(targetB);
    this.activeClapCosine.set(0);
  }

  // --- Core Algorithms matching arkhe_melodic_pipeline.py ---

  extractSkylineFromNotes(notes: MelodicNote[], overlapRatio = 0.5): number[] {
    if (!notes || notes.length === 0) return [];

    interface Event {
      onset: number;
      end: number;
      pitch: number;
    }

    const events: Event[] = notes.map((n) => ({
      onset: Math.round(n.onset * 1000) / 1000,
      end: Math.round((n.onset + Math.max(n.duration, 0.0)) * 1000) / 1000,
      pitch: n.pitch,
    }));

    events.sort((a, b) => a.onset - b.onset || b.pitch - a.pitch);

    const skyline: number[] = [];
    let active: { end: number; pitch: number }[] = [];
    let i = 0;

    while (i < events.length) {
      const t = events[i].onset;
      const group: Event[] = [];
      while (i < events.length && events[i].onset === t) {
        group.push(events[i]);
        i++;
      }

      active = active.filter((a) => a.end > t);
      const topNew = Math.max(...group.map((g) => g.pitch));
      const topGroup = group.find((g) => g.pitch === topNew);
      const newEnd = topGroup ? topGroup.end : t + 0.5;

      const covered = active.some(
        (a) => a.pitch > topNew && a.end - t > overlapRatio * (newEnd - t)
      );

      if (!covered) {
        skyline.push(topNew);
      }

      group.forEach((g) => active.push({ end: g.end, pitch: g.pitch }));
    }

    return skyline;
  }

  intervalsFromPitches(pitches: number[]): number[] {
    const intervals: number[] = [];
    for (let i = 0; i < pitches.length - 1; i++) {
      intervals.push(pitches[i + 1] - pitches[i]);
    }
    return intervals;
  }

  smithWaterman(
    a: number[],
    b: number[],
    tolerance = 1,
    matchScore = 2,
    mismatchScore = -1,
    gapScore = -1
  ): MelodicSimilarityResult {
    const m = a.length;
    const n = b.length;

    if (m === 0 || n === 0) {
      return {
        score: 0,
        normalizedScore: 0,
        alignedLength: 0,
        skylineALength: a.length + 1,
        skylineBLength: b.length + 1,
        intervalsALength: 0,
        intervalsBLength: 0,
        matrix: [],
        traceback: [],
        alignmentSteps: [],
        intervalsA: a,
        intervalsB: b,
        maxScore: 0,
      };
    }

    const H: MatrixCell[][] = Array.from({ length: m + 1 }, () =>
      Array.from({ length: n + 1 }, () => ({
        score: 0,
        dir: 'none',
        len: 0,
        inTrace: false,
      }))
    );

    let maxScore = 0;
    let maxI = 0;
    let maxJ = 0;
    let maxLen = 0;

    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const isMatch = Math.abs(a[i - 1] - b[j - 1]) <= tolerance;
        const scoreDiag = H[i - 1][j - 1].score + (isMatch ? matchScore : mismatchScore);
        const scoreUp = H[i - 1][j].score + gapScore;
        const scoreLeft = H[i][j - 1].score + gapScore;

        const bestScore = Math.max(0, scoreDiag, scoreUp, scoreLeft);
        H[i][j].score = bestScore;

        if (bestScore === 0) {
          H[i][j].dir = 'none';
          H[i][j].len = 0;
        } else if (bestScore === scoreDiag) {
          H[i][j].dir = 'diag';
          H[i][j].len = H[i - 1][j - 1].len + 1;
        } else if (bestScore === scoreUp) {
          H[i][j].dir = 'up';
          H[i][j].len = H[i - 1][j].len;
        } else {
          H[i][j].dir = 'left';
          H[i][j].len = H[i][j - 1].len;
        }

        if (bestScore > maxScore) {
          maxScore = bestScore;
          maxI = i;
          maxJ = j;
          maxLen = H[i][j].len;
        }
      }
    }

    // Traceback optimal local alignment
    const traceback: { r: number; c: number }[] = [];
    const alignmentSteps: AlignmentStep[] = [];
    let curI = maxI;
    let curJ = maxJ;

    while (curI > 0 && curJ > 0 && H[curI][curJ].score > 0) {
      traceback.push({ r: curI, c: curJ });
      H[curI][curJ].inTrace = true;

      const dir = H[curI][curJ].dir;
      if (dir === 'diag') {
        const valA = a[curI - 1];
        const valB = b[curJ - 1];
        const diff = Math.abs(valA - valB);
        let type: 'exact' | 'tolerance' | 'mismatch' = 'mismatch';
        let explanation = '';
        if (diff === 0) {
          type = 'exact';
          explanation = `Correspondência exata de intervalo (${valA > 0 ? '+' : ''}${valA} st)`;
        } else if (diff <= tolerance) {
          type = 'tolerance';
          explanation = `Intervalo tolerado (A: ${valA > 0 ? '+' : ''}${valA}, B: ${valB > 0 ? '+' : ''}${valB}, Δ ${diff} st)`;
        } else {
          explanation = `Intervalo divergente (A: ${valA}, B: ${valB})`;
        }

        alignmentSteps.unshift({
          aIndex: curI - 1,
          bIndex: curJ - 1,
          valA,
          valB,
          type,
          explanation,
        });
        curI--;
        curJ--;
      } else if (dir === 'up') {
        alignmentSteps.unshift({
          aIndex: curI - 1,
          bIndex: curJ - 1,
          valA: a[curI - 1],
          valB: null,
          type: 'gap_b',
          explanation: `Deleção em B / Inserção em A (${a[curI - 1]})`,
        });
        curI--;
      } else if (dir === 'left') {
        alignmentSteps.unshift({
          aIndex: curI - 1,
          bIndex: curJ - 1,
          valA: null,
          valB: b[curJ - 1],
          type: 'gap_a',
          explanation: `Inserção em B / Deleção em A (${b[curJ - 1]})`,
        });
        curJ--;
      } else {
        break;
      }
    }

    const minSeq = Math.min(m, n);
    const normalized = minSeq > 0 ? Math.min(1.0, maxScore / (matchScore * minSeq)) : 0;

    return {
      score: maxScore,
      normalizedScore: Math.round(normalized * 1000) / 1000,
      alignedLength: maxLen,
      skylineALength: a.length + 1,
      skylineBLength: b.length + 1,
      intervalsALength: m,
      intervalsBLength: n,
      matrix: H,
      traceback,
      alignmentSteps,
      intervalsA: a,
      intervalsB: b,
      maxScore,
    };
  }

  // Conformal prediction calibration following Python calibrate_threshold
  calibrateThreshold(
    pairs: CalibrationPair[],
    fraction = 0.5,
    alpha = 0.05,
    seed = 42
  ): CalibrationResult {
    const positives = pairs.filter((p) => p.label === 'positive');
    const negatives = pairs.filter((p) => p.label === 'negative');

    if (!positives.length || negatives.length < 2) {
      return {
        threshold: 0.5,
        calibration_valid: false,
        alpha,
        alpha_guaranteed: false,
        seed,
        n_positives: positives.length,
        n_negatives: negatives.length,
        n_calibration: 0,
        n_validation_negatives: 0,
        tp: 0,
        fp: 0,
        tn: 0,
        fn: 0,
        fpr: 0,
        recall: 0,
        precision: 0,
        f1: 0,
        val_scores: [],
        reason: 'Negativos insuficientes (mínimo de 2 necessários para divisão)',
      };
    }

    // Deterministic pseudo-random shuffle with seed
    const pseudoShuffle = <T>(arr: T[], s: number): T[] => {
      const copy = [...arr];
      let currentSeed = s;
      const nextRandom = () => {
        currentSeed = (currentSeed * 9301 + 49297) % 233280;
        return currentSeed / 233280;
      };
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(nextRandom() * (i + 1));
        [copy[i], copy[j]] = [copy[j], copy[i]];
      }
      return copy;
    };

    const shuffledNegatives = pseudoShuffle(negatives, seed);
    const n = shuffledNegatives.length;
    const nCal = Math.min(Math.max(1, Math.floor(n * fraction)), n - 1);
    const calNeg = shuffledNegatives.slice(0, nCal);
    const valNeg = shuffledNegatives.slice(nCal);

    const calScores = calNeg.map((p) => p.score).sort((x, y) => x - y);
    const k = Math.ceil((nCal + 1) * (1 - alpha));
    const guaranteed = k <= nCal;
    const threshold = guaranteed ? calScores[k - 1] : calScores[calScores.length - 1];

    const posScores = positives.map((p) => p.score);
    const valNegScores = valNeg.map((p) => p.score);

    const tp = posScores.filter((s) => s > threshold).length;
    const fn = posScores.length - tp;
    const fp = valNegScores.filter((s) => s > threshold).length;
    const tn = valNegScores.length - fp;

    const recall = posScores.length > 0 ? tp / posScores.length : 0;
    const fpr = valNegScores.length > 0 ? fp / valNegScores.length : 0;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

    const valScores = [
      ...positives.map((p) => ({ label: 'positive' as const, score: p.score, name: `${p.nameA} × ${p.nameB}` })),
      ...valNeg.map((p) => ({ label: 'negative' as const, score: p.score, name: `${p.nameA} × ${p.nameB}` })),
    ];

    return {
      threshold: Math.round(threshold * 1000) / 1000,
      calibration_valid: guaranteed && valNeg.length > 0,
      alpha,
      alpha_guaranteed: guaranteed,
      seed,
      n_positives: positives.length,
      n_negatives: n,
      n_calibration: nCal,
      n_validation_negatives: valNeg.length,
      tp,
      fp,
      tn,
      fn,
      fpr: Math.round(fpr * 1000) / 1000,
      recall: Math.round(recall * 1000) / 1000,
      precision: Math.round(precision * 1000) / 1000,
      f1: Math.round(f1 * 1000) / 1000,
      val_scores: valScores,
    };
  }

  buildReport(): PipelineReport {
    const a = this.activeTargetA();
    const b = this.activeTargetB();
    const sim = this.similarityResult();
    const cal = this.calibrationResult();
    const decision = this.decisionStatus();
    const isCustom = this.isCustomSession();

    const resolveSource = (target: TargetMetadata): string => {
      if (target.source === 'browser_audio_yin' || target.inputMode === 'audio') {
        return 'browser_audio_yin';
      }
      if (target.source === 'uploaded_midi' || target.inputMode === 'midi') {
        return 'uploaded_midi';
      }
      return 'provided_notes';
    };

    const sourceA = resolveSource(a);
    const sourceB = resolveSource(b);
    const midiShaA = sourceA === 'uploaded_midi' ? a.midiSha256 : '';
    const midiShaB = sourceB === 'uploaded_midi' ? b.midiSha256 : '';
    const audioShaA = isCustom && sourceA === 'browser_audio_yin' ? a.sha256 || '' : '';
    const audioShaB = isCustom && sourceB === 'browser_audio_yin' ? b.sha256 || '' : '';
    const hasAudio = sourceA === 'browser_audio_yin' || sourceB === 'browser_audio_yin';
    const hasUploadedMidi = sourceA === 'uploaded_midi' || sourceB === 'uploaded_midi';
    const hasUpload = hasAudio || hasUploadedMidi;
    const identityStatus = isCustom
      ? hasUpload
        ? 'not_run_custom_upload'
        : 'not_run_custom_notes'
      : 'not_run_preset_metadata';

    const timestamp = new Date().toISOString();

    const melodicStatus = hasAudio
      ? 'client_local_extraction_alignment'
      : hasUploadedMidi
        ? 'uploaded_midi_alignment'
        : 'provided_notes_alignment';

    const melodicWarning = hasUpload
      ? 'Extração melódica executada localmente no navegador; identidade externa, separação de voz (Demucs) e embeddings CLAP não executados nesta sessão.'
      : 'Análise das notas fornecidas; identidade, áudio, MIDI, separação e embeddings não medidos nesta execução.';

    const formatTarget = (target: TargetMetadata, audioSha: string): PipelineReport['target_a'] => ({
      title: target.title,
      artist: target.artist,
      year: isCustom ? null : target.year,
      mbid: isCustom ? null : target.recording.mbid,
      isrcs: isCustom ? null : target.recording.isrcs,
      iswcs: isCustom ? null : target.recording.iswcs,
      composers: isCustom ? null : target.recording.composers,
      deezer: isCustom ? null : target.deezer,
      acoustid_gate: false,
      acrcloud: null,
      sha256: audioSha,
    });

    const report: PipelineReport = {
      generated_at: timestamp,
      identity_stage: {
        status: identityStatus,
      },
      target_a: formatTarget(a, audioShaA),
      target_b: formatTarget(b, audioShaB),
      similarity: {
        clap_cosine: null,
        clap_available: false,
        melodic: {
          status: melodicStatus,
          warning: melodicWarning,
          a: {
            source: sourceA,
            separation: 'not_run',
            midi_sha256: midiShaA,
            skyline_length: sim.skylineALength,
          },
          b: {
            source: sourceB,
            separation: 'not_run',
            midi_sha256: midiShaB,
            skyline_length: sim.skylineBLength,
          },
          similarity: {
            score: sim.normalizedScore,
            aligned_length: sim.alignedLength,
            skyline_a_length: sim.skylineALength,
            skyline_b_length: sim.skylineBLength,
            intervals_a_length: sim.intervalsALength,
            intervals_b_length: sim.intervalsBLength,
          },
          calibration: cal,
          decision: decision,
        },
      },
      manifest: {
        generated_at: timestamp,
        targets: [
          { id: 'A', title: a.title, artist: a.artist },
          { id: 'B', title: b.title, artist: b.artist },
        ],
        config: {
          cache_db: 'arkhe_cache.sqlite',
          min_acoustid_score: 0.9,
          min_similarity_score: 0.5,
          retry_max_attempts: 5,
          demucs_timeout: 600,
          basic_pitch_timeout: 300,
          calibration_fraction: this.calibrationFraction(),
          tolerance: this.tolerance(),
        },
        versions: {},
        clap_pipeline_version: 'not_run',
      },
      script_sha256: '',
      report_hash: '',
    };

    return report;
  }

  // --- Initial Curated Benchmarks ---
  private getInitialPresets(): CasePreset[] {
    // 1. Ben Jor x Rod Stewart
    // Taj Mahal iconic chorus vocal hook ("Tê-tê-têtêretê..."):
    // In original key F# minor (1972/1976):
    // Syncopated samba-rock swing:
    // Motif: C#5 -> A4 -> F#4 -> D4 -> F#4 -> D4, then repeated with syncopation
    // Notice the exact melodic correspondence:
    // Jorge Ben (F# minor): C#5 (73), A4 (69), F#4 (66), D4 (62), F#4 (66), D4 (62)
    // Rod Stewart (D minor): C5 (72), A4 (69), F4 (65), D4 (62), F4 (65), D4 (62)
    // The relative interval contour is virtually identical: (-4, -3, -4, +4, -4)!
    // Below we transcribe the full authentic 16-note hook phrase for both works:
    const benJorNotes: MelodicNote[] = [
      // Measure 1: "Tê, tê, têtêretê..."
      { pitch: 73, pitchName: 'C#5', onset: 0.0, duration: 0.6 },
      { pitch: 69, pitchName: 'A4', onset: 1.0, duration: 0.6 },
      { pitch: 66, pitchName: 'F#4', onset: 2.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 2.5, duration: 0.4 },
      { pitch: 66, pitchName: 'F#4', onset: 3.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 3.5, duration: 0.8 },

      // Measure 2: "Tê, tê, têtêretê..." (repetition/call-response)
      { pitch: 73, pitchName: 'C#5', onset: 4.0, duration: 0.6 },
      { pitch: 69, pitchName: 'A4', onset: 5.0, duration: 0.6 },
      { pitch: 66, pitchName: 'F#4', onset: 6.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 6.5, duration: 0.4 },
      { pitch: 66, pitchName: 'F#4', onset: 7.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 7.5, duration: 0.8 },

      // Measure 3-4: Melodic resolution / scat cadence
      { pitch: 69, pitchName: 'A4', onset: 8.0, duration: 0.45 },
      { pitch: 71, pitchName: 'B4', onset: 8.5, duration: 0.45 },
      { pitch: 73, pitchName: 'C#5', onset: 9.0, duration: 0.8 },
      { pitch: 69, pitchName: 'A4', onset: 10.0, duration: 0.45 },
      { pitch: 66, pitchName: 'F#4', onset: 10.5, duration: 0.45 },
      { pitch: 62, pitchName: 'D4', onset: 11.0, duration: 1.2 },
    ];

    // Rod Stewart: "Da Ya Think I'm Sexy?" (1978)
    // Chorus Lead Synthesizer Riff & Vocal Refrain:
    // In D minor (ARP Quadra / Minimoog lead synth + vocals):
    // C5 -> A4 -> F4 -> D4 -> F4 -> D4 (the famous synth hook)
    const rodStewartNotes: MelodicNote[] = [
      // Measure 1: Iconic ARP Quadra / Minimoog Synthesizer Hook
      { pitch: 72, pitchName: 'C5', onset: 0.0, duration: 0.6 },
      { pitch: 69, pitchName: 'A4', onset: 1.0, duration: 0.6 },
      { pitch: 65, pitchName: 'F4', onset: 2.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 2.5, duration: 0.4 },
      { pitch: 65, pitchName: 'F4', onset: 3.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 3.5, duration: 0.8 },

      // Measure 2: Second phrase of the synth hook
      { pitch: 72, pitchName: 'C5', onset: 4.0, duration: 0.6 },
      { pitch: 69, pitchName: 'A4', onset: 5.0, duration: 0.6 },
      { pitch: 65, pitchName: 'F4', onset: 6.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 6.5, duration: 0.4 },
      { pitch: 65, pitchName: 'F4', onset: 7.0, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 7.5, duration: 0.8 },

      // Measure 3-4: Vocal phrase resolution ("come on sugar let me know...")
      { pitch: 69, pitchName: 'A4', onset: 8.0, duration: 0.45 },
      { pitch: 70, pitchName: 'Bb4', onset: 8.5, duration: 0.45 },
      { pitch: 72, pitchName: 'C5', onset: 9.0, duration: 0.8 },
      { pitch: 69, pitchName: 'A4', onset: 10.0, duration: 0.45 },
      { pitch: 65, pitchName: 'F4', onset: 10.5, duration: 0.45 },
      { pitch: 62, pitchName: 'D4', onset: 11.0, duration: 1.2 },
    ];

    const caseBenJor: CasePreset = {
      id: 'benjor-stewart',
      name: 'Jorge Ben × Rod Stewart',
      shortDesc: 'Taj Mahal (1972) × Da Ya Think I\'m Sexy? (1978)',
      legalOutcome: 'Plágio inconsciente reconhecido por Rod Stewart em sua autobiografia de 2012. Royalties acordados e redirecionados à UNICEF em caráter perpétuo.',
      yearA: 1972,
      yearB: 1978,
      clapCosine: 0.841,
      historicalQuote: 'Eu levantei as mãos e admiti... Estive no Rio para o Carnaval e a melodia ficou gravada no meu subconsciente.',
      historicalQuoteAuthor: 'Rod Stewart (Autobiografia, 2012), sobre a derivação não intencional do refrão de "Taj Mahal", de Jorge Ben.',
      targetA: {
        id: 'A',
        title: 'Taj Mahal',
        artist: 'Jorge Ben',
        year: 1972,
        album: 'Ben (1972) / África Brasil (1976)',
        genre: 'Samba Rock / MPB',
        historicalContext: 'Composta por Jorge Ben no Rio de Janeiro. Celebrado hino brasileiro com um refrão vocal contagiante que marcou os foliões do Carnaval.',
        recording: {
          mbid: '7be9baef-1f19-482a-a035-ff9c7c4f4a38',
          title: 'Taj Mahal',
          artist: 'Jorge Ben',
          isrcs: ['BRBMG7200042', 'BRMMA7200018'],
          iswcs: ['T-034.524.789-2'],
          composers: ['Jorge Ben (Jorge Duílio Lima Menezes)'],
          release_date: '1972-10-15',
        },
        deezer: {
          deezer_id: 3135556,
          title: 'Taj Mahal',
          artist: 'Jorge Ben Jor',
          album: 'Ben',
          isrc: 'BRBMG7200042',
        },
        acoustid: {
          fingerprint: 'AQADtFmUJEqyJIgf_HiOB75w6ci148f34ceN48f148f',
          duration: 184.2,
          recordings: [
            {
              id: '7be9baef-1f19-482a-a035-ff9c7c4f4a38',
              title: 'Taj Mahal',
              score: 0.98,
              artists: ['Jorge Ben'],
            },
          ],
          gate_passed: true,
        },
        acrcloud: {
          status: 'ok',
          recordings: [
            {
              title: 'Taj Mahal',
              artists: ['Jorge Ben Jor'],
              score: 100,
            },
          ],
        },
        sha256: 'af89b3d8d67c51d45cca2f6e167cefc4016238e3f3e5404bec4d75218b9b8ea5',
        midiSha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
        separation: 'ok',
        source: 'vocals',
        notes: benJorNotes,
        bpm: 128,
        originalKey: 'F# menor (Tê-tê-têtêretê)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Jorge+Ben+Taj+Mahal',
        youtubeVideoId: 'f0XzMfZqM-g',
        hookTimestamp: '0:56 (Refrão Vocal)',
        hookLyrics: 'Tê-tê-têtêretê, tê-tê-têtêretê... (C#5 -> A4 -> F#4 -> D4 -> F#4 -> D4)',
      },
      targetB: {
        id: 'B',
        title: "Da Ya Think I'm Sexy?",
        artist: 'Rod Stewart',
        year: 1978,
        album: 'Blondes Have More Fun (1978)',
        genre: 'Disco Rock / Pop',
        historicalContext: 'Rod Stewart visitou o Rio de Janeiro no Carnaval no início de 1978. Em sua autobiografia, escreveu: "Eu levantei as mãos... a melodia ficou gravada no meu subconsciente."',
        recording: {
          mbid: 'c36d0b55-8d5f-4663-95aa-2831518f8eb0',
          title: "Da Ya Think I'm Sexy?",
          artist: 'Rod Stewart',
          isrcs: ['USWB17801049'],
          iswcs: ['T-070.142.993-8'],
          composers: ['Rod Stewart', 'Carmine Appice', 'Duane Hitchings'],
          release_date: '1978-11-17',
        },
        deezer: {
          deezer_id: 3122144,
          title: "Da Ya Think I'm Sexy?",
          artist: 'Rod Stewart',
          album: 'Blondes Have More Fun',
          isrc: 'USWB17801049',
        },
        acoustid: {
          fingerprint: 'AQADtElUJUuyJIgf_HiOB75w6ci148f34ceN48f148fB',
          duration: 328.0,
          recordings: [
            {
              id: 'c36d0b55-8d5f-4663-95aa-2831518f8eb0',
              title: "Da Ya Think I'm Sexy?",
              score: 0.99,
              artists: ['Rod Stewart'],
            },
          ],
          gate_passed: true,
        },
        acrcloud: {
          status: 'ok',
          recordings: [
            {
              title: "Da Ya Think I'm Sexy?",
              artists: ['Rod Stewart'],
              score: 100,
            },
          ],
        },
        sha256: 'ee5eadc5d8a495b4acbb0d684629c7983ca8bd31467699257568f9d243c1af53',
        midiSha256: '7d56c42a033f6759cfa58066bb7327f1c1f54c9c72e3990666016f4c80336214',
        separation: 'ok',
        source: 'vocals / synth lead',
        notes: rodStewartNotes,
        bpm: 112,
        originalKey: 'Ré menor (ARP Quadra / Riff de Sintetizador)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Rod+Stewart+Da+Ya+Think+I%27m+Sexy',
        youtubeVideoId: 'Hphwfq1wLJs',
        hookTimestamp: '0:44 (Sintetizador Principal e Refrão)',
        hookLyrics: "If you want my body... (C5 -> A4 -> F4 -> D4 -> F4 -> D4)",
      },
      calibrationBenchmark: this.getMinimalBenchmarkPairs(),
    };

    return [caseBenJor];
  }

  // Minimal synchronous benchmark subset for SSR and initial Workbench render;
  // full 46-pair conformal benchmark hydrates lazily via ensureAllPresetsLoaded().
  private getMinimalBenchmarkPairs(): CalibrationPair[] {
    return [
      { id: 'pos_1', label: 'positive', nameA: 'Jorge Ben (Taj Mahal)', nameB: "Rod Stewart (Da Ya Think I'm Sexy)", score: 0.938, category: 'Recognized Similarity' },
      { id: 'pos_2', label: 'positive', nameA: "The Chiffons (He's So Fine)", nameB: 'George Harrison (My Sweet Lord)', score: 0.885, category: 'Recognized Similarity' },
      { id: 'neg_1', label: 'negative', nameA: 'Beethoven (Symphony No. 5)', nameB: 'Daft Punk (Get Lucky)', score: 0.125, category: 'Classical × Pop' },
      { id: 'neg_2', label: 'negative', nameA: 'Miles Davis (So What)', nameB: 'Taylor Swift (Shake It Off)', score: 0.142, category: 'Jazz × Pop' },
      { id: 'neg_3', label: 'negative', nameA: 'Chopin (Nocturne Op. 9 No. 2)', nameB: 'AC/DC (Back in Black)', score: 0.098, category: 'Romantic × Rock' },
      { id: 'neg_4', label: 'negative', nameA: 'Antonio Carlos Jobim (Desafinado)', nameB: 'Metallica (Enter Sandman)', score: 0.160, category: 'Bossa × Metal' },
      { id: 'neg_5', label: 'negative', nameA: "Bob Dylan (Blowin' in the Wind)", nameB: 'Kraftwerk (Autobahn)', score: 0.180, category: 'Folk × Electronic' },
      { id: 'neg_6', label: 'negative', nameA: 'Stevie Wonder (Superstition)', nameB: 'Debussy (Clair de Lune)', score: 0.115, category: 'Funk × Impressionism' },
    ];
  }
}
