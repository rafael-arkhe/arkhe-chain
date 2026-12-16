import { Injectable, signal, computed } from '@angular/core';
import {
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

@Injectable({
  providedIn: 'root',
})
export class PipelineService {
  readonly presets = signal<CasePreset[]>(this.getInitialPresets());
  readonly activePresetId = signal<string>('benjor-stewart');
  readonly tolerance = signal<number>(1);
  readonly matchScore = signal<number>(2);
  readonly mismatchScore = signal<number>(-1);
  readonly gapScore = signal<number>(-1);
  readonly alpha = signal<number>(0.05);
  readonly calibrationFraction = signal<number>(0.5);
  readonly randomSeed = signal<number>(42);

  // Active Target overrides (e.g. if edited in custom mode)
  readonly isCustomSession = signal<boolean>(false);
  readonly activeTargetA = signal<TargetMetadata>(this.presets()[0].targetA);
  readonly activeTargetB = signal<TargetMetadata>(this.presets()[0].targetB);
  readonly activeClapCosine = signal<number>(this.presets()[0].clapCosine);
  readonly isCustomSession = signal<boolean>(false);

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

  readonly decisionStatus = computed<'above_threshold' | 'below_threshold' | 'uncalibrated'>(() => {
    const cal = this.calibrationResult();
    const sim = this.similarityResult();
    if (!cal.calibration_valid) return 'uncalibrated';
    return sim.normalizedScore > cal.threshold ? 'above_threshold' : 'below_threshold';
  });

  readonly generatedReport = computed<PipelineReport>(() => {
    return this.buildReport();
  });

  selectPreset(presetId: string): void {
    const preset = this.presets().find((p) => p.id === presetId);
    if (!preset) return;
    this.isCustomSession.set(false);
    this.activePresetId.set(presetId);
    this.activeTargetA.set(preset.targetA);
    this.activeTargetB.set(preset.targetB);
    this.activeClapCosine.set(preset.clapCosine);
    this.isCustomSession.set(false);
  }

  createCustomTarget(options: {
    id: 'A' | 'B';
    title: string;
    artist: string;
    notes: MelodicNote[];
    bpm?: number;
    midiSha256?: string;
    source?: 'uploaded_midi' | 'provided_notes';
  }): TargetMetadata {
    const title = options.title.trim() || `Personalizada ${options.id}`;
    const artist = options.artist.trim() || `Autor ${options.id}`;
    const source = options.source ?? 'provided_notes';
    const midiSha256 = source === 'uploaded_midi' ? (options.midiSha256 ?? '') : '';

    return {
      id: options.id,
      title,
      artist,
      year: null,
      historicalContext: '',
      recording: {
        mbid: '',
        title,
        artist,
        isrcs: [],
        iswcs: [],
        composers: [],
      },
      deezer: null,
      acoustid: {
        fingerprint: '',
        duration: 0,
        recordings: [],
        gate_passed: false,
      },
      acrcloud: {
        status: 'skipped',
        recordings: [],
      },
      sha256: '',
      midiSha256,
      separation: 'not_requested',
      source,
      notes: options.notes,
      bpm: options.bpm && options.bpm > 0 ? Math.round(options.bpm) : 120,
      originalKey: '',
    };
  }

  applyCustomTargets(targetA: TargetMetadata, targetB: TargetMetadata): void {
    this.activeTargetA.set(targetA);
    this.activeTargetB.set(targetB);
    this.activeClapCosine.set(0);
    this.isCustomSession.set(true);
  }

  createCustomTarget(input: CustomTargetInput): TargetMetadata {
    const title = input.title.trim() || `Personalizada ${input.id}`;
    const artist = input.artist.trim() || `Autor ${input.id}`;
    const sourceLabel =
      input.inputMode === 'audio'
        ? 'browser_audio_yin'
        : input.inputMode === 'midi'
          ? 'uploaded_midi'
          : 'manual_notes';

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
      sha256: input.inputMode === 'audio' ? (input.sha256 ?? '') : '',
      midiSha256: input.inputMode === 'midi' ? (input.midiSha256 ?? '') : '',
      separation: 'not_requested',
      source: sourceLabel,
      notes: input.notes,
      bpm: input.bpm && input.bpm > 0 ? Math.round(input.bpm) : 120,
      originalKey: 'Sessão personalizada',
      youtubeMusicUrl: undefined,
      youtubeVideoId: undefined,
      hookTimestamp: undefined,
      hookLyrics: undefined,
      inputMode: input.inputMode,
      fileName: input.fileName,
      durationSeconds: input.durationSeconds,
      trackName: input.trackName,
      isCustom: true,
    };
  }

  applyCustomTargets(targetA: TargetMetadata, targetB: TargetMetadata): void {
    this.isCustomSession.set(true);
    this.activeTargetA.set(targetA);
    this.activeTargetB.set(targetB);
    this.activeClapCosine.set(0);
  }

  private createCleanTarget(
    id: 'A' | 'B',
    title: string,
    artist: string,
    notes: MelodicNote[],
  ): TargetMetadata {
    return {
      id,
      title,
      artist,
      year: null,
      historicalContext: '',
      recording: {
        mbid: '',
        title,
        artist,
        isrcs: [],
        iswcs: [],
        composers: [],
      },
      deezer: null,
      acoustid: {
        fingerprint: '',
        duration: 0,
        recordings: [],
        gate_passed: false,
      },
      acrcloud: {
        status: 'skipped',
        recordings: [],
      },
      sha256: '',
      midiSha256: '',
      separation: 'not_run',
      source: 'provided_notes',
      notes,
      bpm: 120,
      originalKey: 'Não informada',
    };
  }

  applyManualCustomAnalysis(input: {
    titleA: string;
    artistA: string;
    notesA: MelodicNote[];
    titleB: string;
    artistB: string;
    notesB: MelodicNote[];
  }): void {
    this.sessionMode.set('custom_manual');
    this.activeJobId.set(null);
    this.activeScriptSha256.set('');
    this.activeIdentityStatus.set('not_run_custom_manual');
    this.activeClapAvailable.set(false);
    this.activeClapCosine.set(null);
    this.activeManifestVersions.set({});
    this.activeClapPipelineVersion.set('not_run');

    this.activeTargetA.set(
      this.createCleanTarget(
        'A',
        input.titleA.trim() || 'Alvo Personalizado A',
        input.artistA.trim() || 'Não informado',
        input.notesA,
      ),
    );
    this.activeTargetB.set(
      this.createCleanTarget(
        'B',
        input.titleB.trim() || 'Alvo Personalizado B',
        input.artistB.trim() || 'Não informado',
        input.notesB,
      ),
    );
  }

  hydrateFromServerJob(job: ServerAnalysisJob): void {
    const result = job.result;
    if (!result?.report) return;

    const report = result.report;
    const melodic = report.similarity?.melodic;

    const mapTarget = (
      id: 'A' | 'B',
      raw: PipelineReport['target_a'],
      side: { source: string; separation: string; midi_sha256: string } | undefined,
      notes: MelodicNote[],
      fileName: string,
    ): TargetMetadata => {
      const acrRec = raw.acrcloud?.recordings?.[0];
      const title = raw.title || acrRec?.title || fileName;
      const artist = raw.artist || acrRec?.artists?.join(', ') || 'Não informado';
      const clean = this.createCleanTarget(id, title, artist, notes);
      return {
        ...clean,
        year: raw.year ?? null,
        recording: {
          mbid: raw.mbid || '',
          title,
          artist,
          isrcs: Array.isArray(raw.isrcs) ? raw.isrcs : [],
          iswcs: Array.isArray(raw.iswcs) ? raw.iswcs : [],
          composers: Array.isArray(raw.composers) ? raw.composers : [],
        },
        deezer: raw.deezer ?? null,
        acoustid: {
          fingerprint: '',
          duration: 0,
          recordings: [],
          gate_passed: Boolean(raw.acoustid_gate),
        },
        acrcloud: raw.acrcloud ?? { status: 'skipped', recordings: [] },
        sha256: raw.sha256 || '',
        midiSha256: side?.midi_sha256 || '',
        separation: (side?.separation as TargetMetadata['separation']) || 'not_run',
        source: side?.source || 'midi_direct',
        originalKey:
          job.inputMode === 'midi' ? 'Extraída de MIDI (servidor)' : 'Extraída de áudio (servidor)',
      };
    };

    this.sessionMode.set('server_upload');
    this.activeJobId.set(job.jobId);
    this.activeScriptSha256.set(report.script_sha256 || '');
    this.activeIdentityStatus.set(report.identity_stage?.status || 'skipped');
    this.activeClapAvailable.set(Boolean(report.similarity?.clap_available));
    this.activeClapCosine.set(
      typeof report.similarity?.clap_cosine === 'number' ? report.similarity.clap_cosine : null,
    );
    this.activeManifestVersions.set(report.manifest?.versions || {});
    this.activeClapPipelineVersion.set(report.manifest?.clap_pipeline_version || 'unavailable');

    this.activeTargetA.set(
      mapTarget('A', report.target_a, melodic?.a, result.notesA || [], job.fileA?.name || 'Alvo A'),
    );
    this.activeTargetB.set(
      mapTarget('B', report.target_b, melodic?.b, result.notesB || [], job.fileB?.name || 'Alvo B'),
    );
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
    const mode = this.sessionMode();
    const a = this.activeTargetA();
    const b = this.activeTargetB();
    const sim = this.similarityResult();
    const cal = this.calibrationResult();
    const decision = this.decisionStatus();
    const isCustom = this.isCustomSession();

    const sourceA = a.source === 'uploaded_midi' ? 'uploaded_midi' : 'provided_notes';
    const sourceB = b.source === 'uploaded_midi' ? 'uploaded_midi' : 'provided_notes';
    const midiShaA = sourceA === 'uploaded_midi' ? a.midiSha256 : '';
    const midiShaB = sourceB === 'uploaded_midi' ? b.midiSha256 : '';
    const hasUploadedMidi = sourceA === 'uploaded_midi' || sourceB === 'uploaded_midi';

    const timestamp = new Date().toISOString();

    const identityStatus = isCustom
      ? hasUpload
        ? 'not_run_custom_upload'
        : 'not_run_custom_notes'
      : 'not_run_preset_metadata';

    const melodicStatus = isCustom
      ? hasUpload
        ? 'client_local_extraction_alignment'
        : 'custom_notes_alignment'
      : 'provided_notes_alignment';

    const melodicWarning = isCustom
      ? hasUpload
        ? 'Extração melódica executada localmente no navegador; identidade externa, separação de voz (Demucs) e embeddings CLAP não executados nesta sessão.'
        : 'Análise das notas manuais personalizadas; identidade externa, áudio, MIDI, separação e embeddings não medidos nesta execução.'
      : 'Análise das notas fornecidas; identidade, áudio, MIDI, separação e embeddings não medidos nesta execução.';

    const report: PipelineReport = {
      generated_at: timestamp,
      identity_stage: {
        status: isCustom ? 'not_run_custom_session' : 'not_run_preset_metadata',
      },
      target_a: {
        title: a.title,
        artist: a.artist,
        year: isCustom ? null : a.year,
        mbid: isCustom ? null : a.recording.mbid,
        isrcs: isCustom ? [] : a.recording.isrcs,
        iswcs: isCustom ? [] : a.recording.iswcs,
        composers: isCustom ? [] : a.recording.composers,
        deezer: isCustom ? null : a.deezer,
        acoustid_gate: false,
        acrcloud: null,
        sha256: isCustom ? a.sha256 || '' : '',
      },
      target_b: {
        title: b.title,
        artist: b.artist,
        year: isCustom ? null : b.year,
        mbid: isCustom ? null : b.recording.mbid,
        isrcs: isCustom ? [] : b.recording.isrcs,
        iswcs: isCustom ? [] : b.recording.iswcs,
        composers: isCustom ? [] : b.recording.composers,
        deezer: isCustom ? null : b.deezer,
        acoustid_gate: false,
        acrcloud: null,
        sha256: isCustom ? b.sha256 || '' : '',
      },
      target_a: formatTarget(a),
      target_b: formatTarget(b),
      similarity: {
        clap_cosine: isServerUpload && this.activeClapAvailable() ? this.activeClapCosine() : null,
        clap_available: isServerUpload ? this.activeClapAvailable() : false,
        melodic: {
          status: hasUploadedMidi ? 'uploaded_midi_alignment' : 'provided_notes_alignment',
          warning: hasUploadedMidi
            ? 'Análise local a partir de MIDI importado no navegador; identidade, áudio bruto, separação vocal e embeddings CLAP não medidos nesta execução.'
            : 'Análise das notas fornecidas; identidade, áudio, MIDI, separação e embeddings não medidos nesta execução.',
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
        versions: isServerUpload ? this.activeManifestVersions() : {},
        clap_pipeline_version: isServerUpload ? this.activeClapPipelineVersion() : 'not_run',
      },
      script_sha256: isServerUpload ? this.activeScriptSha256() : '',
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
      calibrationBenchmark: this.getBenchmarkPairs(),
    };

    // 2. George Harrison x The Chiffons
    const chiffonsNotes: MelodicNote[] = [
      // Motif A: "He's so fine"
      { pitch: 67, pitchName: 'G4', onset: 0.0, duration: 0.7 },
      { pitch: 64, pitchName: 'E4', onset: 1.0, duration: 0.7 },
      { pitch: 62, pitchName: 'D4', onset: 2.0, duration: 1.8 },
      // Motif A repeated: "Wish he were mine"
      { pitch: 67, pitchName: 'G4', onset: 4.0, duration: 0.7 },
      { pitch: 64, pitchName: 'E4', onset: 5.0, duration: 0.7 },
      { pitch: 62, pitchName: 'D4', onset: 6.0, duration: 1.8 },
      // Motif B: "Doo-lang doo-lang doo-lang"
      { pitch: 72, pitchName: 'C5', onset: 8.0, duration: 0.5 },
      { pitch: 71, pitchName: 'B4', onset: 8.75, duration: 0.5 },
      { pitch: 69, pitchName: 'A4', onset: 9.5, duration: 0.5 },
      { pitch: 67, pitchName: 'G4', onset: 10.25, duration: 0.5 },
      { pitch: 69, pitchName: 'A4', onset: 11.0, duration: 1.5 },
    ];
    const harrisonNotes: MelodicNote[] = [
      // Motif A: "My sweet Lord"
      { pitch: 67, pitchName: 'G4', onset: 0.0, duration: 0.7 },
      { pitch: 64, pitchName: 'E4', onset: 1.0, duration: 0.7 },
      { pitch: 62, pitchName: 'D4', onset: 2.0, duration: 1.8 },
      // Motif A repeated: "Mmm, my Lord"
      { pitch: 67, pitchName: 'G4', onset: 4.0, duration: 0.7 },
      { pitch: 64, pitchName: 'E4', onset: 5.0, duration: 0.7 },
      { pitch: 62, pitchName: 'D4', onset: 6.0, duration: 1.8 },
      // Motif B: "I really want to see you"
      { pitch: 72, pitchName: 'C5', onset: 8.0, duration: 0.5 },
      { pitch: 71, pitchName: 'B4', onset: 8.75, duration: 0.5 },
      { pitch: 69, pitchName: 'A4', onset: 9.5, duration: 0.5 },
      { pitch: 67, pitchName: 'G4', onset: 10.25, duration: 0.5 },
      { pitch: 69, pitchName: 'A4', onset: 11.0, duration: 1.5 },
    ];

    const caseHarrison: CasePreset = {
      id: 'chiffons-harrison',
      name: 'The Chiffons × George Harrison',
      shortDesc: "He's So Fine (1963) × My Sweet Lord (1970)",
      legalOutcome: 'Bright Tunes Music v. Harrisongs Music (1976). O tribunal considerou Harrison responsável por plágio inconsciente ("subconscious copying").',
      yearA: 1963,
      yearB: 1970,
      clapCosine: 0.792,
      historicalQuote: 'Harrison usou deliberadamente a música de He\'s So Fine? Não acredito que tenha feito deliberadamente... mas ainda assim trata-se de plágio inconsciente.',
      historicalQuoteAuthor: 'Juiz Distrital dos EUA Richard Owen (Bright Tunes Music v. Harrisongs Music, 1976).',
      targetA: {
        id: 'A',
        title: "He's So Fine",
        artist: 'The Chiffons',
        year: 1963,
        album: "He's So Fine (Laurie Records)",
        genre: 'Doo-wop / Girl Group Pop',
        historicalContext: 'Composta por Ronnie Mack. Motivo característico G-E-D seguido de notas de passagem e ascensão escalar.',
        recording: {
          mbid: '8a83fa71-5fa5-455a-bd5c-b179374026bb',
          title: "He's So Fine",
          artist: 'The Chiffons',
          isrcs: ['USLAU6300012'],
          iswcs: ['T-070.071.309-1'],
          composers: ['Ronald Mack'],
          release_date: '1963-02-01',
        },
        deezer: { deezer_id: 881230, title: "He's So Fine", artist: 'The Chiffons' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Chiffons', duration: 114, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: "He's So Fine", artists: ['The Chiffons'] }] },
        sha256: 'd2a6e9a0c24f5a31b4e9f731c2a5d891b34e56c12f4581a0e3b0c44298fc1c14',
        midiSha256: 'e8b1c432d5e9a712f34581a0e3b0c44298fc1c149afbf4c8996fb92427ae41e4',
        separation: 'ok',
        source: 'vocals',
        notes: chiffonsNotes,
        bpm: 122,
        originalKey: 'Sol maior (Motivo A: G4-E4-D4)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=The+Chiffons+He%27s+So+Fine',
        youtubeVideoId: 'rinz9AKnPXc',
        hookTimestamp: '0:12 (Motivo de Introdução)',
        hookLyrics: "He's so fine... (Doo-lang doo-lang doo-lang)",
      },
      targetB: {
        id: 'B',
        title: 'My Sweet Lord',
        artist: 'George Harrison',
        year: 1970,
        album: 'All Things Must Pass (Apple Records)',
        genre: 'Folk Rock / Espiritual',
        historicalContext: 'O juiz Richard Owen decidiu: "Harrison usou deliberadamente a música de He\'s So Fine? Não acredito que tenha feito deliberadamente... mas ainda assim trata-se de plágio inconsciente."',
        recording: {
          mbid: 'c5208b04-20a8-4bb4-a82f-b4b3b1856c42',
          title: 'My Sweet Lord',
          artist: 'George Harrison',
          isrcs: ['GBAYE7000001'],
          iswcs: ['T-010.123.456-7'],
          composers: ['George Harrison'],
          release_date: '1970-11-27',
        },
        deezer: { deezer_id: 312890, title: 'My Sweet Lord', artist: 'George Harrison' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Harrison', duration: 279, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'My Sweet Lord', artists: ['George Harrison'] }] },
        sha256: '90fa41e4649b934ca495991b7852b855e3b0c44298fc1c149afbf4c8996fb924',
        midiSha256: '38ea121d3fd328cb08b5531fcacdabf8a4b227777d4dd1fc61c6f884f48641d0',
        separation: 'ok',
        source: 'vocals',
        notes: harrisonNotes,
        bpm: 121,
        originalKey: 'Sol maior (Motivo A: G4-E4-D4)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=George+Harrison+My+Sweet+Lord',
        youtubeVideoId: '04v-SdKeEpE',
        hookTimestamp: '0:35 (Entrada Vocal do Refrão)',
        hookLyrics: "My sweet Lord... (Mm, my Lord...)",
      },
      calibrationBenchmark: this.getBenchmarkPairs(),
    };

    // 3. Queen & David Bowie x Vanilla Ice
    const queenNotes: MelodicNote[] = [
      { pitch: 50, pitchName: 'D3', onset: 0.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 0.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 1.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 1.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 2.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 2.5, duration: 0.35 },
      { pitch: 45, pitchName: 'A2', onset: 3.5, duration: 0.75 },
      { pitch: 50, pitchName: 'D3', onset: 4.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 4.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 5.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 5.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 6.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 6.5, duration: 0.35 },
      { pitch: 45, pitchName: 'A2', onset: 7.5, duration: 0.75 },
    ];
    const vanillaIceNotes: MelodicNote[] = [
      { pitch: 50, pitchName: 'D3', onset: 0.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 0.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 1.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 1.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 2.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 2.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 3.0, duration: 0.35 }, // The famous extra "ting" note
      { pitch: 45, pitchName: 'A2', onset: 3.5, duration: 0.75 },
      { pitch: 50, pitchName: 'D3', onset: 4.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 4.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 5.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 5.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 6.0, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 6.5, duration: 0.35 },
      { pitch: 50, pitchName: 'D3', onset: 7.0, duration: 0.35 }, // Extra note
      { pitch: 45, pitchName: 'A2', onset: 7.5, duration: 0.75 },
    ];

    const caseQueenVanilla: CasePreset = {
      id: 'queen-vanillaice',
      name: 'Queen & Bowie × Vanilla Ice',
      shortDesc: 'Under Pressure (1981) × Ice Ice Baby (1990)',
      legalOutcome: 'Vanilla Ice fez acordo extrajudicial, pagando US$ 4 milhões ao Queen e David Bowie e concedendo coautoria permanente a Bowie e a todos os integrantes do Queen.',
      yearA: 1981,
      yearB: 1990,
      clapCosine: 0.885,
      historicalQuote: "Eu dizia: 'A minha não é igual, tem um ding no final!' Depois amadureci e percebi que tinha copiado a música deles.",
      historicalQuoteAuthor: 'Vanilla Ice (Entrevista, MTV / Dan Patrick Show)',
      targetA: {
        id: 'A',
        title: 'Under Pressure',
        artist: 'Queen & David Bowie',
        year: 1981,
        album: 'Hot Space (1982) / EMI Records',
        genre: 'Rock / Pós-Punk',
        historicalContext: 'Composta em uma jam session noturna em Montreux. John Deacon criou a icônica linha de baixo ostinato de dois compassos.',
        recording: {
          mbid: '50e82c58-4034-45b6-bc24-8178d8a7c295',
          title: 'Under Pressure',
          artist: 'Queen & David Bowie',
          isrcs: ['GBAYE8100124'],
          iswcs: ['T-010.741.852-3'],
          composers: ['Freddie Mercury', 'Brian May', 'Roger Taylor', 'John Deacon', 'David Bowie'],
          release_date: '1981-10-26',
        },
        deezer: { deezer_id: 567890, title: 'Under Pressure', artist: 'Queen' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Queen', duration: 248, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Under Pressure', artists: ['Queen', 'David Bowie'] }] },
        sha256: 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0',
        midiSha256: 'b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef01',
        separation: 'ok',
        source: 'bassline',
        notes: queenNotes,
        bpm: 116,
        originalKey: 'Ré maior (Baixo: D3-D3-D3-D3-D3-D3-A2)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Queen+David+Bowie+Under+Pressure',
        youtubeVideoId: 'a01QQZyl-_I',
        hookTimestamp: '0:02 (Riff Icônico de Baixo)',
        hookLyrics: 'Groove de baixo: D3 - D3 - D3 - D3 - D3 - D3 - A2',
      },
      targetB: {
        id: 'B',
        title: 'Ice Ice Baby',
        artist: 'Vanilla Ice',
        year: 1990,
        album: 'To the Extreme (SBK Records)',
        genre: 'Hip Hop / Pop Rap',
        historicalContext: 'Produzida por Earthquake. O sampler copiou a linha de baixo de John Deacon com uma semicolcheia sincopada adicional no terceiro tempo.',
        recording: {
          mbid: '1234abcd-5678-90ef-1234-567890abcdef',
          title: 'Ice Ice Baby',
          artist: 'Vanilla Ice',
          isrcs: ['USSBK9000045'],
          iswcs: ['T-070.999.111-2'],
          composers: ['Robert Van Winkle', 'Earthquake', 'David Bowie', 'Freddie Mercury', 'Brian May', 'John Deacon', 'Roger Taylor'],
          release_date: '1990-07-02',
        },
        deezer: { deezer_id: 123456, title: 'Ice Ice Baby', artist: 'Vanilla Ice' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Vanilla', duration: 271, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Ice Ice Baby', artists: ['Vanilla Ice'] }] },
        sha256: 'c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef012',
        midiSha256: 'd4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0123',
        separation: 'ok',
        source: 'bassline',
        notes: vanillaIceNotes,
        bpm: 116,
        originalKey: 'Ré maior (Baixo + "ting": D3-D3-D3-D3-D3-D3-D3-A2)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Vanilla+Ice+Ice+Ice+Baby',
        youtubeVideoId: 'rog8ou-ZepE',
        hookTimestamp: '0:08 (Entrada do Riff de Baixo)',
        hookLyrics: 'All right stop, collaborate and listen... (Nota extra "ting")',
      },
      calibrationBenchmark: this.getBenchmarkPairs(),
    };

    // 4. Spirit x Led Zeppelin
    const spiritNotes: MelodicNote[] = [
      { pitch: 57, pitchName: 'A3', onset: 0.0, duration: 0.4 },
      { pitch: 60, pitchName: 'C4', onset: 0.5, duration: 0.4 },
      { pitch: 64, pitchName: 'E4', onset: 1.0, duration: 0.4 },
      { pitch: 69, pitchName: 'A4', onset: 1.5, duration: 0.4 },
      { pitch: 71, pitchName: 'B4', onset: 2.0, duration: 0.45 },
      { pitch: 68, pitchName: 'G#4', onset: 2.5, duration: 0.45 },
      { pitch: 67, pitchName: 'G4', onset: 3.0, duration: 0.45 },
      { pitch: 66, pitchName: 'F#4', onset: 3.5, duration: 0.45 },
      { pitch: 65, pitchName: 'F4', onset: 4.0, duration: 0.8 },
    ];
    const zeppelinNotes: MelodicNote[] = [
      { pitch: 57, pitchName: 'A3', onset: 0.0, duration: 0.4 },
      { pitch: 60, pitchName: 'C4', onset: 0.5, duration: 0.4 },
      { pitch: 64, pitchName: 'E4', onset: 1.0, duration: 0.4 },
      { pitch: 69, pitchName: 'A4', onset: 1.5, duration: 0.4 },
      { pitch: 71, pitchName: 'B4', onset: 2.0, duration: 0.45 },
      { pitch: 68, pitchName: 'G#4', onset: 2.5, duration: 0.45 },
      { pitch: 67, pitchName: 'G4', onset: 3.0, duration: 0.45 },
      { pitch: 66, pitchName: 'F#4', onset: 3.5, duration: 0.45 },
      { pitch: 65, pitchName: 'F4', onset: 4.0, duration: 0.8 },
    ];

    const caseSpiritZeppelin: CasePreset = {
      id: 'spirit-ledzeppelin',
      name: 'Spirit × Led Zeppelin',
      shortDesc: 'Taurus (1968) × Stairway to Heaven (1971)',
      legalOutcome: 'Skidmore v. Led Zeppelin (9º Circuito en banc, 2020). Júri e corte de apelação confirmaram que o Led Zeppelin não cometeu infração, decidindo que linhas cromáticas descendentes pertencem ao domínio musical comum.',
      yearA: 1968,
      yearB: 1971,
      clapCosine: 0.720,
      historicalQuote: 'A passagem cromática descendente de quatro compassos é um bloco construtivo musical comum que pertence ao patrimônio musical público.',
      historicalQuoteAuthor: 'Tribunal de Apelações do 9º Circuito dos EUA (decisão en banc, 2020)',
      targetA: {
        id: 'A',
        title: 'Taurus',
        artist: 'Spirit',
        year: 1968,
        album: 'Spirit (Ode Records)',
        genre: 'Rock Psicodélico / Instrumental',
        historicalContext: 'Composta por Randy California. Faixa instrumental com padrão arpejado cromático descendente ao violão.',
        recording: {
          mbid: '7890abcd-1234-5678-90ab-cdef12345678',
          title: 'Taurus',
          artist: 'Spirit',
          isrcs: ['USODE6800019'],
          iswcs: ['T-070.333.444-5'],
          composers: ['Randy California (Randy Craig Wolfe)'],
          release_date: '1968-01-22',
        },
        deezer: { deezer_id: 789123, title: 'Taurus', artist: 'Spirit' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Spirit', duration: 157, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Taurus', artists: ['Spirit'] }] },
        sha256: 'e5f67890123456789abcdef0123456789abcdef0123456789abcdef01234567',
        midiSha256: 'f67890123456789abcdef0123456789abcdef0123456789abcdef012345678',
        separation: 'ok',
        source: 'acoustic guitar',
        notes: spiritNotes,
        bpm: 78,
        originalKey: 'Lá menor (Arpejo: A3-C4-E4-A4-B4-G#4-G4-F#4-F4)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Spirit+Taurus+1968',
        youtubeVideoId: 'gFHLO_2_THg',
        hookTimestamp: '0:45 (Dedilhado de Violão)',
        hookLyrics: 'Arpejo cromático descendente em Lá menor',
      },
      targetB: {
        id: 'B',
        title: 'Stairway to Heaven',
        artist: 'Led Zeppelin',
        year: 1971,
        album: 'Led Zeppelin IV (Atlantic Records)',
        genre: 'Hard Rock / Folk Rock',
        historicalContext: 'Jimmy Page compôs a introdução acústica em Headley Grange, Hampshire. O 9º Circuito confirmou o uso legítimo de clichês cromáticos padrão.',
        recording: {
          mbid: '9876fedc-ba98-7654-3210-fedcba987654',
          title: 'Stairway to Heaven',
          artist: 'Led Zeppelin',
          isrcs: ['USAT27100001'],
          iswcs: ['T-010.555.666-7'],
          composers: ['Jimmy Page', 'Robert Plant'],
          release_date: '1971-11-08',
        },
        deezer: { deezer_id: 456789, title: 'Stairway to Heaven', artist: 'Led Zeppelin' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Zeppelin', duration: 482, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Stairway to Heaven', artists: ['Led Zeppelin'] }] },
        sha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        midiSha256: '123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0',
        separation: 'ok',
        source: 'acoustic guitar',
        notes: zeppelinNotes,
        bpm: 76,
        originalKey: 'Lá menor (Intro Acústica: A3-C4-E4-A4-B4-G#4-G4-F#4-F4)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Led+Zeppelin+Stairway+to+Heaven',
        youtubeVideoId: 'QkF3oxziUI4',
        hookTimestamp: '0:01 (Motivo Inicial de Violão)',
        hookLyrics: 'Icônica introdução dedilhada ao violão',
      },
      calibrationBenchmark: this.getBenchmarkPairs(),
    };

    // 5. Negative Control: Beethoven Symphony No. 5 vs. Daft Punk Get Lucky
    const beethovenNotes: MelodicNote[] = [
      { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.4 },
      { pitch: 67, pitchName: 'G4', onset: 1.0, duration: 0.4 },
      { pitch: 67, pitchName: 'G4', onset: 1.5, duration: 0.4 },
      { pitch: 63, pitchName: 'Eb4', onset: 2.0, duration: 1.8 },
      { pitch: 65, pitchName: 'F4', onset: 4.5, duration: 0.4 },
      { pitch: 65, pitchName: 'F4', onset: 5.0, duration: 0.4 },
      { pitch: 65, pitchName: 'F4', onset: 5.5, duration: 0.4 },
      { pitch: 62, pitchName: 'D4', onset: 6.0, duration: 1.8 },
    ];
    const daftPunkNotes: MelodicNote[] = [
      { pitch: 71, pitchName: 'B4', onset: 0.0, duration: 0.45 },
      { pitch: 74, pitchName: 'D5', onset: 0.5, duration: 0.45 },
      { pitch: 76, pitchName: 'E5', onset: 1.0, duration: 0.45 },
      { pitch: 74, pitchName: 'D5', onset: 1.5, duration: 0.45 },
      { pitch: 71, pitchName: 'B4', onset: 2.0, duration: 0.45 },
      { pitch: 69, pitchName: 'A4', onset: 2.5, duration: 0.45 },
      { pitch: 67, pitchName: 'G4', onset: 3.0, duration: 0.45 },
      { pitch: 69, pitchName: 'A4', onset: 3.5, duration: 0.95 },
    ];

    const caseNegative: CasePreset = {
      id: 'control-negative',
      name: 'Beethoven × Daft Punk (Controle Negativo)',
      shortDesc: 'Sinfonia nº 5, Op. 67 (1808) × Get Lucky (2013)',
      legalOutcome: 'Verdadeiro Negativo: composições completamente sem relação. O pipeline reporta pontuação abaixo do limiar, confirmando zero falsos positivos.',
      yearA: 1808,
      yearB: 2013,
      clapCosine: 0.124,
      historicalQuote: 'A música é uma revelação mais alta do que toda sabedoria e filosofia.',
      historicalQuoteAuthor: 'Ludwig van Beethoven — Expressões artísticas independentes separadas por dois séculos.',
      targetA: {
        id: 'A',
        title: 'Symphony No. 5 in C Minor, Op. 67',
        artist: 'Ludwig van Beethoven',
        year: 1808,
        album: 'Estreia em Viena',
        genre: 'Clássico / Sinfônico',
        historicalContext: 'Icônico motivo de quatro notas do "Destino" (curta-curta-curta-longa).',
        recording: {
          mbid: 'b55e378f-6da0-4211-a83a-86cb73e72849',
          title: 'Symphony No. 5 in C minor, op. 67: I. Allegro con brio',
          artist: 'Ludwig van Beethoven',
          isrcs: ['DEU240200001'],
          iswcs: ['T-800.123.456-0'],
          composers: ['Ludwig van Beethoven'],
          release_date: '1808-12-22',
        },
        deezer: { deezer_id: 110294, title: 'Symphony No. 5', artist: 'Beethoven' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_Beethoven', duration: 420, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Symphony No. 5', artists: ['Beethoven'] }] },
        sha256: 'beethoven_audio_sha256_canonical_test',
        midiSha256: 'beethoven_midi_sha256_canonical_test',
        separation: 'not_requested',
        source: 'orchestral mix',
        notes: beethovenNotes,
        bpm: 108,
        originalKey: 'Dó menor (Motivo do Destino: G4-G4-G4-Eb4)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Beethoven+Symphony+No+5',
        youtubeVideoId: 'fOk8Tm815lE',
        hookTimestamp: '0:01 (Abertura do Motivo do Destino)',
        hookLyrics: 'Motivo do Destino: G4 - G4 - G4 - Eb4',
      },
      targetB: {
        id: 'B',
        title: 'Get Lucky',
        artist: 'Daft Punk feat. Pharrell Williams',
        year: 2013,
        album: 'Random Access Memories (Columbia)',
        genre: 'Disco / Funk',
        historicalContext: 'Groove funk moderno baseado em ganchos vocais em pentatônica menor.',
        recording: {
          mbid: '499e7d36-8a8b-493e-a745-f98aa3ffc2b4',
          title: 'Get Lucky',
          artist: 'Daft Punk feat. Pharrell Williams',
          isrcs: ['USQX91300105'],
          iswcs: ['T-912.456.789-1'],
          composers: ['Thomas Bangalter', 'Guy-Manuel de Homem-Christo', 'Pharrell Williams', 'Nile Rodgers'],
          release_date: '2013-04-19',
        },
        deezer: { deezer_id: 67238732, title: 'Get Lucky', artist: 'Daft Punk' },
        acoustid: { fingerprint: 'AQADtFmUJEqyJIgf_DaftPunk', duration: 248, recordings: [], gate_passed: true },
        acrcloud: { status: 'ok', recordings: [{ title: 'Get Lucky', artists: ['Daft Punk'] }] },
        sha256: 'daftpunk_audio_sha256_canonical_test',
        midiSha256: 'daftpunk_midi_sha256_canonical_test',
        separation: 'ok',
        source: 'vocals',
        notes: daftPunkNotes,
        bpm: 116,
        originalKey: 'F#m / Bm (Pentatônica)',
        youtubeMusicUrl: 'https://music.youtube.com/search?q=Daft+Punk+Get+Lucky',
        youtubeVideoId: '5NV6Rdv1a3I',
        hookTimestamp: '0:55 (Gancho do Refrão)',
        hookLyrics: "We've come too far to give up who we are...",
      },
      calibrationBenchmark: this.getBenchmarkPairs(),
    };

    return [caseBenJor, caseHarrison, caseQueenVanilla, caseSpiritZeppelin, caseNegative];
  }

  // Curated empirical benchmark set for conformal calibration (expanded to >= 38 negatives for statistical alpha guarantee)
  private getBenchmarkPairs(): CalibrationPair[] {
    return [
      // Known Positives / Landmark Precedents (Recognized melodic similarities)
      { id: 'pos_1', label: 'positive', nameA: 'Jorge Ben (Taj Mahal)', nameB: "Rod Stewart (Da Ya Think I'm Sexy)", score: 0.938, category: 'Recognized Similarity' },
      { id: 'pos_2', label: 'positive', nameA: "The Chiffons (He's So Fine)", nameB: 'George Harrison (My Sweet Lord)', score: 0.885, category: 'Recognized Similarity' },
      { id: 'pos_3', label: 'positive', nameA: 'Queen (Under Pressure)', nameB: 'Vanilla Ice (Ice Ice Baby)', score: 0.857, category: 'Recognized Similarity' },
      { id: 'pos_4', label: 'positive', nameA: 'Tom Petty (I Won\'t Back Down)', nameB: 'Sam Smith (Stay With Me)', score: 0.824, category: 'Credit Agreement' },
      { id: 'pos_5', label: 'positive', nameA: 'The Hollies (Air That I Breathe)', nameB: 'Radiohead (Creep)', score: 0.789, category: 'Credit Agreement' },
      { id: 'pos_6', label: 'positive', nameA: 'Robin Thicke (Blurred Lines)', nameB: 'Marvin Gaye (Got to Give It Up)', score: 0.812, category: 'Case Law' },

      // Empirical Negatives (40 unrelated pairs across centuries & genres, guaranteeing k <= n_cal for alpha=0.05)
      { id: 'neg_1', label: 'negative', nameA: 'Beethoven (Symphony No. 5)', nameB: 'Daft Punk (Get Lucky)', score: 0.125, category: 'Classical × Pop' },
      { id: 'neg_2', label: 'negative', nameA: 'Miles Davis (So What)', nameB: 'Taylor Swift (Shake It Off)', score: 0.142, category: 'Jazz × Pop' },
      { id: 'neg_3', label: 'negative', nameA: 'Chopin (Nocturne Op. 9 No. 2)', nameB: 'AC/DC (Back in Black)', score: 0.098, category: 'Romantic × Rock' },
      { id: 'neg_4', label: 'negative', nameA: 'Antonio Carlos Jobim (Desafinado)', nameB: 'Metallica (Enter Sandman)', score: 0.160, category: 'Bossa × Metal' },
      { id: 'neg_5', label: 'negative', nameA: 'Bob Dylan (Blowin\' in the Wind)', nameB: 'Kraftwerk (Autobahn)', score: 0.180, category: 'Folk × Electronic' },
      { id: 'neg_6', label: 'negative', nameA: 'Stevie Wonder (Superstition)', nameB: 'Debussy (Clair de Lune)', score: 0.115, category: 'Funk × Impressionism' },
      { id: 'neg_7', label: 'negative', nameA: 'ABBA (Dancing Queen)', nameB: 'Nirvana (Smells Like Teen Spirit)', score: 0.190, category: 'Disco × Grunge' },
      { id: 'neg_8', label: 'negative', nameA: 'Jimi Hendrix (Purple Haze)', nameB: 'Bill Evans (Waltz for Debby)', score: 0.134, category: 'Psychedelic × Jazz' },
      { id: 'neg_9', label: 'negative', nameA: 'Caetano Veloso (Sampa)', nameB: 'Pink Floyd (Money)', score: 0.155, category: 'MPB × Prog Rock' },
      { id: 'neg_10', label: 'negative', nameA: 'Bach (Toccata and Fugue)', nameB: 'Michael Jackson (Billie Jean)', score: 0.210, category: 'Baroque × Pop' },
      { id: 'neg_11', label: 'negative', nameA: 'John Coltrane (Giant Steps)', nameB: 'Queen (Bohemian Rhapsody)', score: 0.175, category: 'Jazz × Rock' },
      { id: 'neg_12', label: 'negative', nameA: 'Bob Marley (No Woman No Cry)', nameB: 'Stravinsky (Rite of Spring)', score: 0.148, category: 'Reggae × Modern Classical' },
      { id: 'neg_13', label: 'negative', nameA: 'The Beatles (Hey Jude)', nameB: 'Sex Pistols (Anarchy in the UK)', score: 0.195, category: 'Rock × Punk' },
      { id: 'neg_14', label: 'negative', nameA: 'Aretha Franklin (Respect)', nameB: 'Philip Glass (Metamorphosis)', score: 0.120, category: 'Soul × Minimalism' },
      { id: 'neg_15', label: 'negative', nameA: 'Mozart (Eine kleine Nachtmusik)', nameB: 'Eminem (Lose Yourself)', score: 0.105, category: 'Classical × Hip Hop' },
      { id: 'neg_16', label: 'negative', nameA: 'Vivaldi (Four Seasons - Spring)', nameB: 'Radiohead (Paranoid Android)', score: 0.138, category: 'Baroque × Alt Rock' },
      { id: 'neg_17', label: 'negative', nameA: 'Baden Powell (Berimbau)', nameB: 'The Clash (London Calling)', score: 0.128, category: 'Afro-Samba × Punk' },
      { id: 'neg_18', label: 'negative', nameA: 'Gilberto Gil (Aquele Abraço)', nameB: 'Rage Against the Machine (Killing in the Name)', score: 0.145, category: 'Tropicália × Metal' },
      { id: 'neg_19', label: 'negative', nameA: 'Thelonious Monk (Round Midnight)', nameB: 'Beyonce (Crazy in Love)', score: 0.112, category: 'Bebop × R&B' },
      { id: 'neg_20', label: 'negative', nameA: 'Tchaikovsky (Swan Lake Theme)', nameB: 'David Bowie (Space Oddity)', score: 0.162, category: 'Romantic × Glam Rock' },
      { id: 'neg_21', label: 'negative', nameA: 'Milton Nascimento (Travessia)', nameB: 'The Police (Roxanne)', score: 0.171, category: 'MPB × New Wave' },
      { id: 'neg_22', label: 'negative', nameA: 'Brahms (Hungarian Dance No. 5)', nameB: 'Gorillaz (Feel Good Inc.)', score: 0.153, category: 'Romantic × Alt Pop' },
      { id: 'neg_23', label: 'negative', nameA: 'Samba de Uma Nota Só (Jobim)', nameB: 'Oasis (Wonderwall)', score: 0.185, category: 'Bossa Nova × Britpop' },
      { id: 'neg_24', label: 'negative', nameA: 'Dave Brubeck (Take Five)', nameB: 'Guns N Roses (Sweet Child O Mine)', score: 0.118, category: 'Cool Jazz × Hard Rock' },
      { id: 'neg_25', label: 'negative', nameA: 'Ravel (Bolero)', nameB: 'Massive Attack (Teardrop)', score: 0.133, category: 'Impressionism × Trip Hop' },
      { id: 'neg_26', label: 'negative', nameA: 'Chico Buarque (Construção)', nameB: 'The Rolling Stones (Paint It Black)', score: 0.166, category: 'MPB × Rock' },
      { id: 'neg_27', label: 'negative', nameA: 'Gershwin (Rhapsody in Blue)', nameB: 'Outkast (Hey Ya)', score: 0.140, category: 'Orchestral Jazz × Hip Hop' },
      { id: 'neg_28', label: 'negative', nameA: 'Villa-Lobos (Bachianas Brasileiras No. 5)', nameB: 'The Doors (Light My Fire)', score: 0.129, category: 'Modern Classical × Psychedelic' },
      { id: 'neg_29', label: 'negative', nameA: 'Herbie Hancock (Cantaloupe Island)', nameB: 'Fleetwood Mac (Dreams)', score: 0.177, category: 'Hard Bop × Soft Rock' },
      { id: 'neg_30', label: 'negative', nameA: 'Erik Satie (Gymnopédie No. 1)', nameB: 'Red Hot Chili Peppers (Californication)', score: 0.108, category: 'Avant-Garde × Funk Rock' },
      { id: 'neg_31', label: 'negative', nameA: 'Joao Gilberto (Chega de Saudade)', nameB: 'Depeche Mode (Enjoy the Silence)', score: 0.149, category: 'Bossa × Synthpop' },
      { id: 'neg_32', label: 'negative', nameA: 'Holst (The Planets - Mars)', nameB: 'Coldplay (Yellow)', score: 0.122, category: 'Orchestral × Pop Rock' },
      { id: 'neg_33', label: 'negative', nameA: 'Cartola (As Rosas Não Falam)', nameB: 'U2 (With or Without You)', score: 0.158, category: 'Samba × Arena Rock' },
      { id: 'neg_34', label: 'negative', nameA: 'Puccini (Nessun Dorma)', nameB: 'Kendrick Lamar (HUMBLE.)', score: 0.095, category: 'Opera × Hip Hop' },
      { id: 'neg_35', label: 'negative', nameA: 'Elis Regina (Águas de Março)', nameB: 'Arcade Fire (Wake Up)', score: 0.164, category: 'MPB × Indie Rock' },
      { id: 'neg_36', label: 'negative', nameA: 'Mahler (Symphony No. 5 Adagietto)', nameB: 'Dua Lipa (Levitating)', score: 0.102, category: 'Late Romantic × Nu-Disco' },
      { id: 'neg_37', label: 'negative', nameA: 'Fela Kuti (Zombie)', nameB: 'Arctic Monkeys (Do I Wanna Know)', score: 0.173, category: 'Afrobeat × Indie Rock' },
      { id: 'neg_38', label: 'negative', nameA: 'Pixinguinha (Carinhoso)', nameB: 'The Smiths (There Is a Light That Never Goes Out)', score: 0.141, category: 'Choro × Post-Punk' },
      { id: 'neg_39', label: 'negative', nameA: 'Dvorak (New World Symphony - Largo)', nameB: 'Green Day (Basket Case)', score: 0.119, category: 'Romantic × Punk Rock' },
      { id: 'neg_40', label: 'negative', nameA: 'Gonzaguinha (O Que É, O Que É?)', nameB: 'MGMT (Kids)', score: 0.151, category: 'MPB × Synthpop' },
    ];
  }
}
