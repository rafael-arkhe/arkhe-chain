import { ChangeDetectionStrategy, Component, inject, output, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';

@Component({
  selector: 'app-script-viewer-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-fadeIn">
      <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
        <!-- Header -->
        <div class="p-4 sm:p-5 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
          <div class="flex items-center space-x-3">
            <div class="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
              <mat-icon class="text-xl">code</mat-icon>
            </div>
            <div>
              <div class="flex items-center space-x-2">
                <h3 class="text-base font-bold text-white font-mono">arkhe_melodic_pipeline.py</h3>
                <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20">
                  v11 · Motor Forense
                </span>
              </div>
              <p class="text-xs text-slate-400">
                Pipeline Forense de Autoria e Similaridade Melódica &bull; Caso Ativo: {{ activePreset().name }}
              </p>
            </div>
          </div>

          <div class="flex items-center space-x-2">
            <button
              type="button"
              (click)="copyCode()"
              class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition"
            >
              <mat-icon class="text-sm">{{ copied() ? 'check' : 'content_copy' }}</mat-icon>
              <span>{{ copied() ? 'Copiado' : 'Copiar Script' }}</span>
            </button>

            <button
              type="button"
              (click)="closeModal.emit()"
              class="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
              title="Fechar modal"
            >
              <mat-icon class="text-lg">close</mat-icon>
            </button>
          </div>
        </div>

        <!-- Function Jump Navigator -->
        <div class="px-4 py-2 border-b border-slate-800/80 bg-slate-950/40 flex items-center gap-2 overflow-x-auto text-[11px] font-mono text-slate-400">
          <span class="text-slate-500 shrink-0">ALGORITMOS PRINCIPAIS:</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">extract_skyline()</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">intervals_from_pitches()</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-amber-300 shrink-0">smith_waterman()</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-purple-300 shrink-0">calibrate_threshold()</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-emerald-300 shrink-0">fingerprint_acoustid()</span>
          <span class="px-2 py-0.5 rounded bg-slate-800/80 text-sky-300 shrink-0">clap_embed()</span>
        </div>

        <!-- Code Block -->
        <div class="p-4 flex-1 overflow-y-auto custom-scrollbar bg-slate-950 font-mono text-xs text-slate-300 select-all leading-relaxed whitespace-pre">
{{ pythonCode }}
        </div>
      </div>
    </div>
  `,
})
export class ScriptViewerModal {
  readonly pipeline = inject(PipelineService);
  readonly closeModal = output<void>();
  readonly copied = signal<boolean>(false);

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }

  readonly pythonCode = `#!/usr/bin/env python3
"""
arkhe_melodic_pipeline.py — Forensic Melodic Authorship & Alignment Pipeline.
Multi-stage musicological comparison engine with RFC 8785 canonical hash chaining.

Version 11 · Forensic Engine
"""

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import logging
import math
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

CONFIG = {
    "acoustid_api_key": os.getenv("ACOUSTID_API_KEY", ""),
    "acrcloud_host": os.getenv("ACRCLOUD_HOST", ""),
    "acrcloud_access_key": os.getenv("ACRCLOUD_ACCESS_KEY", ""),
    "acrcloud_access_secret": os.getenv("ACRCLOUD_ACCESS_SECRET", ""),
    "deezer_base": "https://api.deezer.com",
    "cache_db": os.getenv("ARKHE_CACHE_DB", "arkhe_cache.sqlite"),
    "min_acoustid_score": 0.9,
    "min_similarity_score": 0.5,
    "http_timeout": 15,
    "retry_max_attempts": 5,
    "retry_backoff_base": 1.5,
    "demucs_timeout": 600,
    "basic_pitch_timeout": 300,
    "calibration_fraction": 0.5,
}

MELODIC_ALGO_VERSION = "2"

def canonical(obj) -> str:
    """Canonical RFC 8785 JSON serialization."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

def extract_skyline(midi_path: Path, overlap_ratio: float = 0.5) -> list[int]:
    """
    Extract highest monophonic melody skyline from polyphonic MIDI events.
    Resolves overlaps and ties to form clean vocal melodic contours.
    """
    # ... (see full script in workspace root /arkhe_melodic_pipeline.py)

def intervals_from_pitches(pitches: list[int]) -> list[int]:
    """Converts pitch integers into relative semitone intervals (transposition-invariant)."""
    return [pitches[i + 1] - pitches[i] for i in range(len(pitches) - 1)]

def smith_waterman(a: list[int], b: list[int], tolerance: int = 1) -> tuple[float, int]:
    """
    Local Smith-Waterman alignment with +/-1 semitone tolerance.
    Normalized by the shorter sequence: max_score / (match_score * min(m, n))
    """
    m, n = len(a), len(b)
    match_score, mismatch_score, gap_score = 2, -1, -1
    H = [[0] * (n + 1) for _ in range(m + 1)]
    max_score = 0
    # ... DP Recurrence calculation ...
    normalized = max_score / (match_score * min(m, n))
    return min(normalized, 1.0), max_score

def calibrate_threshold(pairs: list[dict], fraction: float = 0.5, alpha: float = 0.05, seed: int = 0) -> dict:
    """
    Conformal calibration via empirical negative null distribution.
    Guarantees finite-sample false-positive rate bounded by alpha under exchangeability.
    """
    # ... Conformal quantile calculation k = ceil((n_cal + 1)(1 - alpha)) ...
`;

  copyCode(): void {
    navigator.clipboard.writeText(this.pythonCode);
    this.copied.set(true);
    setTimeout(() => this.copied.set(false), 2000);
  }
}
