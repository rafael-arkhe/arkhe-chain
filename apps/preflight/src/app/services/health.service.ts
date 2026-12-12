import {Injectable, computed, signal} from '@angular/core';
import {VERIFIER_METADATA} from '../../verifier-metadata';

export interface PreflightHealthResponse {
  status: string;
  app: string;
  version: string;
  releaseDate: string;
}

const PT_BR_MONTHS = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez'];

function formatReleaseDatePtBr(isoDate: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate.trim());
  if (!match) return isoDate;
  const [, year, monthStr, dayStr] = match;
  const monthIdx = Number(monthStr) - 1;
  const monthLabel = PT_BR_MONTHS[monthIdx];
  if (!monthLabel) return isoDate;
  return `${Number(dayStr)} ${monthLabel} ${year}`;
}

@Injectable({
  providedIn: 'root'
})
export class HealthService {
  readonly health = signal<PreflightHealthResponse>({
    status: 'ok',
    app: VERIFIER_METADATA.appName,
    version: VERIFIER_METADATA.version,
    releaseDate: VERIFIER_METADATA.releaseDate
  });

  readonly healthError = signal<string | null>(null);

  readonly versionTag = computed(() => `v${this.health().version}`);
  readonly releaseDateFormatted = computed(() => formatReleaseDatePtBr(this.health().releaseDate));
  readonly headerBadge = computed(() => `${this.versionTag()} · ${this.releaseDateFormatted()}`);
  readonly scriptFilename = computed(() => `arkhe_preflight_${this.versionTag()}.py`);

  constructor() {
    if (typeof window !== 'undefined') {
      void this.refreshHealth();
    }
  }

  async refreshHealth(): Promise<void> {
    if (typeof fetch === 'undefined') return;
    try {
      const response = await fetch('/api/health', {
        headers: {Accept: 'application/json'}
      });
      if (!response.ok) {
        this.healthError.set(`HTTP ${response.status} ao consultar /api/health`);
        return;
      }
      const data = (await response.json()) as Partial<PreflightHealthResponse>;
      if (data.version && data.releaseDate) {
        this.health.set({
          status: data.status || 'ok',
          app: data.app || `Arkhe Preflight v${data.version} Provenance Engine`,
          version: String(data.version),
          releaseDate: String(data.releaseDate)
        });
        this.healthError.set(null);
      }
    } catch (error: unknown) {
      this.healthError.set(error instanceof Error ? error.message : 'Falha ao consultar /api/health');
    }
  }
}
