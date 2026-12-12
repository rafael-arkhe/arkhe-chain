import {Injectable, computed, signal} from '@angular/core';
import {PREFLIGHT_VERSION, formatReleaseDatePtBr} from '../preflight-version';

export interface PreflightHealthResponse {
  status: string;
  app: string;
  version: string;
  releaseDate: string;
}

@Injectable({
  providedIn: 'root'
})
export class HealthService {
  readonly health = signal<PreflightHealthResponse>({
    status: 'ok',
    app: `Arkhe Preflight ${PREFLIGHT_VERSION.versionTag} Provenance Engine`,
    version: PREFLIGHT_VERSION.version,
    releaseDate: PREFLIGHT_VERSION.releaseDate
  });

  readonly healthError = signal<string | null>(null);

  readonly versionTag = computed(() => `v${this.health().version}`);
  readonly releaseDateFormatted = computed(() => formatReleaseDatePtBr(this.health().releaseDate));
  readonly headerBadge = computed(() => `${this.versionTag()} · ${this.releaseDateFormatted()}`);
  readonly scriptFilename = computed(() =>
    this.health().version === PREFLIGHT_VERSION.version
      ? PREFLIGHT_VERSION.downloadFilename
      : `arkhe_preflight_${this.versionTag()}.py`
  );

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
