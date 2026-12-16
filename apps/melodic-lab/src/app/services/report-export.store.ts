import { Injectable, Signal, WritableSignal, computed, inject, signal } from '@angular/core';
import { PipelineReport } from '../models/pipeline.model';
import { AsyncStatusState } from '../shared/async-state-primitives';
import { PipelineService } from './pipeline.service';

export interface SavedReportEntry {
  id: string;
  title: string;
  generated_at: string;
}

export interface ReportExportStoreContract {
  readonly busy: Signal<boolean>;
  readonly loadingHistory: Signal<boolean>;
  readonly history: Signal<SavedReportEntry[]>;
  readonly historyError: Signal<boolean>;
  readonly status: Signal<string>;
  readonly statusState: Signal<AsyncStatusState | null>;
  readonly copied: Signal<boolean>;
  readonly exportHash: Signal<string>;
  loadHistory(): Promise<void>;
  saveReport(): Promise<void>;
  downloadSaved(id: string): Promise<void>;
  copyJson(): Promise<void>;
  downloadJson(): Promise<void>;
}

@Injectable()
export class ReportExportStore implements ReportExportStoreContract {
  protected readonly pipeline = inject(PipelineService);

  readonly busy: WritableSignal<boolean> = signal(false);
  readonly loadingHistory: WritableSignal<boolean> = signal(false);
  readonly history: WritableSignal<SavedReportEntry[]> = signal([]);
  readonly historyError: WritableSignal<boolean> = signal(false);
  readonly status: WritableSignal<string> = signal('');
  readonly statusState: WritableSignal<AsyncStatusState | null> = signal(null);
  readonly copied: WritableSignal<boolean> = signal(false);

  protected readonly exported = signal<{ report: PipelineReport; hash: string } | null>(null);

  readonly exportHash: Signal<string> = computed(() => {
    const current = this.exported();
    return current?.report === this.pipeline.generatedReport() ? current.hash : '';
  });

  async loadHistory(): Promise<void> {
    return Promise.resolve();
  }

  async saveReport(): Promise<void> {
    return Promise.resolve();
  }

  async downloadSaved(id: string): Promise<void> {
    void id;
    return Promise.resolve();
  }

  async copyJson(): Promise<void> {
    return Promise.resolve();
  }

  async downloadJson(): Promise<void> {
    return Promise.resolve();
  }
}
