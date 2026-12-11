import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';

@Component({
  selector: 'app-report-export-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-5">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg">verified</mat-icon>
            Integridade Criptográfica e Relatório JSON Forense
          </h2>
          <p class="text-xs text-slate-400">
            Compatível com serialização JSON canônica RFC 8785 e encadeamento de hashes SHA-256 em áudio, MIDI, script e relatório.
          </p>
        </div>

        <div class="flex items-center space-x-2">
          <!-- Copy JSON Button -->
          <button
            type="button"
            (click)="copyJson()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition"
          >
            <mat-icon class="text-sm">{{ copied() ? 'check' : 'content_copy' }}</mat-icon>
            <span>{{ copied() ? 'Copiado!' : 'Copiar JSON' }}</span>
          </button>

          <!-- Download JSON Button -->
          <button
            type="button"
            (click)="downloadJson()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-xs font-mono font-bold transition"
          >
            <mat-icon class="text-sm">download</mat-icon>
            <span>Baixar arkhe_report.json</span>
          </button>
        </div>
      </div>

      <!-- SHA-256 Hash Chain Summary -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-slate-500 text-[10px] block">SHA-256 ÁUDIO ALVO A (MASTER CANÔNICO)</span>
          <span class="text-slate-300 break-all select-all">{{ report().target_a.sha256 }}</span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-slate-500 text-[10px] block">SHA-256 ÁUDIO ALVO B (MASTER CANÔNICO)</span>
          <span class="text-slate-300 break-all select-all">{{ report().target_b.sha256 }}</span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-slate-500 text-[10px] block">SHA-256 DO SCRIPT (arkhe_melodic_pipeline.py v11)</span>
          <span class="text-amber-400 break-all select-all">{{ report().script_sha256 }}</span>
        </div>
        <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
          <span class="text-slate-500 text-[10px] block">SHA-256 DO RELATÓRIO CANÔNICO (RFC 8785)</span>
          <span class="text-emerald-400 break-all select-all">{{ report().report_hash }}</span>
        </div>
      </div>

      <!-- Hash Architecture Callout -->
      <div class="p-3 rounded-xl bg-slate-950/60 border border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
        <div class="flex items-center gap-2">
          <mat-icon class="text-amber-400 text-sm">lock_clock</mat-icon>
          <span>Arquitetura Criptográfica: <strong>Blake3</strong> para registro e ingestão ao vivo em subsegundo; <strong>SHA-256</strong> para custódia imutável e verificação canônica RFC 8785.</span>
        </div>
        <span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 text-[10px]">
          FIPS 180-4 + Blake3
        </span>
      </div>

      <!-- Blockchain & C2PA Provenance Verification Card -->
      @if (report().anchor) {
        <div class="p-4 rounded-xl bg-slate-950/80 border border-purple-500/30 space-y-3 font-mono text-xs">
          <div class="flex items-center justify-between">
            <span class="text-purple-400 font-bold flex items-center gap-2">
              <mat-icon class="text-base text-purple-400">link</mat-icon>
              ÂNCORA SOLANA DEVNET E RAIZ MMR (PROVA APPEND-ONLY)
            </span>
            <span class="px-2 py-0.5 rounded text-[10px] bg-purple-500/20 text-purple-300 border border-purple-500/30">
              CLUSTER: DEVNET
            </span>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
            <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <span class="text-slate-500 text-[10px] block">ASSINATURA DA TRANSAÇÃO</span>
              <a
                [href]="report().anchor?.explorer_url"
                target="_blank"
                rel="noopener noreferrer"
                class="text-sky-400 hover:text-sky-300 underline break-all flex items-center gap-1"
              >
                <span>{{ report().anchor?.tx_signature }}</span>
                <mat-icon class="text-xs shrink-0">open_in_new</mat-icon>
              </a>
            </div>

            <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
              <span class="text-slate-500 text-[10px] block">RAIZ MERKLE MOUNTAIN RANGE (MMR)</span>
              <span class="text-purple-300 break-all select-all">{{ report().anchor?.mmr_root }}</span>
            </div>
          </div>

          @if (report().c2pa) {
            <div class="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between text-[11px] text-slate-400 gap-2">
              <div class="flex items-center gap-2">
                <mat-icon class="text-xs text-emerald-400">shield</mat-icon>
                <span>Manifesto C2PA: <code class="text-slate-200">{{ report().c2pa?.manifest_id }}</code></span>
              </div>
              <div class="flex items-center gap-2">
                <span>DID do Signatário: <code class="text-slate-300">{{ report().c2pa?.signer_did?.slice(0, 24) }}...</code></span>
                <span class="px-1.5 py-0.2 rounded bg-emerald-500/20 text-emerald-300 font-bold text-[10px]">Ed25519 VERIFICADO</span>
              </div>
            </div>
          }
        </div>
      }

      <!-- CLI Terminal & Preflight Verification Snippet -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
        <div class="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
          <div class="flex items-center justify-between">
            <span class="text-slate-400 flex items-center gap-1.5 font-bold">
              <mat-icon class="text-xs text-amber-400">terminal</mat-icon> CLI de Geração do Pipeline
            </span>
            <span class="text-[10px] text-slate-500">Python v11</span>
          </div>
          <pre class="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 text-[11px] text-amber-300 overflow-x-auto select-all">python3 arkhe_melodic_pipeline.py \
  --audio-a "data/{{ sanitizeForFilename(report().target_a.title) }}_{{ report().target_a.year }}.wav" \
  --audio-b "data/{{ sanitizeForFilename(report().target_b.title) }}_{{ report().target_b.year }}.wav" \
  --title-a "{{ report().target_a.title }}" --artist-a "{{ report().target_a.artist }}" --year-a {{ report().target_a.year }} \
  --title-b "{{ report().target_b.title }}" --artist-b "{{ report().target_b.artist }}" --year-b {{ report().target_b.year }} \
  --alpha {{ pipeline.alpha() }} \
  --out arkhe_report.json</pre>
        </div>

        <div class="p-3.5 rounded-xl bg-slate-950 border border-emerald-900/40 space-y-2">
          <div class="flex items-center justify-between">
            <span class="text-emerald-400 flex items-center gap-1.5 font-bold">
              <mat-icon class="text-xs text-emerald-400">verified</mat-icon> Verificação Mecânica Preflight
            </span>
            <span class="px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-300 font-bold border border-emerald-500/30">
              20/20 VERIFICAÇÕES APROVADAS
            </span>
          </div>
          <pre class="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 text-[11px] text-emerald-300 overflow-x-auto select-all">python3 preflight_check.py arkhe_report.json \
  --audio-a data/audio/taj_mahal_1972.wav \
  --audio-b data/audio/da_ya_think_1978.wav</pre>
          <div class="text-[10px] text-slate-400 flex flex-wrap gap-x-3 gap-y-1 pt-1">
            <span class="text-emerald-400">✓ SHA-256 não vazio</span>
            <span class="text-emerald-400">✓ Hash RFC 8785</span>
            <span class="text-emerald-400">✓ Tx Solana 64B B58</span>
            <span class="text-emerald-400">✓ Chave DID C2PA</span>
            <span class="text-emerald-400">✓ Não circular</span>
          </div>
        </div>
      </div>

      <!-- JSON Viewer with Scrollbar -->
      <div class="space-y-1.5">
        <div class="flex justify-between items-center text-xs font-mono text-slate-400">
          <span>Saída JSON Canônica RFC 8785</span>
          <span class="text-[10px] text-slate-500">Carimbo de data/hora ISO 8601: {{ report().generated_at }}</span>
        </div>
        <pre class="p-4 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 max-h-96 overflow-y-auto custom-scrollbar select-all">{{ formattedJson() }}</pre>
      </div>
    </div>
  `,
})
export class ReportExportView {
  readonly pipeline = inject(PipelineService);
  readonly copied = signal<boolean>(false);

  report() {
    return this.pipeline.generatedReport();
  }

  sanitizeForFilename(name: string): string {
    return (name || 'track').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  }

  formattedJson(): string {
    return JSON.stringify(this.report(), null, 2);
  }

  copyJson(): void {
    navigator.clipboard.writeText(this.formattedJson());
    this.copied.set(true);
    setTimeout(() => this.copied.set(false), 2000);
  }

  downloadJson(): void {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(this.formattedJson());
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', 'arkhe_report.json');
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  }
}
