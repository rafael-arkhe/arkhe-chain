import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheLedger, C2PAManifestDetail, PreflightCheck, PreflightVerificationReport} from '../models/arkhe.types';
import {C2paInspectState, C2paVerifiedStatus} from '../models/tab-views.types';
import {SampleScenario} from '../services/sample-ledgers';
import {AccessibleFileUploadComponent} from './accessible-file-upload.component';

@Component({
  selector: 'app-cockpit-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleFileUploadComponent],
  template: `
    <div class="space-y-6">
      <!-- Split-Pane Landing Verification Bar (Asymmetric 7/5 Grid) -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch" data-testid="landing-verification-bar">
        <!-- Left Column (7 cols): Drag-and-Drop Intake + File Queue -->
        <div class="lg:col-span-7 flex flex-col gap-4">
          <section class="bg-slate-900/75 backdrop-blur-md border border-slate-800 rounded-2xl p-5 flex flex-col gap-4">
            <div class="flex items-center justify-between gap-2">
              <h2 class="text-sm font-semibold text-white">Enviar Arquivos para Inspeção Local</h2>
              <span class="text-[11px] font-mono text-slate-400">SHA-256 · C2PA v2.4</span>
            </div>

            <app-accessible-file-upload
              variant="dropzone"
              inputId="landing-multi-upload-input"
              icon="cloud_upload"
              [multiple]="true"
              accept="audio/*,.wav,.flac,.mp3,.ogg,.m4a,.aac,application/json,.json"
              label="Solte faixas de áudio (WAV, FLAC, MP3) ou Ledger JSON (máx. 25 MB)"
              subtitle="Processamento local sem envio de mídia para servidores externos"
              buttonLabel="Procurar no Computador"
              tooltip="Arraste ou selecione arquivos de áudio e Ledger JSON para verificação local"
              srLabelSuffix="áudio ou ledger JSON para inspeção C2PA local"
              (filesDropped)="landingFilesDropped.emit($event)">
            </app-accessible-file-upload>

            @if (dropzoneError()) {
              <div
                role="alert"
                data-testid="dropzone-error-banner"
                class="rounded-xl bg-rose-950/40 border border-rose-500/40 px-3.5 py-2.5 flex items-start justify-between gap-3 text-xs text-rose-200">
                <div class="flex items-start gap-2">
                  <mat-icon class="text-rose-400 text-base shrink-0 mt-0.5" svgIcon="error_outline"></mat-icon>
                  <span>{{ dropzoneError() }}</span>
                </div>
                <button
                  type="button"
                  (click)="dismissDropzoneError.emit()"
                  aria-label="Fechar aviso de upload"
                  class="text-rose-300 hover:text-white cursor-pointer shrink-0">
                  <mat-icon class="text-sm" svgIcon="close"></mat-icon>
                </button>
              </div>
            }

            @if (!c2paBackendAvailable()) {
              <div
                role="status"
                data-testid="c2pa-unavailable-banner"
                class="rounded-xl bg-amber-950/35 border border-amber-500/40 px-3.5 py-3 flex items-start gap-2.5 text-xs text-amber-100">
                <mat-icon class="text-amber-400 text-base shrink-0 mt-0.5" svgIcon="warning"></mat-icon>
                <div class="space-y-1">
                  <p class="font-semibold text-amber-200">{{ c2paBackendMessage() }}</p>
                  @if (c2paBackendRemediation()) {
                    <p class="text-[11px] text-amber-100/85 font-mono">{{ c2paBackendRemediation() }}</p>
                  }
                </div>
              </div>
            }
          </section>

          <!-- File Queue -->
          <section class="bg-slate-900/75 backdrop-blur-md border border-slate-800 rounded-2xl p-5 flex flex-col gap-3 flex-1">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold text-white">Fila de Inspeção</h3>
              <span class="text-[11px] font-mono text-emerald-400 tabular-nums">{{ readyArtifactsCount() }}/3 Prontos</span>
            </div>

            <div class="divide-y divide-slate-800/70">
              <!-- Target A -->
              <button
                type="button"
                (click)="selectInspectorTarget.emit('A')"
                class="w-full py-2.5 px-2 -mx-2 rounded-lg flex items-center justify-between gap-3 text-left transition-colors cursor-pointer"
                [class.bg-cyan-950/25]="activeInspectorTarget() === 'A'"
                [class.hover:bg-slate-800/50]="activeInspectorTarget() !== 'A'">
                <div class="flex items-center gap-3 min-w-0">
                  <span
                    class="inline-flex shrink-0"
                    [class.text-emerald-400]="c2paAInspectState() === 'verified' || c2paAInspectState() === 'demo'"
                    [class.text-cyan-400]="c2paAInspectState() === 'inspecting'"
                    [class.text-amber-400]="c2paAInspectState() === 'unavailable'"
                    [class.text-rose-400]="c2paAInspectState() === 'failed'">
                    <mat-icon
                      class="text-lg"
                      [svgIcon]="c2paAInspectState() === 'failed' ? 'error' : c2paAInspectState() === 'unavailable' ? 'warning' : 'check_circle'">
                    </mat-icon>
                  </span>
                  <div class="min-w-0">
                    <p class="text-xs font-medium text-slate-100 truncate">{{ audioAName() }} (Alvo A)</p>
                    <p class="text-[11px] font-mono text-slate-400 tabular-nums">44.1 kHz · {{ audioASizeKb() }} KB</p>
                  </div>
                </div>
                <span
                  class="text-[10px] font-mono font-semibold px-2 py-0.5 rounded border shrink-0 uppercase"
                  [class.bg-emerald-950/60]="c2paAInspectState() === 'verified' || c2paAInspectState() === 'demo'"
                  [class.text-emerald-300]="c2paAInspectState() === 'verified' || c2paAInspectState() === 'demo'"
                  [class.border-emerald-700/50]="c2paAInspectState() === 'verified' || c2paAInspectState() === 'demo'"
                  [class.bg-cyan-950/60]="c2paAInspectState() === 'inspecting'"
                  [class.text-cyan-300]="c2paAInspectState() === 'inspecting'"
                  [class.border-cyan-700/50]="c2paAInspectState() === 'inspecting'"
                  [class.bg-amber-950/60]="c2paAInspectState() === 'unavailable'"
                  [class.text-amber-300]="c2paAInspectState() === 'unavailable'"
                  [class.border-amber-700/50]="c2paAInspectState() === 'unavailable'"
                  [class.bg-rose-950/60]="c2paAInspectState() === 'failed'"
                  [class.text-rose-300]="c2paAInspectState() === 'failed'"
                  [class.border-rose-700/50]="c2paAInspectState() === 'failed'">
                  @switch (c2paAInspectState()) {
                    @case ('inspecting') { Verificando… }
                    @case ('unavailable') { SHA-256 Local }
                    @case ('failed') { C2PA Falha }
                    @default { C2PA OK }
                  }
                </span>
              </button>

              <!-- Target B -->
              <button
                type="button"
                (click)="selectInspectorTarget.emit('B')"
                class="w-full py-2.5 px-2 -mx-2 rounded-lg flex items-center justify-between gap-3 text-left transition-colors cursor-pointer"
                [class.bg-cyan-950/25]="activeInspectorTarget() === 'B'"
                [class.hover:bg-slate-800/50]="activeInspectorTarget() !== 'B'">
                <div class="flex items-center gap-3 min-w-0">
                  <span
                    class="inline-flex shrink-0"
                    [class.text-emerald-400]="c2paBInspectState() === 'verified' || c2paBInspectState() === 'demo'"
                    [class.text-cyan-400]="c2paBInspectState() === 'inspecting'"
                    [class.text-amber-400]="c2paBInspectState() === 'unavailable'"
                    [class.text-rose-400]="c2paBInspectState() === 'failed'">
                    <mat-icon
                      class="text-lg"
                      [svgIcon]="c2paBInspectState() === 'failed' ? 'error' : c2paBInspectState() === 'unavailable' ? 'warning' : 'check_circle'">
                    </mat-icon>
                  </span>
                  <div class="min-w-0">
                    <p class="text-xs font-medium text-slate-100 truncate">{{ audioBName() }} (Alvo B)</p>
                    <p class="text-[11px] font-mono text-slate-400 tabular-nums">44.1 kHz · {{ audioBSizeKb() }} KB</p>
                  </div>
                </div>
                <span
                  class="text-[10px] font-mono font-semibold px-2 py-0.5 rounded border shrink-0 uppercase"
                  [class.bg-emerald-950/60]="c2paBInspectState() === 'verified' || c2paBInspectState() === 'demo'"
                  [class.text-emerald-300]="c2paBInspectState() === 'verified' || c2paBInspectState() === 'demo'"
                  [class.border-emerald-700/50]="c2paBInspectState() === 'verified' || c2paBInspectState() === 'demo'"
                  [class.bg-cyan-950/60]="c2paBInspectState() === 'inspecting'"
                  [class.text-cyan-300]="c2paBInspectState() === 'inspecting'"
                  [class.border-cyan-700/50]="c2paBInspectState() === 'inspecting'"
                  [class.bg-amber-950/60]="c2paBInspectState() === 'unavailable'"
                  [class.text-amber-300]="c2paBInspectState() === 'unavailable'"
                  [class.border-amber-700/50]="c2paBInspectState() === 'unavailable'"
                  [class.bg-rose-950/60]="c2paBInspectState() === 'failed'"
                  [class.text-rose-300]="c2paBInspectState() === 'failed'"
                  [class.border-rose-700/50]="c2paBInspectState() === 'failed'">
                  @switch (c2paBInspectState()) {
                    @case ('inspecting') { Verificando… }
                    @case ('unavailable') { SHA-256 Local }
                    @case ('failed') { C2PA Falha }
                    @default { C2PA OK }
                  }
                </span>
              </button>

              <!-- Ledger JSON -->
              <div class="py-2.5 flex items-center justify-between gap-3">
                <div class="flex items-center gap-3 min-w-0">
                  <span
                    class="inline-flex shrink-0"
                    [class.text-emerald-400]="!jsonError()"
                    [class.text-rose-400]="!!jsonError()">
                    <mat-icon
                      class="text-lg"
                      [svgIcon]="jsonError() ? 'error' : 'check_circle'">
                    </mat-icon>
                  </span>
                  <div class="min-w-0">
                    <p class="text-xs font-medium text-slate-100 truncate">{{ ledgerFileName() }}</p>
                    <p class="text-[11px] font-mono text-slate-400 tabular-nums">
                      Manifesto MMR ({{ currentLedger().anchor?.leaf_count || 0 }} folhas) · {{ ledgerSizeKb() }} KB
                    </p>
                  </div>
                </div>
                <span
                  class="text-[10px] font-mono font-semibold px-2 py-0.5 rounded border shrink-0 uppercase"
                  [class.bg-emerald-950/60]="!jsonError()"
                  [class.text-emerald-300]="!jsonError()"
                  [class.border-emerald-700/50]="!jsonError()"
                  [class.bg-rose-950/60]="!!jsonError()"
                  [class.text-rose-300]="!!jsonError()"
                  [class.border-rose-700/50]="!!jsonError()">
                  {{ jsonError() ? 'INVÁLIDO' : 'VÁLIDO' }}
                </span>
              </div>
            </div>
          </section>
        </div>

        <!-- Right Column (5 cols): Live C2PA Inspector Card -->
        <div class="lg:col-span-5 flex flex-col">
          <section
            data-testid="c2pa-inspector-card"
            class="bg-slate-900/75 backdrop-blur-md border border-cyan-500/35 rounded-2xl p-5 flex flex-col justify-between h-full gap-5">
            <div class="flex flex-col gap-4">
              <div class="flex flex-col gap-2.5">
                <div class="flex items-center justify-between gap-2">
                  <h2 class="text-sm font-semibold text-white">Inspetor C2PA (API Local)</h2>
                  <div class="flex items-center gap-2">
                    <div class="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-[10px] font-mono">
                      <button
                        type="button"
                        (click)="selectInspectorTarget.emit('A')"
                        class="px-2 py-0.5 rounded cursor-pointer transition-colors"
                        [class.bg-cyan-500/20]="activeInspectorTarget() === 'A'"
                        [class.text-cyan-300]="activeInspectorTarget() === 'A'"
                        [class.text-slate-400]="activeInspectorTarget() !== 'A'">
                        Alvo A
                      </button>
                      <button
                        type="button"
                        (click)="selectInspectorTarget.emit('B')"
                        class="px-2 py-0.5 rounded cursor-pointer transition-colors"
                        [class.bg-cyan-500/20]="activeInspectorTarget() === 'B'"
                        [class.text-cyan-300]="activeInspectorTarget() === 'B'"
                        [class.text-slate-400]="activeInspectorTarget() !== 'B'">
                        Alvo B
                      </button>
                    </div>
                    <span
                      class="w-2 h-2 rounded-full shrink-0"
                      [class.bg-emerald-400]="c2paBackendAvailable() && activeInspectorSignatureVerified()"
                      [class.bg-amber-400]="!c2paBackendAvailable()"
                      [class.bg-rose-400]="c2paBackendAvailable() && !activeInspectorSignatureVerified()">
                    </span>
                  </div>
                </div>
                <div class="inline-flex items-center gap-2 self-start px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800">
                  <span class="text-[11px] font-mono text-cyan-300 tabular-nums" data-testid="c2pa-verifier-badge">
                    @if (c2paBackendAvailable()) {
                      API Local · {{ c2paVerifierName() }} v{{ c2paInstalledVersion() || '—' }}
                    } @else {
                      API Local · Verificador indisponível (503)
                    }
                  </span>
                </div>
              </div>

              <!-- Certificate & Manifest Readout -->
              <div class="bg-slate-950/80 border border-slate-800 rounded-xl divide-y divide-slate-800/80">
                <div class="p-3.5 flex flex-col gap-1">
                  <span class="text-[11px] font-mono text-slate-400">Claim Generator</span>
                  <span class="text-xs font-mono text-slate-100 truncate">
                    {{ activeInspectorManifest()?.claimGenerator || 'Sem manifesto C2PA embutido' }}
                  </span>
                </div>
                <div class="p-3.5 flex flex-col gap-1">
                  <span class="text-[11px] font-mono text-slate-400">Hard Binding</span>
                  <div class="flex items-center justify-between gap-2">
                    <span
                      class="text-xs font-mono tabular-nums"
                      [class.text-emerald-400]="activeInspectorStatus().hard_binding === 'match'"
                      [class.text-rose-400]="activeInspectorStatus().hard_binding !== 'match'">
                      {{ activeInspectorStatus().hard_binding === 'match' ? 'SHA-256 Match' : activeInspectorStatus().hard_binding }}
                    </span>
                    <span class="text-[11px] font-mono text-slate-400 tabular-nums truncate max-w-[140px]">
                      {{ (activeInspectorManifest()?.hardBindingSha256 || activeInspectorSha()).slice(0, 8) }}…{{ (activeInspectorManifest()?.hardBindingSha256 || activeInspectorSha()).slice(-4) }}
                    </span>
                  </div>
                </div>
                <div class="p-3.5 flex flex-col gap-1">
                  <span class="text-[11px] font-mono text-slate-400">Certificate Issuer</span>
                  <span class="text-xs font-mono text-slate-100 truncate">
                    {{ activeInspectorManifest()?.certificate?.issuer || '—' }}
                  </span>
                </div>
                <div class="p-3.5 flex flex-col gap-1">
                  <span class="text-[11px] font-mono text-slate-400">Trust Context</span>
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-mono text-slate-100 tabular-nums" data-testid="c2pa-trust-context-summary">
                      {{ currentLedger().trust_policy }} · I10ctx {{ i10ctxCheck()?.result || '—' }}
                    </span>
                    <span
                      class="text-[11px] font-mono font-semibold"
                      [class.text-emerald-400]="i10ctxCheck()?.result === 'PASS'"
                      [class.text-rose-400]="i10ctxCheck()?.result === 'FAIL'"
                      [class.text-slate-400]="i10ctxCheck()?.result !== 'PASS' && i10ctxCheck()?.result !== 'FAIL'">
                      {{ i10ctxCheck()?.result || '—' }}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            <!-- Footer Status Pill -->
            <div class="pt-3 border-t border-slate-800/80">
              @if (!c2paBackendAvailable()) {
                <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-amber-950/40 border border-amber-500/40 text-amber-300 w-full justify-center">
                  <mat-icon class="text-base" svgIcon="warning"></mat-icon>
                  <span class="text-xs font-mono font-semibold">Modo Degradado: SHA-256 &amp; MMR Locais</span>
                </div>
              } @else if (activeInspectorSignatureVerified()) {
                <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-emerald-300 w-full justify-center">
                  <mat-icon class="text-base" svgIcon="verified"></mat-icon>
                  <span class="text-xs font-mono font-semibold">Assinatura X.509 Verificada</span>
                </div>
              } @else {
                <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-rose-950/40 border border-rose-500/40 text-rose-300 w-full justify-center">
                  <mat-icon class="text-base" svgIcon="gpp_bad"></mat-icon>
                  <span class="text-xs font-mono font-semibold">Assinatura C2PA Inválida ou Não Confiável</span>
                </div>
              }
            </div>
          </section>
        </div>
      </div>

      <!-- Status Banner -->
      @if (verificationReport(); as rep) {
        <div
          class="rounded-2xl p-6 border transition-all"
          [class.bg-emerald-950/20]="rep.overallStatus === 'PASS'"
          [class.border-emerald-500/40]="rep.overallStatus === 'PASS'"
          [class.bg-rose-950/20]="rep.overallStatus === 'FAIL'"
          [class.border-rose-500/40]="rep.overallStatus === 'FAIL'">
          <div class="flex flex-wrap items-start justify-between gap-4">
            <div class="flex items-start gap-4">
              <div
                class="w-14 h-14 rounded-2xl flex items-center justify-center text-3xl shadow-lg border"
                [class.bg-emerald-500/20]="rep.overallStatus === 'PASS'"
                [class.text-emerald-400]="rep.overallStatus === 'PASS'"
                [class.border-emerald-500/30]="rep.overallStatus === 'PASS'"
                [class.bg-rose-500/20]="rep.overallStatus === 'FAIL'"
                [class.text-rose-400]="rep.overallStatus === 'FAIL'"
                [class.border-rose-500/30]="rep.overallStatus === 'FAIL'">
                <mat-icon class="text-3xl" [svgIcon]="rep.overallStatus === 'PASS' ? 'verified' : 'gpp_bad'"></mat-icon>
              </div>
              <div>
                <div class="flex items-center gap-3">
                  <h2 class="text-2xl font-bold tracking-tight text-white">
                    {{ rep.overallStatus === 'PASS' ? 'Aprovado para Release' : 'Verificação Reprovada' }}
                  </h2>
                  <span
                    class="text-xs font-mono font-semibold px-2.5 py-0.5 rounded-full uppercase"
                    [class.bg-emerald-500/20]="rep.overallStatus === 'PASS'"
                    [class.text-emerald-300]="rep.overallStatus === 'PASS'"
                    [class.bg-rose-500/20]="rep.overallStatus === 'FAIL'"
                    [class.text-rose-300]="rep.overallStatus === 'FAIL'">
                    {{ rep.overallStatus }} ({{ rep.mode }})
                  </span>
                </div>
                <p class="text-sm text-slate-300 mt-1">
                  @if (rep.overallStatus === 'PASS') {
                    Todos os contratos criptográficos, integridade de áudio, inclusão MMR e ancoragem foram validados com sucesso em {{ rep.executionTimeMs.toFixed(2) }} ms.
                  } @else {
                    {{ rep.hardFailures.length }} falha(s) impeditiva(s) encontrada(s) no ledger de proveniência em {{ rep.executionTimeMs.toFixed(2) }} ms.
                  }
                </p>
              </div>
            </div>

            <!-- Quick action in banner -->
            <div class="flex items-center gap-2">
              <button
                type="button"
                (click)="copyCli.emit()"
                class="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer">
                <mat-icon class="text-sm" svgIcon="content_copy"></mat-icon>
                <span>Copiar Saída CLI</span>
              </button>
              <button
                type="button"
                (click)="downloadLedger.emit()"
                class="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer">
                <mat-icon class="text-sm" svgIcon="code"></mat-icon>
                <span>Exportar JSON</span>
              </button>
            </div>
          </div>

          <!-- Issues list if failed -->
          @if (rep.overallStatus === 'FAIL') {
            <div class="mt-5 pt-4 border-t border-rose-500/20 space-y-2">
              <div class="text-xs font-semibold text-rose-300 flex items-center gap-1.5">
                <mat-icon class="text-sm" svgIcon="error_outline"></mat-icon>
                <span>Motivos de Reprovação (Falhas Duras):</span>
              </div>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
                @for (hf of rep.hardFailures; track hf.id) {
                  <div class="bg-rose-950/40 border border-rose-800/40 rounded-xl p-3 text-xs">
                    <div class="flex items-center justify-between text-rose-200 font-mono font-medium">
                      <span>{{ hf.id }} · {{ hf.name }}</span>
                      <span class="text-[10px] uppercase bg-rose-900/60 px-1.5 py-0.5 rounded text-rose-300">Falha</span>
                    </div>
                    <p class="text-slate-300 mt-1 text-[11px] font-mono break-all">{{ hf.detail }}</p>
                  </div>
                }
              </div>
              @if (rep.releaseIssues.length > 0) {
                <div class="mt-3 text-xs text-amber-300 flex items-center gap-1 font-mono">
                  <mat-icon class="text-sm" svgIcon="lock"></mat-icon>
                  <span>Portões de Release: {{ rep.releaseIssues.join('; ') }}</span>
                </div>
              }
            </div>
          }
        </div>
      }

      <!-- Interactive Scenario Chooser -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-sm font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400 text-lg" svgIcon="science"></mat-icon>
              <span>Cenários de Teste Interativos (1-Clique)</span>
            </h3>
            <p class="text-xs text-slate-400">Selecione cenários canônicos de aprovação e ataques maliciosos para verificar as defesas criptográficas da v{{ appVersion() }}.</p>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          @for (scn of scenarios(); track scn.id) {
            <button
              type="button"
              (click)="selectScenario.emit(scn.id)"
              class="text-left p-3.5 rounded-xl border transition-all cursor-pointer relative"
              [class.bg-cyan-950/20]="selectedScenarioId() === scn.id"
              [class.border-cyan-500/50]="selectedScenarioId() === scn.id"
              [class.bg-slate-950/40]="selectedScenarioId() !== scn.id"
              [class.border-slate-800]="selectedScenarioId() !== scn.id"
              [class.hover:border-slate-700]="selectedScenarioId() !== scn.id">
              <div class="flex items-center justify-between">
                <span class="font-medium text-xs text-white">{{ scn.name }}</span>
                <span
                  class="text-[10px] font-mono font-semibold px-2 py-0.5 rounded border"
                  [class.bg-emerald-950]="scn.expectedStatus === 'PASS'"
                  [class.text-emerald-300]="scn.expectedStatus === 'PASS'"
                  [class.border-emerald-800]="scn.expectedStatus === 'PASS'"
                  [class.bg-rose-950]="scn.expectedStatus === 'FAIL'"
                  [class.text-rose-300]="scn.expectedStatus === 'FAIL'"
                  [class.border-rose-800]="scn.expectedStatus === 'FAIL'">
                  {{ scn.expectedStatus }}
                </span>
              </div>
              <p class="text-[11px] text-slate-400 mt-1 line-clamp-2">{{ scn.description }}</p>
              @if (scn.expectedIssue) {
                <span class="inline-block mt-2 text-[10px] font-mono text-amber-400 bg-amber-950/40 border border-amber-900/60 px-1.5 py-0.5 rounded">
                  Dispara: {{ scn.expectedIssue }}
                </span>
              }
            </button>
          }
        </div>
      </div>

      <!-- 4-Column Metric Cards -->
      <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
        <!-- Card 1: Check Matrix -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Total de Verificações</span>
            <mat-icon class="text-cyan-400 text-sm" svgIcon="fact_check"></mat-icon>
          </div>
          <div class="text-2xl font-bold text-white">{{ filteredChecksCount() }}</div>
          <div class="flex items-center gap-2 mt-2 text-[11px] text-slate-400 font-mono">
            <span class="text-emerald-400">✓ {{ passCount() }} pass</span>
            <span class="text-rose-400">✗ {{ failCount() }} fail</span>
            <span class="text-amber-400">⚠ {{ warnCount() }} warn</span>
          </div>
        </div>

        <!-- Card 2: Merkle Mountain Range -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Merkle Mountain Range</span>
            <mat-icon class="text-indigo-400 text-sm" svgIcon="terrain"></mat-icon>
          </div>
          <div class="text-2xl font-bold text-white">
            {{ currentLedger().anchor?.leaf_count || 0 }} <span class="text-xs text-slate-400 font-normal">folhas</span>
          </div>
          <div class="text-[11px] text-slate-400 mt-2 font-mono truncate">
            Raiz: {{ (currentLedger().anchor?.mmr_root || '—').slice(0, 16) }}…
          </div>
        </div>

        <!-- Card 3: Trust Policy & C2PA -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Política de Confiança</span>
            <mat-icon class="text-purple-400 text-sm" svgIcon="policy"></mat-icon>
          </div>
          <div class="text-lg font-bold text-white truncate font-mono">
            {{ currentLedger().trust_policy }}
          </div>
          <div class="text-[11px] text-slate-400 mt-2 flex items-center justify-between">
            <span>Alvo A: {{ c2paAVerified().trust }}</span>
            <button
              type="button"
              (click)="toggleArtifactTrustPolicy.emit()"
              class="text-[10px] text-cyan-400 hover:underline cursor-pointer">
              Alternar
            </button>
          </div>
        </div>

        <!-- Card 4: Solana Ancoragem -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Ancoragem Blockchain</span>
            <mat-icon class="text-emerald-400 text-sm" svgIcon="link"></mat-icon>
          </div>
          <div class="text-lg font-bold text-white truncate font-mono">
            {{ currentLedger().anchor?.tx_signature ? (currentLedger().anchor?.tx_signature || '').slice(0, 10) + '…' : 'Sem Ancoragem' }}
          </div>
          <div class="text-[11px] text-slate-400 mt-2">
            Drift: &lt; 48h (Tolerância I6)
          </div>
        </div>
      </div>

      <!-- Quick Audio Previews in Cockpit -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-4">
          <h3 class="text-sm font-semibold text-white flex items-center gap-2">
            <mat-icon class="text-cyan-400 text-lg" svgIcon="audiotrack"></mat-icon>
            <span>Faixas de Áudio do Artefato</span>
          </h3>
          <button
            type="button"
            (click)="openAudioTab.emit()"
            class="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer">
            <span>Abrir Laboratório Completo</span>
            <mat-icon class="text-xs" svgIcon="arrow_forward"></mat-icon>
          </button>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <!-- Audio A Mini -->
          <div class="bg-slate-950/40 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between">
            <div>
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-cyan-400">Alvo A (Obra Original)</span>
                <span class="text-[10px] font-mono text-slate-400">{{ audioASizeKb() }} KB · 44.1kHz</span>
              </div>
              <div class="text-sm font-medium text-white mt-1">{{ currentLedger().target_a.title }}</div>
              <div class="text-xs text-slate-400">{{ currentLedger().target_a.artist }} ({{ currentLedger().target_a.year }})</div>
              <div class="mt-2 text-[10px] font-mono text-slate-400 truncate">
                SHA-256: {{ audioAComputedSha() }}
              </div>
            </div>
            <div class="flex items-center gap-2 mt-4 pt-3 border-t border-slate-800/60">
              <button
                type="button"
                (click)="playAudio.emit('A')"
                class="px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 text-xs font-medium flex items-center gap-1 cursor-pointer">
                <mat-icon class="text-sm" [svgIcon]="currentlyPlaying() === 'A' ? 'stop' : 'play_arrow'"></mat-icon>
                <span>{{ currentlyPlaying() === 'A' ? 'Parar' : 'Ouvir Vivaldi' }}</span>
              </button>
              <button
                type="button"
                (click)="tamperAudio.emit('A')"
                class="px-3 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/50 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injeta 4 bytes de ruído no áudio para disparar I1a">
                <mat-icon class="text-sm" svgIcon="pest_control"></mat-icon>
                <span>Corromper</span>
              </button>
              <button
                type="button"
                (click)="restoreAudio.emit('A')"
                class="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs cursor-pointer"
                title="Restaura áudio original">
                <mat-icon class="text-sm" svgIcon="restart_alt"></mat-icon>
              </button>
            </div>
          </div>

          <!-- Audio B Mini -->
          <div class="bg-slate-950/40 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between">
            <div>
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-amber-400">Alvo B (Recomposição/Derivação)</span>
                <span class="text-[10px] font-mono text-slate-400">{{ audioBSizeKb() }} KB · 44.1kHz</span>
              </div>
              <div class="text-sm font-medium text-white mt-1">{{ currentLedger().target_b.title }}</div>
              <div class="text-xs text-slate-400">{{ currentLedger().target_b.artist }} ({{ currentLedger().target_b.year }})</div>
              <div class="mt-2 text-[10px] font-mono text-slate-400 truncate">
                SHA-256: {{ audioBComputedSha() }}
              </div>
            </div>
            <div class="flex items-center gap-2 mt-4 pt-3 border-t border-slate-800/60">
              <button
                type="button"
                (click)="playAudio.emit('B')"
                class="px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 text-xs font-medium flex items-center gap-1 cursor-pointer">
                <mat-icon class="text-sm" [svgIcon]="currentlyPlaying() === 'B' ? 'stop' : 'play_arrow'"></mat-icon>
                <span>{{ currentlyPlaying() === 'B' ? 'Parar' : 'Ouvir Richter' }}</span>
              </button>
              <button
                type="button"
                (click)="tamperAudio.emit('B')"
                class="px-3 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/50 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injeta 4 bytes de ruído no áudio para disparar I1b">
                <mat-icon class="text-sm" svgIcon="pest_control"></mat-icon>
                <span>Corromper</span>
              </button>
              <button
                type="button"
                (click)="restoreAudio.emit('B')"
                class="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs cursor-pointer"
                title="Restaura áudio original">
                <mat-icon class="text-sm" svgIcon="restart_alt"></mat-icon>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
})
export class CockpitTabComponent {
  readonly verificationReport = input<PreflightVerificationReport | null>(null);
  readonly scenarios = input.required<readonly SampleScenario[]>();
  readonly selectedScenarioId = input.required<string>();
  readonly appVersion = input.required<string>();
  readonly filteredChecksCount = input.required<number>();
  readonly passCount = input.required<number>();
  readonly failCount = input.required<number>();
  readonly warnCount = input.required<number>();
  readonly currentLedger = input.required<ArkheLedger>();
  readonly c2paAVerified = input.required<C2paVerifiedStatus>();
  readonly audioASizeKb = input.required<string>();
  readonly audioBSizeKb = input.required<string>();
  readonly audioAComputedSha = input.required<string>();
  readonly audioBComputedSha = input.required<string>();
  readonly currentlyPlaying = input<'A' | 'B' | null>(null);
  readonly audioAName = input<string>('audio_a.wav');
  readonly audioBName = input<string>('audio_b.wav');
  readonly ledgerFileName = input<string>('arkhe_ledger.json');
  readonly ledgerSizeKb = input<string>('0');
  readonly jsonError = input<string | null>(null);
  readonly dropzoneError = input<string | null>(null);
  readonly c2paBackendAvailable = input<boolean>(true);
  readonly c2paBackendMessage = input<string | null>(null);
  readonly c2paBackendRemediation = input<string | null>(null);
  readonly c2paVerifierName = input<string>('encypher-c2pa');
  readonly c2paInstalledVersion = input<string | null>('1.0.0');
  readonly c2paAInspectState = input<C2paInspectState>('demo');
  readonly c2paBInspectState = input<C2paInspectState>('demo');
  readonly activeInspectorTarget = input<'A' | 'B'>('A');
  readonly activeInspectorStatus = input<C2paVerifiedStatus>({
    integrity: 'valid',
    signature: 'valid',
    hard_binding: 'match',
    trust: 'trusted',
  });
  readonly activeInspectorManifest = input<C2PAManifestDetail | null>(null);
  readonly activeInspectorSha = input<string>('—');
  readonly i10ctxCheck = input<PreflightCheck | null>(null);
  readonly activeInspectorSignatureVerified = input<boolean>(true);
  readonly readyArtifactsCount = input<number>(3);

  readonly copyCli = output<void>();
  readonly downloadLedger = output<void>();
  readonly selectScenario = output<string>();
  readonly toggleArtifactTrustPolicy = output<void>();
  readonly openAudioTab = output<void>();
  readonly playAudio = output<'A' | 'B'>();
  readonly tamperAudio = output<'A' | 'B'>();
  readonly restoreAudio = output<'A' | 'B'>();
  readonly landingFilesDropped = output<File[]>();
  readonly dismissDropzoneError = output<void>();
  readonly selectInspectorTarget = output<'A' | 'B'>();
}
