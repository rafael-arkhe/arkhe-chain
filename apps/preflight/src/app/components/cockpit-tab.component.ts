import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheLedger, PreflightVerificationReport} from '../models/arkhe.types';
import {C2paVerifiedStatus, IntakeMessage, LocalJumbfNotice} from '../models/tab-views.types';
import {SampleScenario} from '../services/sample-ledgers';
import {AccessibleFileUploadComponent} from './accessible-file-upload.component';

@Component({
  selector: 'app-cockpit-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleFileUploadComponent],
  template: `
    <div class="space-y-6">
      <span class="sr-only" role="status" aria-live="polite">{{ liveAnnouncement() }}</span>

      <!-- 1. Top Hero Verification Intake Card -->
      <section
        aria-label="Área de importação local de áudio e Ledger JSON"
        data-testid="cockpit-intake-section"
        class="rounded-2xl bg-slate-900/75 backdrop-blur-md border border-slate-800 p-5">
        <app-accessible-file-upload
          inputId="landing-intake-file-input"
          variant="dropzone"
          label="Importar Arquivos"
          srLabelSuffix="de áudio ou Ledger JSON para verificação rápida"
          tooltip="Arraste ou selecione arquivos WAV, MP3, FLAC, M4A ou Ledger JSON"
          accept="audio/*,.json,application/json"
          [multiple]="true"
          heading="Arraste arquivos de áudio e Ledger JSON para verificar localmente"
          subtitle="Processamento 100% offline no navegador via Web Worker com leitura de Manifesto C2PA"
          buttonLabel="Selecionar Arquivos"
          dropHint="Arraste áudio ou Ledger JSON aqui para verificação rápida"
          formatHint="WAV · MP3 · FLAC · M4A · JSON"
          ariaLabel="Arraste arquivos de áudio e Ledger JSON ou pressione Enter para selecionar arquivos locais"
          (filesSelected)="intakeFilesSelected.emit($event)"
          (unsupportedFilesDropped)="unsupportedIntakeFiles.emit($event)" />

        <!-- Inline Validation Errors & C2PA Warnings -->
        @if (intakeMessages().length > 0) {
          <div class="mt-4 space-y-2" data-testid="intake-messages">
            @for (msg of intakeMessages(); track msg.id) {
              <div
                [attr.role]="msg.severity === 'error' ? 'alert' : 'status'"
                [attr.data-testid]="'intake-message-' + msg.severity"
                class="rounded-xl px-4 py-3 border flex items-start justify-between gap-3 text-xs"
                [class.bg-rose-950/60]="msg.severity === 'error'"
                [class.border-rose-500/50]="msg.severity === 'error'"
                [class.text-rose-100]="msg.severity === 'error'"
                [class.bg-amber-950/50]="msg.severity === 'warning'"
                [class.border-amber-500/45]="msg.severity === 'warning'"
                [class.text-amber-100]="msg.severity === 'warning'"
                [class.bg-cyan-950/40]="msg.severity === 'info'"
                [class.border-cyan-500/40]="msg.severity === 'info'"
                [class.text-cyan-100]="msg.severity === 'info'">
                <div class="flex items-start gap-2.5 min-w-0">
                  <mat-icon
                    class="text-base shrink-0 mt-0.5"
                    [class.text-rose-300]="msg.severity === 'error'"
                    [class.text-amber-300]="msg.severity === 'warning'"
                    [class.text-cyan-300]="msg.severity === 'info'"
                    [svgIcon]="msg.severity === 'error' ? 'error' : 'warning'"></mat-icon>
                  <div class="min-w-0">
                    <div class="font-semibold">{{ msg.title }}</div>
                    <p class="mt-0.5 opacity-90 break-words">{{ msg.detail }}</p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label="Dispensar aviso de importação"
                  (click)="dismissIntakeMessage.emit(msg.id)"
                  class="w-7 h-7 rounded-lg flex items-center justify-center hover:bg-white/10 transition-colors shrink-0 cursor-pointer">
                  <mat-icon class="text-sm" svgIcon="close"></mat-icon>
                </button>
              </div>
            }
          </div>
        }

        <!-- Loaded File Slots (3 side-by-side) -->
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3 mt-4">
          <!-- Slot 1: Alvo A (Áudio) -->
          @let badgeA = formatC2paBadge(c2paAVerified());
          <div
            data-testid="intake-slot-a"
            class="rounded-xl bg-slate-950/75 border border-slate-800/90 p-3.5 flex flex-col justify-between gap-2.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[11px] font-mono text-slate-400">Alvo A (Áudio)</span>
              <span
                data-testid="slot-a-c2pa-badge"
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border text-[11px] font-mono"
                [class.bg-emerald-500/10]="badgeA.tone === 'pass'"
                [class.border-emerald-500/35]="badgeA.tone === 'pass'"
                [class.text-emerald-300]="badgeA.tone === 'pass'"
                [class.bg-amber-500/10]="badgeA.tone === 'warn'"
                [class.border-amber-500/35]="badgeA.tone === 'warn'"
                [class.text-amber-300]="badgeA.tone === 'warn'"
                [class.bg-rose-500/10]="badgeA.tone === 'fail'"
                [class.border-rose-500/35]="badgeA.tone === 'fail'"
                [class.text-rose-300]="badgeA.tone === 'fail'">
                <mat-icon
                  class="text-[13px]"
                  [svgIcon]="badgeA.tone === 'pass' ? 'check_circle' : badgeA.tone === 'warn' ? 'warning' : 'error'"></mat-icon>
                <span>{{ badgeA.label }}</span>
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <mat-icon class="text-[18px] text-cyan-400 shrink-0" svgIcon="audio_file"></mat-icon>
                <span data-testid="slot-a-filename" class="text-sm font-medium text-white truncate">{{ audioAName() || currentLedger().target_a.title }}</span>
              </div>
              <app-accessible-file-upload
                inputId="cockpit-slot-a-upload"
                label="Trocar"
                srLabelSuffix="arquivo de áudio do Alvo A"
                tooltip="Selecionar áudio local para Alvo A"
                accept="audio/*"
                (filesSelected)="slotFilesSelected.emit({slot: 'A', files: $event})" />
            </div>
            <div class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-900/85 border border-slate-800/80">
              <span class="text-[11px] font-mono text-slate-400 tabular-nums truncate">
                SHA-256: {{ formatShortSha(audioAComputedSha()) }}
              </span>
              <button
                type="button"
                (click)="copyHash.emit({value: audioAComputedSha(), label: 'SHA-256 Alvo A'})"
                aria-label="Copiar hash SHA-256 do Alvo A"
                title="Copiar hash"
                class="text-slate-400 hover:text-cyan-300 transition-colors shrink-0 cursor-pointer">
                <mat-icon class="text-[15px]" svgIcon="content_copy"></mat-icon>
              </button>
            </div>
          </div>

          <!-- Slot 2: Alvo B (Áudio) -->
          @let badgeB = formatC2paBadge(c2paBVerified() ?? c2paAVerified());
          <div
            data-testid="intake-slot-b"
            class="rounded-xl bg-slate-950/75 border border-slate-800/90 p-3.5 flex flex-col justify-between gap-2.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[11px] font-mono text-slate-400">Alvo B (Áudio)</span>
              <span
                data-testid="slot-b-c2pa-badge"
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border text-[11px] font-mono"
                [class.bg-emerald-500/10]="badgeB.tone === 'pass'"
                [class.border-emerald-500/35]="badgeB.tone === 'pass'"
                [class.text-emerald-300]="badgeB.tone === 'pass'"
                [class.bg-amber-500/10]="badgeB.tone === 'warn'"
                [class.border-amber-500/35]="badgeB.tone === 'warn'"
                [class.text-amber-300]="badgeB.tone === 'warn'"
                [class.bg-rose-500/10]="badgeB.tone === 'fail'"
                [class.border-rose-500/35]="badgeB.tone === 'fail'"
                [class.text-rose-300]="badgeB.tone === 'fail'">
                <mat-icon
                  class="text-[13px]"
                  [svgIcon]="badgeB.tone === 'pass' ? 'check_circle' : badgeB.tone === 'warn' ? 'warning' : 'error'"></mat-icon>
                <span>{{ badgeB.label }}</span>
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <mat-icon class="text-[18px] text-cyan-400 shrink-0" svgIcon="audio_file"></mat-icon>
                <span data-testid="slot-b-filename" class="text-sm font-medium text-white truncate">{{ audioBName() || currentLedger().target_b.title }}</span>
              </div>
              <app-accessible-file-upload
                inputId="cockpit-slot-b-upload"
                label="Trocar"
                srLabelSuffix="arquivo de áudio do Alvo B"
                tooltip="Selecionar áudio local para Alvo B"
                accept="audio/*"
                (filesSelected)="slotFilesSelected.emit({slot: 'B', files: $event})" />
            </div>
            <div class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-900/85 border border-slate-800/80">
              <span class="text-[11px] font-mono text-slate-400 tabular-nums truncate">
                SHA-256: {{ formatShortSha(audioBComputedSha()) }}
              </span>
              <button
                type="button"
                (click)="copyHash.emit({value: audioBComputedSha(), label: 'SHA-256 Alvo B'})"
                aria-label="Copiar hash SHA-256 do Alvo B"
                title="Copiar hash"
                class="text-slate-400 hover:text-cyan-300 transition-colors shrink-0 cursor-pointer">
                <mat-icon class="text-[15px]" svgIcon="content_copy"></mat-icon>
              </button>
            </div>
          </div>

          <!-- Slot 3: Ledger JSON -->
          <div
            data-testid="intake-slot-ledger"
            class="rounded-xl bg-slate-950/75 border border-slate-800/90 p-3.5 flex flex-col justify-between gap-2.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[11px] font-mono text-slate-400">Ledger JSON</span>
              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border text-[11px] font-mono"
                [class.bg-cyan-500/15]="!jsonError()"
                [class.border-cyan-500/35]="!jsonError()"
                [class.text-cyan-300]="!jsonError()"
                [class.bg-rose-500/15]="!!jsonError()"
                [class.border-rose-500/35]="!!jsonError()"
                [class.text-rose-300]="!!jsonError()">
                <mat-icon class="text-[13px]" [svgIcon]="jsonError() ? 'error' : 'verified'"></mat-icon>
                <span>{{ jsonError() ? 'JSON Inválido' : 'RFC 8785 Válido' }}</span>
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <mat-icon class="text-[18px] text-cyan-400 shrink-0" svgIcon="data_object"></mat-icon>
                <span data-testid="slot-ledger-filename" class="text-sm font-medium text-white truncate">{{ ledgerFileName() || 'arkhe_ledger.json' }}</span>
              </div>
              <app-accessible-file-upload
                inputId="cockpit-slot-ledger-upload"
                label="Trocar"
                srLabelSuffix="arquivo Ledger JSON"
                tooltip="Selecionar arquivo Ledger JSON local"
                accept=".json,application/json"
                (filesSelected)="slotFilesSelected.emit({slot: 'ledger', files: $event})" />
            </div>
            <div class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-900/85 border border-slate-800/80">
              <span class="text-[11px] font-mono text-slate-400 tabular-nums truncate">
                Schema v{{ currentLedger().schema_version }} · {{ currentLedger().trust_policy }}
              </span>
              <span class="text-[10px] font-mono uppercase text-slate-500 shrink-0">
                {{ ledgerSource() === 'local' ? 'LOCAL' : 'DEMO' }}
              </span>
            </div>
          </div>
        </div>
      </section>

      <!-- JUMBF Structural Notice Bar(s) for Locally Uploaded Audio -->
      @for (notice of localJumbfNotices(); track notice.target) {
        @if (notice.scan.detected) {
          <section
            aria-label="Aviso de leitura estrutural JUMBF"
            [attr.data-testid]="'jumbf-notice-' + notice.target"
            class="rounded-2xl border border-amber-500/40 bg-amber-500/10 backdrop-blur-md px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div class="flex items-start lg:items-center gap-3 min-w-0">
              <mat-icon class="text-[20px] text-amber-400 mt-0.5 lg:mt-0 shrink-0" svgIcon="warning"></mat-icon>
              <div class="space-y-0.5 min-w-0">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="text-xs font-semibold text-amber-300">Leitura Estrutural JUMBF (Navegador)</span>
                  <span class="text-[11px] font-mono text-slate-200 bg-slate-950/70 border border-slate-700/70 px-2 py-0.5 rounded-lg">
                    Alvo {{ notice.target }} · {{ notice.fileName }}
                  </span>
                  <span class="text-[10px] font-mono uppercase text-amber-200 bg-amber-950/60 border border-amber-700/50 px-1.5 py-0.5 rounded">
                    {{ notice.scan.container }} / {{ notice.scan.boxType || 'jumb' }}
                  </span>
                </div>
                <p class="text-xs text-slate-200">
                  Manifesto C2PA detectado
                  · Gerador: <span class="font-medium text-white">{{ notice.scan.claimGenerator || 'Não informado' }}</span>
                  @if (notice.scan.title) {
                    · Título: <span class="font-medium text-white">{{ notice.scan.title }}</span>
                  }
                  · Hard Binding SHA-256:
                  <span
                    class="font-mono font-semibold"
                    [class.text-emerald-300]="notice.status.hard_binding === 'match'"
                    [class.text-rose-300]="notice.status.hard_binding === 'mismatch'"
                    [class.text-amber-300]="notice.status.hard_binding === 'not_checked'">
                    {{ notice.status.hard_binding === 'match' ? 'compatível' : notice.status.hard_binding === 'mismatch' ? 'divergente' : 'não presente' }}
                  </span>
                </p>
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2.5 lg:shrink-0">
              <span class="text-[11px] font-mono text-amber-300 bg-slate-950/70 border border-amber-500/30 px-2.5 py-1 rounded-lg">
                Assinatura X.509 requer validação via CLI
              </span>
              <button
                type="button"
                [attr.data-testid]="'jumbf-download-cli-btn-' + notice.target"
                (click)="downloadPythonScript.emit()"
                class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer">
                <mat-icon class="text-sm text-amber-400" svgIcon="download"></mat-icon>
                <span>Baixar Script Python</span>
              </button>
            </div>
          </section>
        } @else {
          <section
            aria-label="Aviso de manifesto C2PA ausente"
            [attr.data-testid]="'jumbf-missing-' + notice.target"
            class="rounded-2xl border border-rose-500/40 bg-rose-950/30 backdrop-blur-md px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div class="flex items-start lg:items-center gap-3 min-w-0">
              <mat-icon class="text-[20px] text-rose-400 mt-0.5 lg:mt-0 shrink-0" svgIcon="error_outline"></mat-icon>
              <div class="space-y-0.5 min-w-0">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="text-xs font-semibold text-rose-300">Manifesto C2PA Ausente (Leitura JUMBF)</span>
                  <span class="text-[11px] font-mono text-slate-200 bg-slate-950/70 border border-slate-700/70 px-2 py-0.5 rounded-lg">
                    Alvo {{ notice.target }} · {{ notice.fileName }}
                  </span>
                </div>
                <p class="text-xs text-slate-200">
                  Nenhum superbox JUMBF C2PA encontrado no contêiner <span class="font-mono text-rose-200">{{ notice.scan.container }}</span>.
                  Os sinalizadores de demonstração C2PA foram limpos e <span class="font-mono text-rose-300">I10v{{ notice.target }}</span> foi marcado como ausente.
                </p>
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2.5 lg:shrink-0">
              <button
                type="button"
                [attr.data-testid]="'jumbf-download-cli-btn-' + notice.target"
                (click)="downloadPythonScript.emit()"
                class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer">
                <mat-icon class="text-sm text-rose-300" svgIcon="download"></mat-icon>
                <span>Baixar Script Python</span>
              </button>
            </div>
          </section>
        }
      }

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

      <!-- Interactive Scenario Chooser (Collapsible Bar) -->
      <section class="bg-slate-900/60 border border-slate-800 rounded-2xl overflow-hidden">
        <button
          type="button"
          data-testid="scenarios-toggle"
          [attr.aria-expanded]="scenariosExpanded()"
          aria-controls="cockpit-scenarios-panel"
          (click)="toggleScenariosExpanded.emit()"
          class="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-slate-800/50 transition-colors cursor-pointer">
          <div class="flex items-center gap-2">
            <mat-icon class="text-cyan-400 text-lg" svgIcon="science"></mat-icon>
            <h3 class="text-sm font-semibold text-white">Cenários de Teste Interativos (1-Clique)</h3>
            <span class="text-[11px] font-mono text-slate-400 bg-slate-950/70 border border-slate-800 px-2 py-0.5 rounded-lg">
              {{ scenarios().length }} cenários
            </span>
          </div>
          <mat-icon
            class="text-slate-400 transition-transform"
            [class.rotate-180]="scenariosExpanded()"
            svgIcon="expand_more"></mat-icon>
        </button>

        @if (scenariosExpanded()) {
          <div id="cockpit-scenarios-panel" class="px-5 pb-5 pt-1 border-t border-slate-800/70">
            <p class="text-xs text-slate-400 mb-3">
              Selecione cenários canônicos de aprovação e ataques maliciosos para verificar as defesas criptográficas da v{{ appVersion() }}.
            </p>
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
        }
      </section>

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
  readonly localJumbfNotices = input<readonly LocalJumbfNotice[]>([]);
  readonly intakeMessages = input<readonly IntakeMessage[]>([]);
  readonly liveAnnouncement = input<string>('');
  readonly scenariosExpanded = input<boolean>(true);
  readonly audioAName = input<string>('');
  readonly audioBName = input<string>('');
  readonly ledgerFileName = input<string>('');
  readonly ledgerSource = input<'demo' | 'local'>('demo');
  readonly c2paBVerified = input<C2paVerifiedStatus | null>(null);
  readonly jsonError = input<string | null>(null);

  readonly intakeFilesSelected = output<File[]>();
  readonly slotFilesSelected = output<{slot: 'A' | 'B' | 'ledger'; files: File[]}>();
  readonly unsupportedIntakeFiles = output<string[]>();
  readonly dismissIntakeMessage = output<string>();
  readonly toggleScenariosExpanded = output<void>();
  readonly copyHash = output<{value: string; label: string}>();
  readonly downloadPythonScript = output<void>();
  readonly copyCli = output<void>();
  readonly downloadLedger = output<void>();
  readonly selectScenario = output<string>();
  readonly toggleArtifactTrustPolicy = output<void>();
  readonly openAudioTab = output<void>();
  readonly playAudio = output<'A' | 'B'>();
  readonly tamperAudio = output<'A' | 'B'>();
  readonly restoreAudio = output<'A' | 'B'>();

  formatShortSha(sha: string): string {
    if (!sha || sha === '—' || sha.length <= 18) return sha || '—';
    return `${sha.slice(0, 8)}...${sha.slice(-8)}`;
  }

  formatC2paBadge(status: C2paVerifiedStatus): {label: string; tone: 'pass' | 'warn' | 'fail'} {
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
}
