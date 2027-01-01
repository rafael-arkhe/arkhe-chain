import {
  CUSTOM_ELEMENTS_SCHEMA,
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  output,
} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {
  ArkheFileUploadComponent,
  ArkheIconButtonComponent,
  ArkheStatusRegionComponent,
  ArkheToggleButtonDirective,
} from '@arkhe/preflight-a11y';
import {type ArkheAgiTauState, registerArkheElements} from '@arkhe/ui/elements';
import {ArkheLedger, EpistemicTauSnapshot, PreflightVerificationReport} from '../models/arkhe.types';
import {
  AudioDeckView,
  C2paVerifiedStatus,
  INTAKE_SEVERITY_ICONS,
  INTAKE_SEVERITY_LABELS,
  IntakeMessage,
  IntakeMessageLevel,
  LocalJumbfNotice,
} from '../models/tab-views.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {deriveEpistemicTauSnapshot} from '../services/preflight-verifier-core';
import {SampleScenario} from '../services/sample-ledgers';
import {C2paAlertBannerComponent} from './c2pa-alert-banner.component';
import {ReportExportActionsComponent} from './report-export-actions.component';

@Component({
  selector: 'app-cockpit-tab',
  changeDetection: ChangeDetectionStrategy.OnPush,
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  imports: [
    MatIconModule,
    ArkheFileUploadComponent,
    ArkheIconButtonComponent,
    ArkheStatusRegionComponent,
    ArkheToggleButtonDirective,
    C2paAlertBannerComponent,
    ReportExportActionsComponent,
  ],
  template: `
    <div class="space-y-6">
      <app-c2pa-alert-banner />
      <!-- Compact Horizontal Intake Strip (Drag & Drop Audio + JSON Ledger) -->
      <arkhe-file-upload
        inputId="landing-intake-file-input"
        variant="dropzone"
        label="Importar Arquivos"
        srLabelSuffix="de áudio ou Ledger JSON para verificação rápida"
        tooltip="Arraste ou selecione arquivos WAV, MP3, FLAC, M4A ou Ledger JSON"
        accept="audio/*,.json,application/json"
        [multiple]="true"
        dropHint="Arraste áudio ou Ledger JSON aqui para verificação rápida"
        formatHint="WAV · MP3 · FLAC · M4A · JSON"
        (filesSelected)="intakeFilesSelected.emit($event)"
        (unsupportedFilesDropped)="unsupportedIntakeFiles.emit($event)">
        <mat-icon arkheDropzoneIcon class="text-[20px]" aria-hidden="true" svgIcon="upload_file"></mat-icon>
        <mat-icon arkheUploadIcon class="text-sm text-cyan-400" aria-hidden="true" svgIcon="upload_file"></mat-icon>
      </arkhe-file-upload>

      <!-- Intake Messages (from C2paInspectionStore) -->
      <arkhe-status-region
        data-testid="cockpit-intake-status-region"
        ariaLabel="Avisos de importação"
        [politeness]="intakeMessagesPoliteness()"
        [announcement]="intakeMessagesAnnouncement()">
        @if (c2paStore.intakeMessages().length > 0) {
          <div data-testid="cockpit-intake-messages" class="space-y-2">
            @for (msg of c2paStore.intakeMessages(); track msg.id) {
              <div
                class="rounded-xl border px-4 py-2.5 flex items-start justify-between gap-3 text-xs"
                [class.border-rose-500/40]="msg.level === 'error'"
                [class.bg-rose-950/30]="msg.level === 'error'"
                [class.border-amber-500/40]="msg.level === 'warning'"
                [class.bg-amber-950/25]="msg.level === 'warning'"
                [class.border-cyan-500/40]="msg.level === 'info'"
                [class.bg-cyan-950/25]="msg.level === 'info'">
                <div class="flex items-start gap-2.5 min-w-0">
                  <mat-icon
                    class="text-[18px] mt-0.5 shrink-0"
                    [class.text-rose-400]="msg.level === 'error'"
                    [class.text-amber-400]="msg.level === 'warning'"
                    [class.text-cyan-400]="msg.level === 'info'"
                    aria-hidden="true"
                    [svgIcon]="intakeSeverityIcon(msg.level)"></mat-icon>
                  <div class="min-w-0 space-y-0.5">
                    <div class="flex flex-wrap items-center gap-2">
                      <span
                        data-testid="intake-severity-badge"
                        class="text-[10px] font-mono font-semibold uppercase px-1.5 py-0.5 rounded border"
                        [class.bg-rose-950/80]="msg.level === 'error'"
                        [class.border-rose-700/60]="msg.level === 'error'"
                        [class.text-rose-200]="msg.level === 'error'"
                        [class.bg-amber-950/80]="msg.level === 'warning'"
                        [class.border-amber-700/60]="msg.level === 'warning'"
                        [class.text-amber-200]="msg.level === 'warning'"
                        [class.bg-cyan-950/80]="msg.level === 'info'"
                        [class.border-cyan-700/60]="msg.level === 'info'"
                        [class.text-cyan-200]="msg.level === 'info'">
                        {{ intakeSeverityLabel(msg.level) }}
                      </span>
                      <span class="font-semibold text-slate-100">{{ msg.title }}</span>
                    </div>
                    <p class="text-slate-300 break-words">{{ msg.detail }}</p>
                  </div>
                </div>
                <arkhe-icon-button
                  [ariaLabel]="'Dispensar aviso: ' + msg.title"
                  buttonClass="w-6 h-6 rounded-md text-slate-300 hover:text-white hover:bg-slate-800/70 transition-colors shrink-0"
                  (pressed)="c2paStore.dismissIntakeMessage(msg.id)">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
                </arkhe-icon-button>
              </div>
            }
          </div>
        }
      </arkhe-status-region>

      <!-- JUMBF Structural Notice Bar(s) for Locally Uploaded Audio -->
      <arkhe-status-region
        ariaLabel="Avisos de leitura estrutural JUMBF"
        [announcement]="jumbfNoticeAnnouncement() ?? ''"
        regionClass="space-y-3">
        @for (notice of localJumbfNotices(); track notice.target) {
          @if (notice.scan.detected) {
            <section
              aria-label="Aviso de leitura estrutural JUMBF"
              [attr.data-testid]="'jumbf-notice-' + notice.target"
              class="rounded-2xl border border-amber-500/60 bg-amber-950/40 px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div class="flex items-start lg:items-center gap-3 min-w-0">
                <mat-icon class="text-[20px] text-amber-400 mt-0.5 lg:mt-0 shrink-0" aria-hidden="true" svgIcon="warning"></mat-icon>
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
                  class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer">
                  <mat-icon class="text-sm text-amber-400" aria-hidden="true" svgIcon="download"></mat-icon>
                  <span>Baixar Script Python</span>
                </button>
              </div>
            </section>
          } @else {
            <section
              aria-label="Aviso de manifesto C2PA ausente"
              [attr.data-testid]="'jumbf-missing-' + notice.target"
              class="rounded-2xl border border-rose-500/60 bg-rose-950/40 px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div class="flex items-start lg:items-center gap-3 min-w-0">
                <mat-icon class="text-[20px] text-rose-400 mt-0.5 lg:mt-0 shrink-0" aria-hidden="true" svgIcon="error_outline"></mat-icon>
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
                  class="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-100 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer">
                  <mat-icon class="text-sm text-rose-300" aria-hidden="true" svgIcon="download"></mat-icon>
                  <span>Baixar Script Python</span>
                </button>
              </div>
            </section>
          }
        }
      </arkhe-status-region>

      <!-- Read-Only AGI Epistemic Top Bar (Angular Signals -> Custom Element) -->
      <arkhe-agi-top-bar
        data-testid="preflight-agi-top-bar"
        [attr.tau]="agiTopBarTau()"
        freeze-gate="NOT_AUTHORIZED"
        authority-boundary="Sem autoridade de segurança"
        [attr.runtime-status]="agiRuntimeStatus()"
        [attr.spec-version]="'Arkhe Preflight v' + appVersion()"
        label="Barra Epistêmica AGI do Preflight (somente leitura)"></arkhe-agi-top-bar>

      <!-- Epistemic Tau Status Region (WCAG 2.2 SC 4.1.3 / 1.4.3 / 1.4.11) -->
      <arkhe-status-region
        data-testid="preflight-epistemic-tau-region"
        ariaLabel="Estado epistêmico tau da verificação"
        [announcement]="resolvedEpistemicTau().announcementPtBr">
        @let tau = resolvedEpistemicTau();
        <section
          data-testid="preflight-epistemic-tau-card"
          [attr.data-tau-state]="tau.state"
          aria-label="Resumo do estado epistêmico tau"
          class="rounded-2xl border-2 px-5 py-4 transition-colors"
          [class.preflight-tau-verified]="tau.state === 'VERIFICADO'"
          [class.preflight-tau-hold]="tau.state === 'HOLD'"
          [class.preflight-tau-indeterminate]="tau.state === 'INDETERMINATE'"
          [class.preflight-tau-not-demonstrated]="tau.state === 'NAO_DEMONSTRADO'">
          <div class="flex flex-wrap items-start justify-between gap-3">
            <div class="space-y-1 min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <span
                  data-testid="preflight-epistemic-tau-badge"
                  class="text-xs font-mono font-bold px-2.5 py-1 rounded-full border border-current">
                  {{ tau.descriptor.shortBadgePtBr }}
                </span>
                <span data-testid="preflight-epistemic-tau-label" class="text-sm font-semibold">
                  Estado Epistêmico: {{ tau.descriptor.labelPtBr }}
                </span>
              </div>
              <p data-testid="preflight-epistemic-tau-description" class="text-xs leading-relaxed opacity-95">
                {{ tau.descriptor.descriptionPtBr }}
              </p>
            </div>
            <div class="text-right font-mono text-xs shrink-0 space-y-0.5">
              <div data-testid="preflight-epistemic-tau-source" class="font-semibold">
                Fonte: {{ tau.evidence.sourceLabelPtBr }}
              </div>
              <div data-testid="preflight-epistemic-tau-evidence" class="opacity-95">
                {{ tau.evidence.summaryPtBr }}
              </div>
            </div>
          </div>
        </section>
      </arkhe-status-region>

      <!-- Read-Only AGI Evidence Inspector (Angular Signals -> Custom Element) -->
      @let agiEvidence = agiEvidenceSnapshot();
      <arkhe-agi-evidence-inspector
        data-testid="preflight-agi-evidence-inspector"
        [attr.evidence-id]="agiEvidence.evidenceId"
        [attr.title]="agiEvidence.title"
        [attr.kind]="agiEvidence.kind"
        [attr.tau]="agiEvidence.tau"
        [attr.digest]="agiEvidence.digest"
        [attr.jcs-sha256]="agiEvidence.jcsSha256"
        [attr.signature-suite]="agiEvidence.signatureSuite"
        [attr.receipt-json]="agiEvidence.receiptJson"></arkhe-agi-evidence-inspector>

      <!-- Status Banner -->
      <arkhe-status-region
        ariaLabel="Resultado da verificação preflight"
        [announcement]="verdictAnnouncement() ?? ''">
        @if (verificationReport(); as rep) {
          <div
            class="rounded-2xl p-6 border transition-colors"
            [class.bg-emerald-950/20]="rep.overallStatus === 'PASS'"
            [class.border-emerald-500/40]="rep.overallStatus === 'PASS'"
            [class.bg-rose-950/20]="rep.overallStatus === 'FAIL'"
            [class.border-rose-500/40]="rep.overallStatus === 'FAIL'">
            <div class="flex flex-wrap items-start justify-between gap-4">
              <div class="flex items-start gap-4">
                <div
                  class="w-14 h-14 rounded-2xl flex items-center justify-center text-3xl border"
                  [class.bg-emerald-500/20]="rep.overallStatus === 'PASS'"
                  [class.text-emerald-400]="rep.overallStatus === 'PASS'"
                  [class.border-emerald-500/30]="rep.overallStatus === 'PASS'"
                  [class.bg-rose-500/20]="rep.overallStatus === 'FAIL'"
                  [class.text-rose-400]="rep.overallStatus === 'FAIL'"
                  [class.border-rose-500/30]="rep.overallStatus === 'FAIL'">
                  <mat-icon class="text-3xl" aria-hidden="true" [svgIcon]="rep.overallStatus === 'PASS' ? 'verified' : 'gpp_bad'"></mat-icon>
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
                  <p class="craft-tabular text-sm text-slate-300 mt-1">
                    @if (rep.overallStatus === 'PASS') {
                      Todos os contratos criptográficos, integridade de áudio, inclusão MMR e ancoragem foram validados com sucesso em {{ rep.executionTimeMs.toFixed(2) }} ms.
                    } @else {
                      {{ rep.hardFailures.length }} falha(s) impeditiva(s) encontrada(s) no ledger de proveniência em {{ rep.executionTimeMs.toFixed(2) }} ms.
                    }
                  </p>
                </div>
              </div>

              <!-- Quick action in banner -->
              <div class="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  (click)="copyCli.emit()"
                  class="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="content_copy"></mat-icon>
                  <span>Copiar Saída CLI</span>
                </button>
                <button
                  type="button"
                  data-testid="cockpit-download-ledger-btn"
                  (click)="downloadLedger.emit()"
                  class="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="code"></mat-icon>
                  <span>Exportar Ledger</span>
                </button>
                <app-report-export-actions
                  testIdPrefix="cockpit"
                  (exportJson)="exportReportJson.emit()"
                  (exportCsv)="exportReportCsv.emit()" />
                <button
                  type="button"
                  data-testid="cockpit-print-report"
                  aria-label="Imprimir relatório de verificação"
                  (click)="printReport.emit()"
                  class="px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border preflight-control-border text-slate-200 text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="print"></mat-icon>
                  <span>Imprimir</span>
                </button>
              </div>
            </div>

            <!-- Issues list if failed -->
            @if (rep.overallStatus === 'FAIL') {
              <div class="mt-5 pt-4 border-t border-rose-500/20 space-y-2">
                <div class="text-xs font-semibold text-rose-300 flex items-center gap-1.5">
                  <mat-icon class="text-sm" aria-hidden="true" svgIcon="error_outline"></mat-icon>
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
                    <mat-icon class="text-sm" aria-hidden="true" svgIcon="lock"></mat-icon>
                    <span>Portões de Release: {{ rep.releaseIssues.join('; ') }}</span>
                  </div>
                }
              </div>
            }
          </div>
        }
      </arkhe-status-region>

      <!-- Interactive Scenario Chooser -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-sm font-semibold text-white flex items-center gap-2">
              <mat-icon class="text-cyan-400 text-lg" aria-hidden="true" svgIcon="science"></mat-icon>
              <span>Cenários de Teste Interativos (1-Clique)</span>
            </h3>
            <p class="text-xs text-slate-400">Selecione cenários canônicos de aprovação e ataques maliciosos para verificar as defesas criptográficas da v{{ appVersion() }}.</p>
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
          @for (scn of scenarios(); track scn.id) {
            <button
              type="button"
              [arkheToggleButton]="selectedScenarioId() === scn.id"
              (click)="selectScenario.emit(scn.id)"
              class="text-left p-3.5 rounded-xl border transition-colors cursor-pointer relative"
              [class.bg-cyan-950/20]="selectedScenarioId() === scn.id"
              [class.border-cyan-500]="selectedScenarioId() === scn.id"
              [class.bg-slate-950/40]="selectedScenarioId() !== scn.id"
              [class.preflight-control-border]="selectedScenarioId() !== scn.id">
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
        <div class="craft-surface rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-300 mb-2">
            <span>Total de Verificações</span>
            <mat-icon class="text-cyan-400 text-sm" aria-hidden="true" svgIcon="fact_check"></mat-icon>
          </div>
          <div class="craft-tabular text-2xl font-bold text-white" data-testid="cockpit-total-checks">{{ totalChecksCount() }}</div>
          <div class="craft-tabular flex items-center gap-2 mt-2 text-[11px] text-slate-300 font-mono">
            <span class="text-emerald-300">✓ {{ passCount() }} pass</span>
            <span class="text-rose-300">✗ {{ failCount() }} fail</span>
            <span class="text-amber-300">⚠ {{ warnCount() }} warn</span>
          </div>
        </div>

        <!-- Card 2: Merkle Mountain Range -->
        <div class="craft-surface rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-300 mb-2">
            <span>Merkle Mountain Range</span>
            <mat-icon class="text-cyan-300 text-sm" aria-hidden="true" svgIcon="terrain"></mat-icon>
          </div>
          <div class="craft-tabular text-2xl font-bold text-white">
            {{ currentLedger().anchor?.leaf_count || 0 }} <span class="text-xs text-slate-300 font-normal">folhas</span>
          </div>
          <div class="craft-tabular text-[11px] text-slate-300 mt-2 font-mono truncate">
            Raiz: {{ (currentLedger().anchor?.mmr_root || '–').slice(0, 16) }}…
          </div>
        </div>

        <!-- Card 3: Trust Policy & C2PA -->
        <div class="craft-surface rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-300 mb-2">
            <span>Política de Confiança</span>
            <mat-icon class="text-teal-300 text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
          </div>
          <div class="text-lg font-bold text-white truncate font-mono">
            {{ currentLedger().trust_policy }}
          </div>
          <div class="text-[11px] text-slate-300 mt-2 flex items-center justify-between">
            <span>Alvo A: {{ c2paStore.c2paAVerified().trust }}</span>
            <button
              type="button"
              (click)="toggleArtifactTrustPolicy.emit()"
              class="preflight-target-min inline-flex items-center justify-center px-2 py-1 rounded border preflight-control-border text-[11px] text-cyan-300 hover:underline cursor-pointer">
              Alternar
            </button>
          </div>
        </div>

        <!-- Card 4: Solana Ancoragem -->
        <div class="craft-surface rounded-2xl p-4">
          <div class="flex items-center justify-between text-xs text-slate-300 mb-2">
            <span>Ancoragem Blockchain</span>
            <mat-icon class="text-emerald-300 text-sm" aria-hidden="true" svgIcon="link"></mat-icon>
          </div>
          <div class="craft-tabular text-lg font-bold text-white truncate font-mono">
            {{ currentLedger().anchor?.tx_signature ? (currentLedger().anchor?.tx_signature || '').slice(0, 10) + '…' : 'Sem Ancoragem' }}
          </div>
          <div class="craft-tabular text-[11px] text-slate-300 mt-2">
            Drift: &lt; 48h (Tolerância I6)
          </div>
        </div>
      </div>

      <!-- Quick Audio Previews in Cockpit -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-2xl p-5">
        <div class="flex items-center justify-between mb-4">
          <h3 class="text-sm font-semibold text-white flex items-center gap-2">
            <mat-icon class="text-cyan-400 text-lg" aria-hidden="true" svgIcon="audiotrack"></mat-icon>
            <span>Faixas de Áudio do Artefato</span>
          </h3>
          <button
            type="button"
            (click)="openAudioTab.emit()"
            class="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer">
            <span>Abrir Laboratório Completo</span>
            <mat-icon class="text-xs" aria-hidden="true" svgIcon="arrow_forward"></mat-icon>
          </button>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <!-- Audio A Mini -->
          <div
            data-testid="cockpit-deck-A-card"
            class="bg-slate-950/40 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between transition-colors">
            <div>
              <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-2 min-w-0">
                  <span class="text-xs font-semibold text-cyan-400">Alvo A (Obra Original)</span>
                  <span
                    class="text-[10px] font-mono px-1.5 py-0.5 rounded border"
                    [class.bg-emerald-950/80]="c2paStore.c2paAVerified().trust === 'trusted'"
                    [class.border-emerald-700/60]="c2paStore.c2paAVerified().trust === 'trusted'"
                    [class.text-emerald-300]="c2paStore.c2paAVerified().trust === 'trusted'"
                    [class.bg-rose-950/80]="c2paStore.c2paAVerified().trust !== 'trusted'"
                    [class.border-rose-700/60]="c2paStore.c2paAVerified().trust !== 'trusted'"
                    [class.text-rose-300]="c2paStore.c2paAVerified().trust !== 'trusted'">
                    {{ c2paStore.c2paAVerified().trust }}
                  </span>
                </div>
                <span class="craft-tabular text-[10px] font-mono text-slate-300 shrink-0" data-testid="cockpit-deck-A-format">{{ resolvedDeckA().sizeKb }} KB · {{ resolvedDeckA().compactFormatLabel }}</span>
              </div>
              <div class="text-sm font-medium text-white mt-1" data-testid="cockpit-deck-A-title">{{ resolvedDeckA().title }}</div>
              <div class="text-xs text-slate-400" data-testid="cockpit-deck-A-subtitle">{{ resolvedDeckA().subtitle }}</div>
              <div class="mt-2 text-[10px] font-mono text-slate-400 truncate">
                SHA-256: {{ resolvedDeckA().computedSha }}
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2 mt-4 pt-3 border-t border-slate-800/60">
              <button
                type="button"
                data-testid="cockpit-play-A"
                [attr.title]="currentlyPlaying() === 'A' ? 'Parar' : 'Ouvir ' + resolvedDeckA().title"
                (click)="playAudio.emit('A')"
                class="px-3 py-1.5 rounded-lg border border-cyan-500 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 text-xs font-medium flex items-center gap-1 cursor-pointer max-w-[200px]">
                <mat-icon class="text-sm shrink-0" aria-hidden="true" [svgIcon]="currentlyPlaying() === 'A' ? 'stop' : 'play_arrow'"></mat-icon>
                <span class="truncate">{{ currentlyPlaying() === 'A' ? 'Parar' : 'Ouvir ' + resolvedDeckA().title }}</span>
              </button>
              <button
                type="button"
                data-testid="cockpit-inspect-c2pa-A"
                (click)="selectInspectorTarget.emit('A')"
                class="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold flex items-center gap-1 cursor-pointer transition-colors">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>Inspecionar Manifesto</span>
              </button>
              <button
                type="button"
                (click)="tamperAudio.emit('A')"
                class="px-3 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injeta 4 bytes de ruído no áudio para disparar I1a">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="pest_control"></mat-icon>
                <span>Corromper</span>
              </button>
              <arkhe-icon-button
                ariaLabel="Restaurar áudio original do Alvo A"
                title="Restaura áudio original"
                buttonClass="px-2.5 py-1.5 rounded-lg border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                (pressed)="restoreAudio.emit('A')">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="restart_alt"></mat-icon>
              </arkhe-icon-button>
            </div>
          </div>

          <!-- Audio B Mini -->
          <div
            data-testid="cockpit-deck-B-card"
            class="bg-slate-950/40 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between transition-colors">
            <div>
              <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-2 min-w-0">
                  <span class="text-xs font-semibold text-amber-400">Alvo B (Recomposição/Derivação)</span>
                  <span
                    class="text-[10px] font-mono px-1.5 py-0.5 rounded border"
                    [class.bg-emerald-950/80]="c2paStore.c2paBVerified().trust === 'trusted'"
                    [class.border-emerald-700/60]="c2paStore.c2paBVerified().trust === 'trusted'"
                    [class.text-emerald-300]="c2paStore.c2paBVerified().trust === 'trusted'"
                    [class.bg-rose-950/80]="c2paStore.c2paBVerified().trust !== 'trusted'"
                    [class.border-rose-700/60]="c2paStore.c2paBVerified().trust !== 'trusted'"
                    [class.text-rose-300]="c2paStore.c2paBVerified().trust !== 'trusted'">
                    {{ c2paStore.c2paBVerified().trust }}
                  </span>
                </div>
                <span class="craft-tabular text-[10px] font-mono text-slate-300 shrink-0" data-testid="cockpit-deck-B-format">{{ resolvedDeckB().sizeKb }} KB · {{ resolvedDeckB().compactFormatLabel }}</span>
              </div>
              <div class="text-sm font-medium text-white mt-1" data-testid="cockpit-deck-B-title">{{ resolvedDeckB().title }}</div>
              <div class="text-xs text-slate-400" data-testid="cockpit-deck-B-subtitle">{{ resolvedDeckB().subtitle }}</div>
              <div class="mt-2 text-[10px] font-mono text-slate-400 truncate">
                SHA-256: {{ resolvedDeckB().computedSha }}
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2 mt-4 pt-3 border-t border-slate-800/60">
              <button
                type="button"
                data-testid="cockpit-play-B"
                [attr.title]="currentlyPlaying() === 'B' ? 'Parar' : 'Ouvir ' + resolvedDeckB().title"
                (click)="playAudio.emit('B')"
                class="px-3 py-1.5 rounded-lg border border-amber-500 bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 text-xs font-medium flex items-center gap-1 cursor-pointer max-w-[200px]">
                <mat-icon class="text-sm shrink-0" aria-hidden="true" [svgIcon]="currentlyPlaying() === 'B' ? 'stop' : 'play_arrow'"></mat-icon>
                <span class="truncate">{{ currentlyPlaying() === 'B' ? 'Parar' : 'Ouvir ' + resolvedDeckB().title }}</span>
              </button>
              <button
                type="button"
                data-testid="cockpit-inspect-c2pa-B"
                (click)="selectInspectorTarget.emit('B')"
                class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border preflight-control-border text-slate-100 text-xs font-semibold flex items-center gap-1 cursor-pointer transition-colors">
                <mat-icon class="text-sm text-cyan-400" aria-hidden="true" svgIcon="policy"></mat-icon>
                <span>Inspecionar Manifesto</span>
              </button>
              <button
                type="button"
                (click)="tamperAudio.emit('B')"
                class="px-3 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500 text-rose-300 text-xs font-medium flex items-center gap-1 cursor-pointer"
                title="Injeta 4 bytes de ruído no áudio para disparar I1b">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="pest_control"></mat-icon>
                <span>Corromper</span>
              </button>
              <arkhe-icon-button
                ariaLabel="Restaurar áudio original do Alvo B"
                title="Restaura áudio original"
                buttonClass="px-2.5 py-1.5 rounded-lg border preflight-control-border bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs"
                (pressed)="restoreAudio.emit('B')">
                <mat-icon class="text-sm" aria-hidden="true" svgIcon="restart_alt"></mat-icon>
              </arkhe-icon-button>
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
})
export class CockpitTabComponent {
  readonly c2paStore = inject(C2paInspectionStore);

  constructor() {
    registerArkheElements();
  }

  readonly verificationReport = input<PreflightVerificationReport | null>(null);
  readonly epistemicTau = input<EpistemicTauSnapshot | null>(null);
  readonly scenarios = input.required<readonly SampleScenario[]>();
  readonly selectedScenarioId = input.required<string>();
  readonly appVersion = input.required<string>();
  readonly totalChecksCount = input.required<number>();
  readonly passCount = input.required<number>();
  readonly failCount = input.required<number>();
  readonly warnCount = input.required<number>();
  readonly currentLedger = input.required<ArkheLedger>();
  readonly deckA = input<AudioDeckView | null>(null);
  readonly deckB = input<AudioDeckView | null>(null);
  readonly audioASizeKb = input<string>('0');
  readonly audioBSizeKb = input<string>('0');
  readonly audioAComputedSha = input<string>('–');
  readonly audioBComputedSha = input<string>('–');
  readonly currentlyPlaying = input<'A' | 'B' | null>(null);
  readonly localJumbfNotices = input<readonly LocalJumbfNotice[]>([]);
  readonly dropzoneError = input<string | null>(null);
  readonly intakeMessages = input<readonly IntakeMessage[]>([]);
  readonly c2paBackendAvailable = input<boolean>(true);
  readonly c2paBackendMessage = input<string | null>(null);
  readonly c2paBackendRemediation = input<string | null>(null);
  readonly audioAName = input<string>('');
  readonly audioBName = input<string>('');
  readonly audioAIsLocalUpload = input<boolean>(false);
  readonly audioBIsLocalUpload = input<boolean>(false);
  readonly c2paAVerified = input<C2paVerifiedStatus | null>(null);

  readonly statusA = computed<C2paVerifiedStatus>(() => this.c2paStore.c2paAVerified());
  readonly statusB = computed<C2paVerifiedStatus>(() => this.c2paStore.c2paBVerified());
  readonly resolvedEpistemicTau = computed<EpistemicTauSnapshot>(() => {
    const provided = this.epistemicTau();
    if (provided) return provided;
    const rep = this.verificationReport();
    return rep?.epistemicTau ?? deriveEpistemicTauSnapshot({report: rep});
  });

  readonly agiTopBarTau = computed<ArkheAgiTauState>(() => {
    const state = this.resolvedEpistemicTau().state;
    if (state === 'VERIFICADO') return 'VERIFIED';
    if (state === 'NAO_DEMONSTRADO') return 'INVALID';
    return 'HOLD';
  });

  readonly agiRuntimeStatus = computed<string>(() => {
    const mode = this.verificationReport()?.mode ?? 'pending';
    const c2paStatus = this.c2paStore.c2paBackendAvailable() ? 'c2pa:local' : 'c2pa:offline';
    return `preflight:v${this.appVersion()} · ${mode} · ${c2paStatus}`;
  });

  readonly agiEvidenceSnapshot = computed(() => {
    const rep = this.verificationReport();
    const ledger = this.currentLedger();
    const tau = this.resolvedEpistemicTau();
    const agiTau = this.agiTopBarTau();
    const mode = rep?.mode ?? 'pending';
    const evidenceId = `preflight:${this.selectedScenarioId()}:${mode}`;
    const digest = this.audioAComputedSha() || ledger.target_a.sha256;
    const jcsSha256 = ledger.anchor?.mmr_root || ledger.target_a.sha256;
    const receiptJson = JSON.stringify({
      evidenceId,
      failCount: this.failCount(),
      mode,
      overallStatus: rep?.overallStatus ?? 'PENDING',
      passCount: this.passCount(),
      scenarioId: this.selectedScenarioId(),
      sha256A: digest,
      sha256B: this.audioBComputedSha() || ledger.target_b.sha256,
      tauState: tau.state,
      totalChecks: this.totalChecksCount(),
    });
    return {
      evidenceId,
      title: `Evidência Preflight (${ledger.target_a.title})`,
      kind: 'preflight.receipt.jcs.v1',
      tau: agiTau,
      digest,
      jcsSha256,
      signatureSuite: 'Ed25519 + ML-DSA-65 / C2PA',
      receiptJson,
    };
  });

  readonly trackATitle = computed(() => {
    const fileName = this.audioAName().trim();
    if (this.audioAIsLocalUpload() && fileName) return fileName;
    const notice = this.localJumbfNotices().find(n => n.target === 'A');
    if (notice?.fileName) return notice.fileName;
    return this.currentLedger().target_a.title || fileName || 'Alvo A';
  });

  readonly trackBTitle = computed(() => {
    const fileName = this.audioBName().trim();
    if (this.audioBIsLocalUpload() && fileName) return fileName;
    const notice = this.localJumbfNotices().find(n => n.target === 'B');
    if (notice?.fileName) return notice.fileName;
    return this.currentLedger().target_b.title || fileName || 'Alvo B';
  });

  readonly resolvedDeckA = computed<AudioDeckView>(() => {
    const provided = this.deckA();
    if (provided) return provided;
    const target = this.currentLedger().target_a;
    const notice = this.localJumbfNotices().find(n => n.target === 'A');
    const isLocal = this.audioAIsLocalUpload() || Boolean(notice);
    const fileName = this.audioAName().trim() || notice?.fileName || 'alvo_a.wav';
    return {
      target: 'A',
      source: isLocal ? 'local' : 'demo',
      isLocalUpload: isLocal,
      isTampered: false,
      title: this.trackATitle(),
      fileName,
      mimeType: 'audio/wav',
      formatLabel: isLocal ? 'Áudio' : 'WAV',
      subtitleLabel: isLocal ? 'Origem do Arquivo' : 'Compositor / Artista',
      subtitle: isLocal ? 'Upload local' : `${target.artist} (${target.year})`,
      sizeKb: this.audioASizeKb(),
      sampleRateHz: isLocal ? null : 44100,
      sampleRateLabel: isLocal ? 'Taxa não decodificada' : '44.100 Hz · 16-bit PCM',
      compactFormatLabel: isLocal ? 'Áudio local' : '44.1 kHz',
      durationSec: isLocal ? null : 3.2,
      durationLabel: isLocal ? 'Duração indisponível' : '0s - 3.2s',
      channelCount: isLocal ? null : 1,
      waveformLabel: isLocal ? 'Forma de Onda Decodificada' : 'Osciloscópio PCM (0s - 3.2s)',
      waveformPoints: [],
      computedSha: this.audioAComputedSha(),
      declaredSha: target.sha256,
    };
  });

  readonly resolvedDeckB = computed<AudioDeckView>(() => {
    const provided = this.deckB();
    if (provided) return provided;
    const target = this.currentLedger().target_b;
    const notice = this.localJumbfNotices().find(n => n.target === 'B');
    const isLocal = this.audioBIsLocalUpload() || Boolean(notice);
    const fileName = this.audioBName().trim() || notice?.fileName || 'alvo_b.wav';
    return {
      target: 'B',
      source: isLocal ? 'local' : 'demo',
      isLocalUpload: isLocal,
      isTampered: false,
      title: this.trackBTitle(),
      fileName,
      mimeType: 'audio/wav',
      formatLabel: isLocal ? 'Áudio' : 'WAV',
      subtitleLabel: isLocal ? 'Origem do Arquivo' : 'Compositor / Artista',
      subtitle: isLocal ? 'Upload local' : `${target.artist} (${target.year})`,
      sizeKb: this.audioBSizeKb(),
      sampleRateHz: isLocal ? null : 44100,
      sampleRateLabel: isLocal ? 'Taxa não decodificada' : '44.100 Hz · 16-bit PCM',
      compactFormatLabel: isLocal ? 'Áudio local' : '44.1 kHz',
      durationSec: isLocal ? null : 3.2,
      durationLabel: isLocal ? 'Duração indisponível' : '0s - 3.2s',
      channelCount: isLocal ? null : 1,
      waveformLabel: isLocal ? 'Forma de Onda Decodificada' : 'Osciloscópio PCM (0s - 3.2s)',
      waveformPoints: [],
      computedSha: this.audioBComputedSha(),
      declaredSha: target.sha256,
    };
  });

  readonly intakeMessagesPoliteness = computed<'polite' | 'assertive'>(() =>
    this.c2paStore.intakeMessages().some(msg => msg.level === 'error') ? 'assertive' : 'polite',
  );

  readonly intakeMessagesAnnouncement = computed<string>(() => {
    const messages = this.c2paStore.intakeMessages();
    if (messages.length === 0) return '';
    const latest = messages[messages.length - 1];
    const severity = INTAKE_SEVERITY_LABELS[latest.level];
    return `${severity}: ${latest.title}. ${latest.detail}`;
  });

  intakeSeverityLabel(level: IntakeMessageLevel): string {
    return INTAKE_SEVERITY_LABELS[level];
  }

  intakeSeverityIcon(level: IntakeMessageLevel): 'error' | 'warning' | 'info' {
    return INTAKE_SEVERITY_ICONS[level];
  }

  readonly jumbfNoticeAnnouncement = computed(() => {
    const notices = this.localJumbfNotices();
    if (notices.length === 0) return null;
    return notices
      .map(n =>
        n.scan.detected
          ? `Alvo ${n.target}: manifesto C2PA detectado em ${n.fileName}.`
          : `Alvo ${n.target}: manifesto C2PA ausente em ${n.fileName}.`,
      )
      .join(' ');
  });

  readonly verdictAnnouncement = computed(() => {
    const rep = this.verificationReport();
    if (!rep) return null;
    return rep.overallStatus === 'PASS'
      ? `Verificação concluída: Aprovado para Release (${rep.mode}) em ${rep.executionTimeMs.toFixed(2)} ms.`
      : `Verificação reprovada com ${rep.hardFailures.length} falha(s) impeditiva(s).`;
  });

  readonly intakeFilesSelected = output<File[]>();
  readonly unsupportedIntakeFiles = output<string[]>();
  readonly downloadPythonScript = output<void>();
  readonly copyCli = output<void>();
  readonly downloadLedger = output<void>();
  readonly exportReportJson = output<void>();
  readonly exportReportCsv = output<void>();
  readonly printReport = output<void>();
  readonly selectScenario = output<string>();
  readonly toggleArtifactTrustPolicy = output<void>();
  readonly openAudioTab = output<void>();
  readonly playAudio = output<'A' | 'B'>();
  readonly tamperAudio = output<'A' | 'B'>();
  readonly restoreAudio = output<'A' | 'B'>();
  readonly landingFilesDropped = output<File[]>();
  readonly dismissDropzoneError = output<void>();
  readonly dismissBackendNotice = output<void>();
  readonly selectInspectorTarget = output<'A' | 'B'>();
}
