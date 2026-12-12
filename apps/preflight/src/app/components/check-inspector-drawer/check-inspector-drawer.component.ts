import {ChangeDetectionStrategy, Component, computed, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightCheck} from '../../models/arkhe.types';

@Component({
  selector: 'app-check-inspector-drawer',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './check-inspector-drawer.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'shrink-0 flex lg:h-full',
    '(document:keydown.escape)': 'onEscape()'
  }
})
export class CheckInspectorDrawerComponent {
  readonly check = input.required<PreflightCheck>();
  readonly versionTag = input.required<string>();
  readonly scriptFilename = input.required<string>();
  readonly isVerifying = input<boolean>(false);

  readonly closed = output<void>();
  readonly rerunRequested = output<void>();
  readonly copyRequested = output<string>();

  readonly copied = signal(false);

  readonly diagnosticOutput = computed(() => {
    const chk = this.check();
    const lines = [
      chk.detail || 'Sem saída diagnóstica adicional.',
      '',
      `check_id:  ${chk.id}`,
      `status:    ${chk.result}`,
      `severity:  ${chk.severity}`,
      `category:  ${chk.category || 'system'}`
    ];
    return lines.join('\n');
  });

  readonly recoveryGuidance = computed(() => {
    const chk = this.check();
    if (chk.result === 'PASS') {
      return `Invariante ${chk.id} validada em conformidade com ${this.scriptFilename()}. Nenhuma ação corretiva necessária.`;
    }
    if (chk.result === 'WARN') {
      return `Verificação ${chk.id} retornou alerta (${chk.severity}). Revise o detalhe diagnóstico antes de promover para release.`;
    }
    if (chk.result === 'NOT_CHECKED') {
      return `Verificação ${chk.id} não foi executada no modo atual. Ative a verificação online ou forneça o artefato necessário e reexecute.`;
    }
    switch (chk.category) {
      case 'solana':
        return 'A transação pode não ter sido propagada ou o endpoint RPC está indisponível. Reexecute a verificação ou revise o cluster na etapa Ancoragem Solana.';
      case 'audio':
        return 'O digest SHA-256 do áudio divergente indica alteração no arquivo WAV. Restaure o áudio original ou reimporte o arquivo correto na etapa Carregar Artefato.';
      case 'hash':
        return 'O hash canônico RFC 8785 não confere com o payload atual. Recalcule os hashes canônicos no editor JSON antes de ancorar.';
      case 'c2pa':
      case 'trust':
        return 'Verifique a cadeia de certificados C2PA e a política de confiança configurada em Política Avançada.';
      case 'mmr':
        return 'Os picos ou direções do caminho Merkle Mountain Range não convergem para o mmr_root declarado. Regenere a prova de inclusão.';
      case 'calibration':
      case 'leakage':
        return 'Revise a calibração estatística Clopper-Pearson e a separação de pair_id para eliminar vazamento de dados.';
      default:
        return 'Inspecione o detalhe criptográfico acima, corrija o artefato na etapa 1 e clique em Reexecutar Check.';
    }
  });

  onEscape(): void {
    this.closed.emit();
  }

  onCopyDiagnostics(): void {
    const text = this.diagnosticOutput();
    this.copyRequested.emit(text);
    this.copied.set(true);
    setTimeout(() => this.copied.set(false), 1500);
  }
}
