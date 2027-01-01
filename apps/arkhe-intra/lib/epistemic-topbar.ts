/**
 * Contratos tipados fail-closed da Top Bar Epistêmica (`EpistemicTopBar`) e da
 * Paleta de Comandos global (`CommandPalette`, `Cmd/Ctrl+K`) no Arkhe-Intra.
 *
 * Etapa incremental: a sonda Rust local (`127.0.0.1:7778`) e
 * `tauri-plugin-notification` ficam adiados para etapa posterior; por padrão
 * o estado do runtime local permanece em `UNPROBED_OFFLINE` (fail-closed).
 */

export type EpistemicTopBarTauStatus = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'INVALID' | 'MISSING';

export type EpistemicFreezeGateStatus = 'NOT_AUTHORIZED' | 'AUTHORIZED';

export type BitLlmRuntimeStatus = 'UNPROBED_OFFLINE' | 'REACHABLE_LOCAL' | 'DEGRADED';

export type CommandPaletteActionCategory =
  | 'navigation'
  | 'verification'
  | 'epistemic'
  | 'governance';

export const DEFAULT_BITLLM_RUNTIME_STATUS: BitLlmRuntimeStatus = 'UNPROBED_OFFLINE';
export const DEFAULT_FREEZE_GATE_STATUS: EpistemicFreezeGateStatus = 'NOT_AUTHORIZED';
export const DEFAULT_AUTHORITY_NOTICE = 'Sem autoridade de segurança';

export interface EpistemicTopBarState {
  readonly tau: EpistemicTopBarTauStatus;
  readonly freezeGate: EpistemicFreezeGateStatus;
  readonly bitLlmStatus: BitLlmRuntimeStatus;
  readonly authorityNotice: string;
  readonly activeSurface: string;
  readonly mutatingActionsLocked: boolean;
}

export interface CommandPaletteAction {
  readonly id: string;
  readonly label: string;
  readonly description?: string;
  readonly category: CommandPaletteActionCategory;
  readonly shortcutHint?: string;
  readonly keywords?: readonly string[];
  readonly disabled?: boolean;
  readonly requiresVerifiedTau?: boolean;
  readonly onSelect: () => void;
}

/**
 * Cria o estado epistêmico da Top Bar com disciplina fail-closed:
 * qualquer ausência de `tau === 'VERIFIED'`, `freezeGate === 'AUTHORIZED'`
 * ou `bitLlmStatus === 'REACHABLE_LOCAL'` mantém `mutatingActionsLocked = true`.
 */
export function createFailClosedEpistemicTopBarState(
  overrides: Partial<Omit<EpistemicTopBarState, 'mutatingActionsLocked'>> = {},
): EpistemicTopBarState {
  const tau = overrides.tau ?? 'HOLD';
  const freezeGate = overrides.freezeGate ?? DEFAULT_FREEZE_GATE_STATUS;
  const bitLlmStatus = overrides.bitLlmStatus ?? DEFAULT_BITLLM_RUNTIME_STATUS;
  const authorityNotice = overrides.authorityNotice?.trim() || DEFAULT_AUTHORITY_NOTICE;
  const activeSurface = overrides.activeSurface?.trim() || 'Arkhe-Intra';
  const mutatingActionsLocked =
    tau !== 'VERIFIED' || freezeGate !== 'AUTHORIZED' || bitLlmStatus !== 'REACHABLE_LOCAL';

  return Object.freeze({
    tau,
    freezeGate,
    bitLlmStatus,
    authorityNotice,
    activeSurface,
    mutatingActionsLocked,
  });
}

/**
 * Avalia em modo fail-closed se uma ação da paleta pode ser executada no estado atual.
 */
export function canExecuteCommandPaletteAction(
  action: Pick<CommandPaletteAction, 'disabled' | 'requiresVerifiedTau'>,
  state: EpistemicTopBarState,
): boolean {
  if (action.disabled) return false;
  if (action.requiresVerifiedTau && state.mutatingActionsLocked) return false;
  return true;
}

/**
 * Filtra ações da paleta por rótulo, descrição, categoria ou palavras-chave.
 */
export function filterCommandPaletteActions(
  actions: readonly CommandPaletteAction[],
  rawQuery: string,
): readonly CommandPaletteAction[] {
  const normalized = rawQuery.trim().toLocaleLowerCase('pt-BR');
  if (!normalized) return actions;

  return actions.filter(action => {
    const haystack = [
      action.label,
      action.description ?? '',
      action.category,
      ...(action.keywords ?? []),
    ]
      .join(' ')
      .toLocaleLowerCase('pt-BR');
    return haystack.includes(normalized);
  });
}

export function formatBitLlmStatusBadge(status: BitLlmRuntimeStatus): string {
  return `BitLLM: ${status}`;
}

export function formatFreezeGateBadge(status: EpistemicFreezeGateStatus): string {
  return `Freeze Gate: ${status}`;
}
