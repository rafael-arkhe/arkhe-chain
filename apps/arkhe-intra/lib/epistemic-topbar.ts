/**
 * Contratos tipados fail-closed da Top Bar Epistêmica (`EpistemicTopBar`), dos
 * 5 Perfis Operacionais (`OperationalProfile`) e da Paleta de Comandos global
 * (`CommandPalette`, `Cmd/Ctrl+K`) no Arkhe-Intra.
 *
 * Espelho canônico da máquina de estados dos 5 Perfis Operacionais
 * (`LOCAL_ONLINE`, `LOCAL_OFFLINE`, `DISTRIBUTED_CONNECTED`, `DEGRADED`, `RECOVERY`)
 * definida em `arkhe/arkhe-ui/src/app/agi-shell-contract.ts`.
 * No runtime Desktop/Tauri (`arkhe-ui`), a sonda Rust local `probe_bitllm_local`
 * (`src-tauri/src/lib.rs:198,812`) e `tauri_plugin_notification::init()`
 * (`src-tauri/src/lib.rs:908`) já estão registrados; no runtime web puro
 * (`arkhe-intra`), a saúde local do BitLLM (`127.0.0.1:7778`) assume `OFFLINE`
 * em modo fail-closed.
 */

import type { UsfAgiModalId, UsfAgiViewId } from './usf-agi-contract';
import type { UsfViewId } from './usf-studio';

export type EpistemicTopBarTauStatus = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'INVALID' | 'MISSING';

export type EpistemicFreezeGateStatus = 'NOT_AUTHORIZED' | 'AUTHORIZED' | 'FROZEN';

/**
 * Os 5 Perfis Operacionais canônicos do Standalone App AGI (`SA-I10`),
 * com serialização JSON/JCS idêntica em `arkhe`, `arkhe-chain`, `arkhe-os` e `quadratic-agi`.
 */
export const AGI_OPERATIONAL_PROFILES = Object.freeze([
  'LOCAL_ONLINE',
  'LOCAL_OFFLINE',
  'DISTRIBUTED_CONNECTED',
  'DEGRADED',
  'RECOVERY',
] as const);

export type AgiOperationalProfile = (typeof AGI_OPERATIONAL_PROFILES)[number];

export const OPERATIONAL_PROFILES = AGI_OPERATIONAL_PROFILES;

export type OperationalProfile = AgiOperationalProfile;

export interface OperationalProfileDescriptor {
  readonly id: OperationalProfile;
  readonly labelPtBr: string;
  readonly allowsMutations: boolean;
  readonly summaryPtBr: string;
}

export const OPERATIONAL_PROFILE_DESCRIPTORS: Readonly<
  Record<OperationalProfile, OperationalProfileDescriptor>
> = Object.freeze({
  LOCAL_ONLINE: Object.freeze({
    id: 'LOCAL_ONLINE',
    labelPtBr: 'Local Online',
    allowsMutations: true,
    summaryPtBr: 'BitLLM local (127.0.0.1:7778) + daemon/web local + acesso de rede controlado.',
  }),
  LOCAL_OFFLINE: Object.freeze({
    id: 'LOCAL_OFFLINE',
    labelPtBr: 'Local Offline',
    allowsMutations: true,
    summaryPtBr: 'Operação air-gapped / local-first; provas e recibos verificados localmente.',
  }),
  DISTRIBUTED_CONNECTED: Object.freeze({
    id: 'DISTRIBUTED_CONNECTED',
    labelPtBr: 'Distribuído Conectado',
    allowsMutations: true,
    summaryPtBr: 'Malha P2P P0–P8 ativa com Native Full Node / Daemon ou Browser Node.',
  }),
  DEGRADED: Object.freeze({
    id: 'DEGRADED',
    labelPtBr: 'Degradado (Fail-Closed)',
    allowsMutations: false,
    summaryPtBr:
      'τ != VERIFIED ou limite operacional (ex.: SYMMETRIC_NAT_HOLE_PUNCH_LIMIT); mutações bloqueadas.',
  }),
  RECOVERY: Object.freeze({
    id: 'RECOVERY',
    labelPtBr: 'Recuperação / Quarentena',
    allowsMutations: false,
    summaryPtBr:
      'Quarentena ativa (agi-containment-control), KillHook / Graduated Response e reconciliação de ledger.',
  }),
});

export function isOperationalProfile(value: unknown): value is OperationalProfile {
  return (
    typeof value === 'string' &&
    (OPERATIONAL_PROFILES as readonly string[]).includes(value)
  );
}

export function resolveOperationalProfile(input: {
  readonly tau: EpistemicTopBarTauStatus;
  readonly quarantineActive?: boolean;
  readonly p2pConnected?: boolean;
  readonly offline?: boolean;
  readonly degraded?: boolean;
}): OperationalProfile {
  if (input.quarantineActive) {
    return 'RECOVERY';
  }
  if (input.tau !== 'VERIFIED' || input.degraded) {
    return 'DEGRADED';
  }
  if (input.p2pConnected) {
    return 'DISTRIBUTED_CONNECTED';
  }
  if (input.offline) {
    return 'LOCAL_OFFLINE';
  }
  return 'LOCAL_ONLINE';
}

export const BITLLM_HEALTH_STATUSES = Object.freeze(['ONLINE', 'OFFLINE', 'DEGRADED'] as const);

export type BitllmHealthStatus = (typeof BITLLM_HEALTH_STATUSES)[number];

export type BitLlmRuntimeStatus = BitllmHealthStatus;

export interface DeriveOperationalProfileInput {
  readonly bitllmHealth: BitllmHealthStatus;
  readonly p2pConnected: boolean;
  readonly tau: EpistemicTopBarTauStatus;
  readonly freezeGate: EpistemicFreezeGateStatus | 'ARMED_READ_ONLY';
  readonly recoveryMode: boolean;
}

/**
 * Máquina de estados pura e determinística dos 5 Perfis Operacionais:
 * - `RECOVERY`: quarentena/contenção ativa (precedência máxima, bloqueia mutações);
 * - `DEGRADED`: `tau !== 'VERIFIED'`, `freezeGate === 'FROZEN'`, `bitllmHealth === 'DEGRADED'`
 *   ou valor desconhecido (fail-closed);
 * - `DISTRIBUTED_CONNECTED`: `tau === 'VERIFIED'` e malha P2P conectada;
 * - `LOCAL_ONLINE`: `tau === 'VERIFIED'`, sem P2P e BitLLM local `ONLINE`;
 * - `LOCAL_OFFLINE`: `tau === 'VERIFIED'`, sem P2P e BitLLM local `OFFLINE` (air-gapped).
 */
export function deriveOperationalProfile(
  input: DeriveOperationalProfileInput,
): AgiOperationalProfile {
  if (input.recoveryMode) {
    return 'RECOVERY';
  }
  if (
    input.tau !== 'VERIFIED' ||
    input.freezeGate === 'FROZEN' ||
    input.bitllmHealth === 'DEGRADED'
  ) {
    return 'DEGRADED';
  }
  if (input.bitllmHealth !== 'ONLINE' && input.bitllmHealth !== 'OFFLINE') {
    return 'DEGRADED';
  }
  if (input.p2pConnected) {
    return 'DISTRIBUTED_CONNECTED';
  }
  return input.bitllmHealth === 'ONLINE' ? 'LOCAL_ONLINE' : 'LOCAL_OFFLINE';
}

export function isOperationalProfileMutatingBlocked(profile: AgiOperationalProfile): boolean {
  return profile === 'DEGRADED' || profile === 'RECOVERY';
}

export function formatOperationalProfileBadge(profile: AgiOperationalProfile): string {
  return `Perfil: ${profile}`;
}

export type EpistemicLayer =
  | 'L0'
  | 'L1'
  | 'L2'
  | 'L3'
  | 'L4'
  | 'L5'
  | 'L6'
  | 'L7'
  | 'L8'
  | 'L9'
  | 'L10';

export type CommandPaletteActionCategory =
  | 'navigation'
  | 'verification'
  | 'epistemic'
  | 'governance';

export const DEFAULT_BITLLM_RUNTIME_STATUS: BitLlmRuntimeStatus = 'OFFLINE';
export const DEFAULT_FREEZE_GATE_STATUS: EpistemicFreezeGateStatus = 'NOT_AUTHORIZED';
export const DEFAULT_AUTHORITY_NOTICE = 'Sem autoridade de segurança';
export const DEFAULT_WORKSPACE_ID = 'ws-local-default' as const;

export interface EpistemicWorkspacePreset {
  readonly id: string;
  readonly label: string;
  readonly layer: EpistemicLayer;
  readonly shortcut: string;
}

export const EPISTEMIC_WORKSPACES: readonly EpistemicWorkspacePreset[] = Object.freeze([
  {
    id: 'ws-local-default',
    label: 'Workspace · Local Padrão',
    layer: 'L0',
    shortcut: 'W 1',
  },
  {
    id: 'ws-audit-sandbox',
    label: 'Workspace · Auditoria Isolada',
    layer: 'L4',
    shortcut: 'W 2',
  },
  {
    id: 'ws-agi-containment',
    label: 'Workspace · Contenção AGI',
    layer: 'L8',
    shortcut: 'W 3',
  },
]);

export interface EpistemicTopBarState {
  readonly tau: EpistemicTopBarTauStatus;
  readonly freezeGate: EpistemicFreezeGateStatus;
  readonly bitLlmStatus: BitLlmRuntimeStatus;
  readonly p2pConnected: boolean;
  readonly recoveryMode: boolean;
  readonly operationalProfile: AgiOperationalProfile;
  readonly authorityNotice: string;
  readonly activeSurface: string;
  readonly workspaceId: string;
  readonly mutatingActionsLocked: boolean;
}

export type CommandPaletteTarget =
  | { readonly kind: 'usf-view'; readonly viewId: UsfViewId }
  | { readonly kind: 'agi-view'; readonly agiViewId: UsfAgiViewId }
  | { readonly kind: 'agi-modal'; readonly modalId: UsfAgiModalId; readonly agiViewId: UsfAgiViewId }
  | { readonly kind: 'workspace'; readonly workspaceId: string };

export interface CommandPaletteAction {
  readonly id: string;
  readonly label: string;
  readonly description?: string;
  readonly category: CommandPaletteActionCategory;
  readonly layer?: EpistemicLayer;
  readonly shortcutHint?: string;
  readonly keywords?: readonly string[];
  readonly disabled?: boolean;
  readonly requiresVerifiedTau?: boolean;
  readonly onSelect: () => void;
}

/**
 * Cria o estado epistêmico da Top Bar com disciplina fail-closed:
 * qualquer ausência de `tau === 'VERIFIED'`, `freezeGate === 'AUTHORIZED'`
 * ou `bitLlmStatus === 'ONLINE'`, bem como `recoveryMode === true` ou perfil
 * `DEGRADED`/`RECOVERY`, mantém `mutatingActionsLocked = true`.
 */
export function createFailClosedEpistemicTopBarState(
  overrides: Partial<Omit<EpistemicTopBarState, 'mutatingActionsLocked' | 'operationalProfile'>> = {},
): EpistemicTopBarState {
  const tau = overrides.tau ?? 'HOLD';
  const freezeGate = overrides.freezeGate ?? DEFAULT_FREEZE_GATE_STATUS;
  const bitLlmStatus = overrides.bitLlmStatus ?? DEFAULT_BITLLM_RUNTIME_STATUS;
  const p2pConnected = overrides.p2pConnected ?? false;
  const recoveryMode = overrides.recoveryMode ?? false;
  const operationalProfile = deriveOperationalProfile({
    bitllmHealth: bitLlmStatus,
    p2pConnected,
    tau,
    freezeGate,
    recoveryMode,
  });
  const authorityNotice = overrides.authorityNotice?.trim() || DEFAULT_AUTHORITY_NOTICE;
  const activeSurface = overrides.activeSurface?.trim() || 'Arkhe-Intra';
  const workspaceId = overrides.workspaceId?.trim() || DEFAULT_WORKSPACE_ID;
  const mutatingActionsLocked =
    tau !== 'VERIFIED' ||
    freezeGate !== 'AUTHORIZED' ||
    bitLlmStatus !== 'ONLINE' ||
    recoveryMode ||
    isOperationalProfileMutatingBlocked(operationalProfile);

  return Object.freeze({
    tau,
    freezeGate,
    bitLlmStatus,
    p2pConnected,
    recoveryMode,
    operationalProfile,
    authorityNotice,
    activeSurface,
    workspaceId,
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
  if (
    action.requiresVerifiedTau &&
    (state.mutatingActionsLocked || isOperationalProfileMutatingBlocked(state.operationalProfile))
  ) {
    return false;
  }
  return true;
}

/**
 * Filtra ações da paleta por rótulo, descrição, categoria, camada ou palavras-chave.
 */
export function filterCommandPaletteActions(
  actions: readonly CommandPaletteAction[],
  rawQuery: string,
): readonly CommandPaletteAction[] {
  const normalized = rawQuery.trim().toLocaleLowerCase('pt-BR');
  if (!normalized) return actions;

  return actions.filter(action => {
    const haystack = [
      action.id,
      action.label,
      action.description ?? '',
      action.category,
      action.layer ?? '',
      action.shortcutHint ?? '',
      ...(action.keywords ?? []),
    ]
      .join(' ')
      .toLocaleLowerCase('pt-BR');
    return haystack.includes(normalized);
  });
}

export function resolveCommandPaletteHref(target: CommandPaletteTarget): string | null {
  if (target.kind === 'usf-view') {
    return target.viewId === 'workspace' ? '/usf' : `/usf?view=${encodeURIComponent(target.viewId)}`;
  }
  if (target.kind === 'agi-view') {
    return `/usf?agiView=${encodeURIComponent(target.agiViewId)}`;
  }
  if (target.kind === 'agi-modal') {
    return `/usf?agiView=${encodeURIComponent(target.agiViewId)}&agiModal=${encodeURIComponent(target.modalId)}`;
  }
  return null;
}

export function buildUsfEpistemicCommandActions(options: {
  readonly includeUsfTargets: boolean;
  readonly onNavigate: (href: string) => void;
  readonly onSelectWorkspace: (workspaceId: string) => void;
}): readonly CommandPaletteAction[] {
  const actions: CommandPaletteAction[] = [];

  if (options.includeUsfTargets) {
    const navEntries: readonly {
      readonly id: string;
      readonly label: string;
      readonly description: string;
      readonly category: CommandPaletteActionCategory;
      readonly layer: EpistemicLayer;
      readonly shortcutHint: string;
      readonly target: CommandPaletteTarget;
      readonly keywords: readonly string[];
    }[] = [
      // 9 visões Foundry base (L0–L5)
      {
        id: 'view:workspace',
        label: '1. Unified Studio Workspace (25 Labs)',
        description: 'Abrir visão Foundry L0 no USF P7 Studio',
        category: 'epistemic',
        layer: 'L0',
        shortcutHint: 'G 1',
        target: { kind: 'usf-view', viewId: 'workspace' },
        keywords: ['workspace', 'labs', 'foundry', 'usf'],
      },
      {
        id: 'view:graph',
        label: '2. Grafo de Dependências (DAG I5)',
        description: 'Abrir grafo DAG I5 no USF P7 Studio',
        category: 'epistemic',
        layer: 'L1',
        shortcutHint: 'G 2',
        target: { kind: 'usf-view', viewId: 'graph' },
        keywords: ['dag', 'grafo', 'dependencias', 'i5'],
      },
      {
        id: 'view:execution',
        label: '3. Inspeção de Execução e Debugger',
        description: 'Abrir inspeção de execução no USF P7 Studio',
        category: 'epistemic',
        layer: 'L2',
        shortcutHint: 'G 3',
        target: { kind: 'usf-view', viewId: 'execution' },
        keywords: ['execucao', 'debugger', 'syscalls', 'exec-002'],
      },
      {
        id: 'view:policy',
        label: '4. Policy & Mount Manager',
        description: 'Abrir gerenciador de políticas e mounts no USF P7 Studio',
        category: 'governance',
        layer: 'L2',
        shortcutHint: 'G 4',
        target: { kind: 'usf-view', viewId: 'policy' },
        keywords: ['policy', 'mount', 'fhs', 'leases'],
      },
      {
        id: 'view:artifacts',
        label: '5. Artefatos e Evidências WORM',
        description: 'Abrir trilha WORM e quarentena no USF P7 Studio',
        category: 'verification',
        layer: 'L3',
        shortcutHint: 'G 5',
        target: { kind: 'usf-view', viewId: 'artifacts' },
        keywords: ['artefatos', 'worm', 'quarentena'],
      },
      {
        id: 'view:conformance',
        label: '6. Executor de Conformidade (14 + 35)',
        description: 'Abrir executor de conformidade L4 no USF P7 Studio',
        category: 'verification',
        layer: 'L4',
        shortcutHint: 'G 6',
        target: { kind: 'usf-view', viewId: 'conformance' },
        keywords: ['conformidade', 'ucc', 'neg'],
      },
      {
        id: 'view:xcf',
        label: '7. Revisão de Consistência Cruzada (XCF)',
        description: 'Abrir revisão XCF L4 no USF P7 Studio',
        category: 'verification',
        layer: 'L4',
        shortcutHint: 'G 7',
        target: { kind: 'usf-view', viewId: 'xcf' },
        keywords: ['xcf', 'freeze', 'revisao'],
      },
      {
        id: 'view:trust',
        label: '8. Auditoria de Trust & Identidade',
        description: 'Abrir auditoria de confiança e delegação L5',
        category: 'governance',
        layer: 'L5',
        shortcutHint: 'G 8',
        target: { kind: 'usf-view', viewId: 'trust' },
        keywords: ['trust', 'identidade', 'delegation'],
      },
      {
        id: 'view:rpc',
        label: '9. Protocolo IPC/RPC (USF-RPC/1)',
        description: 'Abrir protocolo IPC/RPC L5 no USF P7 Studio',
        category: 'epistemic',
        layer: 'L5',
        shortcutHint: 'G 9',
        target: { kind: 'usf-view', viewId: 'rpc' },
        keywords: ['ipc', 'rpc', 'idempotencia'],
      },
      // 4 visões AGI (L6–L10)
      {
        id: 'agi:cognition',
        label: '10. AGI · Cognição & Memória',
        description: 'Abrir visão AGI Cognição & Memória (L6)',
        category: 'epistemic',
        layer: 'L6',
        shortcutHint: 'A 1',
        target: { kind: 'agi-view', agiViewId: 'cognition' },
        keywords: ['agi', 'cognicao', 'memoria', 'asm', 'dream-rsi'],
      },
      {
        id: 'agi:containment',
        label: '11. AGI · Execução & Contenção Fail-Closed',
        description: 'Abrir visão AGI Execução & Contenção (L7)',
        category: 'governance',
        layer: 'L7',
        shortcutHint: 'A 2',
        target: { kind: 'agi-view', agiViewId: 'containment' },
        keywords: ['agi', 'execucao', 'contencao', 'actiongate', 'kill-switch'],
      },
      {
        id: 'agi:evaluation',
        label: '12. AGI · Avaliação F1–F6 & Provas Formais',
        description: 'Abrir visão AGI Avaliação & Provas Formais (L8)',
        category: 'verification',
        layer: 'L8',
        shortcutHint: 'A 3',
        target: { kind: 'agi-view', agiViewId: 'evaluation' },
        keywords: ['agi', 'avaliacao', 'provas', 'lean', 'acal'],
      },
      {
        id: 'agi:governance',
        label: '13. AGI · Governança ASI L7–L10 & Federação',
        description: 'Abrir visão AGI Governança ASI L7–L10 (L10)',
        category: 'governance',
        layer: 'L10',
        shortcutHint: 'A 4',
        target: { kind: 'agi-view', agiViewId: 'governance' },
        keywords: ['agi', 'asi', 'governanca', 'modelregistry', 'juno'],
      },
      // 4 modais fail-closed (apenas abrem o portão; nunca executam mutação direta)
      {
        id: 'modal:agi-dispatch-action',
        label: 'Portão Fail-Closed · Despachar Ação AGI',
        description: 'Abrir modal fail-closed de despacho AGI sem autoridade direta',
        category: 'governance',
        layer: 'L7',
        shortcutHint: 'M 1',
        target: { kind: 'agi-modal', modalId: 'agi-dispatch-action', agiViewId: 'containment' },
        keywords: ['modal', 'dispatch', 'actiongate', 'despachar'],
      },
      {
        id: 'modal:agi-containment-control',
        label: 'Portão Fail-Closed · Controle de Contenção',
        description: 'Abrir modal fail-closed de contenção/quarentena sem autoridade direta',
        category: 'governance',
        layer: 'L8',
        shortcutHint: 'M 2',
        target: {
          kind: 'agi-modal',
          modalId: 'agi-containment-control',
          agiViewId: 'containment',
        },
        keywords: ['modal', 'contencao', 'quarentena', 'kill-switch'],
      },
      {
        id: 'modal:agi-evidence-inspector',
        label: 'Portão Fail-Closed · Inspetor de Evidência JCS',
        description: 'Abrir modal de inspeção de evidência JCS/PQC/C2PA/Rekor',
        category: 'verification',
        layer: 'L9',
        shortcutHint: 'M 3',
        target: { kind: 'agi-modal', modalId: 'agi-evidence-inspector', agiViewId: 'evaluation' },
        keywords: ['modal', 'evidencia', 'jcs', 'recibo'],
      },
      {
        id: 'modal:agi-model-promotion',
        label: 'Portão Fail-Closed · Promoção no ModelRegistry',
        description: 'Abrir modal fail-closed de promoção no ModelRegistry',
        category: 'governance',
        layer: 'L10',
        shortcutHint: 'M 4',
        target: { kind: 'agi-modal', modalId: 'agi-model-promotion', agiViewId: 'governance' },
        keywords: ['modal', 'modelregistry', 'promocao', 'freeze'],
      },
    ];

    for (const entry of navEntries) {
      const href = resolveCommandPaletteHref(entry.target);
      if (!href) continue;
      actions.push({
        id: entry.id,
        label: entry.label,
        description: entry.description,
        category: entry.category,
        layer: entry.layer,
        shortcutHint: entry.shortcutHint,
        keywords: entry.keywords,
        requiresVerifiedTau: false,
        onSelect: () => {
          options.onNavigate(href);
        },
      });
    }
  }

  for (const workspace of EPISTEMIC_WORKSPACES) {
    actions.push({
      id: `workspace:${workspace.id}`,
      label: workspace.label,
      description: `Alternar para workspace isolado ${workspace.id}`,
      category: 'epistemic',
      layer: workspace.layer,
      shortcutHint: workspace.shortcut,
      keywords: ['workspace', 'isolado', workspace.id],
      requiresVerifiedTau: false,
      onSelect: () => {
        options.onSelectWorkspace(workspace.id);
      },
    });
  }

  return actions;
}

export function formatBitLlmStatusBadge(status: BitLlmRuntimeStatus): string {
  return `BitLLM: ${status}`;
}

export function formatFreezeGateBadge(status: EpistemicFreezeGateStatus): string {
  return `Freeze Gate: ${status}`;
}
