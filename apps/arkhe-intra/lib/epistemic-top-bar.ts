import type { UsfAgiModalId, UsfAgiViewId } from './usf-agi-contract';
import type { UsfViewId } from './usf-studio';

export type EpistemicTauStatus = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'MISSING' | 'INVALID';
export type EpistemicFreezeGateStatus = 'NOT_AUTHORIZED' | 'AUTHORIZED';
export type BitllmHealthStatus = 'ONLINE' | 'OFFLINE' | 'DEGRADED';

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

export interface EpistemicTopBarState {
  readonly tau: EpistemicTauStatus;
  readonly freezeGate: EpistemicFreezeGateStatus;
  readonly bitllmHealth: BitllmHealthStatus;
  readonly workspaceId: string;
}

export type CommandPaletteTarget =
  | { readonly kind: 'usf-view'; readonly viewId: UsfViewId }
  | { readonly kind: 'agi-view'; readonly agiViewId: UsfAgiViewId }
  | { readonly kind: 'agi-modal'; readonly modalId: UsfAgiModalId; readonly agiViewId: UsfAgiViewId }
  | { readonly kind: 'workspace'; readonly workspaceId: string };

export interface CommandPaletteAction {
  readonly id: string;
  readonly label: string;
  readonly layer: EpistemicLayer;
  readonly shortcut: string;
  readonly requiresAuthority: false;
  readonly target?: CommandPaletteTarget;
  readonly keywords?: readonly string[];
}

export interface EpistemicWorkspacePreset {
  readonly id: string;
  readonly label: string;
  readonly layer: EpistemicLayer;
  readonly shortcut: string;
}

export const BITLLM_LOCAL_HEALTH_URL = 'http://127.0.0.1:7778/health' as const;
export const DEFAULT_WORKSPACE_ID = 'ws-local-default' as const;

export const DEFAULT_EPISTEMIC_TOP_BAR_STATE: EpistemicTopBarState = Object.freeze({
  tau: 'MISSING',
  freezeGate: 'NOT_AUTHORIZED',
  bitllmHealth: 'OFFLINE',
  workspaceId: DEFAULT_WORKSPACE_ID,
});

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

export function buildDefaultCommandPaletteActions(): readonly CommandPaletteAction[] {
  return Object.freeze([
    // 9 visões Foundry base (L0–L5)
    {
      id: 'view:workspace',
      label: '1. Unified Studio Workspace (25 Labs)',
      layer: 'L0',
      shortcut: 'G 1',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'workspace' },
      keywords: ['workspace', 'labs', 'foundry', 'usf'],
    },
    {
      id: 'view:graph',
      label: '2. Grafo de Dependências (DAG I5)',
      layer: 'L1',
      shortcut: 'G 2',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'graph' },
      keywords: ['dag', 'grafo', 'dependencias', 'i5'],
    },
    {
      id: 'view:execution',
      label: '3. Inspeção de Execução e Debugger',
      layer: 'L2',
      shortcut: 'G 3',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'execution' },
      keywords: ['execucao', 'debugger', 'syscalls', 'exec-002'],
    },
    {
      id: 'view:policy',
      label: '4. Policy & Mount Manager',
      layer: 'L2',
      shortcut: 'G 4',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'policy' },
      keywords: ['policy', 'mount', 'fhs', 'leases'],
    },
    {
      id: 'view:artifacts',
      label: '5. Artefatos e Evidências WORM',
      layer: 'L3',
      shortcut: 'G 5',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'artifacts' },
      keywords: ['artefatos', 'worm', 'quarentena'],
    },
    {
      id: 'view:conformance',
      label: '6. Executor de Conformidade (14 + 35)',
      layer: 'L4',
      shortcut: 'G 6',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'conformance' },
      keywords: ['conformidade', 'ucc', 'neg'],
    },
    {
      id: 'view:xcf',
      label: '7. Revisão de Consistência Cruzada (XCF)',
      layer: 'L4',
      shortcut: 'G 7',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'xcf' },
      keywords: ['xcf', 'freeze', 'revisao'],
    },
    {
      id: 'view:trust',
      label: '8. Auditoria de Trust & Identidade',
      layer: 'L5',
      shortcut: 'G 8',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'trust' },
      keywords: ['trust', 'identidade', 'delegation'],
    },
    {
      id: 'view:rpc',
      label: '9. Protocolo IPC/RPC (USF-RPC/1)',
      layer: 'L5',
      shortcut: 'G 9',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'rpc' },
      keywords: ['ipc', 'rpc', 'idempotencia'],
    },
    // 4 visões AGI (L6–L10)
    {
      id: 'agi:cognition',
      label: '10. AGI · Cognição & Memória',
      layer: 'L6',
      shortcut: 'A 1',
      requiresAuthority: false,
      target: { kind: 'agi-view', agiViewId: 'cognition' },
      keywords: ['agi', 'cognicao', 'memoria', 'asm', 'dream-rsi'],
    },
    {
      id: 'agi:containment',
      label: '11. AGI · Execução & Contenção Fail-Closed',
      layer: 'L7',
      shortcut: 'A 2',
      requiresAuthority: false,
      target: { kind: 'agi-view', agiViewId: 'containment' },
      keywords: ['agi', 'execucao', 'contencao', 'actiongate', 'kill-switch'],
    },
    {
      id: 'agi:evaluation',
      label: '12. AGI · Avaliação F1–F6 & Provas Formais',
      layer: 'L8',
      shortcut: 'A 3',
      requiresAuthority: false,
      target: { kind: 'agi-view', agiViewId: 'evaluation' },
      keywords: ['agi', 'avaliacao', 'provas', 'lean', 'acal'],
    },
    {
      id: 'agi:governance',
      label: '13. AGI · Governança ASI L7–L10 & Federação',
      layer: 'L10',
      shortcut: 'A 4',
      requiresAuthority: false,
      target: { kind: 'agi-view', agiViewId: 'governance' },
      keywords: ['agi', 'asi', 'governanca', 'modelregistry', 'juno'],
    },
    // 4 modais fail-closed (sempre abrem o portão; nunca executam ação direta)
    {
      id: 'modal:agi-dispatch-action',
      label: 'Portão Fail-Closed · Despachar Ação AGI',
      layer: 'L7',
      shortcut: 'M 1',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-dispatch-action', agiViewId: 'containment' },
      keywords: ['modal', 'dispatch', 'actiongate', 'despachar'],
    },
    {
      id: 'modal:agi-containment-control',
      label: 'Portão Fail-Closed · Controle de Contenção',
      layer: 'L8',
      shortcut: 'M 2',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-containment-control', agiViewId: 'containment' },
      keywords: ['modal', 'contencao', 'quarentena', 'kill-switch'],
    },
    {
      id: 'modal:agi-evidence-inspector',
      label: 'Portão Fail-Closed · Inspetor de Evidência JCS',
      layer: 'L9',
      shortcut: 'M 3',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-evidence-inspector', agiViewId: 'evaluation' },
      keywords: ['modal', 'evidencia', 'jcs', 'recibo'],
    },
    {
      id: 'modal:agi-model-promotion',
      label: 'Portão Fail-Closed · Promoção no ModelRegistry',
      layer: 'L10',
      shortcut: 'M 4',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-model-promotion', agiViewId: 'governance' },
      keywords: ['modal', 'modelregistry', 'promocao', 'freeze'],
    },
    // Troca de workspace isolado
    ...EPISTEMIC_WORKSPACES.map(
      (workspace): CommandPaletteAction => ({
        id: `workspace:${workspace.id}`,
        label: workspace.label,
        layer: workspace.layer,
        shortcut: workspace.shortcut,
        requiresAuthority: false,
        target: { kind: 'workspace', workspaceId: workspace.id },
        keywords: ['workspace', 'isolado', workspace.id],
      }),
    ),
  ]);
}

export function filterCommandPaletteActions(
  actions: readonly CommandPaletteAction[],
  query: string,
): readonly CommandPaletteAction[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) {
    return actions;
  }
  return actions.filter(action => {
    if (action.label.toLowerCase().includes(normalized)) return true;
    if (action.layer.toLowerCase().includes(normalized)) return true;
    if (action.id.toLowerCase().includes(normalized)) return true;
    if (action.shortcut.toLowerCase().includes(normalized)) return true;
    return (action.keywords ?? []).some(kw => kw.toLowerCase().includes(normalized));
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
