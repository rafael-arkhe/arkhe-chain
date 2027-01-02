'use client';

import * as Dialog from '@radix-ui/react-dialog';
import { Lock, Search, ShieldAlert, Terminal, X } from 'lucide-react';
import { type KeyboardEvent, type RefObject, useEffect, useMemo, useRef, useState } from 'react';
import {
  canExecuteCommandPaletteAction,
  filterCommandPaletteActions,
  formatBitLlmStatusBadge,
  formatFreezeGateBadge,
  formatOperationalProfileBadge,
  type AgiOperationalProfile,
  type CommandPaletteAction,
  type EpistemicTopBarState,
  type EpistemicTopBarTauStatus,
} from '@/lib/epistemic-topbar';

export interface EpistemicTopBarProps {
  readonly state: EpistemicTopBarState;
  readonly onOpenCommandPalette: () => void;
  readonly commandPaletteOpen: boolean;
  readonly commandPaletteId: string;
  readonly commandPaletteTriggerRef?: RefObject<HTMLButtonElement | null>;
}

function tauBadgeModifier(tau: EpistemicTopBarTauStatus): string {
  if (tau === 'VERIFIED') return 'epistemic-badge--verified';
  if (tau === 'HOLD') return 'epistemic-badge--warning';
  return 'epistemic-badge--error';
}

function operationalProfileBadgeModifier(profile: AgiOperationalProfile): string {
  if (profile === 'LOCAL_ONLINE' || profile === 'DISTRIBUTED_CONNECTED') {
    return 'epistemic-badge--verified';
  }
  if (profile === 'LOCAL_OFFLINE') return 'epistemic-badge--warning';
  return 'epistemic-badge--error';
}

function categoryLabelPtBr(category: CommandPaletteAction['category']): string {
  switch (category) {
    case 'navigation':
      return 'Navegação';
    case 'verification':
      return 'Verificação';
    case 'epistemic':
      return 'Epistêmico';
    case 'governance':
      return 'Governança';
  }
}

/**
 * Top Bar Epistêmica persistente do Arkhe-Intra em modo fail-closed.
 *
 * Exibe `τ`, perfil operacional derivado (`LOCAL_ONLINE` | `LOCAL_OFFLINE` |
 * `DISTRIBUTED_CONNECTED` | `DEGRADED` | `RECOVERY`), `Freeze Gate`, `BitLLM`
 * e aviso explícito de fronteira de autoridade, além do gatilho acessível
 * para a Paleta de Comandos (`Cmd/Ctrl+K`).
 */
export function EpistemicTopBar({
  state,
  onOpenCommandPalette,
  commandPaletteOpen,
  commandPaletteId,
  commandPaletteTriggerRef,
}: EpistemicTopBarProps) {
  return (
    <section
      className="epistemic-topbar"
      aria-label="Barra epistêmica fail-closed"
      data-testid="epistemic-topbar"
      data-epistemic-tau={state.tau}
      data-freeze-gate={state.freezeGate}
      data-bitllm-status={state.bitLlmStatus}
      data-operational-profile={state.operationalProfile}
    >
      <div className="epistemic-topbar__pills">
        <span
          className={`epistemic-badge ${tauBadgeModifier(state.tau)}`}
          data-testid="epistemic-tau-pill"
        >
          <span className="epistemic-badge__dot" aria-hidden="true" />
          {`τ: ${state.tau}`}
        </span>
        <span
          className={`epistemic-badge ${operationalProfileBadgeModifier(state.operationalProfile)}`}
          data-testid="epistemic-operational-profile"
          data-operational-profile={state.operationalProfile}
        >
          {formatOperationalProfileBadge(state.operationalProfile)}
        </span>
        <span
          className={`epistemic-badge ${
            state.freezeGate === 'AUTHORIZED'
              ? 'epistemic-badge--verified'
              : 'epistemic-badge--error'
          }`}
          data-testid="epistemic-freeze-gate"
        >
          {formatFreezeGateBadge(state.freezeGate)}
        </span>
        <span
          className={`epistemic-badge ${
            state.bitLlmStatus === 'ONLINE'
              ? 'epistemic-badge--verified'
              : 'epistemic-badge--warning'
          }`}
          data-testid="epistemic-bitllm-status"
        >
          {formatBitLlmStatusBadge(state.bitLlmStatus)}
        </span>
        <span
          className="epistemic-badge"
          data-testid="epistemic-workspace-id"
          data-workspace-id={state.workspaceId}
        >
          {`WS: ${state.workspaceId}`}
        </span>
        <span className="epistemic-authority-chip" data-testid="epistemic-authority-notice">
          <ShieldAlert size={14} strokeWidth={1.75} aria-hidden="true" />
          <span>{state.authorityNotice}</span>
        </span>
      </div>
      <button
        ref={commandPaletteTriggerRef}
        type="button"
        className="epistemic-command-trigger"
        data-testid="command-palette-trigger"
        aria-label="Abrir paleta de comandos (Ctrl+K)"
        aria-haspopup="dialog"
        aria-expanded={commandPaletteOpen}
        aria-controls={commandPaletteOpen ? commandPaletteId : undefined}
        onClick={onOpenCommandPalette}
      >
        <Terminal size={14} strokeWidth={1.75} aria-hidden="true" />
        <span>Paleta de comandos</span>
        <kbd className="epistemic-command-kbd">Ctrl K</kbd>
      </button>
    </section>
  );
}

export interface CommandPaletteProps {
  readonly id: string;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly actions: readonly CommandPaletteAction[];
  readonly epistemicState: EpistemicTopBarState;
  readonly returnFocusRef?: RefObject<HTMLButtonElement | null>;
}

/**
 * Paleta de Comandos global (`Cmd/Ctrl+K`) em camada web/React sobre Radix Dialog.
 */
export function CommandPalette({
  id,
  open,
  onOpenChange,
  actions,
  epistemicState,
  returnFocusRef,
}: CommandPaletteProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const [blockedNotice, setBlockedNotice] = useState<string | null>(null);

  const filteredActions = useMemo(
    () => filterCommandPaletteActions(actions, query),
    [actions, query],
  );

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActiveIndex(0);
    setBlockedNotice(null);
  }, [open]);

  useEffect(() => {
    setActiveIndex(current => {
      if (filteredActions.length === 0) return 0;
      return current >= filteredActions.length ? 0 : current;
    });
  }, [filteredActions.length]);

  const listboxId = `${id}-listbox`;
  const activeAction = filteredActions[activeIndex] ?? null;
  const activeOptionId = activeAction ? `${id}-option-${activeAction.id}` : undefined;

  const executeAction = (action: CommandPaletteAction) => {
    if (!canExecuteCommandPaletteAction(action, epistemicState)) {
      setBlockedNotice(
        `Ação "${action.label}" bloqueada em modo fail-closed (${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}).`,
      );
      return;
    }
    setBlockedNotice(null);
    onOpenChange(false);
    action.onSelect();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (filteredActions.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex(current => (current + 1) % filteredActions.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex(current => (current - 1 + filteredActions.length) % filteredActions.length);
    } else if (event.key === 'Home') {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === 'End') {
      event.preventDefault();
      setActiveIndex(filteredActions.length - 1);
    } else if (event.key === 'Enter' && activeAction) {
      event.preventDefault();
      executeAction(activeAction);
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="command-palette-overlay" />
        <Dialog.Content
          id={id}
          className="command-palette-dialog"
          data-testid="command-palette-dialog"
          onOpenAutoFocus={event => {
            event.preventDefault();
            inputRef.current?.focus();
          }}
          onCloseAutoFocus={event => {
            if (returnFocusRef?.current?.isConnected) {
              event.preventDefault();
              returnFocusRef.current.focus();
            }
          }}
          onKeyDown={handleKeyDown}
        >
          <div className="command-palette-header">
            <div className="command-palette-heading">
              <Dialog.Title className="command-palette-title">Paleta de comandos</Dialog.Title>
              <Dialog.Description className="command-palette-subtitle">
                {`${epistemicState.activeSurface} · WS: ${epistemicState.workspaceId} · τ: ${epistemicState.tau} · ${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}`}
              </Dialog.Description>
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="arkhe-control-btn arkhe-control-btn--icon"
                data-testid="command-palette-close"
                aria-label="Fechar paleta de comandos"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>

          <div className="command-palette-search">
            <Search size={16} aria-hidden="true" />
            <input
              ref={inputRef}
              id={`${id}-input`}
              type="search"
              role="combobox"
              aria-expanded="true"
              aria-controls={listboxId}
              aria-activedescendant={activeOptionId}
              aria-autocomplete="list"
              aria-label="Filtrar comandos e navegação"
              placeholder="Buscar rotas, USF P7 Studio ou controles fail-closed…"
              className="command-palette-input"
              data-testid="command-palette-input"
              value={query}
              onChange={event => {
                setQuery(event.target.value);
                setBlockedNotice(null);
              }}
            />
          </div>

          {blockedNotice ? (
            <div
              className="command-palette-alert"
              role="alert"
              data-testid="command-palette-blocked-alert"
            >
              <Lock size={14} aria-hidden="true" />
              <span>{blockedNotice}</span>
            </div>
          ) : null}

          <div
            id={listboxId}
            role="listbox"
            aria-label="Comandos disponíveis"
            className="command-palette-list"
            data-testid="command-palette-listbox"
          >
            {filteredActions.length === 0 ? (
              <p className="command-palette-empty" role="status" aria-live="polite">
                Nenhum comando encontrado para o filtro informado.
              </p>
            ) : (
              filteredActions.map((action, index) => {
                const executable = canExecuteCommandPaletteAction(action, epistemicState);
                const isSelected = index === activeIndex;
                return (
                  <button
                    key={action.id}
                    id={`${id}-option-${action.id}`}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    aria-disabled={!executable || undefined}
                    data-testid={`command-palette-item-${action.id}`}
                    data-locked={!executable ? 'true' : undefined}
                    className={
                      isSelected
                        ? 'command-palette-option command-palette-option--active'
                        : 'command-palette-option'
                    }
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => executeAction(action)}
                  >
                    <span className="command-palette-option__main">
                      <span className="command-palette-option__label">{action.label}</span>
                      {action.description ? (
                        <span className="command-palette-option__desc">{action.description}</span>
                      ) : null}
                    </span>
                    <span className="command-palette-option__meta">
                      {action.layer ? (
                        <span className="epistemic-badge" data-layer={action.layer}>
                          {action.layer}
                        </span>
                      ) : null}
                      <span className="command-palette-category">
                        {categoryLabelPtBr(action.category)}
                      </span>
                      {!executable ? (
                        <span className="command-palette-locked">
                          <Lock size={12} aria-hidden="true" />
                          Bloqueado
                        </span>
                      ) : null}
                      {action.shortcutHint ? (
                        <kbd className="epistemic-command-kbd">{action.shortcutHint}</kbd>
                      ) : null}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
