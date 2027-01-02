'use client';

import * as Dialog from '@radix-ui/react-dialog';
import { useRef, type ReactNode, type RefObject } from 'react';
import { X } from 'lucide-react';
import { Notice } from '@arkhe/ui';

function isFocusableReturnTarget(
  element: HTMLElement | null | undefined,
): element is HTMLElement {
  return Boolean(
    element &&
      element.isConnected &&
      !(element instanceof HTMLButtonElement && element.disabled),
  );
}

export type SlideOverDialogProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  eyebrow?: string;
  description?: ReactNode;
  headerExtra?: ReactNode;
  closeLabel?: string;
  id?: string;
  className?: string;
  /**
   * Quando verdadeiro, bloqueia o fechamento do painel (tecla Escape, clique no
   * backdrop, `onOpenChange(false)` e botão `<Dialog.Close>`) enquanto uma
   * mutação está em andamento, replicando o contrato de `ConfirmDialog`.
   */
  busy?: boolean;
  error?: ReactNode;
  success?: ReactNode;
  /**
   * Fallback opcional de retorno de foco utilizado caso o elemento invocador
   * capturado automaticamente via `document.activeElement` ao abrir tenha sido
   * desmontado ou desabilitado.
   */
  returnFocusTo?: RefObject<HTMLElement | null>;
  onCloseAutoFocus?: (event: Event) => void;
  children: ReactNode;
};

export function SlideOverDialog({
  open,
  onOpenChange,
  title,
  eyebrow,
  description,
  headerExtra,
  closeLabel = 'Fechar painel',
  id,
  className,
  busy = false,
  error,
  success,
  returnFocusTo,
  onCloseAutoFocus,
  children,
}: SlideOverDialogProps) {
  const capturedTriggerRef = useRef<HTMLElement | null>(null);

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen && busy) return;
    onOpenChange(nextOpen);
  }

  return (
    <Dialog.Root open={open} onOpenChange={handleOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="slide-over-backdrop" />
        <Dialog.Content
          id={id}
          className={className ? `slide-over-content ${className}` : 'slide-over-content'}
          {...(description ? {} : { 'aria-describedby': undefined })}
          onOpenAutoFocus={event => {
            const active =
              typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
                ? document.activeElement
                : null;
            const insideDialog =
              active !== null &&
              event.currentTarget instanceof Node &&
              event.currentTarget.contains(active);
            capturedTriggerRef.current =
              active && active !== document.body && !insideDialog ? active : null;
          }}
          onEscapeKeyDown={event => {
            if (busy) event.preventDefault();
          }}
          onPointerDownOutside={event => {
            if (busy) event.preventDefault();
          }}
          onCloseAutoFocus={event => {
            const captured = capturedTriggerRef.current;
            capturedTriggerRef.current = null;
            if (onCloseAutoFocus) {
              onCloseAutoFocus(event);
              return;
            }
            const target = isFocusableReturnTarget(captured)
              ? captured
              : isFocusableReturnTarget(returnFocusTo?.current)
                ? returnFocusTo.current
                : null;
            if (target) {
              event.preventDefault();
              target.focus();
            }
          }}
        >
          <div className="slide-over-header">
            <div className="slide-over-heading">
              {eyebrow ? <p className="eyebrow">{eyebrow}</p> : null}
              <div className="slide-over-title-row">
                <Dialog.Title asChild>
                  <h2>{title}</h2>
                </Dialog.Title>
                {headerExtra}
              </div>
              {description ? (
                <Dialog.Description asChild>
                  <p className="slide-over-description">{description}</p>
                </Dialog.Description>
              ) : null}
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                className="equipe-icon-btn slide-over-close"
                aria-label={closeLabel}
                disabled={busy}
              >
                <X size={18} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          <div className="slide-over-body">
            {error ? <Notice error>{error}</Notice> : null}
            {success ? <Notice>{success}</Notice> : null}
            {children}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
