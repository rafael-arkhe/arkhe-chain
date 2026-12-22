'use client';

import * as Dialog from '@radix-ui/react-dialog';
import type { ReactNode, RefObject } from 'react';
import { X } from 'lucide-react';
import { Notice } from '@arkhe/ui';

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
   * Indica uma mutação em andamento no painel.
   * Quando verdadeiro, replica o contrato de `ConfirmDialog`: ignora fechamento
   * em `onOpenChange`, intercepta `onEscapeKeyDown` e `onPointerDownOutside` e
   * desabilita `<Dialog.Close>`.
   */
  busy?: boolean;
  error?: ReactNode;
  success?: ReactNode;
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
          onEscapeKeyDown={event => {
            if (busy) event.preventDefault();
          }}
          onPointerDownOutside={event => {
            if (busy) event.preventDefault();
          }}
          onCloseAutoFocus={event => {
            if (onCloseAutoFocus) {
              onCloseAutoFocus(event);
              return;
            }
            const target = returnFocusTo?.current;
            if (
              target?.isConnected &&
              !(target instanceof HTMLButtonElement && target.disabled)
            ) {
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
