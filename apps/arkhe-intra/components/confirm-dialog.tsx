'use client';

import * as Dialog from '@radix-ui/react-dialog';
import type { ReactNode, RefObject } from 'react';
import { X } from 'lucide-react';
import { Notice } from '@arkhe/ui';

export type ConfirmDialogDetail = {
  label: string;
  value: ReactNode;
  mono?: boolean;
};

export type ConfirmDialogProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  eyebrow?: string;
  description?: ReactNode;
  details?: ReadonlyArray<ConfirmDialogDetail>;
  warning?: ReactNode;
  confirmLabel: string;
  pendingLabel?: string;
  cancelLabel?: string;
  closeLabel?: string;
  tone?: 'danger' | 'default';
  busy?: boolean;
  confirmDisabled?: boolean;
  children?: ReactNode;
  error?: ReactNode;
  id?: string;
  returnFocusTo?: RefObject<HTMLElement | null>;
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  onConfirm: () => void | Promise<void>;
};

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  eyebrow = 'CONFIRMAÇÃO DE GOVERNANÇA',
  description,
  details,
  warning,
  confirmLabel,
  pendingLabel = 'Processando…',
  cancelLabel = 'Cancelar',
  closeLabel = 'Fechar confirmação',
  tone = 'danger',
  busy = false,
  confirmDisabled = false,
  children,
  error,
  id,
  returnFocusTo,
  fallbackFocusRef,
  onConfirm,
}: ConfirmDialogProps) {
  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen && busy) return;
    onOpenChange(nextOpen);
  }

  return (
    <Dialog.Root open={open} onOpenChange={handleOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="slide-over-backdrop confirm-dialog-backdrop" />
        <Dialog.Content
          id={id}
          className="confirm-dialog-content"
          {...(description ? {} : { 'aria-describedby': undefined })}
          onEscapeKeyDown={event => {
            if (busy) event.preventDefault();
          }}
          onPointerDownOutside={event => {
            if (busy) event.preventDefault();
          }}
          onCloseAutoFocus={event => {
            const target = returnFocusTo?.current;
            if (target?.isConnected && !('disabled' in target && (target as HTMLButtonElement).disabled)) {
              event.preventDefault();
              target.focus();
              return;
            }
            const fallback = fallbackFocusRef?.current;
            if (fallback?.isConnected) {
              event.preventDefault();
              fallback.focus();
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

          <div className="confirm-dialog-body">
            {error ? <Notice error>{error}</Notice> : null}

            {details && details.length > 0 ? (
              <dl className="confirm-dialog-details">
                {details.map(detail => (
                  <div key={detail.label} className="confirm-dialog-detail-row">
                    <dt>{detail.label}</dt>
                    <dd className={detail.mono ? 'mono' : undefined}>{detail.value}</dd>
                  </div>
                ))}
              </dl>
            ) : null}

            {warning ? (
              <p className="confirm-dialog-warning" role="alert">
                {warning}
              </p>
            ) : null}

            {children}

            <div className="confirm-dialog-actions">
              <button
                type="button"
                className="button secondary"
                disabled={busy}
                onClick={() => handleOpenChange(false)}
              >
                {cancelLabel}
              </button>
              <button
                type="button"
                className={
                  tone === 'danger' ? 'directory-action-btn danger-soft confirm-dialog-confirm' : 'button'
                }
                disabled={busy || confirmDisabled}
                onClick={() => void onConfirm()}
              >
                {busy ? pendingLabel : confirmLabel}
              </button>
            </div>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
