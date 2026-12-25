'use client';
import { Check, Copy } from 'lucide-react';
import { useClipboardCopy } from '@/lib/use-clipboard-copy';

export interface CopyButtonProps {
  readonly value: string;
  readonly label?: string;
  readonly copiedLabel?: string;
  readonly failedLabel?: string;
  readonly ariaLabel?: string;
  readonly copiedAnnouncement?: string;
  readonly failedAnnouncement?: string;
  readonly className?: string;
  readonly title?: string;
  readonly iconSize?: number;
  readonly disabled?: boolean;
  readonly stopPropagation?: boolean;
  readonly resetDelayMs?: number;
  readonly onCopySuccess?: () => void;
  readonly onCopyError?: (error: unknown) => void;
}

/**
 * Botão reutilizável de cópia para a área de transferência, modelado sobre `Digest`.
 * Mantém uma região `role="status"` persistente para anunciar sucesso ou falha
 * educadamente sem mover o foco do teclado (WCAG 2.2 SC 4.1.3 / ARIA22).
 */
export function CopyButton({
  value,
  label,
  copiedLabel = 'Copiado',
  failedLabel = 'Falha ao copiar',
  ariaLabel,
  copiedAnnouncement = 'Copiado para a área de transferência.',
  failedAnnouncement = 'Não foi possível copiar para a área de transferência.',
  className = 'button secondary',
  title,
  iconSize = 14,
  disabled = false,
  stopPropagation = false,
  resetDelayMs = 1800,
  onCopySuccess,
  onCopyError,
}: CopyButtonProps) {
  const { status, announcement, copy, reset, liveRegionProps } = useClipboardCopy({
    resetDelayMs,
    copiedAnnouncement,
    errorAnnouncement: failedAnnouncement,
    onSuccess: onCopySuccess,
    onError: onCopyError,
  });

  async function handleClick(event: React.MouseEvent<HTMLButtonElement>) {
    if (stopPropagation) {
      event.stopPropagation();
    }
    if (disabled) {
      return;
    }
    await copy(value);
  }

  const visibleText =
    label !== undefined
      ? status === 'copied'
        ? copiedLabel
        : status === 'error'
          ? failedLabel
          : label
      : null;

  const computedAriaLabel =
    ariaLabel !== undefined
      ? status === 'copied'
        ? copiedAnnouncement
        : status === 'error'
          ? failedAnnouncement
          : ariaLabel
      : undefined;

  return (
    <>
      <button
        type="button"
        className={className}
        title={title}
        disabled={disabled}
        aria-label={computedAriaLabel}
        onBlur={() => {
          if (status !== 'idle') {
            reset();
          }
        }}
        onClick={event => void handleClick(event)}
      >
        {status === 'copied' ? (
          <Check size={iconSize} aria-hidden="true" />
        ) : (
          <Copy size={iconSize} aria-hidden="true" />
        )}
        {visibleText}
      </button>
      <span className="sr-only" {...liveRegionProps}>
        {announcement}
      </span>
    </>
  );
}
