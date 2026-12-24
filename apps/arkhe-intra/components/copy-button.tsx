'use client';
import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { copyTextToClipboard } from '@/lib/client';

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
  readonly stopPropagation?: boolean;
  readonly resetDelayMs?: number;
  readonly onCopySuccess?: () => void;
  readonly onCopyError?: () => void;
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
  stopPropagation = false,
  resetDelayMs = 1800,
  onCopySuccess,
  onCopyError,
}: CopyButtonProps) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [announcement, setAnnouncement] = useState('');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  function scheduleReset() {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
    }
    timerRef.current = setTimeout(() => {
      if (mountedRef.current) {
        setStatus('idle');
      }
      timerRef.current = null;
    }, resetDelayMs);
  }

  async function handleClick(event: React.MouseEvent<HTMLButtonElement>) {
    if (stopPropagation) {
      event.stopPropagation();
    }
    const result = await copyTextToClipboard(value);
    if (!mountedRef.current) {
      return;
    }
    if (result.ok) {
      setStatus('copied');
      setAnnouncement(copiedAnnouncement);
      onCopySuccess?.();
      scheduleReset();
    } else {
      setStatus('failed');
      setAnnouncement(failedAnnouncement || result.error);
      onCopyError?.();
      scheduleReset();
    }
  }

  const visibleText =
    label !== undefined
      ? status === 'copied'
        ? copiedLabel
        : status === 'failed'
          ? failedLabel
          : label
      : null;

  const computedAriaLabel =
    ariaLabel !== undefined
      ? status === 'copied'
        ? copiedAnnouncement
        : status === 'failed'
          ? failedAnnouncement
          : ariaLabel
      : undefined;

  return (
    <>
      <button
        type="button"
        className={className}
        title={title}
        aria-label={computedAriaLabel}
        onBlur={() => {
          if (status !== 'idle') {
            setStatus('idle');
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
      <span
        className="sr-only"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {announcement}
      </span>
    </>
  );
}
