'use client';
import { useEffect, useRef, useState, type ReactNode } from 'react';

export interface LiveMessageResolution {
  readonly changed: boolean;
  readonly value: string;
}

/**
 * Deduplica mensagens consecutivas idênticas em ciclos de polling para evitar
 * repetição ruidosa em leitores de tela (WCAG 2.2 SC 4.1.3 / ARIA22).
 */
export function resolveNextLiveMessage(
  previous: string,
  next: string,
): LiveMessageResolution {
  const normalized = next.trim();
  if (normalized === previous) {
    return { changed: false, value: previous };
  }
  return { changed: true, value: normalized };
}

export interface LiveStatusProps {
  readonly message: string;
  readonly className?: string;
  readonly visuallyHidden?: boolean;
  readonly as?: 'div' | 'span' | 'p';
  readonly children?: ReactNode;
}

/**
 * Região live persistente (`role="status"`, `aria-live="polite"`, `aria-atomic="true"`).
 * Permanece montada antes da mudança de texto (compatível com NVDA+Firefox e VoiceOver+Safari)
 * e deduplica mensagens repetidas de polling de 5 segundos sem mover o foco do teclado.
 */
export function LiveStatus({
  message,
  className,
  visuallyHidden = false,
  as = 'span',
  children,
}: LiveStatusProps) {
  const lastAnnouncedRef = useRef<string>('');
  const [announced, setAnnounced] = useState<string>('');

  useEffect(() => {
    const resolution = resolveNextLiveMessage(lastAnnouncedRef.current, message);
    if (resolution.changed) {
      lastAnnouncedRef.current = resolution.value;
      setAnnounced(resolution.value);
    }
  }, [message]);

  if (children !== undefined) {
    return (
      <>
        {children}
        <span
          className="sr-only"
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          {announced}
        </span>
      </>
    );
  }

  const combinedClass = visuallyHidden
    ? className
      ? `sr-only ${className}`
      : 'sr-only'
    : className;

  if (as === 'div') {
    return (
      <div
        className={combinedClass}
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {announced}
      </div>
    );
  }

  if (as === 'p') {
    return (
      <p
        className={combinedClass}
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {announced}
      </p>
    );
  }

  return (
    <span
      className={combinedClass}
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      {announced}
    </span>
  );
}
