'use client';
import { useEffect, useRef, type RefObject } from 'react';

export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'area[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'summary',
  'iframe',
  '[tabindex]:not([tabindex="-1"])',
  '[contenteditable="true"]',
].join(', ');

/**
 * Retorna os elementos focáveis dentro de um contêiner, ignorando elementos
 * desabilitados, ocultos para leitores de tela ou com tabindex negativo.
 */
export function getFocusableElements(container: HTMLElement | null): HTMLElement[] {
  if (!container || typeof container.querySelectorAll !== 'function') {
    return [];
  }
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    element =>
      !element.hasAttribute('disabled') &&
      element.getAttribute('aria-hidden') !== 'true' &&
      element.tabIndex >= 0,
  );
}

/**
 * Resolve o índice de destino ao pressionar Tab ou Shift+Tab dentro de um focus trap.
 * Retorna `null` quando a ordem nativa do navegador já mantém o foco dentro do contêiner.
 */
export function resolveFocusTrapTarget(
  currentIndex: number,
  shiftKey: boolean,
  count: number,
): number | null {
  if (count <= 0) return null;
  if (currentIndex < 0) {
    return shiftKey ? count - 1 : 0;
  }
  if (shiftKey && currentIndex === 0) {
    return count - 1;
  }
  if (!shiftKey && currentIndex === count - 1) {
    return 0;
  }
  return null;
}

/**
 * Restaura o foco para `element` somente em ambiente de navegador e se o elemento
 * ainda estiver conectado ao DOM (WCAG 2.2 G59 / SC 2.4.3).
 */
export function restoreFocusIfConnected(
  element: HTMLElement | null | undefined,
): boolean {
  if (
    typeof document === 'undefined' ||
    !element ||
    !element.isConnected ||
    typeof element.focus !== 'function'
  ) {
    return false;
  }
  element.focus();
  return true;
}

export interface UseFocusRestorationOptions {
  readonly fallbackRef?: RefObject<HTMLElement | null>;
  readonly preferFallback?: boolean;
  readonly shouldRestoreRef?: RefObject<boolean>;
}

/**
 * Captura `document.activeElement` ao ativar um overlay e restaura o foco ao fechar
 * ou desmontar, caso o elemento de origem ainda esteja conectado ao DOM.
 */
export function useFocusRestoration(
  active: boolean,
  options?: UseFocusRestorationOptions,
): void {
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const optionsRef = useRef(options);
  optionsRef.current = options;

  useEffect(() => {
    if (!active || typeof document === 'undefined') {
      return;
    }

    const activeElement = document.activeElement;
    previousFocusRef.current =
      activeElement instanceof HTMLElement ? activeElement : null;

    return () => {
      const currentOptions = optionsRef.current;
      if (currentOptions?.shouldRestoreRef && !currentOptions.shouldRestoreRef.current) {
        previousFocusRef.current = null;
        return;
      }

      const fallback = currentOptions?.fallbackRef?.current ?? null;
      const previous = previousFocusRef.current;
      previousFocusRef.current = null;

      const primaryTarget = currentOptions?.preferFallback ? fallback : previous;
      const secondaryTarget = currentOptions?.preferFallback ? previous : fallback;

      queueMicrotask(() => {
        if (!restoreFocusIfConnected(primaryTarget)) {
          restoreFocusIfConnected(secondaryTarget);
        }
      });
    };
  }, [active]);
}

export interface UseFocusTrapOptions {
  readonly autoFocus?: boolean;
  readonly onEscape?: () => void;
}

/**
 * Move o foco para o primeiro elemento focável dentro de `containerRef` quando ativo,
 * mantém Tab e Shift+Tab presos no contêiner e dispara `onEscape` ao pressionar Escape.
 */
export function useFocusTrap(
  containerRef: RefObject<HTMLElement | null>,
  active: boolean,
  options?: UseFocusTrapOptions,
): void {
  const optionsRef = useRef(options);
  optionsRef.current = options;

  useEffect(() => {
    if (!active || typeof document === 'undefined') {
      return;
    }

    const container = containerRef.current;
    if (container && optionsRef.current?.autoFocus !== false) {
      const focusables = getFocusableElements(container);
      if (focusables.length > 0) {
        focusables[0].focus();
      } else if (container.tabIndex >= 0) {
        container.focus();
      }
    }

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && optionsRef.current?.onEscape) {
        event.preventDefault();
        optionsRef.current.onEscape();
        return;
      }

      if (event.key !== 'Tab') {
        return;
      }

      const currentContainer = containerRef.current;
      if (!currentContainer) {
        return;
      }

      const focusables = getFocusableElements(currentContainer);
      if (focusables.length === 0) {
        event.preventDefault();
        return;
      }

      const activeElement = document.activeElement as HTMLElement | null;
      const currentIndex = activeElement ? focusables.indexOf(activeElement) : -1;
      const targetIndex = resolveFocusTrapTarget(
        currentIndex,
        event.shiftKey,
        focusables.length,
      );

      if (targetIndex !== null) {
        event.preventDefault();
        focusables[targetIndex]?.focus();
      }
    }

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [active, containerRef]);
}
