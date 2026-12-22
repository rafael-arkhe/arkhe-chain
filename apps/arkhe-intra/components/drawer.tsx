'use client';
import {
  useEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from 'react';
import {
  getFocusableElements,
  useFocusRestoration,
  useFocusTrap,
} from './focus';

export type ArkheDrawerMode = 'non-modal' | 'modal';

export interface DrawerModalState {
  readonly isModal: boolean;
  readonly trapFocus: boolean;
  readonly ariaModal: 'true' | undefined;
}

/**
 * Resolve se o drawer deve operar como modal (com focus trap e `aria-modal="true"`).
 * Em modo `non-modal`, viewports abaixo de 1000px promovem o painel a modal.
 */
export function resolveDrawerModalState(
  mode: ArkheDrawerMode,
  isNarrowViewport: boolean,
): DrawerModalState {
  const isModal = mode === 'modal' || isNarrowViewport;
  return {
    isModal,
    trapFocus: isModal,
    ariaModal: isModal ? 'true' : undefined,
  };
}

/**
 * Indica se o drawer pode ser fechado (bloqueado enquanto `busy` estiver ativo).
 */
export function canCloseArkheDrawer(busy?: boolean): boolean {
  return !busy;
}

export interface ArkheDrawerProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly children: ReactNode;
  readonly busy?: boolean;
  readonly mode?: ArkheDrawerMode;
  readonly mobileModalBreakpoint?: number;
  readonly as?: 'aside' | 'section' | 'div';
  readonly id?: string;
  readonly className?: string;
  readonly 'aria-label'?: string;
  readonly 'aria-labelledby'?: string;
  readonly initialFocusRef?: RefObject<HTMLElement | null>;
  readonly returnFocusRef?: RefObject<HTMLElement | null>;
  readonly autoFocus?: boolean;
  readonly focusKey?: string | number;
  readonly containerRef?: RefObject<HTMLElement | null>;
}

/**
 * Primitivo reutilizável de drawer/painel lateral acessível (WCAG 2.2 SC 2.4.3 / G59).
 * Envolve `useFocusTrap` e `useFocusRestoration`, suportando modo não modal em desktop,
 * promoção automática a modal em viewports estreitos (< 1000px), fechamento por Escape,
 * foco inicial previsível e restauração de foco ao gatilho de origem.
 */
export function ArkheDrawer({
  open,
  onClose,
  children,
  busy = false,
  mode = 'non-modal',
  mobileModalBreakpoint = 1000,
  as = 'aside',
  id,
  className,
  'aria-label': ariaLabel,
  'aria-labelledby': ariaLabelledBy,
  initialFocusRef,
  returnFocusRef,
  autoFocus = true,
  focusKey,
  containerRef: externalRef,
}: ArkheDrawerProps) {
  const internalRef = useRef<HTMLElement | null>(null);
  const resolvedRef = externalRef ?? internalRef;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const busyRef = useRef(busy);
  busyRef.current = busy;

  const [isNarrowViewport, setIsNarrowViewport] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const maxPx = Math.max(0, mobileModalBreakpoint - 1);
    const media = window.matchMedia(`(max-width: ${maxPx}px)`);
    const update = () => setIsNarrowViewport(media.matches);
    update();
    media.addEventListener('change', update);
    return () => media.removeEventListener('change', update);
  }, [mobileModalBreakpoint]);

  const modalState = resolveDrawerModalState(mode, isNarrowViewport);

  useFocusRestoration(open, {
    fallbackRef: returnFocusRef,
    preferFallback: Boolean(returnFocusRef),
  });

  useFocusTrap(resolvedRef, open && modalState.trapFocus, {
    autoFocus: false,
    onEscape: () => {
      if (!canCloseArkheDrawer(busyRef.current)) {
        return;
      }
      onCloseRef.current();
    },
  });

  // Move foco inicial ao abrir ou trocar de item selecionado (quando autoFocus está ativo)
  useEffect(() => {
    if (!open || !autoFocus || typeof document === 'undefined') {
      return;
    }
    const target = initialFocusRef?.current;
    if (target && target.isConnected && typeof target.focus === 'function') {
      target.focus();
      return;
    }
    const container = resolvedRef.current;
    if (!container) return;
    const focusables = getFocusableElements(container);
    if (focusables.length > 0) {
      focusables[0].focus();
    } else if (container.tabIndex >= 0) {
      container.focus();
    }
  }, [open, autoFocus, focusKey, initialFocusRef, resolvedRef]);

  // Fechamento por Escape no modo não modal (em modo modal, useFocusTrap já captura Escape)
  useEffect(() => {
    if (!open || modalState.trapFocus || typeof document === 'undefined') {
      return;
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== 'Escape' || event.defaultPrevented) {
        return;
      }
      const container = resolvedRef.current;
      const active = document.activeElement;
      if (
        container &&
        active instanceof HTMLElement &&
        !container.contains(active)
      ) {
        const activeDrawer = active.closest('[data-arkhe-drawer="true"]');
        if (activeDrawer && activeDrawer !== container) {
          return;
        }
      }
      if (!canCloseArkheDrawer(busyRef.current)) {
        return;
      }
      event.preventDefault();
      onCloseRef.current();
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, modalState.trapFocus, resolvedRef]);

  if (!open) {
    return null;
  }

  const commonProps = {
    id,
    className,
    role: 'dialog' as const,
    'aria-modal': modalState.ariaModal,
    'aria-busy': busy ? ('true' as const) : undefined,
    'aria-label': ariaLabel,
    'aria-labelledby': ariaLabelledBy,
    'data-arkhe-drawer': 'true',
    'data-drawer-mode': modalState.isModal ? 'modal' : 'non-modal',
    tabIndex: -1,
  };

  if (as === 'section') {
    return (
      <section
        ref={el => {
          resolvedRef.current = el;
        }}
        {...commonProps}
      >
        {children}
      </section>
    );
  }

  if (as === 'div') {
    return (
      <div
        ref={el => {
          resolvedRef.current = el;
        }}
        {...commonProps}
      >
        {children}
      </div>
    );
  }

  return (
    <aside
      ref={el => {
        resolvedRef.current = el;
      }}
      {...commonProps}
    >
      {children}
    </aside>
  );
}
