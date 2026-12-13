'use client';
import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import { useFocusRestoration } from '@arkhe/design-system';

export function BenchModal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const element = dialog.current;
    previousFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (element && !element.open) {
      element.showModal();
    }
    return () => {
      if (element?.open) {
        element.close();
      }
      const trigger = previousFocus.current;
      previousFocus.current = null;
      if (trigger && trigger.isConnected) {
        trigger.focus();
      }
    };
  }, []);
  return <dialog ref={dialog} className="bench-dialog" aria-labelledby="bench-dialog-title" onCancel={event => { event.preventDefault(); onClose(); }} onClick={event => { if (event.target === event.currentTarget) onClose(); }}>
    <header>
      <h2 id="bench-dialog-title">{title}</h2>
      <button type="button" className="icon-button" aria-label="Fechar" onClick={onClose}><X size={18} /></button>
    </header>
    {children}
  </dialog>;
}
