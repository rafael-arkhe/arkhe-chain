import type { DialogConfig } from '@angular/cdk/dialog';

export interface AccessibleDialogOptions<D = unknown> {
  ariaLabelledBy: string;
  ariaDescribedBy?: string;
  data?: D;
  maxWidth?: string;
  width?: string;
  maxHeight?: string;
  panelClass?: string | string[];
}

export function createAccessibleDialogConfig<D = unknown, R = unknown>(
  options: AccessibleDialogOptions<D>,
): DialogConfig<D, R> {
  const extraPanels = Array.isArray(options.panelClass)
    ? options.panelClass
    : options.panelClass
      ? [options.panelClass]
      : [];

  return {
    role: 'dialog',
    ariaModal: true,
    ariaLabelledBy: options.ariaLabelledBy,
    ariaDescribedBy: options.ariaDescribedBy,
    hasBackdrop: true,
    disableClose: false,
    autoFocus: 'first-tabbable',
    restoreFocus: true,
    backdropClass: ['melodic-dialog-backdrop'],
    panelClass: ['melodic-dialog-panel', ...extraPanels],
    width: options.width ?? '100%',
    maxWidth: options.maxWidth ?? '44rem',
    maxHeight: options.maxHeight ?? '90vh',
    data: options.data,
  };
}
