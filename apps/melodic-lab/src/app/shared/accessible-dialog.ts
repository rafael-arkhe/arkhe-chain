import { DOCUMENT, isPlatformBrowser } from '@angular/common';
import {
  ApplicationRef,
  ComponentRef,
  EnvironmentInjector,
  Injectable,
  InjectionToken,
  PLATFORM_ID,
  Type,
  createComponent,
  createEnvironmentInjector,
  inject,
} from '@angular/core';
import { Observable, Subject } from 'rxjs';

export const NATIVE_DIALOG_DATA = new InjectionToken<unknown>('NATIVE_DIALOG_DATA');

export interface AccessibleDialogOptions<D = unknown> {
  ariaLabelledBy: string;
  ariaDescribedBy?: string;
  data?: D;
  maxWidth?: string;
  width?: string;
  maxHeight?: string;
  panelClass?: string | string[];
  canClose?: () => boolean;
}

export interface NativeDialogCloseOptions {
  force?: boolean;
}

const TABBABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export class NativeDialogRef<R = unknown> {
  private readonly closedSubject = new Subject<R | undefined>();
  private isClosed = false;
  private disposeFn: (() => void) | null = null;
  private closeGuardFn: (() => boolean) | null = null;

  readonly closed: Observable<R | undefined> = this.closedSubject.asObservable();

  setCloseGuard(guard: (() => boolean) | null): void {
    this.closeGuardFn = guard;
  }

  canClose(): boolean {
    return this.closeGuardFn ? this.closeGuardFn() : true;
  }

  /** @internal */
  _attachDispose(dispose: () => void): void {
    this.disposeFn = dispose;
  }

  close(result?: R, options?: NativeDialogCloseOptions): void {
    if (this.isClosed) {
      return;
    }
    if (!options?.force && !this.canClose()) {
      return;
    }
    this.isClosed = true;
    const dispose = this.disposeFn;
    this.disposeFn = null;
    dispose?.();
    this.closedSubject.next(result);
    this.closedSubject.complete();
  }
}

@Injectable({ providedIn: 'root' })
export class NativeDialogService {
  private readonly document = inject(DOCUMENT);
  private readonly platformId = inject(PLATFORM_ID);
  private readonly appRef = inject(ApplicationRef);
  private readonly environmentInjector = inject(EnvironmentInjector);
  private readonly openDialogs = new Set<NativeDialogRef<unknown>>();

  open<T, D = unknown, R = unknown>(
    component: Type<T>,
    options: AccessibleDialogOptions<D>,
  ): NativeDialogRef<R> {
    const dialogRef = new NativeDialogRef<R>();
    if (options.canClose) {
      dialogRef.setCloseGuard(options.canClose);
    }

    if (!isPlatformBrowser(this.platformId)) {
      return dialogRef;
    }

    const previouslyFocused =
      this.document.activeElement instanceof HTMLElement ? this.document.activeElement : null;

    const dialog = this.document.createElement('dialog');
    dialog.classList.add('melodic-dialog');
    const extraPanels = Array.isArray(options.panelClass)
      ? options.panelClass
      : options.panelClass
        ? [options.panelClass]
        : [];
    for (const cls of extraPanels) {
      if (cls) {
        dialog.classList.add(cls);
      }
    }

    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-labelledby', options.ariaLabelledBy);
    if (options.ariaDescribedBy) {
      dialog.setAttribute('aria-describedby', options.ariaDescribedBy);
    }
    dialog.tabIndex = -1;
    dialog.style.width = options.width ?? '100%';
    dialog.style.maxWidth = options.maxWidth ?? '44rem';
    dialog.style.maxHeight = options.maxHeight ?? '90vh';

    const contentHost = this.document.createElement('div');
    contentHost.className = 'melodic-dialog-content';
    dialog.appendChild(contentHost);

    const dialogInjector = createEnvironmentInjector(
      [
        { provide: NativeDialogRef, useValue: dialogRef },
        { provide: NATIVE_DIALOG_DATA, useValue: options.data },
      ],
      this.environmentInjector,
    );

    const componentRef: ComponentRef<T> = createComponent(component, {
      environmentInjector: dialogInjector,
      hostElement: contentHost,
    });

    this.appRef.attachView(componentRef.hostView);
    componentRef.changeDetectorRef.detectChanges();

    const onCancel = (event: Event) => {
      event.preventDefault();
      if (!dialogRef.canClose()) {
        return;
      }
      dialogRef.close();
    };

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        if (!dialogRef.canClose()) {
          return;
        }
        dialogRef.close();
      }
    };

    const onBackdropClick = (event: MouseEvent) => {
      if (event.target === dialog) {
        if (!dialogRef.canClose()) {
          return;
        }
        dialogRef.close();
      }
    };

    dialog.addEventListener('cancel', onCancel);
    dialog.addEventListener('click', onBackdropClick);
    this.document.addEventListener('keydown', onKeyDown);

    dialogRef._attachDispose(() => {
      this.openDialogs.delete(dialogRef as NativeDialogRef<unknown>);
      dialog.removeEventListener('cancel', onCancel);
      dialog.removeEventListener('click', onBackdropClick);
      this.document.removeEventListener('keydown', onKeyDown);

      if (dialog.open && typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }

      this.appRef.detachView(componentRef.hostView);
      componentRef.destroy();
      dialogInjector.destroy();
      dialog.remove();

      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus();
      }
    });

    this.openDialogs.add(dialogRef as NativeDialogRef<unknown>);
    this.document.body.appendChild(dialog);

    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }

    const firstTabbable = contentHost.querySelector<HTMLElement>(TABBABLE_SELECTOR);
    if (firstTabbable) {
      firstTabbable.focus();
    } else {
      dialog.focus();
    }

    return dialogRef;
  }

  closeAll(options?: NativeDialogCloseOptions): void {
    for (const ref of Array.from(this.openDialogs)) {
      ref.close(undefined, options);
    }
  }
}
