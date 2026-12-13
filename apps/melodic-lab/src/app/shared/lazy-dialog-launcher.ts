import {
  DestroyRef,
  EnvironmentInjector,
  Type,
  createEnvironmentInjector,
  importProvidersFrom,
} from '@angular/core';
import { Dialog, DialogModule, DialogRef } from '@angular/cdk/dialog';
import { AccessibleDialogOptions, createAccessibleDialogConfig } from './accessible-dialog';

const dialogInjectors = new WeakMap<EnvironmentInjector, EnvironmentInjector>();

function getDialogService(parentInjector: EnvironmentInjector): Dialog {
  let childInjector = dialogInjectors.get(parentInjector);
  if (!childInjector) {
    childInjector = createEnvironmentInjector(
      [importProvidersFrom(DialogModule)],
      parentInjector,
    );
    dialogInjectors.set(parentInjector, childInjector);
    parentInjector.get(DestroyRef).onDestroy(() => {
      const injector = dialogInjectors.get(parentInjector);
      if (!injector) return;
      dialogInjectors.delete(parentInjector);
      try {
        injector.get(Dialog).closeAll();
      } catch {
        // Ignore teardown errors when injector is already destroyed.
      }
      injector.destroy();
    });
  }
  return childInjector.get(Dialog);
}

export function openLazyDialog<R = void, D = unknown>(
  parentInjector: EnvironmentInjector,
  component: Type<unknown>,
  options: AccessibleDialogOptions<D>,
): DialogRef<R, unknown> {
  const dialog = getDialogService(parentInjector);
  return dialog.open<R, D>(component, createAccessibleDialogConfig<D, DialogRef<R, unknown>>(options));
}
