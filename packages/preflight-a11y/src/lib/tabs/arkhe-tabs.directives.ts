import {FocusKeyManager, FocusableOption} from '@angular/cdk/a11y';
import {isPlatformBrowser} from '@angular/common';
import {
  DestroyRef,
  Directive,
  ElementRef,
  PLATFORM_ID,
  computed,
  contentChildren,
  effect,
  forwardRef,
  inject,
  input,
  output,
} from '@angular/core';

let nextTabListId = 0;

/**
 * Resolve o próximo índice de foco para uma lista horizontal de abas ARIA
 * seguindo WCAG 2.2 (G202, G90): ArrowRight, ArrowLeft, Home e End com wrap-around.
 */
export function resolveArkheTabKeyIndex(
  currentIndex: number,
  key: string,
  itemCount: number,
): number {
  if (itemCount <= 0) {
    return -1;
  }
  const normalizedCurrent =
    currentIndex >= 0 && currentIndex < itemCount ? currentIndex : 0;
  switch (key) {
    case 'ArrowRight':
      return (normalizedCurrent + 1) % itemCount;
    case 'ArrowLeft':
      return (normalizedCurrent - 1 + itemCount) % itemCount;
    case 'Home':
      return 0;
    case 'End':
      return itemCount - 1;
    default:
      return -1;
  }
}

export function buildArkheTabId(prefix: string, value: string): string {
  return `${prefix}-tab-${value}`;
}

export function buildArkheTabPanelId(prefix: string, value: string): string {
  return `${prefix}-panel-${value}`;
}

@Directive({
  selector: '[arkheTabList]',
  exportAs: 'arkheTabList',
  standalone: true,
  host: {
    role: 'tablist',
    '(keydown)': 'onKeydown($event)',
  },
})
export class ArkheTabListDirective {
  readonly activeTab = input.required<string>();
  readonly idPrefix = input<string | null>(null);
  readonly activeTabChange = output<string>();

  readonly tabs = contentChildren<ArkheTabDirective>(forwardRef(() => ArkheTabDirective));

  private readonly platformId = inject(PLATFORM_ID);
  private readonly destroyRef = inject(DestroyRef);
  private readonly fallbackPrefix = `arkhe-tabs-${++nextTabListId}`;
  private keyManager: FocusKeyManager<ArkheTabDirective> | null = null;

  readonly resolvedPrefix = computed(() => this.idPrefix() || this.fallbackPrefix);

  constructor() {
    effect(() => {
      const currentTabs = this.tabs();
      const activeValue = this.activeTab();

      this.keyManager?.destroy();
      if (currentTabs.length === 0) {
        this.keyManager = null;
        return;
      }

      const manager = new FocusKeyManager(currentTabs)
        .withHorizontalOrientation('ltr')
        .withVerticalOrientation(false)
        .withWrap()
        .withHomeAndEnd();

      const activeIndex = currentTabs.findIndex(tab => tab.value() === activeValue);
      if (activeIndex >= 0) {
        manager.updateActiveItem(activeIndex);
      }

      this.keyManager = manager;
    });

    this.destroyRef.onDestroy(() => {
      this.keyManager?.destroy();
      this.keyManager = null;
    });
  }

  tabId(value: string): string {
    return buildArkheTabId(this.resolvedPrefix(), value);
  }

  panelId(value: string): string {
    return buildArkheTabPanelId(this.resolvedPrefix(), value);
  }

  selectTab(value: string, options?: {focus?: boolean}): void {
    const currentTabs = this.tabs();
    const index = currentTabs.findIndex(tab => tab.value() === value);
    if (index < 0) {
      return;
    }
    const targetTab = currentTabs[index];
    if (targetTab.disabled) {
      return;
    }

    if (this.keyManager) {
      if (options?.focus && isPlatformBrowser(this.platformId)) {
        this.keyManager.setActiveItem(index);
      } else {
        this.keyManager.updateActiveItem(index);
      }
    }

    if (this.activeTab() !== value) {
      this.activeTabChange.emit(value);
    }
  }

  onKeydown(event: KeyboardEvent): void {
    const currentTabs = this.tabs();
    if (currentTabs.length === 0 || !this.keyManager) {
      return;
    }

    const activeIndex = currentTabs.findIndex(tab => tab.value() === this.activeTab());
    const nextIndex = resolveArkheTabKeyIndex(activeIndex, event.key, currentTabs.length);
    if (nextIndex < 0) {
      return;
    }

    event.preventDefault();

    // Avança pulando eventuais abas desabilitadas
    let resolvedIndex = nextIndex;
    const step = event.key === 'ArrowLeft' || event.key === 'End' ? -1 : 1;
    for (let attempts = 0; attempts < currentTabs.length; attempts++) {
      if (!currentTabs[resolvedIndex]?.disabled) {
        break;
      }
      resolvedIndex = (resolvedIndex + step + currentTabs.length) % currentTabs.length;
    }

    const nextTab = currentTabs[resolvedIndex];
    if (!nextTab || nextTab.disabled) {
      return;
    }

    if (isPlatformBrowser(this.platformId)) {
      this.keyManager.setActiveItem(resolvedIndex);
    } else {
      this.keyManager.updateActiveItem(resolvedIndex);
    }

    const nextValue = nextTab.value();
    if (this.activeTab() !== nextValue) {
      this.activeTabChange.emit(nextValue);
    }
  }
}

@Directive({
  selector: '[arkheTab]',
  standalone: true,
  host: {
    role: 'tab',
    '[id]': 'resolvedId()',
    '[attr.aria-selected]': 'isSelected() ? "true" : "false"',
    '[attr.aria-controls]': 'resolvedControls()',
    '[attr.tabindex]': 'tabIndex()',
    '(click)': 'onClick()',
  },
})
export class ArkheTabDirective implements FocusableOption {
  readonly value = input.required<string>({alias: 'arkheTab'});
  readonly tabDisabled = input<boolean>(false, {alias: 'arkheTabDisabled'});

  get disabled(): boolean {
    return this.tabDisabled();
  }

  private readonly tabList = inject(ArkheTabListDirective);
  private readonly elementRef = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly platformId = inject(PLATFORM_ID);

  readonly isSelected = computed(() => this.tabList.activeTab() === this.value());
  readonly resolvedId = computed(() => this.tabList.tabId(this.value()));
  readonly resolvedControls = computed(() => this.tabList.panelId(this.value()));
  readonly tabIndex = computed(() => (this.isSelected() ? 0 : -1));

  focus(): void {
    if (isPlatformBrowser(this.platformId)) {
      this.elementRef.nativeElement.focus();
    }
  }

  onClick(): void {
    this.tabList.selectTab(this.value());
  }
}

@Directive({
  selector: '[arkheTabPanel]',
  standalone: true,
  host: {
    role: 'tabpanel',
    '[id]': 'resolvedId()',
    '[attr.aria-labelledby]': 'resolvedLabelledBy()',
  },
})
export class ArkheTabPanelDirective {
  readonly value = input.required<string>({alias: 'arkheTabPanel'});
  readonly tabList = input<ArkheTabListDirective | null>(null);
  readonly idPrefix = input<string | null>(null);

  readonly resolvedId = computed(() => {
    const list = this.tabList();
    if (list) {
      return list.panelId(this.value());
    }
    return buildArkheTabPanelId(this.idPrefix() || 'arkhe-tabs', this.value());
  });

  readonly resolvedLabelledBy = computed(() => {
    const list = this.tabList();
    if (list) {
      return list.tabId(this.value());
    }
    return buildArkheTabId(this.idPrefix() || 'arkhe-tabs', this.value());
  });
}

export const ARKHE_TABS_DIRECTIVES = [
  ArkheTabListDirective,
  ArkheTabDirective,
  ArkheTabPanelDirective,
] as const;
