'use client';

import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Check } from 'lucide-react';

export interface MenuButtonItem<T extends string = string> {
  id: T;
  label: string;
  subtitle?: string;
}

export interface MenuButtonProps<T extends string = string> {
  items: readonly MenuButtonItem<T>[];
  selectedId: T;
  onSelect: (id: T) => void;
  triggerAriaLabel: string;
  menuAriaLabel: string;
  renderTriggerContent: (open: boolean) => ReactNode;
  className?: string;
  triggerClassName?: string;
  menuClassName?: string;
  itemClassName?: string;
  selectedItemClassName?: string;
  optionDataAttribute?: string;
  resetKey?: string;
}

/**
 * Pure helper computing the next roving-tabIndex position inside a menu.
 * Returns -1 when the key is not a menu navigation key or the list is empty.
 */
export function resolveMenuFocusIndex(
  currentIndex: number,
  key: string,
  itemCount: number,
): number {
  if (itemCount <= 0) return -1;
  switch (key) {
    case 'ArrowDown':
      return (currentIndex + 1 + itemCount) % itemCount;
    case 'ArrowUp':
      return (currentIndex - 1 + itemCount) % itemCount;
    case 'Home':
      return 0;
    case 'End':
      return itemCount - 1;
    default:
      return -1;
  }
}

export function MenuButton<T extends string = string>({
  items,
  selectedId,
  onSelect,
  triggerAriaLabel,
  menuAriaLabel,
  renderTriggerContent,
  className = '',
  triggerClassName = '',
  menuClassName = '',
  itemClassName = '',
  selectedItemClassName = 'selected',
  optionDataAttribute = 'data-menu-option',
  resetKey,
}: MenuButtonProps<T>) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(() => {
    const idx = items.findIndex(item => item.id === selectedId);
    return idx >= 0 ? idx : 0;
  });

  const menuId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const pendingFocusIndex = useRef<number | null>(null);

  const selectedIndex = Math.max(
    0,
    items.findIndex(item => item.id === selectedId),
  );

  // Close menu when route or external resetKey changes
  useEffect(() => {
    setOpen(false);
  }, [resetKey]);

  // Focus the targeted menuitemradio once the menu opens
  useEffect(() => {
    if (!open || pendingFocusIndex.current === null) return;
    const targetIndex = pendingFocusIndex.current;
    pendingFocusIndex.current = null;
    itemRefs.current[targetIndex]?.focus();
  }, [open]);

  // Dismiss on outside pointer click
  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    window.addEventListener('mousedown', onPointerDown);
    return () => window.removeEventListener('mousedown', onPointerDown);
  }, [open]);

  function openMenuAt(index: number) {
    const clamped = Math.max(0, Math.min(index, items.length - 1));
    setActiveIndex(clamped);
    pendingFocusIndex.current = clamped;
    setOpen(true);
  }

  function closeMenu(restoreFocus: boolean) {
    setOpen(false);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  }

  function handleTriggerClick() {
    if (open) {
      closeMenu(false);
    } else {
      openMenuAt(selectedIndex);
    }
  }

  function handleTriggerKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      openMenuAt(0);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      openMenuAt(items.length - 1);
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (open) {
        closeMenu(true);
      } else {
        openMenuAt(selectedIndex);
      }
    } else if (event.key === 'Escape' && open) {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
    }
  }

  function handleMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
      return;
    }

    if (event.key === 'Tab') {
      closeMenu(false);
      return;
    }

    const nextIndex = resolveMenuFocusIndex(activeIndex, event.key, items.length);
    if (nextIndex >= 0) {
      event.preventDefault();
      setActiveIndex(nextIndex);
      itemRefs.current[nextIndex]?.focus();
    }
  }

  function handleItemSelect(id: T) {
    closeMenu(true);
    onSelect(id);
  }

  return (
    <div className={className} ref={rootRef}>
      <button
        ref={triggerRef}
        type="button"
        className={triggerClassName}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={triggerAriaLabel}
        onClick={handleTriggerClick}
        onKeyDown={handleTriggerKeyDown}
      >
        {renderTriggerContent(open)}
      </button>
      {open ? (
        <div
          id={menuId}
          className={menuClassName}
          role="menu"
          aria-label={menuAriaLabel}
          onKeyDown={handleMenuKeyDown}
        >
          {items.map((item, index) => {
            const selected = item.id === selectedId;
            const itemClasses = selected
              ? `${itemClassName} ${selectedItemClassName}`.trim()
              : itemClassName;
            return (
              <button
                key={item.id}
                ref={element => {
                  itemRefs.current[index] = element;
                }}
                type="button"
                role="menuitemradio"
                aria-checked={selected}
                tabIndex={index === activeIndex ? 0 : -1}
                className={itemClasses}
                {...{ [optionDataAttribute]: item.id }}
                onFocus={() => setActiveIndex(index)}
                onClick={() => handleItemSelect(item.id)}
                onKeyDown={event => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    handleItemSelect(item.id);
                  }
                }}
              >
                <span>
                  <strong>{item.label}</strong>
                  {item.subtitle ? <small>{item.subtitle}</small> : null}
                </span>
                {selected ? <Check size={16} aria-hidden="true" /> : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
