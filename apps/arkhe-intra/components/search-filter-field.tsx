'use client';

import type { InputHTMLAttributes } from 'react';

export interface SearchFilterFieldProps {
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly ariaLabel: string;
  readonly placeholder?: string;
  readonly clearLabel?: string;
  readonly className?: string;
  readonly searchIconSize?: number;
  readonly clearIconSize?: number;
  readonly id?: string;
  readonly name?: string;
  readonly inputProps?: Omit<
    InputHTMLAttributes<HTMLInputElement>,
    'value' | 'onChange' | 'aria-label' | 'placeholder' | 'id' | 'name'
  >;
}

export function SearchFilterField(_props: SearchFilterFieldProps) {
  return null;
}
