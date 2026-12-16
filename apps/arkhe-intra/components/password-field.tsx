'use client';

import type { InputHTMLAttributes } from 'react';

export interface PasswordFieldProps {
  readonly id: string;
  readonly label: string;
  readonly inputProps?: Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'type'>;
  readonly showLabel?: string;
  readonly hideLabel?: string;
  readonly iconSize?: number;
  readonly className?: string;
}

export function PasswordField(_props: PasswordFieldProps) {
  return null;
}
