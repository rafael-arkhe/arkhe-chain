'use client';

import { useState, type InputHTMLAttributes } from 'react';
import { Eye, EyeOff } from 'lucide-react';

export interface PasswordFieldProps {
  readonly id: string;
  readonly label: string;
  readonly inputProps?: Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'type'>;
  readonly showLabel?: string;
  readonly hideLabel?: string;
  readonly iconSize?: number;
  readonly className?: string;
}

/**
 * Campo de senha acessível com rótulo explícito irmão (WCAG 2.2 SC 1.3.1 / H44)
 * e botão de alternância de visibilidade fora do elemento `<label>` (SC 4.1.2).
 */
export function PasswordField({
  id,
  label,
  inputProps,
  showLabel = 'Mostrar senha',
  hideLabel = 'Ocultar senha',
  iconSize = 18,
  className,
}: PasswordFieldProps) {
  const [visible, setVisible] = useState(false);
  const groupClassName = className ? `password-field-group ${className}` : 'password-field-group';

  return (
    <div className={groupClassName}>
      <label htmlFor={id}>{label}</label>
      <div className="password-field">
        <input id={id} type={visible ? 'text' : 'password'} {...inputProps} />
        <button
          type="button"
          className="password-toggle"
          aria-label={visible ? hideLabel : showLabel}
          aria-pressed={visible}
          onClick={() => setVisible(current => !current)}
        >
          {visible ? (
            <EyeOff size={iconSize} aria-hidden="true" />
          ) : (
            <Eye size={iconSize} aria-hidden="true" />
          )}
        </button>
      </div>
    </div>
  );
}
