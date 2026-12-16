'use client';

import { useRef, type InputHTMLAttributes } from 'react';
import { Search, X } from 'lucide-react';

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

/**
 * Campo de filtro de busca acessível sem `<label>` aninhando controles (WCAG 2.2 G115 / ARIA14).
 * Restaura o foco no campo de texto ao acionar o botão de limpeza.
 */
export function SearchFilterField({
  value,
  onChange,
  ariaLabel,
  placeholder,
  clearLabel = 'Limpar busca',
  className,
  searchIconSize = 18,
  clearIconSize = 16,
  id,
  name,
  inputProps,
}: SearchFilterFieldProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const containerClassName = className ? `filter ${className}` : 'filter';

  return (
    <div className={containerClassName}>
      <Search size={searchIconSize} aria-hidden="true" />
      <input
        ref={inputRef}
        id={id}
        name={name}
        aria-label={ariaLabel}
        placeholder={placeholder}
        value={value}
        onChange={event => onChange(event.target.value)}
        {...inputProps}
      />
      {value ? (
        <button
          type="button"
          className="clear-filter"
          aria-label={clearLabel}
          onClick={() => {
            onChange('');
            inputRef.current?.focus();
          }}
        >
          <X size={clearIconSize} aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}
