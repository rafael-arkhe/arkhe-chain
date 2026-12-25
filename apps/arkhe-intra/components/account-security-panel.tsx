'use client';

import type { TotpStatus } from '@/lib/types';

export interface AccountSecurityPanelProps {
  /** Limite máximo de alertas recentes exibidos no painel (padrão: 10). */
  readonly alertsLimit?: number;
  /** Callback opcional acionado após alteração bem-sucedida do estado de 2FA. */
  readonly onSecurityMutated?: () => void | Promise<void>;
}

export type TotpBadgeStatus = 'loading' | 'error' | 'enabled' | 'disabled';

export type TotpBadgeState = {
  readonly status: TotpBadgeStatus;
  readonly label: string;
  readonly className: string;
};

export type TotpQueryStateSnapshot = {
  readonly isPending: boolean;
  readonly isError: boolean;
  readonly data?: Pick<TotpStatus, 'enabled'> | null;
};

/**
 * Resolve o estado do selo de 2FA de forma fail-closed:
 * enquanto a consulta estiver pendente, em erro ou sem dados válidos,
 * nunca declara "2FA inativo" nem "2FA ativo".
 */
export function resolveTotpBadgeState(query: TotpQueryStateSnapshot): TotpBadgeState {
  if (query.isPending) {
    return {
      status: 'loading',
      label: 'Verificando 2FA…',
      className: 'credential-status neutral',
    };
  }
  if (query.isError || !query.data) {
    return {
      status: 'error',
      label: 'Status 2FA indisponível',
      className: 'credential-status rejected',
    };
  }
  if (query.data.enabled) {
    return {
      status: 'enabled',
      label: '2FA ativo',
      className: 'credential-status active',
    };
  }
  return {
    status: 'disabled',
    label: '2FA inativo',
    className: 'credential-status neutral',
  };
}

export function AccountSecurityPanel(_props: AccountSecurityPanelProps) {
  return null;
}
