export type MemberAccountStatus = 'active' | 'revoked';

export type MemberAccountAction = 'revoke' | 'issue-recovery' | 'approve-recovery';

export type DestructiveConfirmKind = 'revoke-invitation' | 'reject-activation';

export type PendingDestructiveConfirm = {
  kind: DestructiveConfirmKind;
  id: string;
  label: string;
};

/**
 * Resolve a ação padrão de ciclo de vida para o seletor do painel de membro.
 * Contas revogadas não podem ser revogadas novamente (HTTP 409) e iniciam em
 * aprovação de recuperação quando há solicitações pendentes, ou emissão de código caso contrário.
 */
export function resolveDefaultAccountAction(
  status: MemberAccountStatus,
  recoveryCount: number,
): MemberAccountAction {
  if (status === 'revoked') {
    return recoveryCount > 0 ? 'approve-recovery' : 'issue-recovery';
  }
  return 'revoke';
}

export function armDestructiveConfirm(
  kind: DestructiveConfirmKind,
  id: string,
  label: string,
): PendingDestructiveConfirm {
  return { kind, id, label };
}

export function isConfirmArmed(
  pending: PendingDestructiveConfirm | null,
  kind: DestructiveConfirmKind,
  id: string,
): boolean {
  return pending !== null && pending.kind === kind && pending.id === id;
}

export function disarmDestructiveConfirm(): null {
  return null;
}

export function describePendingConfirm(
  pending: PendingDestructiveConfirm | null,
): string {
  if (!pending) return '';
  if (pending.kind === 'revoke-invitation') {
    return `Confirme a revogação do convite para ${pending.label}. Pressione Confirmar ou Escape para cancelar.`;
  }
  return `Confirme a rejeição da solicitação de ${pending.label}. Pressione Confirmar ou Escape para cancelar.`;
}
