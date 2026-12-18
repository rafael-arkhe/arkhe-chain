export type AccountLifecycleAction = 'revoke' | 'issue-recovery' | 'approve-recovery';

export function resolveDefaultAccountAction(
  status: string | null | undefined,
  recoveryCount: number,
): AccountLifecycleAction {
  if (status === 'revoked') {
    return recoveryCount > 0 ? 'approve-recovery' : 'issue-recovery';
  }
  return 'revoke';
}
