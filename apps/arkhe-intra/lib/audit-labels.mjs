/**
 * Canonical Portuguese (pt-BR) labels for every audit action emitted via
 * appendEvent() across apps/arkhe-intra/lib/.
 * Shared between server-side search/CSV export and the /auditoria client UI.
 *
 * @type {Record<string, string>}
 */
export const AUDIT_ACTION_LABELS = Object.freeze({
  // Document lifecycle
  created: 'Minuta criada',
  edited: 'Rascunho editado',
  submit: 'Enviado à revisão',
  review: 'Revisão assinada',
  approve: 'Aprovação assinada',
  request_changes: 'Ajustes solicitados',
  'anchor-intent': 'Ancoragem iniciada',
  published: 'Documento publicado',
  'audit-exported': 'Auditoria exportada',

  // Native drafts
  'native-draft-pending': 'Rascunho nativo pendente',
  'native-draft-recorded': 'Rascunho nativo registrado',

  // Credentials & invitations
  'credential-invited': 'Convite de credencial',
  'credential-invitation-revoked': 'Convite revogado',
  'credential-requested': 'Credencial solicitada',
  'credential-approved': 'Credencial ativada',
  'credential-rejected': 'Credencial rejeitada',

  // Account lifecycle
  'account-revoked': 'Conta revogada',
  'account-recovered': 'Conta recuperada',
  'account-role-changed': 'Papel alterado',
  'account-recovery-issued': 'Recuperação emitida',
  'account-recovery-requested': 'Recuperação solicitada',

  // Authentication 2FA & security alerts
  'security-totp-setup-started': 'Configuração de 2FA (TOTP) iniciada',
  'security-totp-enabled': 'Autenticação 2FA (TOTP) ativada',
  'security-totp-disabled': 'Autenticação 2FA (TOTP) desativada',
  'security-suspicious-activity': 'Alerta de atividade suspeita',

  // API keys
  'api-key-created': 'Chave de API criada',
  'api-key-rotated': 'Chave de API rotacionada',
  'api-key-revoked': 'Chave de API revogada',
  'api-key-sync-rollback': 'Rollback de sincronização de chave de API',
  'api-key-rotate-sync-rollback': 'Rollback de sincronização na rotação de chave de API',

  // Enterprise & Pix
  'pix-receipt-evaluated': 'Recibo Pix avaliado',
  'enterprise-profile-confirmed': 'Perfil corporativo confirmado',
  'enterprise-representation-declared': 'Representação declarada',
  'enterprise-representation-verified': 'Representação verificada',

  // Development & preview
  development_started: 'Desenvolvimento iniciado',
  development_finished: 'Testes concluídos',
  development_halted: 'Desenvolvimento interrompido',
  development_approved: 'Exportação aprovada',
  development_rejected: 'Proposta rejeitada',
  preview_admitted: 'Prévia admitida',

  // USF P7
  usf_snapshot_access_denied: 'Acesso negado ao snapshot USF P7',
  usf_submission_rejected: 'Submissão USF rejeitada (fail-closed / τ inválido)',
  usf_submission_accepted: 'Submissão USF aceita com assinatura backend de τ',

  // Evaluations
  evaluation_baseline_frozen: 'Baseline congelado',
  evaluation_baseline_measured: 'Baseline medido',
  evaluation_baseline_replayed: 'Baseline reproduzido',
  evaluation_cycle_measured: 'Capacidades comparadas',
  evaluation_promote: 'Candidato promovido no estudo',
  evaluation_rollback: 'Rollback do estudo',

  // Roleplay N1
  roleplay_n1_manifest_registered: 'Manifesto de roleplay N1 registrado',
  roleplay_n1_receipt_issued: 'Recibo de roleplay N1 emitido',
});

/**
 * Returns the localized pt-BR label for an audit action key.
 * @param {string} action
 * @returns {string}
 */
export function auditActionLabel(action) {
  return AUDIT_ACTION_LABELS[action] || action;
}

/**
 * Finds all canonical action keys whose localized pt-BR label matches a query substring.
 * @param {string} query
 * @returns {string[]}
 */
export function matchingActionsForLabel(query) {
  const needle = String(query || '').trim().toLocaleLowerCase('pt-BR');
  if (!needle) return [];
  const matches = [];
  for (const [key, label] of Object.entries(AUDIT_ACTION_LABELS)) {
    if (label.toLocaleLowerCase('pt-BR').includes(needle)) {
      matches.push(key);
    }
  }
  return matches;
}
