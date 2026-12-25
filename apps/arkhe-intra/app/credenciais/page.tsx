'use client';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import * as Tabs from '@radix-ui/react-tabs';
import { AccountManagement, type RoleChangePrefill } from '@/components/account-management';
import { ApiKeysTab } from '@/components/api-keys-tab';
import { ApiTokensPanel } from '@/components/api-tokens-panel';
import { ConfirmDialog } from '@/components/confirm-dialog';
import {
  PemKeyFileInput,
  withValidatedPemKey,
  type PemKeyFileInputHandle,
} from '@/components/pem-key-file-input';
import { Suspense, useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  CheckCircle2,
  Clock3,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Mail,
  ShieldCheck,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react';
import {
  api,
  buildInviteRegistrationLink,
  formatUiError,
  resolveCredentialsTab,
  resolveTotpSectionState,
  signLocally,
  type CredentialsTab,
} from '@/lib/client';
import type {
  SuspiciousActivityAlert,
  TotpSetupPayload,
  TotpStatus,
  User,
} from '@/lib/types';
import {
  CopyButton,
  Digest,
  Empty,
  LoadingCards,
  Notice,
  PageTitle,
  QueryPanelState,
} from '@/components/ui';

type RequestRow = {
  id: string;
  name: string;
  email: string;
  role: 'author' | 'reviewer';
  publicKey: string;
  fingerprint: string;
  createdAt: string;
  status: 'pending' | 'approved' | 'rejected';
  reviewedAt: string | null;
};
type InvitationRow = {
  id: string;
  email: string;
  role: 'author' | 'reviewer' | string;
  createdAt: string;
  expiresAt: number;
  consumedAt: string | null;
  revokedAt: string | null;
  status: 'pending' | 'consumed' | 'revoked' | 'expired';
};
type Overview = { requests: RequestRow[]; invitations: InvitationRow[] };
type Invitation = { id?: string; token: string; email: string; role: string; expiresAt: string };
type CurrentCredential = User & { fingerprint: string; status: 'active' };
type CredentialsConfirmAction =
  | { kind: 'revoke-invitation'; id: string; email: string; role: string }
  | {
      kind: 'reject-activation';
      id: string;
      name: string;
      email: string;
      role: 'author' | 'reviewer';
    };

function formatInviteValidity(row: InvitationRow) {
  if (row.status === 'consumed' && row.consumedAt) {
    return `Utilizado em ${new Date(row.consumedAt).toLocaleDateString('pt-BR')}`;
  }
  if (row.status === 'revoked') {
    return row.revokedAt ? `Revogado em ${new Date(row.revokedAt).toLocaleDateString('pt-BR')}` : '—';
  }
  if (row.status === 'pending' && row.expiresAt > 0) {
    return `Válido até ${new Date(row.expiresAt).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`;
  }
  return row.expiresAt > 0
    ? `Expirado em ${new Date(row.expiresAt).toLocaleDateString('pt-BR')}`
    : 'Expirado / substituído';
}

function inviteStatusLabel(status: InvitationRow['status']) {
  if (status === 'pending') return 'Pendente';
  if (status === 'consumed') return 'Consumido';
  if (status === 'revoked') return 'Revogado';
  return 'Expirado';
}

function inviteStatusClass(status: InvitationRow['status']) {
  if (status === 'pending') return 'credential-status pending';
  if (status === 'consumed') return 'credential-status active';
  if (status === 'revoked') return 'credential-status neutral';
  return 'credential-status rejected';
}

const ALERT_KIND_LABELS: Readonly<Record<string, string>> = {
  consecutive_auth_failures: 'Falhas consecutivas de autenticação',
  totp_replay_attempt: 'Tentativa de reutilização de código TOTP',
  new_ip_or_user_agent: 'Novo endereço IP ou dispositivo',
  anomalous_login_time: 'Login em horário anômalo',
  anomalous_origin: 'Origem de autenticação não reconhecida',
};

function alertSeverityLabel(severity: SuspiciousActivityAlert['severity']) {
  if (severity === 'high') return 'Alta';
  if (severity === 'medium') return 'Média';
  return 'Baixa';
}

function alertSeverityClass(severity: SuspiciousActivityAlert['severity']) {
  if (severity === 'high') return 'credential-status rejected';
  if (severity === 'medium') return 'credential-status pending';
  return 'credential-status neutral';
}

function CredentialsContent() {
  const client = useQueryClient();
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const [activeTab, setActiveTab] = useState<CredentialsTab>(() =>
    resolveCredentialsTab(searchParams.get('tab')),
  );
  const inviteFormRef = useRef<HTMLElement | null>(null);
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const current = useQuery({
    queryKey: ['credential-me'],
    queryFn: () => api<CurrentCredential>('credentials/me'),
  });
  const totpStatus = useQuery({
    queryKey: ['security-totp'],
    queryFn: () => api<TotpStatus>('security/totp'),
  });
  const securityAlerts = useQuery({
    queryKey: ['security-alerts'],
    queryFn: () => api<{ alerts: SuspiciousActivityAlert[] }>('security/alerts?limit=10'),
  });
  const totpState = resolveTotpSectionState({
    isPending: totpStatus.isPending,
    error: totpStatus.error,
    enabled: totpStatus.data?.enabled,
  });
  const [totpSetup, setTotpSetup] = useState<TotpSetupPayload | null>(null);
  const [totpCodeInput, setTotpCodeInput] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [securityBusy, setSecurityBusy] = useState(false);
  const [securityError, setSecurityError] = useState('');
  const [securitySuccess, setSecuritySuccess] = useState('');
  const owner = user.data?.role === 'owner';
  const overview = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api<Overview>('credentials'),
    enabled: owner,
  });
  const [invite, setInvite] = useState<Invitation | null>(null),
    [sessionInviteTokens, setSessionInviteTokens] = useState<Record<string, string>>({}),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [success, setSuccess] = useState('');

  useEffect(() => {
    const nextTab = resolveCredentialsTab(searchParams.get('tab'));
    setActiveTab(prev => (prev === nextTab ? prev : nextTab));
  }, [searchParams]);

  function handleTabChange(value: string) {
    const nextTab = resolveCredentialsTab(value);
    setActiveTab(nextTab);
    const params = new URLSearchParams(searchParams.toString());
    if (nextTab === 'human') {
      params.delete('tab');
    } else {
      params.set('tab', nextTab);
    }
    const query = params.toString();
    const targetPath = pathname || '/credenciais';
    router.replace(query ? `${targetPath}?${query}` : targetPath, { scroll: false });
  }
  const [inviteEmail, setInviteEmail] = useState(''),
    [inviteRole, setInviteRole] = useState<'author' | 'reviewer'>('author');
  const [reinviteGuide, setReinviteGuide] = useState<RoleChangePrefill | null>(null);
  const [selected, setSelected] = useState('');
  const [showInvite, setShowInvite] = useState(false);
  const [confirmAction, setConfirmAction] = useState<CredentialsConfirmAction | null>(null);
  const [confirmError, setConfirmError] = useState('');
  const confirmTriggerRef = useRef<HTMLButtonElement | null>(null);
  const confirmFallbackRef = useRef<HTMLElement | null>(null);
  const invitationsHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const activationsHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const governanceKeyInputRef = useRef<PemKeyFileInputHandle | null>(null);
  const pending = overview.data?.requests.filter(row => row.status === 'pending') || [];
  const invitations = overview.data?.invitations || [];
  const reviewing = pending.find(row => row.id === selected);

  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['credentials'] }),
      client.invalidateQueries({ queryKey: ['accounts'] }),
      client.invalidateQueries({ queryKey: ['team'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
      client.invalidateQueries({ queryKey: ['dashboard'] }),
    ]);
  }

  async function operation(task: () => Promise<void>) {
    setBusy(true);
    setError('');
    setSuccess('');
    try {
      await task();
      await refresh();
    } catch (err) {
      setError(formatUiError(err, 'Não foi possível concluir a operação de credenciais.'));
    } finally {
      setBusy(false);
    }
  }

  function handleReinviteRoleChange(prefill: RoleChangePrefill) {
    setInviteEmail(prefill.email);
    setInviteRole(prefill.targetRole);
    setReinviteGuide(prefill);
    setError('');
    setSuccess('');
  }

  async function executeConfirmAction() {
    if (!confirmAction) return;
    setBusy(true);
    setConfirmError('');
    try {
      if (confirmAction.kind === 'revoke-invitation') {
        await api(`credentials/invitations/${confirmAction.id}`, undefined, 'DELETE');
        setSessionInviteTokens(prev => {
          if (!(confirmAction.id in prev)) return prev;
          const next = { ...prev };
          delete next[confirmAction.id];
          return next;
        });
        if (invite?.id === confirmAction.id) {
          setInvite(null);
        }
        setSuccess(
          `Convite para ${confirmAction.email} revogado. O código anterior foi invalidado.`,
        );
      } else {
        await api(`credentials/requests/${confirmAction.id}/reject`, {});
        setSelected('');
        setSuccess('Solicitação rejeitada. Nenhum acesso foi concedido.');
      }
      setConfirmAction(null);
      await refresh();
    } catch (err) {
      setConfirmError(formatUiError(err, 'Não foi possível concluir a ação selecionada.'));
    } finally {
      setBusy(false);
    }
  }

  async function refreshSecurity() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['security-totp'] }),
      client.invalidateQueries({ queryKey: ['security-alerts'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
    ]);
  }

  async function startTotpSetup() {
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      const payload = await api<TotpSetupPayload>('security/totp/setup', {});
      setTotpSetup(payload);
      setTotpCodeInput('');
      setSecuritySuccess(
        'Segredo 2FA (TOTP) gerado. Cadastre-o no seu aplicativo autenticador e informe o código para ativar.',
      );
      await refreshSecurity();
    } catch (err) {
      setSecurityError(formatUiError(err, 'Não foi possível iniciar a configuração do 2FA. Tente novamente.'));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function enableTotp(event: React.FormEvent) {
    event.preventDefault();
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      await api<TotpStatus>('security/totp/enable', { code: totpCodeInput });
      setTotpSetup(null);
      setTotpCodeInput('');
      setSecuritySuccess('Autenticação em dois fatores (2FA TOTP) ativada com sucesso.');
      await refreshSecurity();
    } catch (err) {
      setSecurityError(formatUiError(err, 'Não foi possível ativar o 2FA. Tente novamente.'));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleDisableTotp(event: React.FormEvent) {
    event.preventDefault();
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      await api<TotpStatus>('security/totp/disable', { code: totpDisableCode });
      setTotpDisableCode('');
      setSecuritySuccess('Autenticação em dois fatores (2FA TOTP) desativada.');
      await refreshSecurity();
    } catch (err) {
      setSecurityError(formatUiError(err, 'Não foi possível desativar o 2FA. Tente novamente.'));
    } finally {
      setSecurityBusy(false);
    }
  }

  return (
    <>
      <PageTitle eyebrow="IDENTIDADE / ACESSO / CONFIANÇA" title="Identidade & credenciais">
        <span className="tag">
          <KeyRound size={14} />
          Registro local
        </span>
        {owner ? (
          <a className="button secondary" href="/api/credentials/trust">
            <Download size={16} />
            Exportar confiança v2
          </a>
        ) : null}
      </PageTitle>

      <Tabs.Root value={activeTab} onValueChange={handleTabChange}>
        <Tabs.List className="credential-tabs-bar" aria-label="Abas de credenciais">
          <Tabs.Trigger value="human" className="credential-tab">
            Identidade humana
          </Tabs.Trigger>
          <Tabs.Trigger value="api-keys" className="credential-tab">
            Chaves de API
          </Tabs.Trigger>
          <Tabs.Trigger value="tokens" className="credential-tab">
            Tokens de chamada (CallerToken)
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="api-keys">
          <ApiKeysTab />
        </Tabs.Content>

        <Tabs.Content value="tokens">
          <ApiTokensPanel />
        </Tabs.Content>

        <Tabs.Content value="human">
          <p className="page-description credential-intro">
            Consulte sua identidade de assinatura e acompanhe como o acesso é concedido neste
            ambiente.
          </p>
          <QueryPanelState
            isPending={current.isPending}
            isError={Boolean(current.error)}
            error={current.error}
            errorMessage="Não foi possível carregar sua credencial."
            onRetry={() => void current.refetch()}
            retryDisabled={current.isFetching}
          >
            {current.data ? (
            <section className="panel credential-profile">
              <span className="credential-avatar">
                <Fingerprint size={30} />
              </span>
              <div>
                <p className="eyebrow">SUA CREDENCIAL</p>
                <h2>{current.data.name}</h2>
                <p>{current.data.email}</p>
                <span className="role-chip">
                  {current.data.role === 'owner'
                    ? 'Governança'
                    : current.data.role === 'author'
                      ? 'Autoria'
                      : 'Revisão independente'}
                </span>
              </div>
              <div className="credential-profile-key">
                <span className="credential-status active">
                  <CheckCircle2 size={13} />
                  Acesso ativo
                </span>
                <small>Fingerprint BLAKE3 · chave Ed25519 SPKI</small>
                <Digest value={current.data.fingerprint} />
              </div>
            </section>
            ) : null}
          </QueryPanelState>

          {error ? <Notice error>{error}</Notice> : null}
          {success ? <Notice>{success}</Notice> : null}

          <section className="panel" aria-labelledby="security-2fa-heading">
            <div className="directory-header">
              <div className="directory-title-group">
                <h2 id="security-2fa-heading">Segurança da conta · 2FA (TOTP) e alertas de login</h2>
                <span
                  className={
                    totpState === 'enabled'
                      ? 'credential-status active'
                      : totpState === 'error'
                        ? 'credential-status rejected'
                        : 'credential-status neutral'
                  }
                >
                  <ShieldCheck size={13} aria-hidden="true" />
                  {totpState === 'loading'
                    ? 'Verificando 2FA…'
                    : totpState === 'error'
                      ? 'Status 2FA indisponível'
                      : totpState === 'enabled'
                        ? '2FA ativo'
                        : '2FA inativo'}
                </span>
              </div>
            </div>
            <p className="page-description">
              Proteja seu acesso com verificação em dois fatores compatível com RFC 6238 (HMAC-SHA1/SHA256)
              e acompanhe alertas automáticos de tentativas suspeitas de login.
            </p>
            {securityError ? <Notice error>{securityError}</Notice> : null}
            {securitySuccess ? <Notice>{securitySuccess}</Notice> : null}

            <QueryPanelState
              isPending={totpState === 'loading'}
              isError={totpState === 'error'}
              error={totpStatus.error}
              errorMessage="Não foi possível verificar o status de 2FA (TOTP)."
              onRetry={() => void totpStatus.refetch()}
              retryDisabled={totpStatus.isFetching}
            >
              {totpState === 'enabled' && totpStatus.data ? (
                <form onSubmit={handleDisableTotp} className="totp-stack">
                  <p>
                    2FA (TOTP) ativo · algoritmo <strong>{totpStatus.data.algorithm}</strong> ·{' '}
                    {totpStatus.data.digits} dígitos · intervalo de {totpStatus.data.period}s.
                  </p>
                  <label htmlFor="totp-disable-code">
                    Código TOTP atual para desativar 2FA
                    <input
                      id="totp-disable-code"
                      name="totpDisableCode"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={8}
                      required
                      disabled={securityBusy}
                      value={totpDisableCode}
                      onChange={event => setTotpDisableCode(event.target.value)}
                      placeholder="000000"
                    />
                  </label>
                  <div>
                    <button type="submit" className="button secondary" disabled={securityBusy}>
                      {securityBusy ? 'Desativando…' : 'Desativar 2FA'}
                    </button>
                  </div>
                </form>
              ) : totpState === 'disabled' ? (
                <div className="totp-stack">
                  {!totpSetup ? (
                    <div>
                      <button
                        type="button"
                        className="button"
                        disabled={securityBusy}
                        onClick={startTotpSetup}
                      >
                        <ShieldCheck size={16} aria-hidden="true" />
                        {securityBusy ? 'Gerando segredo…' : 'Configurar 2FA (TOTP)'}
                      </button>
                    </div>
                  ) : (
                    <form onSubmit={enableTotp} className="totp-stack">
                      <div>
                        <p>
                          <strong>Chave secreta Base32 (exibida apenas uma vez):</strong>
                        </p>
                        <div className="totp-code-row">
                          <code className="totp-secret-code">{totpSetup.secret}</code>
                          <CopyButton
                            value={totpSetup.secret}
                            label="Copiar segredo Base32"
                            failedAnnouncement="Não foi possível copiar o segredo Base32. Confira a permissão do navegador."
                            onCopyError={() =>
                              setSecurityError(
                                'Não foi possível copiar o segredo Base32. Confira a permissão do navegador.',
                              )
                            }
                          />
                        </div>
                      </div>
                      <div>
                        <p>
                          <strong>URI otpauth:// para aplicativo autenticador:</strong>
                        </p>
                        <div className="totp-code-row">
                          <code className="totp-secret-code">{totpSetup.otpauthUri}</code>
                          <CopyButton
                            value={totpSetup.otpauthUri}
                            label="Copiar URI otpauth"
                            failedAnnouncement="Não foi possível copiar a URI otpauth. Confira a permissão do navegador."
                            onCopyError={() =>
                              setSecurityError(
                                'Não foi possível copiar a URI otpauth. Confira a permissão do navegador.',
                              )
                            }
                          />
                        </div>
                      </div>
                      <label htmlFor="totp-confirm-code">
                        Código de confirmação do aplicativo autenticador
                        <input
                          id="totp-confirm-code"
                          name="totpConfirmCode"
                          type="text"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          maxLength={8}
                          required
                          disabled={securityBusy}
                          value={totpCodeInput}
                          onChange={event => setTotpCodeInput(event.target.value)}
                          placeholder="000000"
                        />
                      </label>
                      <div className="totp-actions-row">
                        <button type="submit" className="button" disabled={securityBusy}>
                          {securityBusy ? 'Validando…' : 'Confirmar e ativar 2FA'}
                        </button>
                        <button
                          type="button"
                          className="button secondary"
                          disabled={securityBusy}
                          onClick={() => {
                            setTotpSetup(null);
                            setTotpCodeInput('');
                          }}
                        >
                          Cancelar
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              ) : null}
            </QueryPanelState>

            <div className="totp-stack">
              <h3>Alertas recentes de login e atividade suspeita</h3>
              <QueryPanelState
                isPending={securityAlerts.isPending}
                isError={Boolean(securityAlerts.error)}
                error={securityAlerts.error}
                errorMessage="Não foi possível carregar os alertas recentes de segurança."
                onRetry={() => void securityAlerts.refetch()}
                retryDisabled={securityAlerts.isFetching}
              >
                {securityAlerts.data?.alerts.length ? (
                  <div className="table-wrap directory-table-wrap">
                    <table className="directory-table">
                      <thead>
                        <tr>
                          <th scope="col">Evento</th>
                          <th scope="col">Severidade</th>
                          <th scope="col">Descrição</th>
                          <th scope="col">Origem / IP</th>
                          <th scope="col">Data</th>
                        </tr>
                      </thead>
                      <tbody>
                        {securityAlerts.data.alerts.map(alert => (
                          <tr key={alert.id}>
                            <td>{ALERT_KIND_LABELS[alert.kind] || alert.kind}</td>
                            <td>
                              <span className={alertSeverityClass(alert.severity)}>
                                {alertSeverityLabel(alert.severity)}
                              </span>
                            </td>
                            <td>{alert.message}</td>
                            <td>{alert.ip || alert.origin || '—'}</td>
                            <td>
                              {new Date(alert.detectedAt).toLocaleString('pt-BR', {
                                day: '2-digit',
                                month: '2-digit',
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <Empty title="Nenhuma atividade suspeita registrada">
                    Falhas consecutivas, tentativas de reutilização de código 2FA e acessos de novos
                    dispositivos aparecerão aqui.
                  </Empty>
                )}
              </QueryPanelState>
            </div>
          </section>

          {owner ? (
            <>
              <section className="panel equipe-callout">
                <div className="equipe-callout-copy">
                  <span className="feature-icon">
                    <Users size={22} />
                  </span>
                  <div>
                    <p className="eyebrow">GESTÃO DO TENANT</p>
                    <h2>Equipe, convites em lote e papéis fiduciários</h2>
                    <p>
                      Para convites em lote, filtros paginados e transições assinadas de papel com
                      histórico de janelas, acesse também o hub dedicado{' '}
                      <strong>Equipe &amp; acesso</strong>.
                    </p>
                  </div>
                </div>
                <Link className="button secondary" href="/equipe">
                  Abrir Equipe &amp; acesso
                  <ArrowRight size={16} />
                </Link>
              </section>

              <AccountManagement onReinviteRoleChange={handleReinviteRoleChange} />

              <section
                className="panel directory-panel invitations-panel"
                aria-labelledby="issued-invitations-heading"
              >
                <div className="directory-header">
                  <div className="directory-title-group">
                    <h2 id="issued-invitations-heading" ref={invitationsHeadingRef} tabIndex={-1}>
                      Convites emitidos
                    </h2>
                    <span className="directory-count">{invitations.length}</span>
                  </div>
                </div>
                <QueryPanelState
                  isPending={overview.isPending}
                  isError={Boolean(overview.error)}
                  error={overview.error}
                  errorMessage="Não foi possível carregar os convites emitidos."
                  onRetry={() => void overview.refetch()}
                  retryDisabled={overview.isFetching}
                >
                  {invitations.length ? (
                  <div className="table-wrap directory-table-wrap">
                    <table className="directory-table">
                      <thead>
                        <tr>
                          <th scope="col">E-mail</th>
                          <th scope="col">Papel</th>
                          <th scope="col">Status</th>
                          <th scope="col">Validade</th>
                          <th scope="col" className="text-right">Ações</th>
                        </tr>
                      </thead>
                      <tbody>
                        {invitations.map(row => {
                          const sessionToken = sessionInviteTokens[row.id];
                          const rowInviteLink = sessionToken
                            ? buildInviteRegistrationLink(
                                typeof window !== 'undefined' ? window.location.origin : '',
                                sessionToken,
                              )
                            : '';
                          return (
                            <tr key={row.id}>
                              <td>
                                <strong className="directory-member-name">{row.email}</strong>
                              </td>
                              <td className="directory-role-cell">
                                {row.role === 'author' ? 'Autoria' : 'Revisão'}
                              </td>
                              <td>
                                <span className={inviteStatusClass(row.status)}>
                                  {inviteStatusLabel(row.status)}
                                </span>
                              </td>
                              <td className="directory-validity-cell">
                                {formatInviteValidity(row)}
                              </td>
                              <td className="directory-actions-cell">
                                {row.status === 'pending' ? (
                                  <div className="directory-actions-group">
                                    {rowInviteLink ? (
                                      <CopyButton
                                        value={rowInviteLink}
                                        label="Copiar link de convite"
                                        copiedLabel="Link copiado"
                                        copiedAnnouncement={`Link de convite para ${row.email} copiado para a área de transferência.`}
                                        failedAnnouncement="Não foi possível copiar o link de convite. Confira a permissão do navegador."
                                        className="directory-action-btn secondary"
                                        onCopyError={() =>
                                          setError(
                                            'Não foi possível copiar o link de convite. Confira a permissão do navegador.',
                                          )
                                        }
                                      />
                                    ) : null}
                                    <button
                                      type="button"
                                      className="directory-action-btn danger-soft"
                                      aria-haspopup="dialog"
                                      disabled={busy}
                                      onClick={event => {
                                        confirmTriggerRef.current = event.currentTarget;
                                        confirmFallbackRef.current = invitationsHeadingRef.current;
                                        setConfirmError('');
                                        setConfirmAction({
                                          kind: 'revoke-invitation',
                                          id: row.id,
                                          email: row.email,
                                          role: row.role,
                                        });
                                      }}
                                    >
                                      Revogar
                                    </button>
                                  </div>
                                ) : (
                                  <span className="directory-muted">—</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="directory-state">
                    <Empty title="Nenhum convite emitido">
                      <p>Emita um convite abaixo para cadastrar pessoas de autoria ou revisão.</p>
                    </Empty>
                  </div>
                  )}
                </QueryPanelState>
              </section>

              <div className="credential-admin-grid">
                <section ref={inviteFormRef} className="panel">
                  <div className="credential-section-heading">
                    <span className="feature-icon">
                      <UserPlus size={23} />
                    </span>
                    <div>
                      <h2>Convide uma pessoa</h2>
                      <p>Emita um token de registro assinado com validade de 48 horas.</p>
                    </div>
                  </div>
                  {reinviteGuide ? (
                    <Notice>
                      Formulário preenchido para reconvidar <strong>{reinviteGuide.name}</strong>{' '}
                      com o papel{' '}
                      <strong>
                        {reinviteGuide.targetRole === 'author' ? 'Autoria' : 'Revisão'}
                      </strong>
                      . Revogue primeiro a conta anterior acima e utilize um e-mail exclusivo para a
                      nova identidade.
                    </Notice>
                  ) : null}
                  <form
                    onSubmit={event => {
                      event.preventDefault();
                      void operation(async () => {
                        const result = await api<Invitation>('credentials/invitations', {
                          email: inviteEmail,
                          role: inviteRole,
                        });
                        setInvite(result);
                        if (result.id) {
                          setSessionInviteTokens(prev => ({
                            ...prev,
                            [result.id as string]: result.token,
                          }));
                        }
                        setShowInvite(false);
                        setInviteEmail('');
                        setReinviteGuide(null);
                        setSuccess(`Convite emitido para ${result.email}.`);
                      });
                    }}
                  >
                    <fieldset disabled={busy}>
                      <label>
                        E-mail corporativo
                        <input
                          name="email"
                          type="email"
                          required
                          maxLength={254}
                          placeholder="pessoa@sua-organizacao.com"
                          value={inviteEmail}
                          onChange={event => setInviteEmail(event.target.value)}
                        />
                      </label>
                      <label>
                        Papel autorizado
                        <select
                          name="role"
                          value={inviteRole}
                          onChange={event =>
                            setInviteRole(event.target.value as 'author' | 'reviewer')
                          }
                        >
                          <option value="author">Autoria · criar e submeter minutas</option>
                          <option value="reviewer">Revisão · revisar e assinar conteúdo</option>
                        </select>
                      </label>
                      <p className="field-hint">
                        Este fluxo não concede governança. A conta só ficará ativa após sua
                        aprovação Ed25519 da chave registrada.
                      </p>
                      <button className="button full" disabled={busy}>
                        <Mail size={16} />
                        {busy ? 'Processando…' : 'Gerar convite de registro'}
                      </button>
                    </fieldset>
                  </form>
                  {invite ? (
                    <div className="invitation-issued">
                      <span className="credential-status active">Convite gerado</span>
                      <strong>{invite.email}</strong>
                      <p>
                        Válido até {new Date(invite.expiresAt).toLocaleString('pt-BR')}. Um novo
                        convite para o mesmo e-mail invalida o anterior.
                      </p>
                      <label htmlFor="issued-invitation">Código de uso único</label>
                      <div className="password-field">
                        <input
                          id="issued-invitation"
                          aria-label="Código de uso único"
                          type={showInvite ? 'text' : 'password'}
                          readOnly
                          value={invite.token}
                          autoComplete="off"
                        />
                        <button
                          type="button"
                          className="password-toggle"
                          aria-label={
                            showInvite ? 'Ocultar código do convite' : 'Mostrar código do convite'
                          }
                          aria-pressed={showInvite}
                          onClick={() => setShowInvite(value => !value)}
                        >
                          {showInvite ? <EyeOff size={17} /> : <Eye size={17} />}
                        </button>
                      </div>
                      <CopyButton
                        value={buildInviteRegistrationLink(
                          typeof window !== 'undefined' ? window.location.origin : '',
                          invite.token,
                        )}
                        label="Copiar link de convite"
                        copiedLabel="Link de convite copiado"
                        copiedAnnouncement={`Link de convite para ${invite.email} copiado para a área de transferência.`}
                        failedAnnouncement="Não foi possível copiar o link de convite. Confira a permissão do navegador."
                        className="button secondary full"
                        iconSize={15}
                        onCopyError={() =>
                          setError(
                            'Não foi possível copiar o link de convite. Confira a permissão do navegador.',
                          )
                        }
                      />
                      <small>
                        Compartilhe este link por canal confiável para abrir{' '}
                        <strong>/registro</strong> com o código preenchido automaticamente. O
                        código só aparece nesta sessão.
                      </small>
                    </div>
                  ) : null}
                </section>

                <section className="trust-note credential-policy">
                  <ShieldCheck size={28} />
                  <p className="eyebrow">SEPARAÇÃO DE RESPONSABILIDADES</p>
                  <h2>Cadastro não é autoridade.</h2>
                  <ol className="flow-list">
                    <li>Você define o destinatário e o papel no convite.</li>
                    <li>A pessoa registra o acesso e prova posse da chave.</li>
                    <li>Você confere identidade, papel e fingerprint.</li>
                    <li>Sua assinatura ativa a credencial e registra a decisão.</li>
                  </ol>
                  <p>
                    O arquivo de confiança exportado contém apenas IDs, papéis e chaves públicas das
                    contas ativas. Distribua-o por um canal independente e confiável.
                  </p>
                </section>
              </div>

              <section className="credential-requests">
                <div className="section-heading">
                  <h2 ref={activationsHeadingRef} tabIndex={-1}>
                    <Clock3 size={20} />
                    Solicitações de ativação
                  </h2>
                  <span>{pending.length} pendentes</span>
                </div>
                <QueryPanelState
                  isPending={overview.isPending}
                  isError={Boolean(overview.error)}
                  error={overview.error}
                  errorMessage="Não foi possível carregar as solicitações de ativação."
                  onRetry={() => void overview.refetch()}
                  retryDisabled={overview.isFetching}
                >
                  {pending.length ? (
                  <div className="credential-review-grid">
                    <div className="credential-request-list">
                      {pending.map(row => (
                        <button
                          key={row.id}
                          type="button"
                          aria-pressed={selected === row.id}
                          className={
                            'credential-request-item ' + (selected === row.id ? 'selected' : '')
                          }
                          onClick={() => {
                            setSelected(row.id);
                            setError('');
                            setSuccess('');
                          }}
                        >
                          <span className="credential-request-avatar">
                            {row.name.slice(0, 1).toUpperCase()}
                          </span>
                          <span>
                            <strong>{row.name}</strong>
                            <small>{row.email}</small>
                            <span className="role-chip">
                              {row.role === 'author' ? 'Autoria' : 'Revisão'}
                            </span>
                          </span>
                          <span className="credential-status pending">Analisar</span>
                        </button>
                      ))}
                    </div>
                    {reviewing ? (
                      <form
                        key={reviewing.id}
                        className="panel credential-review"
                        onSubmit={event => {
                          event.preventDefault();
                          void operation(async () => {
                            await withValidatedPemKey(governanceKeyInputRef.current, async pem => {
                              const challenge = await api<{ statement: string }>(
                                `credentials/requests/${reviewing.id}/challenge`,
                              );
                              const signature = await signLocally(pem, challenge.statement);
                              await api(`credentials/requests/${reviewing.id}/approve`, {
                                signature,
                              });
                              setSelected('');
                              setSuccess(
                                'Credencial ativada com assinatura da governança. A identidade já pode acessar o ambiente.',
                              );
                            });
                          });
                        }}
                      >
                        <p className="eyebrow">CONFERÊNCIA DA IDENTIDADE</p>
                        <h2>{reviewing.name}</h2>
                        <dl>
                          <div>
                            <dt>E-mail</dt>
                            <dd>{reviewing.email}</dd>
                          </div>
                          <div>
                            <dt>Papel</dt>
                            <dd>
                              {reviewing.role === 'author' ? 'Autoria' : 'Revisão independente'}
                            </dd>
                          </div>
                          <div>
                            <dt>Solicitado em</dt>
                            <dd>{new Date(reviewing.createdAt).toLocaleString('pt-BR')}</dd>
                          </div>
                        </dl>
                        <label>
                          Chave pública da pessoa
                          <textarea readOnly rows={3} value={reviewing.publicKey} className="mono" />
                        </label>
                        <small>Fingerprint BLAKE3 da chave SPKI</small>
                        <Digest value={reviewing.fingerprint} />
                        <Notice>
                          Confira a identidade e o fingerprint por um canal independente antes de
                          ativar. A assinatura vincula esta pessoa, este papel e esta chave.
                        </Notice>
                        <PemKeyFileInput
                          ref={governanceKeyInputRef}
                          label="Sua chave de governança Ed25519 (.pem)"
                          name="governanceKey"
                          required
                          disabled={busy}
                        />
                        <label className="checkbox">
                          <input type="checkbox" required disabled={busy} />
                          Conferi a identidade, o papel e a chave pública e autorizo esta ativação.
                        </label>
                        <button className="button full" disabled={busy}>
                          <ShieldCheck size={16} />
                          {busy ? 'Validando…' : 'Assinar e ativar credencial'}
                        </button>
                        <button
                          className="button secondary full reject-credential"
                          type="button"
                          aria-haspopup="dialog"
                          disabled={busy}
                          onClick={event => {
                            confirmTriggerRef.current = event.currentTarget;
                            confirmFallbackRef.current = activationsHeadingRef.current;
                            setConfirmError('');
                            setConfirmAction({
                              kind: 'reject-activation',
                              id: reviewing.id,
                              name: reviewing.name,
                              email: reviewing.email,
                              role: reviewing.role,
                            });
                          }}
                        >
                          <XCircle size={16} />
                          Rejeitar solicitação
                        </button>
                      </form>
                    ) : (
                      <div className="panel">
                        <Empty title="Selecione uma solicitação">
                          <p>Confira a identidade e o papel antes de assinar a ativação.</p>
                        </Empty>
                      </div>
                    )}
                  </div>
                ) : (
                  <Empty title="Nenhuma ativação pendente">
                    <p>
                      As pessoas que concluírem o registro por convite aparecerão aqui para sua
                      análise.
                    </p>
                  </Empty>
                  )}
                </QueryPanelState>
                {overview.data?.requests.some(row => row.status !== 'pending') ? (
                  <details className="panel credential-history">
                    <summary>Ver decisões anteriores</summary>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th scope="col">Identidade</th>
                            <th scope="col">Papel</th>
                            <th scope="col">Decisão</th>
                            <th scope="col">Data</th>
                          </tr>
                        </thead>
                        <tbody>
                          {overview.data.requests
                            .filter(row => row.status !== 'pending')
                            .map(row => (
                              <tr key={row.id}>
                                <td>
                                  {row.name}
                                  <small className="credential-table-email">{row.email}</small>
                                </td>
                                <td>{row.role === 'author' ? 'Autoria' : 'Revisão'}</td>
                                <td>
                                  <span
                                    className={
                                      'credential-status ' +
                                      (row.status === 'approved' ? 'active' : 'rejected')
                                    }
                                  >
                                    {row.status === 'approved' ? 'Ativada' : 'Rejeitada'}
                                  </span>
                                </td>
                                <td>
                                  {row.reviewedAt
                                    ? new Date(row.reviewedAt).toLocaleString('pt-BR')
                                    : '—'}
                                </td>
                              </tr>
                            ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                ) : null}
              </section>
            </>
          ) : (
            <section className="panel credential-help">
              <ShieldCheck size={28} />
              <h2>Seu papel acompanha sua identidade.</h2>
              <p>
                Sua senha abre a sessão. Sua chave Ed25519 assina as transições permitidas pelo seu
                papel. Novos convites e ativações são responsabilidade da governança.
              </p>
              <Notice>
                A chave privada não pode ser recuperada pelo Arkhe. Mantenha uma cópia segura e não
                compartilhe o arquivo com outras pessoas.
              </Notice>
            </section>
          )}
        </Tabs.Content>
      </Tabs.Root>

      <ConfirmDialog
        id="credenciais-confirm-dialog"
        open={Boolean(confirmAction)}
        onOpenChange={open => {
          if (!open && !busy) {
            setConfirmAction(null);
            setConfirmError('');
          }
        }}
        eyebrow={
          confirmAction?.kind === 'revoke-invitation'
            ? 'CONFIRMAÇÃO DE REVOGAÇÃO'
            : 'CONFIRMAÇÃO DE REJEIÇÃO'
        }
        title={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Revogar convite pendente'
            : 'Rejeitar solicitação de ativação'
        }
        details={
          confirmAction?.kind === 'revoke-invitation'
            ? [
                { label: 'E-mail', value: confirmAction.email },
                {
                  label: 'Papel',
                  value: confirmAction.role === 'author' ? 'Autoria' : 'Revisão',
                },
              ]
            : confirmAction
              ? [
                  { label: 'Identidade', value: confirmAction.name },
                  { label: 'E-mail', value: confirmAction.email },
                  {
                    label: 'Papel',
                    value:
                      confirmAction.role === 'author' ? 'Autoria' : 'Revisão independente',
                  },
                ]
              : undefined
        }
        warning={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Esta ação é irreversível. O código de convite emitido será invalidado imediatamente e não poderá ser reutilizado.'
            : 'Esta ação é irreversível. A solicitação de ativação será rejeitada permanentemente e nenhum acesso será concedido.'
        }
        confirmLabel={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Confirmar revogação'
            : 'Confirmar rejeição'
        }
        pendingLabel={
          confirmAction?.kind === 'revoke-invitation' ? 'Revogando…' : 'Rejeitando…'
        }
        busy={busy}
        error={confirmError}
        returnFocusTo={confirmTriggerRef}
        fallbackFocusRef={confirmFallbackRef}
        onConfirm={executeConfirmAction}
      />
    </>
  );
}

export default function Credentials() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <CredentialsContent />
    </Suspense>
  );
}
