'use client';
import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, Info, Search, ShieldAlert, X } from 'lucide-react';
import { api, signLocally } from '@/lib/client';
import { Empty, Notice } from './ui';

type Account = {
  id: string;
  name: string;
  email: string;
  role: 'owner' | 'author' | 'reviewer' | string;
  status: 'active' | 'revoked' | string;
  fingerprint: string;
  revision: number;
};

type Recovery = {
  id: string;
  targetId: string;
  publicKey: string;
  revision: number;
};

export type RoleChangePrefill = {
  name: string;
  email: string;
  currentRole: 'author' | 'reviewer';
  targetRole: 'author' | 'reviewer';
};

type AccountManagementProps = {
  onReinviteRoleChange?: (prefill: RoleChangePrefill) => void;
};

function roleLabel(role: string) {
  if (role === 'owner') return 'Governança';
  if (role === 'author') return 'Autoria';
  if (role === 'reviewer') return 'Revisão';
  return role;
}

function shortFingerprint(value: string) {
  if (!value) return '—';
  if (value.length <= 12) return `b3:${value}`;
  return `b3:${value.slice(0, 6)}…${value.slice(-4)}`;
}

export function AccountManagement({ onReinviteRoleChange }: AccountManagementProps) {
  const client = useQueryClient();
  const overview = useQuery({
    queryKey: ['accounts'],
    queryFn: () => api<{ accounts: Account[]; recoveryRequests: Recovery[] }>('accounts'),
  });
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState('');
  const [action, setAction] = useState<'revoke' | 'issue-recovery' | 'approve-recovery'>('revoke');
  const [requestId, setRequestId] = useState('');
  const [roleGuide, setRoleGuide] = useState<RoleChangePrefill | null>(null);
  const [copiedId, setCopiedId] = useState('');
  const [copyAnnouncement, setCopyAnnouncement] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const actionDialogRef = useRef<HTMLDialogElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const restoreFocusRef = useRef<HTMLElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const allAccounts = overview.data?.accounts ?? [];
  const normalizedQuery = search.trim().toLocaleLowerCase('pt-BR');
  const filteredAccounts = normalizedQuery
    ? allAccounts.filter(account =>
        [
          account.name,
          account.email,
          account.role,
          roleLabel(account.role),
          account.status === 'revoked' ? 'revogada' : 'ativa',
          account.fingerprint,
          shortFingerprint(account.fingerprint),
        ]
          .join(' ')
          .toLocaleLowerCase('pt-BR')
          .includes(normalizedQuery),
      )
    : allAccounts;

  const target = allAccounts.find(account => account.id === selected && account.role !== 'owner');
  const targetId = target?.id ?? '';
  const requests =
    overview.data?.recoveryRequests.filter(
      request => request.targetId === selected && request.revision === target?.revision,
    ) || [];
  const request = requests.find(item => item.id === requestId);

  function closeActionDialog() {
    setSelected('');
    setRoleGuide(null);
    setRequestId('');
    setToken('');
  }

  useEffect(() => {
    if (!targetId) return;
    const element = actionDialogRef.current;
    const previous = restoreFocusRef.current;
    if (element && !element.open) {
      element.showModal();
    }
    closeBtnRef.current?.focus();
    return () => {
      if (element?.open) element.close();
      if (previous instanceof HTMLElement && previous.isConnected) {
        previous.focus();
      }
    };
  }, [targetId]);

  function selectAccountAction(
    account: Account,
    nextAction: 'revoke' | 'issue-recovery' | 'approve-recovery',
    guide: RoleChangePrefill | null = null,
    trigger: HTMLElement | null = null,
  ) {
    if (account.role === 'owner') return;
    restoreFocusRef.current =
      trigger ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    setSelected(account.id);
    setAction(nextAction);
    setRequestId('');
    setToken('');
    setError('');
    setSuccess('');
    setRoleGuide(guide);
  }

  function handleGuidedRoleChange(account: Account, trigger: HTMLElement | null = null) {
    if (account.role !== 'author' && account.role !== 'reviewer') return;
    const targetRole: 'author' | 'reviewer' = account.role === 'author' ? 'reviewer' : 'author';
    const prefill: RoleChangePrefill = {
      name: account.name,
      email: account.email,
      currentRole: account.role,
      targetRole,
    };
    selectAccountAction(account, 'revoke', prefill, trigger);
    onReinviteRoleChange?.(prefill);
  }

  function announceCopy(message: string, id = '') {
    setCopiedId(id);
    setCopyAnnouncement(message);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => {
      if (id) setCopiedId(current => (current === id ? '' : current));
      setCopyAnnouncement('');
    }, 1800);
  }

  async function copyFingerprint(account: Account) {
    try {
      await navigator.clipboard.writeText(account.fingerprint);
      announceCopy(`Fingerprint de ${account.name} copiado para a área de transferência.`, account.id);
    } catch {
      setError('Não foi possível copiar o fingerprint. Confira a permissão do navegador.');
    }
  }

  return (
    <section className="panel directory-panel" aria-labelledby="team-directory-heading">
      <div className="directory-header">
        <div className="directory-title-group">
          <h2 id="team-directory-heading">Diretório da equipe</h2>
          <span className="directory-count" aria-live="polite">
            {filteredAccounts.length}
          </span>
        </div>
        <label className="filter directory-search">
          <Search size={16} aria-hidden="true" />
          <input
            type="search"
            aria-label="Filtrar diretório da equipe"
            placeholder="Filtrar por nome, e-mail ou chave…"
            value={search}
            onChange={event => setSearch(event.target.value)}
          />
        </label>
      </div>

      <span className="sr-only" role="status" aria-live="polite">
        {copyAnnouncement}
      </span>

      {overview.error ? <Notice error>{overview.error.message}</Notice> : null}
      {error ? <Notice error>{error}</Notice> : null}
      {success ? <Notice>{success}</Notice> : null}

      {overview.isPending ? (
        <div className="directory-state">
          <p className="thinking" role="status">
            <span className="spinner" />
            Carregando diretório da equipe…
          </p>
        </div>
      ) : filteredAccounts.length ? (
        <div className="table-wrap directory-table-wrap">
          <table className="directory-table">
            <thead>
              <tr>
                <th>Nome</th>
                <th>Papel</th>
                <th>Status</th>
                <th>Fingerprint BLAKE3</th>
                <th className="text-right">Ações</th>
              </tr>
            </thead>
            <tbody>
              {filteredAccounts.map(account => {
                const isOwner = account.role === 'owner';
                const isRevoked = account.status === 'revoked';
                const isSelected = selected === account.id;
                const accountRecoveryRequests =
                  overview.data?.recoveryRequests.filter(
                    item => item.targetId === account.id && item.revision === account.revision,
                  ) || [];
                return (
                  <tr key={account.id} className={isSelected ? 'is-selected' : undefined}>
                    <td>
                      <strong className="directory-member-name">{account.name}</strong>
                      <small className="credential-table-email">{account.email}</small>
                    </td>
                    <td className="directory-role-cell">{roleLabel(account.role)}</td>
                    <td>
                      <span
                        className={
                          'credential-status ' + (isRevoked ? 'rejected' : 'active')
                        }
                      >
                        {isRevoked ? 'Revogada' : 'Ativa'}
                      </span>
                    </td>
                    <td>
                      <div className="directory-fingerprint">
                        <code className="mono" title={account.fingerprint}>
                          {shortFingerprint(account.fingerprint)}
                        </code>
                        <button
                          type="button"
                          className="directory-copy-btn"
                          aria-label={`Copiar fingerprint BLAKE3 de ${account.name}`}
                          title="Copiar fingerprint completo"
                          onClick={() => void copyFingerprint(account)}
                        >
                          {copiedId === account.id ? <Check size={14} /> : <Copy size={14} />}
                        </button>
                      </div>
                    </td>
                    <td className="directory-actions-cell">
                      {isOwner ? (
                        <span className="directory-muted" title="Contas de governança exigem recuperação operacional independente.">
                          —
                        </span>
                      ) : isRevoked ? (
                        <div className="directory-actions-group">
                          <button
                            type="button"
                            className="directory-action-btn primary"
                            aria-haspopup="dialog"
                            onClick={event =>
                              selectAccountAction(
                                account,
                                accountRecoveryRequests.length ? 'approve-recovery' : 'issue-recovery',
                                null,
                                event.currentTarget,
                              )
                            }
                          >
                            Recuperar
                          </button>
                        </div>
                      ) : (
                        <div className="directory-actions-group">
                          <button
                            type="button"
                            className="directory-action-btn danger"
                            aria-haspopup="dialog"
                            onClick={event =>
                              selectAccountAction(account, 'revoke', null, event.currentTarget)
                            }
                          >
                            Revogar
                          </button>
                          <button
                            type="button"
                            className="directory-action-btn secondary"
                            aria-haspopup="dialog"
                            onClick={event => handleGuidedRoleChange(account, event.currentTarget)}
                          >
                            Trocar papel (revogar e reconvidar)
                          </button>
                        </div>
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
          <Empty title="Nenhuma conta encontrada">
            <p>
              {search
                ? 'Ajuste o termo de busca por nome, e-mail, papel ou fingerprint.'
                : 'As contas cadastradas no espaço de trabalho aparecerão aqui.'}
            </p>
            {search ? (
              <button
                type="button"
                className="button secondary"
                onClick={() => setSearch('')}
              >
                Limpar filtro
              </button>
            ) : null}
          </Empty>
        </div>
      )}

      {target ? (
        <dialog
          ref={actionDialogRef}
          className="directory-action-drawer"
          aria-labelledby="account-action-dialog-title"
          onCancel={event => {
            event.preventDefault();
            closeActionDialog();
          }}
        >
          <div className="directory-action-drawer-header">
            <div>
              <p className="eyebrow">DECISÃO ASSINADA DE CICLO DE VIDA</p>
              <h3 id="account-action-dialog-title">
                {target.name} · <span className="directory-muted">{target.email}</span>
              </h3>
            </div>
            <button
              ref={closeBtnRef}
              type="button"
              autoFocus
              className="directory-close-btn"
              aria-label="Fechar painel de ação"
              onClick={closeActionDialog}
            >
              <X size={16} />
            </button>
          </div>

          {roleGuide ? (
            <div className="reinvite-guide-banner" role="status">
              <ShieldAlert size={18} aria-hidden="true" />
              <div>
                <strong>Troca de papel guiada ({roleLabel(roleGuide.currentRole)} → {roleLabel(roleGuide.targetRole)})</strong>
                <p>
                  1. Assine abaixo a revogação da chave atual de {roleGuide.name}. 2. O formulário{' '}
                  <strong>Convide uma pessoa</strong> foi preenchido com o papel{' '}
                  <strong>{roleLabel(roleGuide.targetRole)}</strong> para emitir o novo convite de cadastro com rotação de chave.
                </p>
              </div>
            </div>
          ) : null}

          <form
            onSubmit={async event => {
              event.preventDefault();
              const form = event.currentTarget;
              const file = new FormData(form).get('ownerKey') as File;
              setBusy(true);
              setError('');
              setSuccess('');
              setToken('');
              try {
                if (!file || file.size > 2048) {
                  throw new Error('Selecione sua chave Ed25519 PKCS#8 PEM.');
                }
                const challenge = await api<{ id: string; statement: string }>(
                  `accounts/${selected}/challenge`,
                  { action, ...(action === 'approve-recovery' ? { requestId } : {}) },
                );
                const signature = await signLocally(await file.text(), challenge.statement);
                const result = await api<{ token?: string }>(
                  `accounts/${selected}/execute`,
                  { challengeId: challenge.id, signature },
                );
                setToken(result.token || '');
                setSuccess(
                  result.token
                    ? 'Código gerado. Entregue-o por canal independente; vale por 24 horas.'
                    : roleGuide
                      ? 'Conta revogada com assinatura da governança. Prossiga no formulário de convite abaixo para emitir a nova credencial.'
                      : 'Decisão assinada registrada. Sessões anteriores foram encerradas.',
                );
                await Promise.all(
                  ['accounts', 'credentials', 'audit', 'dashboard'].map(key =>
                    client.invalidateQueries({ queryKey: [key] }),
                  ),
                );
                form.reset();
                if (!result.token) {
                  setSelected('');
                  setRoleGuide(null);
                }
              } catch (cause) {
                setError((cause as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            <fieldset disabled={busy || overview.isPending}>
              <div className="directory-action-grid">
                <label>
                  Ação de governança
                  <select
                    value={action}
                    onChange={event => {
                      setAction(event.target.value as 'revoke' | 'issue-recovery' | 'approve-recovery');
                      setToken('');
                    }}
                  >
                    <option value="revoke" disabled={target.status === 'revoked'}>
                      Revogar conta e sessões
                    </option>
                    <option value="issue-recovery">Emitir código de recuperação</option>
                    <option value="approve-recovery">Aprovar recuperação solicitada</option>
                  </select>
                </label>
                <label>
                  Sua chave de governança (.pem)
                  <input name="ownerKey" type="file" accept=".pem" required />
                </label>
              </div>

              {action === 'approve-recovery' ? (
                <>
                  <label>
                    Solicitação de recuperação
                    <select
                      required
                      value={requestId}
                      onChange={event => setRequestId(event.target.value)}
                    >
                      <option value="">Selecione uma solicitação</option>
                      {requests.map(item => (
                        <option key={item.id} value={item.id}>
                          {item.id}
                        </option>
                      ))}
                    </select>
                  </label>
                  {request ? (
                    <label>
                      Nova chave pública — confira por canal independente
                      <textarea readOnly rows={3} value={request.publicKey} className="mono" />
                    </label>
                  ) : null}
                </>
              ) : null}

              <label className="checkbox">
                <input type="checkbox" required />
                Conferi a identidade e o fingerprint e autorizo esta ação assinada.
              </label>
              <div className="directory-drawer-buttons">
                <button className="button" disabled={busy || !target}>
                  {busy ? 'Processando…' : 'Assinar decisão'}
                </button>
                <button
                  type="button"
                  className="button secondary"
                  disabled={busy}
                  onClick={closeActionDialog}
                >
                  Cancelar
                </button>
              </div>
            </fieldset>
          </form>

          {token ? (
            <div className="invitation-issued">
              <label>
                Código de uso único
                <input readOnly type="password" value={token} autoComplete="off" />
              </label>
              <button
                type="button"
                className="button secondary"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(token);
                    setSuccess('Código copiado. Oriente a pessoa a abrir /recuperar.');
                    announceCopy('Código de recuperação copiado para a área de transferência.');
                  } catch {
                    setError('Não foi possível copiar o código.');
                  }
                }}
              >
                Copiar código
              </button>
              <p>A recuperação ainda exige sua aprovação assinada após a prova de posse.</p>
            </div>
          ) : null}
        </dialog>
      ) : null}

      <div className="directory-footer-note">
        <Info size={16} aria-hidden="true" />
        <span>
          Alterações de papel exigem revogação assinada e novo convite para preservar a imutabilidade da chave. Contas de governança exigem recuperação operacional independente.
        </span>
      </div>
    </section>
  );
}

