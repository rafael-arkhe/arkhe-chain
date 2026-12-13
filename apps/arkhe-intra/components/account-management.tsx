'use client';

import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Check, Copy, KeyRound, Search, ShieldAlert, UserCog } from 'lucide-react';
import { api, signLocally } from '@/lib/client';
import { Empty, LoadingCards, Notice } from './ui';

type Account = {
  id: string;
  name: string;
  email: string;
  role: 'owner' | 'author' | 'reviewer';
  status: 'active' | 'revoked';
  revision: number;
  fingerprint: string;
};

type Recovery = {
  id: string;
  targetId: string;
  publicKey: string;
  revision: number;
};

type ActionKind = 'change-role' | 'revoke' | 'issue-recovery' | 'approve-recovery';

const ROLE_LABELS: Record<Account['role'], string> = {
  owner: 'Governança',
  author: 'Autoria',
  reviewer: 'Revisão',
};

function shortFingerprint(value: string) {
  if (!value) return '—';
  const normalized = value.startsWith('blake3:') ? value.slice(7) : value;
  if (normalized.length <= 12) return `blake3:${normalized}`;
  return `blake3:${normalized.slice(0, 6)}…${normalized.slice(-4)}`;
}

export function AccountManagement() {
  const client = useQueryClient();
  const overview = useQuery({
    queryKey: ['accounts'],
    queryFn: () => api<{ accounts: Account[]; recoveryRequests: Recovery[] }>('accounts'),
  });

  const [query, setQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | Account['role']>('all');
  const [selectedId, setSelectedId] = useState('');
  const [action, setAction] = useState<ActionKind>('change-role');
  const [requestId, setRequestId] = useState('');
  const [copiedId, setCopiedId] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);

  const accounts = overview.data?.accounts ?? [];
  const recoveryRequests = overview.data?.recoveryRequests ?? [];

  const filteredAccounts = useMemo(() => {
    const term = query.trim().toLowerCase();
    return accounts.filter(account => {
      if (roleFilter !== 'all' && account.role !== roleFilter) return false;
      if (!term) return true;
      return account.name.toLowerCase().includes(term) || account.email.toLowerCase().includes(term);
    });
  }, [accounts, query, roleFilter]);

  function openAction(account: Account, nextAction: ActionKind) {
    setError('');
    setSuccess('');
    setToken('');
    if (selectedId === account.id && action === nextAction) {
      setSelectedId('');
      setRequestId('');
      return;
    }
    setSelectedId(account.id);
    if (nextAction === 'issue-recovery') {
      const pendingForAccount = recoveryRequests.filter(
        req => req.targetId === account.id && req.revision === account.revision,
      );
      if (pendingForAccount.length > 0) {
        setAction('approve-recovery');
        setRequestId(pendingForAccount[0].id);
        return;
      }
    }
    setAction(nextAction);
    setRequestId('');
  }

  async function copyFingerprint(id: string, fingerprint: string) {
    try {
      await navigator.clipboard.writeText(`blake3:${fingerprint}`);
      setCopiedId(id);
      setTimeout(() => setCopiedId(current => (current === id ? '' : current)), 1400);
    } catch {
      setError('Não foi possível copiar o fingerprint. Confira a permissão do navegador.');
    }
  }

  async function handleSignedSubmit(event: React.FormEvent<HTMLFormElement>, account: Account) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = new FormData(form).get('ownerKey') as File;
    setBusy(true);
    setError('');
    setSuccess('');
    setToken('');
    try {
      if (!file || file.size > 2048) throw new Error('Selecione sua chave Ed25519 PKCS#8 PEM.');
      const nextRole = account.role === 'author' ? 'reviewer' : 'author';
      const challengePayload: Record<string, string> = { action };
      if (action === 'change-role') challengePayload.role = nextRole;
      if (action === 'approve-recovery') challengePayload.requestId = requestId;

      const challenge = await api<{ id: string; statement: string }>(
        `accounts/${account.id}/challenge`,
        challengePayload,
      );
      const signature = await signLocally(await file.text(), challenge.statement);
      const result = await api<{ token?: string; role?: string }>(
        `accounts/${account.id}/execute`,
        { challengeId: challenge.id, signature },
      );

      if (result.token) {
        setToken(result.token);
        setSuccess('Código de recuperação gerado. Entregue-o por canal independente; vale por 24 horas.');
      } else if (action === 'change-role') {
        setSuccess(
          `Papel de ${account.name} atualizado para ${ROLE_LABELS[nextRole]}. Sessões anteriores foram encerradas.`,
        );
        setSelectedId('');
      } else if (action === 'revoke') {
        setSuccess(`Conta de ${account.name} revogada. Sessões anteriores foram encerradas.`);
        setSelectedId('');
      } else {
        setSuccess(`Recuperação de ${account.name} aprovada. Sessões anteriores foram encerradas.`);
        setSelectedId('');
      }

      await Promise.all(
        ['accounts', 'credentials', 'audit', 'dashboard'].map(key =>
          client.invalidateQueries({ queryKey: [key] }),
        ),
      );
      form.reset();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel team-directory-panel" aria-labelledby="team-directory-heading">
      <div className="team-directory-header">
        <div>
          <h2 id="team-directory-heading">Diretório da equipe</h2>
          <p className="team-directory-subtitle">
            Consulte membros, fingerprints BLAKE3 e execute decisões assinadas de papel, revogação e recuperação.
          </p>
        </div>
        <div className="team-directory-controls">
          <div className="filter team-search-box">
            <Search size={16} aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Buscar por nome ou e-mail…"
              aria-label="Buscar por nome ou e-mail"
            />
          </div>
          <label className="compact-label team-role-filter">
            <span className="sr-only">Filtrar por papel</span>
            <select
              aria-label="Filtrar por papel"
              value={roleFilter}
              onChange={event => setRoleFilter(event.target.value as 'all' | Account['role'])}
            >
              <option value="all">Todos os papéis</option>
              <option value="owner">Governança</option>
              <option value="author">Autoria</option>
              <option value="reviewer">Revisão</option>
            </select>
          </label>
        </div>
      </div>

      {overview.error ? <Notice error>{overview.error.message}</Notice> : null}
      {error ? <Notice error>{error}</Notice> : null}
      {success ? <Notice>{success}</Notice> : null}

      {token ? (
        <div className="invitation-issued team-recovery-token">
          <span className="credential-status active">Código de recuperação gerado</span>
          <label htmlFor="recovery-token-input">Código de uso único</label>
          <input id="recovery-token-input" readOnly type="password" value={token} autoComplete="off" />
          <div className="team-recovery-token-actions">
            <button
              type="button"
              className="button secondary"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(token);
                  setSuccess('Código copiado. Oriente a pessoa a abrir /recuperar.');
                } catch {
                  setError('Não foi possível copiar o código.');
                }
              }}
            >
              <Copy size={15} />
              Copiar código
            </button>
          </div>
          <small>A recuperação ainda exige sua aprovação assinada após a prova de posse.</small>
        </div>
      ) : null}

      {overview.isPending ? (
        <div className="team-directory-loading">
          <LoadingCards />
        </div>
      ) : filteredAccounts.length === 0 ? (
        <div className="team-directory-empty">
          <Empty title="Nenhum membro encontrado">
            <p>Ajuste a busca ou o filtro de papel para visualizar os membros cadastrados.</p>
          </Empty>
        </div>
      ) : (
        <div className="table-wrap team-directory-table-wrap">
          <table className="team-directory-table">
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
                const isSelected = selectedId === account.id;
                const isOwner = account.role === 'owner';
                const isRevoked = account.status === 'revoked';
                const pendingRecoveries = recoveryRequests.filter(
                  req => req.targetId === account.id && req.revision === account.revision,
                );
                const nextRole: 'author' | 'reviewer' = account.role === 'author' ? 'reviewer' : 'author';
                const selectedRequest = pendingRecoveries.find(item => item.id === requestId);

                return (
                  <FragmentRow key={account.id}>
                    <tr className={isSelected ? 'is-selected' : isRevoked ? 'is-revoked' : ''}>
                      <td>
                        <div className="team-member-cell">
                          <strong>{account.name}</strong>
                          <small>{account.email}</small>
                        </div>
                      </td>
                      <td>
                        <span className={'role-chip ' + (isOwner ? 'role-owner' : '')}>
                          {ROLE_LABELS[account.role]}
                        </span>
                      </td>
                      <td>
                        <span className={'credential-status ' + (isRevoked ? 'rejected' : 'active')}>
                          {isRevoked ? 'Revogada' : 'Ativa'}
                        </span>
                      </td>
                      <td>
                        <div className="team-fingerprint-cell">
                          <code className="mono" title={`blake3:${account.fingerprint}`}>
                            {shortFingerprint(account.fingerprint)}
                          </code>
                          <button
                            type="button"
                            className="team-copy-btn"
                            title="Copiar fingerprint"
                            aria-label={`Copiar fingerprint de ${account.name}`}
                            onClick={() => void copyFingerprint(account.id, account.fingerprint)}
                          >
                            {copiedId === account.id ? <Check size={14} /> : <Copy size={14} />}
                          </button>
                        </div>
                      </td>
                      <td className="text-right">
                        {isOwner ? (
                          <span className="team-owner-note">Raiz fiduciária</span>
                        ) : (
                          <div className="team-row-actions">
                            {!isRevoked ? (
                              <>
                                <button
                                  type="button"
                                  className={
                                    'team-action-link primary' +
                                    (isSelected && action === 'change-role' ? ' active' : '')
                                  }
                                  onClick={() => openAction(account, 'change-role')}
                                >
                                  Alterar papel
                                </button>
                                <button
                                  type="button"
                                  className={
                                    'team-action-link danger' +
                                    (isSelected && action === 'revoke' ? ' active' : '')
                                  }
                                  onClick={() => openAction(account, 'revoke')}
                                >
                                  Revogar
                                </button>
                              </>
                            ) : null}
                            <button
                              type="button"
                              className={
                                'team-action-link primary' +
                                (isSelected && (action === 'issue-recovery' || action === 'approve-recovery')
                                  ? ' active'
                                  : '')
                              }
                              onClick={() => openAction(account, 'issue-recovery')}
                            >
                              {pendingRecoveries.length > 0 ? 'Aprovar recuperação' : 'Recuperar'}
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>

                    {isSelected && !isOwner ? (
                      <tr className="team-action-row">
                        <td colSpan={5}>
                          <form
                            className="team-inline-action"
                            onSubmit={event => void handleSignedSubmit(event, account)}
                          >
                            <div className="team-inline-action-header">
                              <div className="team-inline-action-title">
                                {action === 'change-role' ? (
                                  <UserCog size={18} />
                                ) : action === 'revoke' ? (
                                  <ShieldAlert size={18} />
                                ) : (
                                  <KeyRound size={18} />
                                )}
                                <h3>
                                  {action === 'change-role'
                                    ? `Alterar papel · ${account.name}`
                                    : action === 'revoke'
                                      ? `Revogar conta · ${account.name}`
                                      : `Recuperar acesso · ${account.name}`}
                                </h3>
                              </div>

                              {action === 'change-role' ? (
                                <span className="team-role-transition">
                                  <span>{ROLE_LABELS[account.role]}</span>
                                  <ArrowRight size={14} aria-hidden="true" />
                                  <strong>{ROLE_LABELS[nextRole]}</strong>
                                </span>
                              ) : null}
                            </div>

                            {action === 'issue-recovery' || action === 'approve-recovery' ? (
                              <div className="team-recovery-mode">
                                <label>
                                  Fluxo de recuperação
                                  <select
                                    value={action}
                                    onChange={event => {
                                      setAction(event.target.value as ActionKind);
                                      setRequestId(pendingRecoveries[0]?.id || '');
                                    }}
                                  >
                                    <option value="issue-recovery">Emitir código de recuperação (24h)</option>
                                    {pendingRecoveries.length > 0 ? (
                                      <option value="approve-recovery">
                                        Aprovar recuperação solicitada ({pendingRecoveries.length})
                                      </option>
                                    ) : null}
                                  </select>
                                </label>
                                {action === 'approve-recovery' ? (
                                  <>
                                    <label>
                                      Solicitação pendente
                                      <select
                                        required
                                        value={requestId}
                                        onChange={event => setRequestId(event.target.value)}
                                      >
                                        <option value="">Selecione uma solicitação</option>
                                        {pendingRecoveries.map(item => (
                                          <option key={item.id} value={item.id}>
                                            {item.id}
                                          </option>
                                        ))}
                                      </select>
                                    </label>
                                    {selectedRequest ? (
                                      <label>
                                        Nova chave pública — confira por canal independente
                                        <textarea readOnly rows={3} className="mono" value={selectedRequest.publicKey} />
                                      </label>
                                    ) : null}
                                  </>
                                ) : null}
                              </div>
                            ) : null}

                            {action === 'change-role' ? (
                              <p className="team-inline-hint">
                                Todas as sessões ativas de {account.name} serão encerradas imediatamente. Assinaturas
                                históricas permanecem verificáveis no arquivo de confiança.
                              </p>
                            ) : action === 'revoke' ? (
                              <p className="team-inline-hint">
                                A revogação bloqueia novos acessos e encerra sessões ativas imediatamente. A chave antiga
                                permanece no histórico de confiança.
                              </p>
                            ) : null}

                            <fieldset disabled={busy} className="team-inline-grid">
                              <label className="team-inline-key-field">
                                Sua chave de governança (.pem)
                                <input name="ownerKey" type="file" accept=".pem" required />
                              </label>
                              <label className="checkbox team-inline-confirm">
                                <input type="checkbox" required />
                                Confirmo a alteração fiduciária na trilha local
                              </label>
                              <div className="team-inline-buttons">
                                <button
                                  type="button"
                                  className="button secondary"
                                  onClick={() => {
                                    setSelectedId('');
                                    setRequestId('');
                                  }}
                                >
                                  Cancelar
                                </button>
                                <button className="button" disabled={busy}>
                                  {busy ? 'Processando…' : 'Assinar decisão'}
                                </button>
                              </div>
                            </fieldset>
                          </form>
                        </td>
                      </tr>
                    ) : null}
                  </FragmentRow>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <p className="team-directory-footnote">
        Contas de governança exigem recuperação operacional independente e não são alteradas por este fluxo.
      </p>
    </section>
  );
}

function FragmentRow({ children }: { children: React.ReactNode }) {
  return <>{children}</>;
}
