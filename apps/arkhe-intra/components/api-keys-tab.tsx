'use client';
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Copy, Eye, EyeOff, Plus, X } from 'lucide-react';
import { api } from '@/lib/client';
import { Empty, LoadingCards, Notice } from '@/components/ui';

export type ApiKeyItem = {
  id: string;
  tenantId: string;
  seat: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  status: 'active' | 'rotating' | 'revoked';
  createdAt: string;
  expiresAt: string | null;
  graceExpiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  rotatedToKeyId: string | null;
};

type RevealBanner = {
  action: 'created' | 'rotated';
  name: string;
  secret: string;
};

const AVAILABLE_SCOPES = [
  { id: 'verify:read', label: 'verify:read' },
  { id: 'billing:read', label: 'billing:read' },
  { id: 'billing:manage', label: 'billing:manage' },
  { id: 'keys:manage', label: 'keys:manage' },
] as const;

function maskSecret(secret: string): string {
  if (secret.length <= 17) return secret.slice(0, 9) + '••••••••••••';
  return `${secret.slice(0, 13)}${'•'.repeat(20)}${secret.slice(-4)}`;
}

function formatRelativeUse(iso: string | null): string {
  if (!iso) return 'Nunca usada';
  const diffMs = Math.max(0, Date.now() - new Date(iso).getTime());
  const mins = Math.floor(diffMs / 60000);
  if (mins < 2) return 'Agora mesmo';
  if (mins < 60) return `Há ${mins} min`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return hours === 1 ? 'Há 1 hora' : `Há ${hours} horas`;
  const days = Math.floor(hours / 24);
  return days === 1 ? 'Há 1 dia' : `Há ${days} dias`;
}

function statusLabel(status: ApiKeyItem['status']): string {
  if (status === 'active') return 'Ativa';
  if (status === 'rotating') return 'Rotacionando';
  return 'Revogada';
}

export function ApiKeysTab() {
  const client = useQueryClient();
  const keysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => api<{ keys: ApiKeyItem[] }>('credentials/api-keys'),
  });

  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [seat, setSeat] = useState('prod-core-01');
  const [environment, setEnvironment] = useState<'live' | 'test'>('live');
  const [scopes, setScopes] = useState<string[]>(['verify:read']);
  const [expiresInDays, setExpiresInDays] = useState('90');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [reveal, setReveal] = useState<RevealBanner | null>(null);
  const [secretVisible, setSecretVisible] = useState(false);
  const [copied, setCopied] = useState(false);

  const keys = keysQuery.data?.keys ?? [];

  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['api-keys'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
    ]);
  }

  function toggleScope(scopeId: string) {
    setScopes(prev =>
      prev.includes(scopeId) ? prev.filter(item => item !== scopeId) : [...prev, scopeId],
    );
  }

  async function handleCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!scopes.length) {
      setError('Selecione pelo menos um escopo.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        seat: seat.trim(),
        environment,
        scopes,
      };
      if (expiresInDays !== 'never') {
        payload.expiresInDays = Number(expiresInDays);
      }
      const created = await api<{ key: ApiKeyItem; secret: string }>('credentials/api-keys', payload);
      setReveal({ action: 'created', name: created.key.name, secret: created.secret });
      setSecretVisible(false);
      setCopied(false);
      setName('');
      setShowCreate(false);
      await refresh();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRotate(item: ApiKeyItem) {
    setBusy(true);
    setError('');
    try {
      const rotated = await api<{ key: ApiKeyItem; secret: string }>(
        `credentials/api-keys/${item.id}/rotate`,
        { graceSeconds: 900 },
      );
      setReveal({ action: 'rotated', name: rotated.key.name, secret: rotated.secret });
      setSecretVisible(false);
      setCopied(false);
      await refresh();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(item: ApiKeyItem) {
    setBusy(true);
    setError('');
    try {
      await api(`credentials/api-keys/${item.id}`, undefined, 'DELETE');
      await refresh();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCopySecret() {
    if (!reveal) return;
    try {
      await navigator.clipboard.writeText(reveal.secret);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError('Não foi possível copiar a chave. Confira a permissão do navegador.');
    }
  }

  return (
    <div className="api-keys-view">
      {error ? <Notice error>{error}</Notice> : null}

      {reveal ? (
        <section className="api-key-reveal-banner" role="status" aria-live="polite">
          <div className="api-key-reveal-info">
            <span className="api-key-reveal-icon" aria-hidden="true">
              <CheckCircle2 size={18} />
            </span>
            <div>
              <h2>
                {reveal.action === 'created' ? 'Chave criada: ' : 'Chave rotacionada: '}
                {reveal.name}
              </h2>
              <p>Copie este segredo agora. Ele não será exibido novamente.</p>
            </div>
          </div>
          <div className="api-key-reveal-controls">
            <div className="api-key-secret-box">
              <input
                type="text"
                readOnly
                aria-label="Segredo da chave de API"
                value={secretVisible ? reveal.secret : maskSecret(reveal.secret)}
                autoComplete="off"
                spellCheck={false}
              />
              <button
                type="button"
                className="api-key-eye-btn"
                aria-label={secretVisible ? 'Ocultar chave' : 'Mostrar chave'}
                aria-pressed={secretVisible}
                onClick={() => setSecretVisible(v => !v)}
              >
                {secretVisible ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>
            <button type="button" className="button api-key-copy-btn" onClick={handleCopySecret}>
              <Copy size={15} />
              <span>{copied ? 'Copiada' : 'Copiar chave'}</span>
            </button>
            <button
              type="button"
              className="api-key-dismiss-btn"
              aria-label="Fechar aviso da chave"
              onClick={() => setReveal(null)}
            >
              <X size={16} />
            </button>
          </div>
        </section>
      ) : null}

      {showCreate ? (
        <section className="panel api-key-create-panel">
          <div className="api-key-create-header">
            <div>
              <h2>Nova chave de API</h2>
              <p>Emita uma credencial opaca escopada ao tenant para chamadas autenticadas em POST /v1/verify.</p>
            </div>
            <button
              type="button"
              className="button secondary"
              onClick={() => setShowCreate(false)}
              disabled={busy}
            >
              Cancelar
            </button>
          </div>
          <form className="api-key-create-form" onSubmit={handleCreate}>
            <fieldset disabled={busy}>
              <div className="api-key-form-grid">
                <label>
                  Nome da chave
                  <input
                    name="name"
                    type="text"
                    required
                    maxLength={128}
                    placeholder="Ex.: Verifiable API Produção"
                    value={name}
                    onChange={e => setName(e.target.value)}
                  />
                </label>
                <label>
                  Assento (seat)
                  <input
                    name="seat"
                    type="text"
                    required
                    maxLength={64}
                    pattern="[A-Za-z0-9_-]+"
                    placeholder="prod-core-01"
                    value={seat}
                    onChange={e => setSeat(e.target.value)}
                  />
                </label>
                <label>
                  Ambiente
                  <select
                    name="environment"
                    value={environment}
                    onChange={e => setEnvironment(e.target.value as 'live' | 'test')}
                  >
                    <option value="live">Produção (ark_live_)</option>
                    <option value="test">Homologação / CI (ark_test_)</option>
                  </select>
                </label>
                <label>
                  Expiração
                  <select
                    name="expiresInDays"
                    value={expiresInDays}
                    onChange={e => setExpiresInDays(e.target.value)}
                  >
                    <option value="30">30 dias</option>
                    <option value="90">90 dias</option>
                    <option value="365">365 dias</option>
                    <option value="never">Sem expiração</option>
                  </select>
                </label>
              </div>
              <div className="api-key-scopes-fieldset">
                <span className="api-key-scopes-label">Escopos autorizados</span>
                <div className="api-key-scopes-options">
                  {AVAILABLE_SCOPES.map(scope => (
                    <label key={scope.id} className="api-key-scope-check">
                      <input
                        type="checkbox"
                        checked={scopes.includes(scope.id)}
                        onChange={() => toggleScope(scope.id)}
                      />
                      <span className="api-key-scope-badge">{scope.label}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="api-key-form-actions">
                <button type="submit" className="button" disabled={busy || !scopes.length}>
                  <Plus size={16} />
                  <span>{busy ? 'Gerando chave…' : 'Criar chave de API'}</span>
                </button>
              </div>
            </fieldset>
          </form>
        </section>
      ) : null}

      <section className="panel api-keys-card">
        <div className="api-keys-card-header">
          <h2>Chaves de API do tenant</h2>
          <button
            type="button"
            className="button api-key-new-btn"
            onClick={() => {
              setShowCreate(v => !v);
              setError('');
            }}
            disabled={busy}
          >
            <span>+ Nova chave de API</span>
          </button>
        </div>

        {keysQuery.isPending ? (
          <div className="api-keys-loading">
            <LoadingCards />
          </div>
        ) : keysQuery.error ? (
          <div className="api-keys-loading">
            <Notice error>{keysQuery.error.message}</Notice>
          </div>
        ) : keys.length === 0 ? (
          <div className="api-keys-empty">
            <Empty title="Nenhuma chave de API emitida">
              <p>Clique em &ldquo;+ Nova chave de API&rdquo; para criar sua primeira credencial do Verifiable API.</p>
            </Empty>
          </div>
        ) : (
          <div className="api-keys-table-wrap">
            <table className="api-keys-table">
              <thead>
                <tr>
                  <th>Nome</th>
                  <th>Prefixo</th>
                  <th>Assento</th>
                  <th>Escopos</th>
                  <th>Último uso</th>
                  <th>Status</th>
                  <th className="text-right">Ações</th>
                </tr>
              </thead>
              <tbody>
                {keys.map(item => {
                  const isRevoked = item.status === 'revoked';
                  return (
                    <tr key={item.id} className={isRevoked ? 'is-revoked' : ''}>
                      <td className="api-key-col-name">{item.name}</td>
                      <td className="api-key-col-mono">{item.keyPrefix}...</td>
                      <td className="api-key-col-mono">{item.seat}</td>
                      <td>
                        <div className="api-key-scope-list">
                          {item.scopes.map(scope => (
                            <span key={scope} className="api-key-scope-badge">
                              {scope}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="api-key-col-muted">{formatRelativeUse(item.lastUsedAt)}</td>
                      <td>
                        <span className={`api-key-status-pill status-${item.status}`}>
                          {statusLabel(item.status)}
                        </span>
                      </td>
                      <td className="api-key-col-actions">
                        {isRevoked ? (
                          <button type="button" className="api-key-action-disabled" disabled>
                            Revogada
                          </button>
                        ) : (
                          <div className="api-key-actions-group">
                            <button
                              type="button"
                              className="api-key-action-rotate"
                              disabled={busy}
                              onClick={() => void handleRotate(item)}
                            >
                              Rotacionar
                            </button>
                            <button
                              type="button"
                              className="api-key-action-revoke"
                              disabled={busy}
                              onClick={() => void handleRevoke(item)}
                            >
                              Revogar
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
        )}
      </section>
    </div>
  );
}
