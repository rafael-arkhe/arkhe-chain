'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Copy, Eye, EyeOff, Plus, X } from 'lucide-react';
import { api, formatUiError } from '@/lib/client';
import { useClipboardCopy } from '@/lib/use-clipboard-copy';
import {
  DEFAULT_API_KEY_FILTERS,
  filterApiKeys,
  formatApiKeyPrefixDisplay,
  hasActiveApiKeyFilters,
  loadApiKeyFilters,
  parseApiKeyFiltersFromSearchParams,
  resolveCopyableApiKeyPrefix,
  saveApiKeyFilters,
  serializeApiKeyFiltersToSearchParams,
  type ApiKeyEnvironmentFilter,
  type ApiKeyFilterState,
  type ApiKeyStatusFilter,
} from '@/lib/api-keys-client.mjs';
import type { ApiKeySecretSyncStatus, SecretProviderHealth } from '@/lib/types';
import { CopyButton, Empty, Notice, QueryPanelState, SearchFilterField } from '@/components/ui';
import { SlideOverDialog } from '@/components/slide-over-dialog';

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
  seat: string;
  secret: string;
  secretSync?: ApiKeySecretSyncStatus;
};

type PendingKeyAction = {
  mode: 'rotate' | 'revoke';
  item: ApiKeyItem;
};

const DEFAULT_ROTATE_GRACE_SECONDS = 900;
const VERIFY_ENDPOINT = 'https://intra.arkhe.local/v1/verify';

const ROTATE_GRACE_OPTIONS = [
  { value: 0, label: 'Expirar imediatamente' },
  { value: 900, label: '15 minutos' },
  { value: 3600, label: '1 hora' },
  { value: 86400, label: '24 horas' },
  { value: 259200, label: '3 dias' },
  { value: 604800, label: '7 dias' },
] as const;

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

function buildVerifyCurlSnippet(secret: string, seat: string): string {
  return `curl -X POST ${VERIFY_ENDPOINT} \\\n  -H "Authorization: Bearer ${secret}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"seat": "${seat}"}'`;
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
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const keysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => api<{ keys: ApiKeyItem[]; secretProvider?: SecretProviderHealth }>('credentials/api-keys'),
  });

  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [seat, setSeat] = useState('prod-core-01');
  const [environment, setEnvironment] = useState<'live' | 'test'>('live');
  const [scopes, setScopes] = useState<string[]>(['verify:read']);
  const [expiresInDays, setExpiresInDays] = useState('90');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [actionError, setActionError] = useState('');
  const [reveal, setReveal] = useState<RevealBanner | null>(null);
  const [secretVisible, setSecretVisible] = useState(false);
  const [copyAnnouncement, setCopyAnnouncement] = useState('');
  const [pendingAction, setPendingAction] = useState<PendingKeyAction | null>(null);
  const [rotateGraceSeconds, setRotateGraceSeconds] = useState<number>(
    DEFAULT_ROTATE_GRACE_SECONDS,
  );
  const [filters, setFilters] = useState<ApiKeyFilterState>(() => {
    const fromUrl = parseApiKeyFiltersFromSearchParams(searchParams);
    return hasActiveApiKeyFilters(fromUrl) ? fromUrl : loadApiKeyFilters();
  });
  const latestFiltersRef = useRef<ApiKeyFilterState>(filters);
  latestFiltersRef.current = filters;
  const prevSearchParamsKeyRef = useRef<string>(searchParams.toString());
  const actionTriggerRef = useRef<HTMLButtonElement | null>(null);
  const newKeyButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    saveApiKeyFilters(filters);
  }, [filters]);

  useEffect(() => {
    const currentKey = searchParams.toString();
    if (currentKey === prevSearchParamsKeyRef.current) return;
    prevSearchParamsKeyRef.current = currentKey;
    const parsed = parseApiKeyFiltersFromSearchParams(searchParams);
    setFilters(prev => {
      if (
        prev.query.trim() === parsed.query &&
        prev.environment === parsed.environment &&
        prev.status === parsed.status &&
        prev.hideRevoked === parsed.hideRevoked
      ) {
        return prev;
      }
      latestFiltersRef.current = parsed;
      return parsed;
    });
  }, [searchParams]);

  const secretCopy = useClipboardCopy({
    resetDelayMs: 2000,
    copiedAnnouncement: 'Chave de API copiada para a área de transferência.',
    errorAnnouncement: 'Não foi possível copiar a chave de API.',
    onSuccess: () => {
      setError('');
    },
    onError: () => {
      setError('Não foi possível copiar a chave. Confira a permissão do navegador.');
    },
    onAnnounce: message => {
      setCopyAnnouncement(message);
    },
  });

  const curlCopy = useClipboardCopy({
    resetDelayMs: 2000,
    copiedAnnouncement: 'Comando curl copiado para a área de transferência.',
    errorAnnouncement: 'Não foi possível copiar o comando curl.',
    onSuccess: () => {
      setError('');
    },
    onError: () => {
      setError('Não foi possível copiar o comando curl. Confira a permissão do navegador.');
    },
    onAnnounce: message => {
      setCopyAnnouncement(message);
    },
  });

  const keys = keysQuery.data?.keys ?? [];
  const secretProvider = keysQuery.data?.secretProvider;
  const filteredKeys = useMemo(() => filterApiKeys(keys, filters), [keys, filters]);

  function updateFilters(
    updater: ApiKeyFilterState | ((prev: ApiKeyFilterState) => ApiKeyFilterState),
  ) {
    const next = typeof updater === 'function' ? updater(latestFiltersRef.current) : updater;
    latestFiltersRef.current = next;
    setFilters(next);
    const nextParams = serializeApiKeyFiltersToSearchParams(searchParams, next);
    const nextQuery = nextParams.toString();
    if (nextQuery === searchParams.toString()) return;
    const targetPath = pathname || '/credenciais';
    router.replace(nextQuery ? `${targetPath}?${nextQuery}` : targetPath, { scroll: false });
  }

  function clearFilters() {
    updateFilters({ ...DEFAULT_API_KEY_FILTERS });
  }

  function openActionDialog(
    mode: PendingKeyAction['mode'],
    item: ApiKeyItem,
    trigger: HTMLButtonElement,
  ) {
    actionTriggerRef.current = trigger;
    setRotateGraceSeconds(DEFAULT_ROTATE_GRACE_SECONDS);
    setError('');
    setActionError('');
    setPendingAction({ mode, item });
  }

  function closeActionDialog() {
    setPendingAction(null);
    setActionError('');
    setRotateGraceSeconds(DEFAULT_ROTATE_GRACE_SECONDS);
  }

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
      const created = await api<{ key: ApiKeyItem; secret: string; secretSync?: ApiKeySecretSyncStatus }>('credentials/api-keys', payload);
      setReveal({
        action: 'created',
        name: created.key.name,
        seat: created.key.seat,
        secret: created.secret,
        secretSync: created.secretSync,
      });
      setSecretVisible(false);
      secretCopy.reset();
      curlCopy.reset();
      setCopyAnnouncement(`Chave de API ${created.key.name} criada. Copie o segredo agora.`);
      setName('');
      setShowCreate(false);
      await refresh();
    } catch (cause) {
      setError(formatUiError(cause, 'Não foi possível criar a chave de API.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleRotate(item: ApiKeyItem, graceSeconds: number) {
    setBusy(true);
    setActionError('');
    try {
      const rotated = await api<{ key: ApiKeyItem; secret: string; secretSync?: ApiKeySecretSyncStatus }>(
        `credentials/api-keys/${item.id}/rotate`,
        { graceSeconds },
      );
      setReveal({
        action: 'rotated',
        name: rotated.key.name,
        seat: rotated.key.seat,
        secret: rotated.secret,
        secretSync: rotated.secretSync,
      });
      setSecretVisible(false);
      secretCopy.reset();
      curlCopy.reset();
      setCopyAnnouncement(`Chave de API ${rotated.key.name} rotacionada. Copie o novo segredo agora.`);
      closeActionDialog();
      await refresh();
    } catch (cause) {
      setActionError(formatUiError(cause, 'Não foi possível rotacionar a chave de API.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(item: ApiKeyItem) {
    setBusy(true);
    setActionError('');
    let revoked = false;
    try {
      await api(`credentials/api-keys/${item.id}`, undefined, 'DELETE');
      revoked = true;
      setCopyAnnouncement(`Chave de API ${item.name} revogada.`);
      closeActionDialog();
      await refresh();
    } catch (cause) {
      setActionError(formatUiError(cause, 'Não foi possível revogar a chave de API.'));
    } finally {
      setBusy(false);
      if (revoked) {
        requestAnimationFrame(() => {
          newKeyButtonRef.current?.focus();
        });
      }
    }
  }

  async function handleCopySecret() {
    if (!reveal) return;
    await secretCopy.copy(reveal.secret);
  }

  async function handleCopyCurl() {
    if (!reveal) return;
    await curlCopy.copy(buildVerifyCurlSnippet(reveal.secret, reveal.seat));
  }

  return (
    <div className="api-keys-view">
      <span
        className="sr-only"
        role="status"
        aria-live="polite"
        style={{
          position: 'absolute',
          width: '1px',
          height: '1px',
          padding: 0,
          margin: '-1px',
          overflow: 'hidden',
          clip: 'rect(0, 0, 0, 0)',
          whiteSpace: 'nowrap',
          border: 0,
        }}
      >
        {copyAnnouncement}
      </span>
      {error ? <Notice error>{error}</Notice> : null}

      {reveal ? (
        <section className="api-key-reveal-banner" aria-labelledby="api-key-reveal-title">
          <div className="api-key-reveal-info">
            <span className="api-key-reveal-icon" aria-hidden="true">
              <CheckCircle2 size={18} />
            </span>
            <div>
              <h2 id="api-key-reveal-title">
                {reveal.action === 'created' ? 'Chave criada: ' : 'Chave rotacionada: '}
                {reveal.name}
              </h2>
              <p>
                Copie este segredo agora. Ele não será exibido novamente.
                {reveal.secretSync?.synced
                  ? ` Sincronizada no cofre Infisical (${reveal.secretSync.secretPath ?? '/arkhe/api-keys'}).`
                  : ''}
              </p>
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
              <span>{secretCopy.status === 'copied' ? 'Copiada' : 'Copiar chave'}</span>
            </button>
            <button
              type="button"
              className="api-key-dismiss-btn"
              aria-label="Fechar aviso da chave"
              onClick={() => {
                secretCopy.reset();
                curlCopy.reset();
                setReveal(null);
              }}
            >
              <X size={16} />
            </button>
          </div>
          <div className="token-curl-block" style={{ flexBasis: '100%', width: '100%' }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '12px',
                marginBottom: '8px',
                flexWrap: 'wrap',
              }}
            >
              <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--arkhe-pass)' }}>
                Exemplo rápido para POST /v1/verify
              </span>
              <button
                type="button"
                className="button secondary"
                onClick={handleCopyCurl}
              >
                <Copy size={15} />
                <span>{curlCopy.status === 'copied' ? 'Curl copiado' : 'Copiar curl'}</span>
              </button>
            </div>
            <pre
              className="mono"
              style={{
                margin: 0,
                padding: '12px 14px',
                borderRadius: '8px',
                background: 'var(--arkhe-surface-lowest)',
                border: '1px solid var(--arkhe-pass-border)',
                color: 'var(--arkhe-on-surface)',
                overflowX: 'auto',
                fontSize: '12px',
                lineHeight: 1.6,
              }}
            >
              <code>
                {buildVerifyCurlSnippet(
                  secretVisible ? reveal.secret : maskSecret(reveal.secret),
                  reveal.seat,
                )}
              </code>
            </pre>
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
              <fieldset className="api-key-scopes-fieldset">
                <legend className="api-key-scopes-label">Escopos autorizados</legend>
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
              </fieldset>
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
          <div>
            <h2>Chaves de API do tenant</h2>
            {secretProvider ? (
              <p className="api-key-col-muted" style={{ margin: '4px 0 0', fontSize: '12px' }}>
                {secretProvider.provider === 'infisical' && secretProvider.enabled
                  ? secretProvider.ready
                    ? `Cofre Infisical ativo (${secretProvider.environment ?? 'produção'} · ${secretProvider.secretPath ?? '/arkhe/api-keys'})`
                    : 'Cofre Infisical configurado em modo fail-closed (verifique as credenciais no servidor)'
                  : 'Armazenamento local por hash SHA-256 (Infisical não habilitado)'}
              </p>
            ) : null}
          </div>
          <button
            ref={newKeyButtonRef}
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

        <QueryPanelState
          isPending={keysQuery.isPending}
          isError={Boolean(keysQuery.error)}
          error={keysQuery.error}
          errorMessage="Não foi possível carregar as chaves de API."
          onRetry={() => void keysQuery.refetch()}
          retryDisabled={keysQuery.isFetching}
        >
          {keys.length === 0 ? (
          <div className="api-keys-empty">
            <Empty title="Nenhuma chave de API emitida">
              <p>Clique em &ldquo;+ Nova chave de API&rdquo; para criar sua primeira credencial do Verifiable API.</p>
            </Empty>
          </div>
        ) : (
          <>
            <div className="api-keys-toolbar" role="search" aria-label="Filtrar chaves de API">
              <div className="api-keys-toolbar-controls">
                <SearchFilterField
                  id="api-keys-search"
                  name="apiKeysSearch"
                  className="api-keys-search"
                  value={filters.query}
                  onChange={query => updateFilters(prev => ({ ...prev, query }))}
                  placeholder="Buscar por nome, assento, prefixo ou escopo"
                  ariaLabel="Buscar chaves de API"
                  clearLabel="Limpar busca"
                  searchIconSize={16}
                  clearIconSize={15}
                />
                <label className="api-keys-filter-field">
                  <span className="api-keys-filter-label">Ambiente</span>
                  <select
                    aria-label="Filtrar por ambiente"
                    value={filters.environment}
                    onChange={event =>
                      updateFilters(prev => ({
                        ...prev,
                        environment: event.target.value as ApiKeyEnvironmentFilter,
                      }))
                    }
                  >
                    <option value="all">Todos</option>
                    <option value="live">Produção</option>
                    <option value="test">Teste</option>
                  </select>
                </label>
                <label className="api-keys-filter-field">
                  <span className="api-keys-filter-label">Status</span>
                  <select
                    aria-label="Filtrar por status"
                    value={filters.status}
                    onChange={event => {
                      const nextStatus = event.target.value as ApiKeyStatusFilter;
                      updateFilters(prev => ({
                        ...prev,
                        status: nextStatus,
                        hideRevoked: nextStatus === 'revoked' ? false : prev.hideRevoked,
                      }));
                    }}
                  >
                    <option value="all">Todos</option>
                    <option value="active">Ativa</option>
                    <option value="rotating">Em rotação</option>
                    <option value="revoked">Revogada</option>
                  </select>
                </label>
                <label className="api-keys-toggle-check">
                  <input
                    type="checkbox"
                    checked={filters.hideRevoked}
                    onChange={event => {
                      const nextHideRevoked = event.target.checked;
                      updateFilters(prev => ({
                        ...prev,
                        hideRevoked: nextHideRevoked,
                        status: nextHideRevoked && prev.status === 'revoked' ? 'all' : prev.status,
                      }));
                    }}
                  />
                  <span>Ocultar revogadas</span>
                </label>
                {hasActiveApiKeyFilters(filters) ? (
                  <button
                    type="button"
                    className="button secondary api-tokens-clear-btn"
                    onClick={clearFilters}
                  >
                    Limpar filtros
                  </button>
                ) : null}
              </div>
              <span className="api-keys-count" aria-live="polite">
                Exibindo {filteredKeys.length} de {keys.length} {keys.length === 1 ? 'chave' : 'chaves'}
              </span>
            </div>

            {filteredKeys.length === 0 ? (
              <div className="api-keys-empty">
                <Empty title="Nenhuma chave corresponde aos filtros">
                  <p>Ajuste a busca, o ambiente ou o status selecionado para visualizar outras chaves de API.</p>
                  <button type="button" className="button secondary" onClick={clearFilters}>
                    Limpar filtros
                  </button>
                </Empty>
              </div>
            ) : (
              <div className="api-keys-table-wrap">
                <table className="api-keys-table">
                  <thead>
                    <tr>
                      <th scope="col">Nome</th>
                      <th scope="col">Prefixo</th>
                      <th scope="col">Assento</th>
                      <th scope="col">Escopos</th>
                      <th scope="col">Último uso</th>
                      <th scope="col">Status</th>
                      <th scope="col" className="text-right">Ações</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredKeys.map(item => {
                      const isRevoked = item.status === 'revoked';
                      const copyablePrefix = resolveCopyableApiKeyPrefix(item.keyPrefix);
                      return (
                        <tr key={item.id} className={isRevoked ? 'is-revoked' : ''}>
                          <td className="api-key-col-name">{item.name}</td>
                          <td className="api-key-col-mono" title={copyablePrefix ?? undefined}>
                            <div className="nonce-id-cell">
                              <span>{formatApiKeyPrefixDisplay(item.keyPrefix)}</span>
                              {copyablePrefix ? (
                                <CopyButton
                                  value={copyablePrefix}
                                  ariaLabel={`Copiar prefixo ${copyablePrefix}`}
                                  title="Copiar prefixo da chave de API"
                                  copiedAnnouncement={`Prefixo ${copyablePrefix} copiado para a área de transferência.`}
                                  failedAnnouncement="Não foi possível copiar o prefixo da chave de API."
                                  className="nonce-copy-btn"
                                  iconSize={14}
                                  onCopySuccess={() => setError('')}
                                  onCopyError={cause =>
                                    setError(
                                      formatUiError(
                                        cause,
                                        'Não foi possível copiar o prefixo da chave de API. Confira a permissão do navegador.',
                                      ),
                                    )
                                  }
                                />
                              ) : null}
                            </div>
                          </td>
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
                                  aria-haspopup="dialog"
                                  disabled={busy}
                                  onClick={event => openActionDialog('rotate', item, event.currentTarget)}
                                >
                                  Rotacionar
                                </button>
                                <button
                                  type="button"
                                  className="api-key-action-revoke"
                                  aria-haspopup="dialog"
                                  disabled={busy}
                                  onClick={event => openActionDialog('revoke', item, event.currentTarget)}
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
          </>
          )}
        </QueryPanelState>
      </section>

      <SlideOverDialog
        id="api-key-action-dialog"
        open={Boolean(pendingAction)}
        onOpenChange={open => {
          if (!open) {
            closeActionDialog();
          }
        }}
        busy={busy}
        eyebrow={
          pendingAction?.mode === 'revoke'
            ? 'CONFIRMAÇÃO DE REVOGAÇÃO'
            : 'ROTAÇÃO COM JANELA DE CARÊNCIA'
        }
        title={
          pendingAction?.mode === 'revoke'
            ? 'Revogar chave de API'
            : 'Rotacionar chave de API'
        }
        closeLabel="Fechar confirmação"
        className="directory-action-drawer"
        error={actionError}
        returnFocusTo={actionTriggerRef}
      >
        {pendingAction ? (
          <>
            <dl style={{ margin: '0 0 16px', fontSize: '13px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '12px', padding: '6px 0', borderBottom: '1px solid var(--arkhe-border)' }}>
                <dt style={{ color: 'var(--arkhe-on-surface-variant)' }}>Nome</dt>
                <dd style={{ margin: 0, fontWeight: 600 }}>{pendingAction.item.name}</dd>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '12px', padding: '6px 0', borderBottom: '1px solid var(--arkhe-border)' }}>
                <dt style={{ color: 'var(--arkhe-on-surface-variant)' }}>Prefixo</dt>
                <dd className="mono" style={{ margin: 0 }}>{pendingAction.item.keyPrefix}...</dd>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '12px', padding: '6px 0' }}>
                <dt style={{ color: 'var(--arkhe-on-surface-variant)' }}>Assento</dt>
                <dd className="mono" style={{ margin: 0 }}>{pendingAction.item.seat}</dd>
              </div>
            </dl>

            {pendingAction.mode === 'revoke' ? (
              <>
                <p
                  role="alert"
                  style={{
                    margin: '0 0 18px',
                    padding: '12px 14px',
                    borderRadius: '8px',
                    background: 'var(--arkhe-fail-bg)',
                    color: 'var(--arkhe-fail)',
                    fontSize: '13px',
                    lineHeight: 1.5,
                  }}
                >
                  Esta ação é irreversível. A chave perderá o acesso imediatamente para chamadas em{' '}
                  <code>POST /v1/verify</code> e não poderá ser reativada.
                </p>
                <div className="directory-drawer-buttons">
                  <button
                    type="button"
                    className="button secondary"
                    disabled={busy}
                    onClick={closeActionDialog}
                  >
                    Cancelar
                  </button>
                  <button
                    type="button"
                    className="directory-action-btn danger-soft"
                    disabled={busy}
                    onClick={() => void handleRevoke(pendingAction.item)}
                  >
                    {busy ? 'Revogando…' : 'Confirmar revogação'}
                  </button>
                </div>
              </>
            ) : (
              <>
                <p style={{ margin: '0 0 14px', fontSize: '13px', color: 'var(--arkhe-on-surface-variant)', lineHeight: 1.5 }}>
                  Uma nova chave ativa será emitida imediatamente. Escolha por quanto tempo a chave
                  anterior permanecerá válida durante a migração.
                </p>
                <label
                  htmlFor="api-key-rotate-grace"
                  style={{ display: 'block', fontSize: '13px', fontWeight: 500, marginBottom: '16px' }}
                >
                  Janela de carência da chave atual
                  <select
                    id="api-key-rotate-grace"
                    name="graceSeconds"
                    value={String(rotateGraceSeconds)}
                    disabled={busy}
                    onChange={event => setRotateGraceSeconds(Number(event.target.value))}
                    style={{ display: 'block', width: '100%', marginTop: '6px' }}
                  >
                    {ROTATE_GRACE_OPTIONS.map(option => (
                      <option key={option.value} value={String(option.value)}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="directory-drawer-buttons">
                  <button
                    type="button"
                    className="button secondary"
                    disabled={busy}
                    onClick={closeActionDialog}
                  >
                    Cancelar
                  </button>
                  <button
                    type="button"
                    className="button"
                    disabled={busy}
                    onClick={() => void handleRotate(pendingAction.item, rotateGraceSeconds)}
                  >
                    {busy ? 'Rotacionando…' : 'Confirmar rotação'}
                  </button>
                </div>
              </>
            )}
          </>
        ) : null}
      </SlideOverDialog>
    </div>
  );
}
