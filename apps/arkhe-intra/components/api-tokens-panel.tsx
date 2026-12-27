'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, EyeOff, KeyRound } from 'lucide-react';
import { api, formatUiError } from '@/lib/client';
import {
  DEFAULT_CALLER_TOKEN_FILTERS,
  applyOptimisticTokenMint,
  applyOptimisticTokenRevoke,
  buildCallerTokenCurlSnippet,
  filterCallerTokens,
  hasActiveCallerTokenFilters,
  parseCallerTokenFiltersFromSearchParams,
  resolveCallerTokensViewState,
  serializeCallerTokenFiltersToSearchParams,
  type CallerTokenFilterState,
  type CallerTokenStatusFilter,
  type CallerTokensListResult,
} from '@/lib/api-tokens.mjs';
import { CopyButton, Empty, Notice, QueryPanelState, SearchFilterField } from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import type { CallerTokenRevokeConfirmTarget } from '@/lib/types';

type ApiTokensConfig = {
  seats: string[];
  scopes: string[];
  defaultTtlSeconds: number;
  minTtlSeconds: number;
  maxTtlSeconds: number;
  verifyEndpoint: string;
  configured: boolean;
};

type MintedToken = {
  schema: string;
  token: string;
  tokenType: string;
  kid: string | null;
  seat: string;
  subject: string;
  scopes: string[];
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  ttlSeconds: number;
  verifyEndpoint: string;
};

const TTL_OPTIONS = [
  { label: '15 min', seconds: 900 },
  { label: '1 hora', seconds: 3600 },
  { label: '4 horas', seconds: 14400 },
  { label: '24 horas', seconds: 86400 },
] as const;

const AVAILABLE_SCOPES = ['verify:read', 'billing:read'] as const;
const TOKENS_LIST_QUERY_KEY = ['api-tokens-list'] as const;

function formatRemainingValidity(expiresAtUnix: number, nowMs: number): string {
  const remainingSec = Math.max(0, expiresAtUnix - Math.floor(nowMs / 1000));
  if (remainingSec <= 60) return 'menos de 1 min';
  const totalMin = Math.floor(remainingSec / 60);
  if (totalMin < 60) return `${totalMin} min`;
  const hours = Math.floor(totalMin / 60);
  const mins = totalMin % 60;
  return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
}

function formatTableExpiry(expiresAtUnix: number, nowMs: number): string {
  const remainingSec = Math.max(0, expiresAtUnix - Math.floor(nowMs / 1000));
  if (remainingSec === 0) return 'Expirado';
  const totalMin = Math.floor(remainingSec / 60);
  if (totalMin < 60) return `Expira em ${Math.max(1, totalMin)}m`;
  const hours = Math.floor(totalMin / 60);
  return `Expira em ${hours}h`;
}

export function ApiTokensPanel() {
  const queryClient = useQueryClient();
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const configQuery = useQuery({
    queryKey: ['api-tokens-config'],
    queryFn: () => api<ApiTokensConfig>('credentials/tokens/config'),
  });
  const tokensQuery = useQuery({
    queryKey: TOKENS_LIST_QUERY_KEY,
    queryFn: () => api<CallerTokensListResult>('credentials/tokens'),
    retry: false,
  });

  const seats = configQuery.data?.seats ?? [];
  const configReady = configQuery.isSuccess && seats.length > 0;
  const verifyEndpoint = configQuery.data?.verifyEndpoint || 'https://intra.arkhe.local/v1/verify';

  const [seat, setSeat] = useState('');
  const [subject, setSubject] = useState('agent-verifier-ci');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['verify:read']);
  const [ttlSeconds, setTtlSeconds] = useState<number>(3600);
  const [busy, setBusy] = useState(false);
  const [revokingTokenId, setRevokingTokenId] = useState<string | null>(null);
  const [pendingRevokeToken, setPendingRevokeToken] =
    useState<CallerTokenRevokeConfirmTarget | null>(null);
  const [revokeConfirmError, setRevokeConfirmError] = useState('');
  const [error, setError] = useState('');
  const [issued, setIssued] = useState<MintedToken | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [filters, setFilters] = useState<CallerTokenFilterState>(() =>
    parseCallerTokenFiltersFromSearchParams(searchParams),
  );
  const latestFiltersRef = useRef<CallerTokenFilterState>(filters);
  latestFiltersRef.current = filters;
  const prevSearchParamsKeyRef = useRef<string>(searchParams.toString());
  const revokeTriggerRef = useRef<HTMLButtonElement | null>(null);
  const tokensHeadingRef = useRef<HTMLHeadingElement | null>(null);

  const effectiveSeat = seats.includes(seat) ? seat : (seats[0] ?? '');

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const currentKey = searchParams.toString();
    if (currentKey === prevSearchParamsKeyRef.current) return;
    prevSearchParamsKeyRef.current = currentKey;
    const parsed = parseCallerTokenFiltersFromSearchParams(searchParams);
    setFilters(prev => {
      if (prev.query.trim() === parsed.query && prev.status === parsed.status) {
        return prev;
      }
      latestFiltersRef.current = parsed;
      return parsed;
    });
  }, [searchParams]);

  function updateFilters(
    updater: CallerTokenFilterState | ((prev: CallerTokenFilterState) => CallerTokenFilterState),
  ) {
    const next = typeof updater === 'function' ? updater(latestFiltersRef.current) : updater;
    latestFiltersRef.current = next;
    setFilters(next);
    const nextParams = serializeCallerTokenFiltersToSearchParams(searchParams, next);
    const nextQuery = nextParams.toString();
    if (nextQuery === searchParams.toString()) return;
    const targetPath = pathname || '/credenciais';
    router.replace(nextQuery ? `${targetPath}?${nextQuery}` : targetPath, { scroll: false });
  }

  function clearFilters() {
    updateFilters({ ...DEFAULT_CALLER_TOKEN_FILTERS });
  }

  function toggleScope(scope: string) {
    setSelectedScopes(prev =>
      prev.includes(scope) ? prev.filter(item => item !== scope) : [...prev, scope],
    );
  }

  async function handleMint(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!configReady || !effectiveSeat) {
      setError(
        'Aguarde o carregamento da configuração autoritativa do servidor antes de emitir o token.',
      );
      return;
    }
    if (selectedScopes.length === 0) {
      setError('Selecione ao menos um escopo para emitir o token.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const result = await api<MintedToken>('credentials/tokens', {
        seat: effectiveSeat,
        subject: subject.trim(),
        scopes: selectedScopes,
        ttlSeconds,
      });
      setIssued(result);
      setShowToken(false);
      setNowMs(Date.now());
      queryClient.setQueryData<CallerTokensListResult | undefined>(TOKENS_LIST_QUERY_KEY, current =>
        applyOptimisticTokenMint(current, {
          token_id: result.nonce,
          label: result.subject,
          seat: result.seat,
          subject: result.subject,
          scopes: result.scopes,
          created_at: result.issuedAt,
          expires_at: result.expiresAt,
          revoked_at: null,
        }),
      );
      await queryClient.invalidateQueries({ queryKey: TOKENS_LIST_QUERY_KEY });
    } catch (cause) {
      setError(formatUiError(cause, 'Não foi possível emitir o token de API.'));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(entry: CallerTokenRevokeConfirmTarget): Promise<boolean> {
    setRevokingTokenId(entry.token_id);
    setRevokeConfirmError('');
    setError('');
    try {
      await api('credentials/tokens/revoke', {
        tokenId: entry.token_id,
        expiresAt: entry.expires_at,
      });
      const revokedAt = Math.floor(Date.now() / 1000);
      queryClient.setQueryData<CallerTokensListResult | undefined>(TOKENS_LIST_QUERY_KEY, current =>
        applyOptimisticTokenRevoke(current, entry.token_id, revokedAt),
      );
      await queryClient.invalidateQueries({ queryKey: TOKENS_LIST_QUERY_KEY });
      return true;
    } catch (cause) {
      const message = formatUiError(cause, 'Não foi possível revogar o token de API.');
      setRevokeConfirmError(message);
      setError(message);
      return false;
    } finally {
      setRevokingTokenId(null);
    }
  }

  async function executeConfirmRevoke() {
    if (!pendingRevokeToken) return;
    const ok = await handleRevoke(pendingRevokeToken);
    if (ok) {
      setPendingRevokeToken(null);
      setRevokeConfirmError('');
    }
  }

  const listState = resolveCallerTokensViewState({
    isPending: tokensQuery.isPending,
    isError: tokensQuery.isError,
    error: tokensQuery.error,
    data: tokensQuery.data,
  });
  const activeCount = listState.activeCount;
  const filteredTokens = useMemo(
    () => filterCallerTokens(listState.tokens, filters, nowMs),
    [listState.tokens, filters, nowMs],
  );
  const filtersActive = hasActiveCallerTokenFilters(filters);
  const activeVerifyUrl = issued?.verifyEndpoint || verifyEndpoint;
  const curlSnippet = buildCallerTokenCurlSnippet({
    verifyUrl: activeVerifyUrl,
    token: issued?.token,
    showToken,
    seat: issued ? issued.seat : effectiveSeat,
    subject: issued ? issued.subject : subject,
  });

  return (
    <div className="api-tokens-workspace">
      {error ? <Notice error>{error}</Notice> : null}
      <div className="api-tokens-grid">
        <section className="panel api-tokens-card">
          <h2 className="api-tokens-title">Emitir CallerToken temporário</h2>
          <p className="api-tokens-subtitle">
            Assinado com a chave Ed25519 ativa do operador. O segredo é exibido uma única vez após a emissão.
          </p>
          <QueryPanelState
            isPending={configQuery.isPending}
            isError={configQuery.isError}
            error={configQuery.error}
            errorMessage="Não foi possível carregar a configuração de emissão de CallerTokens."
            onRetry={() => void configQuery.refetch()}
            retryDisabled={configQuery.isFetching}
            isEmpty={configQuery.isSuccess && seats.length === 0}
            emptyMessage="Nenhum seat de medição disponível na configuração do servidor."
          >
            <form className="api-tokens-form" onSubmit={handleMint}>
              <fieldset disabled={busy || !configReady}>
                <label htmlFor="api-token-seat">
                  Seat de medição
                  <select
                    id="api-token-seat"
                    className="mono"
                    value={effectiveSeat}
                    onChange={event => setSeat(event.target.value)}
                  >
                    {seats.map(item => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                </label>

                <label htmlFor="api-token-subject">
                  Identificador (subject)
                  <input
                    id="api-token-subject"
                    className="mono"
                    type="text"
                    required
                    maxLength={128}
                    value={subject}
                    onChange={event => setSubject(event.target.value)}
                    placeholder="agent-verifier-ci"
                  />
                </label>

                <fieldset className="api-tokens-field-group">
                  <legend className="api-tokens-field-label">Escopos</legend>
                  <div className="api-tokens-scopes">
                    {AVAILABLE_SCOPES.map(scope => (
                      <label key={scope} className="api-tokens-scope-option">
                        <input
                          type="checkbox"
                          checked={selectedScopes.includes(scope)}
                          onChange={() => toggleScope(scope)}
                        />
                        <span className="mono">{scope}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>

                <div className="api-tokens-field-group">
                  <span className="api-tokens-field-label">Validade do token</span>
                  <div className="ttl-selector" role="group" aria-label="Validade do token">
                    {TTL_OPTIONS.map(option => {
                      const active = ttlSeconds === option.seconds;
                      return (
                        <button
                          key={option.seconds}
                          type="button"
                          className={'ttl-option' + (active ? ' active' : '')}
                          aria-pressed={active}
                          onClick={() => setTtlSeconds(option.seconds)}
                        >
                          {option.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <button
                  className="button full api-tokens-submit"
                  type="submit"
                  disabled={busy || !configReady}
                >
                  <KeyRound size={16} aria-hidden="true" />
                  {busy ? 'Emitindo…' : 'Emitir token assinado'}
                </button>
              </fieldset>
            </form>
          </QueryPanelState>
        </section>

        <div className="api-tokens-right">
          <section className="panel api-tokens-card">
            <div className="api-tokens-card-header">
              <h2 className="api-tokens-title">Token emitido (exibição única)</h2>
              {issued ? (
                <span className="token-validity-pill">
                  <span className="token-validity-dot" aria-hidden="true" />
                  Válido por {formatRemainingValidity(issued.expiresAt, nowMs)}
                </span>
              ) : (
                <span className="token-validity-pill muted">Aguardando emissão</span>
              )}
            </div>

            <div className="token-copy-row">
              <div className="password-field token-input-wrap">
                <input
                  id="issued-caller-token"
                  aria-label="CallerToken emitido"
                  className="mono"
                  type={showToken ? 'text' : 'password'}
                  readOnly
                  autoComplete="off"
                  value={issued ? issued.token : ''}
                  placeholder="Emita um token ao lado para copiar o Bearer assinado"
                />
                <button
                  type="button"
                  className="password-toggle"
                  aria-label={showToken ? 'Ocultar token' : 'Mostrar token'}
                  aria-pressed={showToken}
                  disabled={!issued}
                  onClick={() => setShowToken(prev => !prev)}
                >
                  {showToken ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
                </button>
              </div>
              <CopyButton
                key={issued?.nonce ?? 'no-token'}
                value={issued ? `Bearer ${issued.token}` : ''}
                label="Copiar Bearer"
                copiedLabel="Copiado"
                ariaLabel="Copiar Bearer token"
                copiedAnnouncement="Bearer token copiado para a área de transferência."
                failedAnnouncement="Não foi possível copiar o Bearer token."
                className="button secondary token-copy-btn"
                iconSize={15}
                disabled={!issued}
                onCopySuccess={() => setError('')}
                onCopyError={cause =>
                  setError(
                    formatUiError(
                      cause,
                      'Não foi possível copiar o Bearer token. Verifique a permissão do navegador.',
                    ),
                  )
                }
              />
            </div>

            <div className="token-curl-block">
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
                <span className="api-tokens-field-label">Exemplo cURL</span>
                <CopyButton
                  value={curlSnippet}
                  label="Copiar cURL"
                  copiedLabel="cURL copiado"
                  ariaLabel="Copiar comando cURL"
                  copiedAnnouncement="Comando cURL copiado para a área de transferência."
                  failedAnnouncement="Não foi possível copiar o comando cURL."
                  className="button secondary"
                  iconSize={15}
                  onCopySuccess={() => setError('')}
                  onCopyError={cause =>
                    setError(
                      formatUiError(
                        cause,
                        'Não foi possível copiar o comando cURL. Verifique a permissão do navegador.',
                      ),
                    )
                  }
                />
              </div>
              <pre className="mono">
                <code>{curlSnippet}</code>
              </pre>
            </div>
          </section>

          <section className="panel api-tokens-card">
            <div className="api-tokens-card-header">
              <h2 ref={tokensHeadingRef} tabIndex={-1} className="api-tokens-title">
                Tokens emitidos
              </h2>
              <span className="api-tokens-count">
                {listState.kind === 'error'
                  ? 'Indisponível'
                  : listState.kind === 'loading'
                    ? 'Carregando…'
                    : `${activeCount} ${activeCount === 1 ? 'ativo' : 'ativos'}`}
              </span>
            </div>

            <QueryPanelState
              isPending={listState.kind === 'loading'}
              isError={listState.kind === 'error'}
              error={tokensQuery.error}
              errorMessage={listState.errorMessage ?? undefined}
              onRetry={() => void tokensQuery.refetch()}
              retryDisabled={tokensQuery.isFetching}
              isEmpty={listState.kind === 'empty'}
              emptyMessage="Nenhum CallerToken emitido até o momento. Os metadados dos tokens emitidos aparecem aqui para revogação imediata via POST /v1/auth/revoke."
            >
              <div className="api-tokens-toolbar" role="search" aria-label="Filtrar CallerTokens">
                <div className="api-tokens-toolbar-controls">
                  <SearchFilterField
                    id="api-tokens-search"
                    name="apiTokensSearch"
                    className="api-tokens-search"
                    value={filters.query}
                    onChange={query => updateFilters(prev => ({ ...prev, query }))}
                    placeholder="Buscar por Token ID, identificador, seat ou escopo"
                    ariaLabel="Buscar CallerTokens"
                    clearLabel="Limpar busca"
                    searchIconSize={16}
                    clearIconSize={15}
                  />
                  <label className="api-tokens-filter-field">
                    <span className="api-tokens-filter-label">Status</span>
                    <select
                      aria-label="Filtrar CallerTokens por status"
                      value={filters.status}
                      onChange={event =>
                        updateFilters(prev => ({
                          ...prev,
                          status: event.target.value as CallerTokenStatusFilter,
                        }))
                      }
                    >
                      <option value="all">Todos</option>
                      <option value="active">Ativo</option>
                      <option value="revoked">Revogado</option>
                      <option value="expired">Expirado</option>
                    </select>
                  </label>
                  {filtersActive ? (
                    <button
                      type="button"
                      className="button secondary api-tokens-clear-btn"
                      onClick={clearFilters}
                    >
                      Limpar filtros
                    </button>
                  ) : null}
                </div>
                <span className="api-tokens-filter-count" aria-live="polite">
                  Exibindo {filteredTokens.length} de {listState.tokens.length}{' '}
                  {listState.tokens.length === 1 ? 'token' : 'tokens'}
                </span>
              </div>

              {filteredTokens.length === 0 ? (
                <div className="api-tokens-filtered-empty">
                  <Empty title="Nenhum CallerToken corresponde aos filtros">
                    <p>
                      Ajuste a busca ou o status selecionado para visualizar outros tokens emitidos.
                    </p>
                    <button type="button" className="button secondary" onClick={clearFilters}>
                      Limpar filtros
                    </button>
                  </Empty>
                </div>
              ) : (
                <div className="nonce-table-wrap">
                  <table className="nonce-table">
                    <thead>
                      <tr>
                        <th scope="col">Token ID</th>
                        <th scope="col">Identificador / Seat</th>
                        <th scope="col">Escopo</th>
                        <th scope="col">Status / Expiração</th>
                        <th scope="col" className="nonce-action-col">Ação</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredTokens.map(entry => {
                        const revoked = entry.revoked_at !== null;
                        return (
                          <tr key={entry.token_id} className={revoked ? 'nonce-row revoked' : 'nonce-row'}>
                            <td className="mono" title={entry.token_id}>
                              <div className="nonce-id-cell">
                                <span>{entry.token_id.slice(0, 11)}</span>
                                <CopyButton
                                  value={entry.token_id}
                                  ariaLabel={`Copiar Token ID completo (${entry.token_id.slice(0, 11)})`}
                                  title="Copiar Token ID completo"
                                  copiedAnnouncement="Token ID completo copiado para a área de transferência."
                                  failedAnnouncement="Não foi possível copiar o Token ID."
                                  className="nonce-copy-btn"
                                  iconSize={14}
                                  onCopySuccess={() => setError('')}
                                  onCopyError={cause =>
                                    setError(
                                      formatUiError(
                                        cause,
                                        'Não foi possível copiar o Token ID. Verifique a permissão do navegador.',
                                      ),
                                    )
                                  }
                                />
                              </div>
                            </td>
                            <td className="mono nonce-seat">
                              {entry.label}
                              {entry.seat && entry.seat !== entry.label ? ` · ${entry.seat}` : ''}
                            </td>
                            <td>
                              <div className="scope-badge-list">
                                {entry.scopes.map(scope => (
                                  <span key={scope} className="scope-badge mono">
                                    {scope}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="nonce-expiry">
                              {revoked ? 'Revogado' : formatTableExpiry(entry.expires_at, nowMs)}
                            </td>
                            <td className="nonce-action-col">
                              <button
                                type="button"
                                className="revoke-action"
                                aria-haspopup="dialog"
                                disabled={revoked || revokingTokenId === entry.token_id}
                                onClick={event => {
                                  revokeTriggerRef.current = event.currentTarget;
                                  setRevokeConfirmError('');
                                  setPendingRevokeToken({
                                    token_id: entry.token_id,
                                    label: entry.label,
                                    seat: entry.seat,
                                    scopes: entry.scopes,
                                    expires_at: entry.expires_at,
                                  });
                                }}
                              >
                                {revoked
                                  ? 'Revogado'
                                  : revokingTokenId === entry.token_id
                                    ? 'Revogando…'
                                    : 'Revogar'}
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </QueryPanelState>
          </section>
        </div>
      </div>

      <ConfirmDialog
        id="api-tokens-revoke-confirm-dialog"
        open={Boolean(pendingRevokeToken)}
        onOpenChange={open => {
          if (!open && revokingTokenId === null) {
            setPendingRevokeToken(null);
            setRevokeConfirmError('');
          }
        }}
        eyebrow="CONFIRMAÇÃO DE REVOGAÇÃO"
        title="Revogar CallerToken"
        description="Confirme os metadados do token antes de revogá-lo."
        details={
          pendingRevokeToken
            ? [
                { label: 'Token ID', value: pendingRevokeToken.token_id, mono: true },
                {
                  label: 'Identificador / Seat',
                  value:
                    pendingRevokeToken.seat && pendingRevokeToken.seat !== pendingRevokeToken.label
                      ? `${pendingRevokeToken.label} · ${pendingRevokeToken.seat}`
                      : pendingRevokeToken.label,
                  mono: true,
                },
                {
                  label: 'Escopos',
                  value:
                    pendingRevokeToken.scopes.length > 0
                      ? pendingRevokeToken.scopes.join(', ')
                      : 'Nenhum escopo',
                  mono: true,
                },
              ]
            : undefined
        }
        warning="Esta ação é irreversível. O token será revogado imediatamente via POST /v1/auth/revoke e deixará de autenticar novas chamadas."
        confirmLabel="Confirmar revogação"
        pendingLabel="Revogando…"
        tone="danger"
        busy={revokingTokenId !== null}
        error={revokeConfirmError}
        returnFocusTo={revokeTriggerRef}
        fallbackFocusRef={tokensHeadingRef}
        onConfirm={executeConfirmRevoke}
      />
    </div>
  );
}
