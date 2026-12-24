'use client';

import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, Eye, EyeOff, KeyRound, RefreshCw } from 'lucide-react';
import { api, copyTextToClipboard, formatUiError } from '@/lib/client';
import {
  applyOptimisticTokenMint,
  applyOptimisticTokenRevoke,
  buildCallerTokenCurlSnippet,
  resolveCallerTokensViewState,
  type CallerTokensListResult,
} from '@/lib/api-tokens.mjs';
import { CopyButton, Notice } from '@/components/ui';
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

const DEFAULT_SEATS = ['prod-core-01', 'ci-runner-02', 'staging-edge-04'];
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
  const configQuery = useQuery({
    queryKey: ['api-tokens-config'],
    queryFn: () => api<ApiTokensConfig>('credentials/tokens/config'),
  });
  const tokensQuery = useQuery({
    queryKey: TOKENS_LIST_QUERY_KEY,
    queryFn: () => api<CallerTokensListResult>('credentials/tokens'),
    retry: false,
  });

  const seats = configQuery.data?.seats?.length ? configQuery.data.seats : DEFAULT_SEATS;
  const verifyEndpoint = configQuery.data?.verifyEndpoint || 'https://intra.arkhe.local/v1/verify';

  const [seat, setSeat] = useState(DEFAULT_SEATS[0]);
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
  const [copied, setCopied] = useState(false);
  const [copyAnnouncement, setCopyAnnouncement] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const revokeTriggerRef = useRef<HTMLButtonElement | null>(null);
  const tokensHeadingRef = useRef<HTMLHeadingElement | null>(null);

  useEffect(() => {
    if (seats.length > 0 && !seats.includes(seat)) {
      setSeat(seats[0]);
    }
  }, [seats, seat]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  function toggleScope(scope: string) {
    setSelectedScopes(prev =>
      prev.includes(scope) ? prev.filter(item => item !== scope) : [...prev, scope],
    );
  }

  async function handleMint(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (selectedScopes.length === 0) {
      setError('Selecione ao menos um escopo para emitir o token.');
      return;
    }
    setBusy(true);
    setError('');
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    setCopied(false);
    setCopyAnnouncement('');
    try {
      const result = await api<MintedToken>('credentials/tokens', {
        seat,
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

  async function handleCopyBearer() {
    if (!issued) return;
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    const result = await copyTextToClipboard(`Bearer ${issued.token}`);
    if (result.ok) {
      setError('');
      setCopied(true);
      setCopyAnnouncement('Bearer token copiado para a área de transferência.');
      copyTimerRef.current = setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 1800);
    } else {
      setCopied(false);
      setCopyAnnouncement('Não foi possível copiar o Bearer token.');
      setError(
        result.error ||
          'Não foi possível copiar o Bearer token. Verifique a permissão do navegador.',
      );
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
  const activeVerifyUrl = issued?.verifyEndpoint || verifyEndpoint;
  const curlSnippet = buildCallerTokenCurlSnippet({
    verifyUrl: activeVerifyUrl,
    token: issued?.token,
    showToken,
    seat: issued ? issued.seat : seat,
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
          <form className="api-tokens-form" onSubmit={handleMint}>
            <fieldset disabled={busy}>
              <label htmlFor="api-token-seat">
                Seat de medição
                <select
                  id="api-token-seat"
                  className="mono"
                  value={seat}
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

              <button className="button full api-tokens-submit" type="submit" disabled={busy}>
                <KeyRound size={16} aria-hidden="true" />
                {busy ? 'Emitindo…' : 'Emitir token assinado'}
              </button>
            </fieldset>
          </form>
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
              <button
                type="button"
                className="button secondary token-copy-btn"
                disabled={!issued}
                onClick={handleCopyBearer}
              >
                <Copy size={15} aria-hidden="true" />
                {copied ? 'Copiado' : 'Copiar Bearer'}
              </button>
              <span
                className="sr-only"
                role="status"
                aria-live="polite"
                aria-atomic="true"
              >
                {copyAnnouncement}
              </span>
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

            {listState.kind === 'loading' ? (
              <p className="api-tokens-empty" role="status">
                Carregando metadados de CallerTokens…
              </p>
            ) : listState.kind === 'error' ? (
              <div className="api-tokens-error-state" role="alert">
                <Notice error>{listState.errorMessage}</Notice>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => void tokensQuery.refetch()}
                >
                  <RefreshCw size={15} aria-hidden="true" />
                  Tentar novamente
                </button>
              </div>
            ) : listState.kind === 'empty' ? (
              <p className="api-tokens-empty">
                Nenhum CallerToken emitido até o momento. Os metadados dos tokens emitidos aparecem aqui para revogação imediata via <code>POST /v1/auth/revoke</code>.
              </p>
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
                    {listState.tokens.map(entry => {
                      const revoked = entry.revoked_at !== null;
                      return (
                        <tr key={entry.token_id} className={revoked ? 'nonce-row revoked' : 'nonce-row'}>
                          <td className="mono" title={entry.token_id}>
                            {entry.token_id.slice(0, 11)}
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
