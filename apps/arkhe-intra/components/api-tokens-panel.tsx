'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Copy, Eye, EyeOff, KeyRound } from 'lucide-react';
import { api } from '@/lib/client';
import { Notice } from '@/components/ui';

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

type SessionNonce = {
  nonce: string;
  seat: string;
  subject: string;
  scopes: string[];
  expiresAt: number;
  revoked: boolean;
};

const TTL_OPTIONS = [
  { label: '15 min', seconds: 900 },
  { label: '1 hora', seconds: 3600 },
  { label: '4 horas', seconds: 14400 },
  { label: '24 horas', seconds: 86400 },
] as const;

const DEFAULT_SEATS = ['prod-core-01', 'ci-runner-02', 'staging-edge-04'];
const AVAILABLE_SCOPES = ['verify:read', 'billing:read'] as const;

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
  const configQuery = useQuery({
    queryKey: ['api-tokens-config'],
    queryFn: () => api<ApiTokensConfig>('credentials/tokens/config'),
  });

  const seats = configQuery.data?.seats?.length ? configQuery.data.seats : DEFAULT_SEATS;
  const verifyEndpoint = configQuery.data?.verifyEndpoint || 'https://intra.arkhe.local/v1/verify';

  const [seat, setSeat] = useState(DEFAULT_SEATS[0]);
  const [subject, setSubject] = useState('agent-verifier-ci');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['verify:read']);
  const [ttlSeconds, setTtlSeconds] = useState<number>(3600);
  const [busy, setBusy] = useState(false);
  const [revokingNonce, setRevokingNonce] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [issued, setIssued] = useState<MintedToken | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [copied, setCopied] = useState(false);
  const [nonces, setNonces] = useState<SessionNonce[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (seats.length > 0 && !seats.includes(seat)) {
      setSeat(seats[0]);
    }
  }, [seats, seat]);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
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
    setCopied(false);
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
      setNonces(prev => [
        {
          nonce: result.nonce,
          seat: result.seat,
          subject: result.subject,
          scopes: result.scopes,
          expiresAt: result.expiresAt,
          revoked: false,
        },
        ...prev,
      ]);
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCopyBearer() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(`Bearer ${issued.token}`);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setError('Não foi possível copiar o Bearer token. Verifique a permissão do navegador.');
    }
  }

  async function handleRevoke(entry: SessionNonce) {
    setRevokingNonce(entry.nonce);
    setError('');
    try {
      await api('credentials/tokens/revoke', {
        tokenId: entry.nonce,
        expiresAt: entry.expiresAt,
      });
      setNonces(prev =>
        prev.map(item => (item.nonce === entry.nonce ? { ...item, revoked: true } : item)),
      );
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setRevokingNonce(null);
    }
  }

  const activeCount = nonces.filter(item => !item.revoked).length;
  const activeVerifyUrl = issued?.verifyEndpoint || verifyEndpoint;
  const curlSnippet = issued
    ? `curl -X POST ${activeVerifyUrl} \\\n  -H "Authorization: Bearer ${showToken ? issued.token : '••••••••••••'}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"seat": "${issued.seat}", "subject": "${issued.subject}"}'`
    : `curl -X POST ${verifyEndpoint} \\\n  -H "Authorization: Bearer <token-emitido>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"seat": "${seat}", "subject": "${subject || 'agent-verifier-ci'}"}'`;

  return (
    <div className="api-tokens-workspace">
      {error ? <Notice error>{error}</Notice> : null}
      <div className="api-tokens-grid">
        <section className="panel api-tokens-card">
          <h2 className="api-tokens-title">Emitir CallerToken temporário</h2>
          <p className="api-tokens-subtitle">
            Assinado com a chave Ed25519 ativa do operador. Sem armazenamento de hash.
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

              <div className="api-tokens-field-group">
                <span className="api-tokens-field-label">Escopos</span>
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
              </div>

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
                <KeyRound size={16} />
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
                  <span className="token-validity-dot" />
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
                  {showToken ? <EyeOff size={17} /> : <Eye size={17} />}
                </button>
              </div>
              <button
                type="button"
                className="button secondary token-copy-btn"
                disabled={!issued}
                onClick={handleCopyBearer}
              >
                <Copy size={15} />
                {copied ? 'Copiado' : 'Copiar Bearer'}
              </button>
            </div>

            <div className="token-curl-block">
              <pre className="mono">
                <code>{curlSnippet}</code>
              </pre>
            </div>
          </section>

          <section className="panel api-tokens-card">
            <div className="api-tokens-card-header">
              <h2 className="api-tokens-title">Nonces ativos na sessão</h2>
              <span className="api-tokens-count">
                {activeCount} {activeCount === 1 ? 'ativo' : 'ativos'}
              </span>
            </div>

            {nonces.length === 0 ? (
              <p className="api-tokens-empty">
                Nenhum token emitido nesta sessão ainda. Os nonces emitidos aparecem aqui para revogação imediata via <code>POST /v1/auth/revoke</code>.
              </p>
            ) : (
              <div className="nonce-table-wrap">
                <table className="nonce-table">
                  <thead>
                    <tr>
                      <th>Nonce</th>
                      <th>Seat</th>
                      <th>Escopo</th>
                      <th>Expiração</th>
                      <th className="nonce-action-col">Ação</th>
                    </tr>
                  </thead>
                  <tbody>
                    {nonces.map(entry => (
                      <tr key={entry.nonce} className={entry.revoked ? 'nonce-row revoked' : 'nonce-row'}>
                        <td className="mono">{entry.nonce.slice(0, 11)}</td>
                        <td className="mono nonce-seat">{entry.seat}</td>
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
                          {entry.revoked ? 'Revogado' : formatTableExpiry(entry.expiresAt, nowMs)}
                        </td>
                        <td className="nonce-action-col">
                          <button
                            type="button"
                            className="revoke-action"
                            disabled={entry.revoked || revokingNonce === entry.nonce}
                            onClick={() => void handleRevoke(entry)}
                          >
                            {entry.revoked
                              ? 'Revogado'
                              : revokingNonce === entry.nonce
                                ? 'Revogando…'
                                : 'Revogar'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
