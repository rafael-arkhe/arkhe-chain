'use client';
import Link from 'next/link';
import Script from 'next/script';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ArrowRight, Fingerprint, FileCheck2 } from 'lucide-react';
import { resolveSurfaceUrls, type SurfaceUrlOverrides } from '@arkhe/ui';
import type { TurnstilePublicConfig } from '@/lib/auth-protection';
import { api, ApiError, formatUiError } from '@/lib/client';
import { Notice, PasswordField, PublicMain } from '@/components/ui';

type TurnstileRenderOptions = {
  sitekey: string;
  action?: string;
  language?: string;
  callback?: (token: string) => void;
  'expired-callback'?: () => void;
  'error-callback'?: () => void;
};

type TurnstileApi = {
  render: (container: HTMLElement, options: TurnstileRenderOptions) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId: string) => void;
};

type WindowWithTurnstile = Window & {
  turnstile?: TurnstileApi;
};

export type LoginTurnstileProps = TurnstilePublicConfig & {
  readonly nonce?: string;
};

export type LoginTotpResetState = {
  readonly totpRequired: boolean;
  readonly totpCode: string;
};

export type LoginTurnstileRetryState = {
  readonly turnstileRetryKey: number;
  readonly turnstileToken: string;
  readonly turnstileScriptError: boolean;
  readonly error: string;
};

const TURNSTILE_SCRIPT_URL = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

export function buildTurnstileScriptUrl(retryKey: number): string {
  return retryKey > 0 ? `${TURNSTILE_SCRIPT_URL}&retry=${retryKey}` : TURNSTILE_SCRIPT_URL;
}

export function nextTurnstileRetryState(state: LoginTurnstileRetryState): LoginTurnstileRetryState {
  return {
    turnstileRetryKey: state.turnstileRetryKey + 1,
    turnstileToken: '',
    turnstileScriptError: false,
    error: '',
  };
}

export function resolveTotpStateOnEmailChange(state: LoginTotpResetState): LoginTotpResetState {
  if (!state.totpRequired && !state.totpCode) return state;
  return { totpRequired: false, totpCode: '' };
}

function resolvePostLoginDestination(
  rawNext: string | null,
  surfaceOverrides?: SurfaceUrlOverrides,
): { external: boolean; href: string } {
  const surfaces = resolveSurfaceUrls(surfaceOverrides);
  if (!rawNext) return { external: false, href: '/' };
  if (rawNext === '/govtech' || rawNext.startsWith('/govtech/')) {
    return { external: true, href: `${surfaces.govtech}${rawNext.slice('/govtech'.length) || '/'}` };
  }
  if (rawNext === '/enterprise' || rawNext.startsWith('/enterprise/')) {
    return { external: true, href: `${surfaces.enterprise}${rawNext.slice('/enterprise'.length) || '/'}` };
  }
  if (rawNext.startsWith('/') && !rawNext.startsWith('//')) {
    return { external: false, href: rawNext };
  }
  try {
    const parsed = new URL(rawNext);
    const trusted = new Set(
      [surfaces.core, surfaces.enterprise, surfaces.govtech]
        .filter((url): url is string => Boolean(url))
        .map((url) => new URL(url).origin),
    );
    if (trusted.has(parsed.origin)) {
      return { external: parsed.origin !== window.location.origin, href: parsed.toString() };
    }
  } catch {
    // Ignore malformed next parameter.
  }
  return { external: false, href: '/' };
}

export function LoginForm({
  surfaceOverrides,
  turnstile,
}: {
  surfaceOverrides?: SurfaceUrlOverrides;
  turnstile?: LoginTurnstileProps;
}) {
  const router = useRouter(), client = useQueryClient();
  const [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const [totpRequired, setTotpRequired] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileScriptError, setTurnstileScriptError] = useState(false);
  const [turnstileRetryKey, setTurnstileRetryKey] = useState(0);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIdRef = useRef<string | null>(null);

  const turnstileEnabled = Boolean(turnstile?.enabled);
  const turnstileSiteKey = turnstile?.siteKey?.trim() || '';
  const turnstileMisconfigured = turnstileEnabled && (Boolean(turnstile?.misconfigured) || !turnstileSiteKey);

  const mountTurnstileWidget = useCallback(() => {
    if (!turnstileEnabled || turnstileMisconfigured || !turnstileContainerRef.current) return;
    if (turnstileWidgetIdRef.current !== null) return;
    const apiHandle = (window as WindowWithTurnstile).turnstile;
    if (!apiHandle || typeof apiHandle.render !== 'function') return;
    turnstileWidgetIdRef.current = apiHandle.render(turnstileContainerRef.current, {
      sitekey: turnstileSiteKey,
      action: 'login',
      language: 'pt-BR',
      callback: (token: string) => {
        setTurnstileToken(token);
        setTurnstileScriptError(false);
        setError('');
      },
      'expired-callback': () => {
        setTurnstileToken('');
        setError('A verificação Turnstile expirou. Conclua o desafio novamente.');
      },
      'error-callback': () => {
        setTurnstileToken('');
        setError('Não foi possível validar o desafio Turnstile. Tente novamente.');
      },
    });
  }, [turnstileEnabled, turnstileMisconfigured, turnstileSiteKey]);

  useEffect(() => {
    if (!turnstileEnabled || turnstileMisconfigured) return;
    mountTurnstileWidget();
    return () => {
      const widgetId = turnstileWidgetIdRef.current;
      const apiHandle = (window as WindowWithTurnstile).turnstile;
      if (widgetId !== null && apiHandle && typeof apiHandle.remove === 'function') {
        apiHandle.remove(widgetId);
      }
      turnstileWidgetIdRef.current = null;
    };
  }, [mountTurnstileWidget, turnstileEnabled, turnstileMisconfigured, turnstileRetryKey]);

  const resetTurnstileWidget = useCallback(() => {
    setTurnstileToken('');
    const widgetId = turnstileWidgetIdRef.current;
    const apiHandle = (window as WindowWithTurnstile).turnstile;
    if (widgetId !== null && apiHandle && typeof apiHandle.reset === 'function') {
      apiHandle.reset(widgetId);
    }
  }, []);

  const retryTurnstileLoad = useCallback(() => {
    const widgetId = turnstileWidgetIdRef.current;
    const apiHandle = (window as WindowWithTurnstile).turnstile;
    if (widgetId !== null && apiHandle && typeof apiHandle.remove === 'function') {
      apiHandle.remove(widgetId);
    }
    turnstileWidgetIdRef.current = null;
    setTurnstileToken('');
    setTurnstileScriptError(false);
    setError('');
    setTurnstileRetryKey(current =>
      nextTurnstileRetryState({
        turnstileRetryKey: current,
        turnstileToken: '',
        turnstileScriptError: false,
        error: '',
      }).turnstileRetryKey,
    );
  }, []);
  return (
    <PublicMain className="login-layout">
      {turnstileEnabled && !turnstileMisconfigured ? (
        <Script
          key={`turnstile-script-${turnstileRetryKey}`}
          id={`turnstile-script-${turnstileRetryKey}`}
          src={buildTurnstileScriptUrl(turnstileRetryKey)}
          strategy="afterInteractive"
          nonce={turnstile?.nonce}
          onLoad={mountTurnstileWidget}
          onError={() => {
            setTurnstileToken('');
            setTurnstileScriptError(true);
            setError('');
          }}
        />
      ) : null}
      <section className="login-story">
        <span className="brand"><ShieldCheck size={34} />Arkhe-Intra</span>
        <div>
          <p className="eyebrow">DIGITAL WORKPLACE FIDUCIÁRIO</p>
          <h1>Decisões claras.<br />Confiança verificável.</h1>
          <p>Um lugar para conectar pessoas, documentos e evidências — com autoridade visível em cada etapa.</p>
          <div className="login-features">
            <span><Fingerprint />Assinatura Ed25519</span>
            <span><FileCheck2 />Verificação independente</span>
          </div>
        </div>
        <small>Arkhe Environment · Ambiente local</small>
      </section>
      <section className="login-form">
        <ShieldCheck size={38} className="text-primary" />
        <h2>Bem-vindo ao seu workplace</h2>
        <p>Entre com a conta fornecida na configuração local.</p>
        <form onSubmit={async event => {
          event.preventDefault();
          if (turnstileMisconfigured) {
            setError('Verificação de segurança Turnstile obrigatória, mas a chave pública não está configurada.');
            return;
          }
          if (turnstileEnabled && !turnstileToken) {
            setError('Conclua a verificação de segurança Turnstile antes de entrar.');
            return;
          }
          setBusy(true);
          setError('');
          const form = new FormData(event.currentTarget);
          try {
            const payload: {
              email: FormDataEntryValue | null;
              password: FormDataEntryValue | null;
              totpCode?: string;
              turnstileToken?: string;
            } = {
              email: form.get('email'),
              password: form.get('password'),
              ...(turnstileEnabled ? { turnstileToken } : {}),
            };
            if (totpRequired || totpCode.trim()) {
              payload.totpCode = totpCode.trim();
            }
            await api('login', payload);
            client.clear();
            const destination = resolvePostLoginDestination(
              new URLSearchParams(window.location.search).get('next'),
              surfaceOverrides,
            );
            if (destination.external) {
              window.location.assign(destination.href);
            } else {
              router.push(destination.href);
            }
          } catch (err) {
            if (
              err instanceof ApiError &&
              (err.totpRequired ||
                err.code === 'TOTP_REQUIRED' ||
                err.code === 'TOTP_INVALID' ||
                err.code === 'TOTP_REPLAYED')
            ) {
              setTotpRequired(true);
            }
            setError(formatUiError(err, 'Não foi possível concluir o acesso. Tente novamente.'));
            if (turnstileEnabled) {
              resetTurnstileWidget();
            }
          } finally {
            setBusy(false);
          }
        }}>
          <label>
            E-mail
            <input
              name="email"
              disabled={busy}
              type="email"
              autoComplete="username"
              required
              placeholder="author@arkhe.local"
              maxLength={254}
              onChange={() => {
                if (totpRequired || totpCode) {
                  const nextTotp = resolveTotpStateOnEmailChange({ totpRequired, totpCode });
                  setTotpRequired(nextTotp.totpRequired);
                  setTotpCode(nextTotp.totpCode);
                }
              }}
            />
          </label>
          <PasswordField
            id="login-password"
            label="Senha"
            inputProps={{
              name: 'password',
              disabled: busy,
              autoComplete: 'current-password',
              required: true,
              maxLength: 256,
            }}
          />
          {totpRequired ? (
            <label htmlFor="login-totp">
              Código 2FA (TOTP)
              <input
                id="login-totp"
                name="totpCode"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6,8}"
                maxLength={8}
                required
                disabled={busy}
                value={totpCode}
                onChange={event => setTotpCode(event.target.value)}
                placeholder="000000"
              />
              <small>Informe o código de 6 ou 8 dígitos do seu aplicativo autenticador.</small>
            </label>
          ) : null}
          {turnstileEnabled ? (
            <div className="turnstile-block" aria-live="polite">
              {turnstileMisconfigured ? (
                <Notice error>
                  Verificação de segurança Turnstile obrigatória, mas a chave pública não está configurada.
                </Notice>
              ) : (
                <>
                  <div
                    ref={turnstileContainerRef}
                    className="turnstile-widget"
                    role="group"
                    aria-label="Verificação de segurança Turnstile"
                  />
                  {turnstileScriptError ? (
                    <Notice error>
                      <span>Não foi possível carregar a verificação de segurança Turnstile.</span>{' '}
                      <button
                        type="button"
                        className="button secondary"
                        disabled={busy}
                        onClick={retryTurnstileLoad}
                      >
                        Recarregar verificação de segurança
                      </button>{' '}
                      <button
                        type="button"
                        className="button secondary"
                        disabled={busy}
                        onClick={() => window.location.reload()}
                      >
                        Recarregar página
                      </button>
                    </Notice>
                  ) : null}
                </>
              )}
            </div>
          ) : null}
          {error ? <Notice error>{error}</Notice> : null}
          <button
            className="button"
            disabled={busy || turnstileMisconfigured || turnstileScriptError || (turnstileEnabled && !turnstileToken)}
          >
            {busy ? 'Entrando…' : totpRequired ? 'Verificar 2FA e entrar' : 'Acessar ambiente'}
            <ArrowRight size={17} aria-hidden="true" />
          </button>
        </form>
        <p><Link href="/recuperar">Recuperar senha ou chave de assinatura</Link></p>
        <p className="registration-entry">Recebeu um convite? <Link href="/registro">Registrar minha credencial <ArrowRight size={13} /></Link></p>
        <small>As contas são criadas na primeira configuração. Consulte <code>credentials.json</code> no diretório privado de dados. No Windows, use <code>arkhe-cli.exe data</code> para localizar esse diretório.</small>
      </section>
    </PublicMain>
  );
}
