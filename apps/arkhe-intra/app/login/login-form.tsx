'use client';
import Link from 'next/link';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ArrowRight, Fingerprint, FileCheck2 } from 'lucide-react';
import { resolveSurfaceUrls, type SurfaceUrlOverrides } from '@arkhe/ui';
import { api, ApiError } from '@/lib/client';
import { Notice, PasswordField, PublicMain } from '@/components/ui';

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

export function LoginForm({ surfaceOverrides }: { surfaceOverrides?: SurfaceUrlOverrides }) {
  const router = useRouter(), client = useQueryClient();
  const [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const [totpRequired, setTotpRequired] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  return (
    <PublicMain className="login-layout">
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
          setBusy(true);
          setError('');
          const form = new FormData(event.currentTarget);
          try {
            const payload: { email: FormDataEntryValue | null; password: FormDataEntryValue | null; totpCode?: string } = {
              email: form.get('email'),
              password: form.get('password'),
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
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}>
          <label>
            E-mail
            <input name="email" disabled={busy} type="email" autoComplete="username" required placeholder="author@arkhe.local" maxLength={254} />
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
          {error ? <Notice error>{error}</Notice> : null}
          <button className="button" disabled={busy}>{busy ? 'Entrando…' : totpRequired ? 'Verificar 2FA e entrar' : 'Acessar ambiente'}<ArrowRight size={17} /></button>
        </form>
        <p><Link href="/recuperar">Recuperar senha ou chave de assinatura</Link></p>
        <p className="registration-entry">Recebeu um convite? <Link href="/registro">Registrar minha credencial <ArrowRight size={13} /></Link></p>
        <small>As contas são criadas na primeira configuração. Consulte <code>credentials.json</code> no diretório privado de dados. No Windows, use <code>arkhe-cli.exe data</code> para localizar esse diretório.</small>
      </section>
    </PublicMain>
  );
}
