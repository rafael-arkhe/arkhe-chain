'use client';
import Link from 'next/link';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ArrowRight, Fingerprint, FileCheck2, Eye, EyeOff } from 'lucide-react';
import { resolveSurfaceUrls, type SurfaceUrlOverrides } from '@arkhe/ui';
import { api } from '@/lib/client';
import { Notice } from '@/components/ui';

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
    const trusted = new Set([
      new URL(surfaces.core).origin,
      new URL(surfaces.enterprise).origin,
      new URL(surfaces.govtech).origin,
    ]);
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
  const [error, setError] = useState(''), [busy, setBusy] = useState(false), [showPassword, setShowPassword] = useState(false);
  return (
    <main className="login-layout">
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
            await api('login', { email: form.get('email'), password: form.get('password') });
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
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}>
          <label>
            E-mail
            <input name="email" disabled={busy} type="email" autoComplete="username" required placeholder="author@arkhe.local" maxLength={254} />
          </label>
          <div>
            <label htmlFor="login-password">Senha</label>
            <div className="password-field">
              <input id="login-password" name="password" disabled={busy} type={showPassword ? 'text' : 'password'} autoComplete="current-password" required maxLength={256} />
              <button type="button" className="password-toggle" aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'} aria-pressed={showPassword} onClick={() => setShowPassword(show => !show)}>
                {showPassword ? <EyeOff size={18} aria-hidden="true" /> : <Eye size={18} aria-hidden="true" />}
              </button>
            </div>
          </div>
          {error ? <Notice error>{error}</Notice> : null}
          <button className="button" disabled={busy}>{busy ? 'Entrando…' : 'Acessar ambiente'}<ArrowRight size={17} /></button>
        </form>
        <p><Link href="/recuperar">Recuperar senha ou chave de assinatura</Link></p>
        <p className="registration-entry">Recebeu um convite? <Link href="/registro">Registrar minha credencial <ArrowRight size={13} /></Link></p>
        <small>As contas são criadas na primeira configuração. Consulte <code>credentials.json</code> no diretório privado de dados. No Windows, use <code>arkhe-cli.exe data</code> para localizar esse diretório.</small>
      </section>
    </main>
  );
}
