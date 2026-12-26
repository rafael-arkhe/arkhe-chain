'use client';

import { useEffect, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Landmark, LogOut, ShieldCheck } from 'lucide-react';
import {
  AppLauncher,
  resolveSurfaceUrls,
  type ArkheSurfaceId,
  type SurfaceUrlOverrides,
} from '@arkhe/ui';
import { api } from '@intra/lib/client';
import type { User } from '@intra/lib/types';

function userInitials(name: string): string {
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map(part => part[0]?.toUpperCase() ?? '')
    .join('');
}

function ArkheTopbar({
  currentSurface,
  brandTitle,
  brandHref = '/',
  brandIcon,
  rightSlot,
  surfaceUrls,
}: {
  currentSurface: ArkheSurfaceId;
  brandTitle: string;
  brandHref?: string;
  brandIcon: ReactNode;
  rightSlot?: ReactNode;
  surfaceUrls?: SurfaceUrlOverrides;
}) {
  return (
    <header className="arkhe-topbar">
      <div className="arkhe-topbar-inner">
        <div className="arkhe-topbar-left">
          <AppLauncher current={currentSurface} urls={surfaceUrls} />
          <a className="arkhe-brand" href={brandHref}>
            <span className="arkhe-brand-badge" aria-hidden="true">
              {brandIcon}
            </span>
            <span className="arkhe-brand-title">{brandTitle}</span>
          </a>
        </div>
        {rightSlot ? <div className="arkhe-topbar-right">{rightSlot}</div> : null}
      </div>
    </header>
  );
}

function ArkheFooter({
  left,
  right,
}: {
  left: ReactNode;
  right?: ReactNode;
}) {
  return (
    <footer className="arkhe-footer">
      <div className="arkhe-footer-inner">
        <span>{left}</span>
        {right ? <span>{right}</span> : null}
      </div>
    </footer>
  );
}

const roleLabels: Record<string, string> = {
  owner: 'Governança',
  reviewer: 'Revisão',
  author: 'Autoria',
};

export function GovtechShell({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [logoutBusy, setLogoutBusy] = useState(false);
  const [logoutError, setLogoutError] = useState('');
  const userQuery = useQuery<User>({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const surfaces = resolveSurfaceUrls();
  const govtechUrl = surfaces.govtech ?? '/';

  useEffect(() => {
    if (userQuery.isError) {
      const next = encodeURIComponent(window.location.href);
      window.location.replace(`${surfaces.core}/login?next=${next}`);
    }
  }, [userQuery.isError, surfaces.core]);

  async function logout() {
    if (logoutBusy) return;
    try {
      setLogoutBusy(true);
      setLogoutError('');
      await api('logout', {});
      queryClient.clear();
      window.location.assign(`${surfaces.core}/login?next=${encodeURIComponent(govtechUrl)}`);
    } catch {
      setLogoutError('Não foi possível encerrar a sessão. Tente novamente.');
    } finally {
      setLogoutBusy(false);
    }
  }

  if (userQuery.isPending) {
    return (
      <div className="gov-shell">
        <div className="gov-loading" role="status" aria-live="polite" aria-atomic="true">
          <ShieldCheck size={28} />
          <p>Verificando sessão Arkhe GovTech…</p>
        </div>
      </div>
    );
  }

  if (!userQuery.data) {
    return (
      <div className="gov-shell">
        <div className="gov-loading" role="alert" aria-live="assertive" aria-atomic="true">
          <h1>Arkhe GovTech</h1>
          <p>Entre com sua conta Arkhe para acessar operações públicas verificáveis.</p>
          <a
            className="gov-primary"
            href={`${surfaces.core}/login?next=${encodeURIComponent(govtechUrl)}`}
          >
            Entrar pelo Arkhe Core
          </a>
        </div>
      </div>
    );
  }

  const user = userQuery.data;

  const rightSlot = (
    <>
      <span className="arkhe-env-pill">{roleLabels[user.role] || user.role}</span>
      <div className="arkhe-avatar" title={`${user.name} · ${user.email}`} aria-hidden="true">
        {userInitials(user.name)}
      </div>
      <button
        type="button"
        className="icon-button"
        onClick={() => void logout()}
        aria-label="Sair da conta"
        disabled={logoutBusy}
        aria-busy={logoutBusy}
        title="Sair"
      >
        <LogOut size={18} />
      </button>
    </>
  );

  return (
    <div className="gov-shell">
      <ArkheTopbar
        currentSurface="govtech"
        brandTitle="Arkhe GovTech"
        brandHref="/"
        brandIcon={<Landmark size={18} strokeWidth={1.9} />}
        rightSlot={rightSlot}
        surfaceUrls={surfaces}
      />
      <main id="conteudo" className="gov-main" tabIndex={-1}>
        {logoutError ? (
          <div className="gov-message error" role="alert" aria-live="assertive" aria-atomic="true">
            {logoutError}
          </div>
        ) : null}
        {children}
      </main>
      <ArkheFooter
        left="Arkhe GovTech · Operações públicas verificáveis · evidência antes da autoridade"
        right={<a href="/govtech/offline.html" target="_blank" rel="noreferrer">Verificador offline</a>}
      />
    </div>
  );
}
