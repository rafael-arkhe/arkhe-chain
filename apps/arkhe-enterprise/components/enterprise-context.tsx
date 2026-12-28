'use client';
import { createContext, useContext } from 'react';
import { usePathname } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LogOut, ShieldCheck } from 'lucide-react';
import {
  AppLauncher,
  resolveSurfaceUrls,
  useLogoutAction,
  type ArkheSurfaceId,
  type SurfaceUrlOverrides,
} from '@arkhe/ui';
import { api, formatUiError, resolveSessionBootstrapState } from '@intra/lib/client';
import type { EnterpriseState, Persona, Preferences } from '@intra/lib/enterprise-types';
import type { User } from '@intra/lib/types';
import {
  clearOnboardingDraft,
  filterEnterpriseProfiles,
  persistProfilePreference,
  PROFILE_PREFERENCE_STORAGE_KEY,
  resolveEnterpriseCoreUrl,
  type ProfileSaveResult,
  type SearchableEnterpriseProfile,
} from '@/lib/onboarding-draft';

export {
  filterEnterpriseProfiles,
  persistProfilePreference,
  PROFILE_PREFERENCE_STORAGE_KEY,
  type ProfileSaveResult,
  type SearchableEnterpriseProfile,
};

type Context = {
  data: EnterpriseState;
  persona: Persona;
  save: (value: Preferences) => Promise<ProfileSaveResult>;
  saving: boolean;
};

const EnterpriseContext = createContext<Context | null>(null);

type TopbarNavItem = {
  readonly key: string;
  readonly label: string;
  readonly href?: string;
  readonly active?: boolean;
  readonly onClick?: () => void;
};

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
  navItems,
  navLabel = 'Navegação principal',
  rightSlot,
  surfaceUrls,
}: {
  currentSurface: ArkheSurfaceId;
  brandTitle: string;
  brandHref?: string;
  brandIcon: React.ReactNode;
  navItems?: readonly TopbarNavItem[];
  navLabel?: string;
  rightSlot?: React.ReactNode;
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
        {navItems && navItems.length > 0 ? (
          <nav className="arkhe-nav" aria-label={navLabel}>
            {navItems.map(item =>
              item.href ? (
                <a
                  key={item.key}
                  href={item.href}
                  className={`arkhe-nav-link${item.active ? ' active' : ''}`}
                  aria-current={item.active ? 'page' : undefined}
                >
                  {item.label}
                </a>
              ) : (
                <button
                  key={item.key}
                  type="button"
                  className={`arkhe-nav-link${item.active ? ' active' : ''}`}
                  aria-current={item.active ? 'page' : undefined}
                  onClick={item.onClick}
                >
                  {item.label}
                </button>
              ),
            )}
          </nav>
        ) : null}
        {rightSlot ? <div className="arkhe-topbar-right">{rightSlot}</div> : null}
      </div>
    </header>
  );
}

function ArkheFooter({
  left,
  right,
}: {
  left: React.ReactNode;
  right?: React.ReactNode;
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

export function useEnterprise() {
  const value = useContext(EnterpriseContext);
  if (!value) throw new Error('EnterpriseProvider ausente.');
  return value;
}

export function useVocabulary() {
  const { persona } = useEnterprise();
  return (key: string) => persona.vocabulary[key] || key;
}

export function EnterpriseProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const path = usePathname();
  const urls = resolveSurfaceUrls();
  const coreUrl = resolveEnterpriseCoreUrl(urls);
  const enterpriseUrl = urls.enterprise || 'http://127.0.0.1:3004';
  const { logoutBusy, logoutError, handleLogout } = useLogoutAction({
    onLogout: async () => {
      await api('logout', {});
      clearOnboardingDraft();
      queryClient.clear();
      window.location.href = `${coreUrl}/login?next=${encodeURIComponent(enterpriseUrl)}`;
    },
  });

  const userQuery = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });
  const sessionState = resolveSessionBootstrapState(userQuery);

  const enterpriseQuery = useQuery({
    queryKey: ['enterprise'],
    queryFn: () => api<EnterpriseState>('enterprise'),
    enabled: sessionState === 'ready' && Boolean(userQuery.data),
  });

  const mutation = useMutation({
    mutationFn: (value: Preferences) => api<Preferences>('enterprise/personas', value),
    onSuccess: preferences =>
      queryClient.setQueryData<EnterpriseState>(['enterprise'], previous =>
        previous ? { ...previous, preferences } : previous,
      ),
  });

  const savePreferences = async (value: Preferences): Promise<ProfileSaveResult> => {
    try {
      const saved = await mutation.mutateAsync(value);
      return persistProfilePreference(saved);
    } catch (err) {
      const message = formatUiError(
        err,
        'Não foi possível salvar as preferências do perfil.',
      );
      return {
        persisted: false,
        appliedInSession: false,
        error: message,
      };
    }
  };

  if (sessionState === 'loading') {
    return (
      <main className="loading">
        <div role="status" aria-live="polite" aria-atomic="true">
          <span className="spinner" aria-hidden="true" />
          <strong>Abrindo Arkhe Enterprise</strong>
          <p>Consultando sua sessão e preparando o portal corporativo.</p>
        </div>
      </main>
    );
  }

  if (sessionState === 'session_error') {
    return (
      <main className="loading">
        <div role="alert" aria-live="assertive" aria-atomic="true">
          <ShieldCheck size={40} aria-hidden="true" />
          <h1>Não foi possível verificar sua sessão</h1>
          <p>{formatUiError(userQuery.error, 'Não foi possível verificar sua sessão agora.')}</p>
          <button
            type="button"
            className="ent-button secondary"
            disabled={userQuery.isFetching}
            aria-busy={userQuery.isFetching || undefined}
            onClick={() => void userQuery.refetch()}
          >
            {userQuery.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}
          </button>
        </div>
      </main>
    );
  }

  if (sessionState === 'unauthenticated' || !userQuery.data) {
    const loginHref = `${coreUrl}/login?next=${encodeURIComponent(enterpriseUrl)}`;
    return (
      <main className="loading">
        <ShieldCheck size={40} aria-hidden="true" />
        <h1>Arkhe Enterprise</h1>
        <p>Entre com sua conta Arkhe para acessar governança, personas e evidências.</p>
        <a className="ent-button" href={loginHref}>
          Entrar no Arkhe Enterprise
        </a>
      </main>
    );
  }

  if (enterpriseQuery.isPending) {
    return (
      <main>
        <div className="enterprise-loading" role="status" aria-live="polite" aria-atomic="true">
          <span className="spinner" aria-hidden="true" />
          Carregando o portal Enterprise…
        </div>
      </main>
    );
  }

  if (enterpriseQuery.isError) {
    return (
      <main>
        <div className="enterprise-error" role="alert" aria-live="assertive" aria-atomic="true">
          <h1>Não foi possível abrir o portal</h1>
          <p>{formatUiError(enterpriseQuery.error, 'Não foi possível abrir o portal corporativo.')}</p>
          <button
            type="button"
            className="ent-button secondary"
            disabled={enterpriseQuery.isFetching}
            onClick={() => void enterpriseQuery.refetch()}
          >
            {enterpriseQuery.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}
          </button>
        </div>
      </main>
    );
  }

  const data = enterpriseQuery.data;
  const persona =
    data.personas.find(value => value.id === data.preferences.active) || data.personas[0];

  const navItems = [
    { key: 'evidencias', label: 'Evidências', href: '/', active: path === '/' },
    {
      key: 'perfis',
      label: 'Setor & personas',
      href: '/perfis',
      active: path.startsWith('/perfis'),
    },
    {
      key: 'verificador',
      label: 'Verificador E02',
      href: `${coreUrl}/verificar/e02`,
      active: false,
    },
    {
      key: 'configuracao',
      label: 'Configuração',
      href: '/onboarding',
      active: path.startsWith('/onboarding'),
    },
  ];

  const rightSlot = (
    <>
      <label className="ent-persona-select-wrap">
        <span>Persona:</span>
        <select
          aria-label="Persona ativa"
          disabled={mutation.isPending}
          value={persona.id}
          onChange={event =>
            void savePreferences({ ...data.preferences, active: event.target.value })
          }
        >
          {data.personas
            .filter(item => data.preferences.available.includes(item.id))
            .map(item => (
              <option key={item.id} value={item.id}>
                {item.name}
              </option>
            ))}
        </select>
      </label>
      <span className="arkhe-env-pill">INSTALAÇÃO LOCAL</span>
      <div className="arkhe-avatar" title={userQuery.data.name} aria-hidden="true">
        {userInitials(userQuery.data.name)}
      </div>
      <button
        type="button"
        className="icon-button"
        aria-label="Sair da conta"
        disabled={logoutBusy}
        aria-busy={logoutBusy || undefined}
        onClick={() => void handleLogout()}
      >
        <LogOut size={18} />
      </button>
    </>
  );

  return (
    <EnterpriseContext.Provider
      value={{ data, persona, save: savePreferences, saving: mutation.isPending }}
    >
      <div className="ent-shell">
        <a className="skip" href="#conteudo">
          Pular para o conteúdo
        </a>
        <ArkheTopbar
          currentSurface="enterprise"
          brandTitle="Arkhe Enterprise"
          brandHref="/"
          brandIcon={<ShieldCheck size={18} />}
          navItems={navItems}
          navLabel="Portal Enterprise"
          rightSlot={rightSlot}
          surfaceUrls={urls}
        />
        <main id="conteudo" className="ent-workspace" tabIndex={-1}>
          {logoutError ? (
            <p className="ent-alert" role="alert">
              {logoutError}
            </p>
          ) : null}
          {mutation.isError ? (
            <p className="ent-alert" role="alert">
              {formatUiError(mutation.error, 'Não foi possível salvar as preferências do perfil.')}
            </p>
          ) : null}
          {children}
        </main>
        <ArkheFooter
          left="Arkhe Enterprise · Evidência verificável · A visualização se adapta ao seu perfil."
          right={<a href={`${coreUrl}/verificar`}>Verificador offline</a>}
        />
      </div>
    </EnterpriseContext.Provider>
  );
}
