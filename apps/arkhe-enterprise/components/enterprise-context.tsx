'use client';
import { createContext, useContext, useState } from 'react';
import { usePathname } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LogOut, ShieldCheck } from 'lucide-react';
import {
  ArkheFooter,
  ArkheTopbar,
  resolveSurfaceUrls,
  userInitials,
} from '@arkhe/ui';
import { api } from '@intra/lib/client';
import type { EnterpriseState, Persona, Preferences } from '@intra/lib/enterprise-types';
import type { User } from '@intra/lib/types';
import { clearOnboardingDraft } from '@/lib/onboarding-draft';

type Context = {
  data: EnterpriseState;
  persona: Persona;
  save: (value: Preferences) => void;
  saving: boolean;
};

const EnterpriseContext = createContext<Context | null>(null);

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
  const [logoutError, setLogoutError] = useState('');
  const urls = resolveSurfaceUrls();

  const userQuery = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });

  const enterpriseQuery = useQuery({
    queryKey: ['enterprise'],
    queryFn: () => api<EnterpriseState>('enterprise'),
    enabled: Boolean(userQuery.data),
  });

  const mutation = useMutation({
    mutationFn: (value: Preferences) => api<Preferences>('enterprise/personas', value),
    onSuccess: preferences =>
      queryClient.setQueryData<EnterpriseState>(['enterprise'], previous =>
        previous ? { ...previous, preferences } : previous,
      ),
  });

  if (userQuery.isPending) {
    return (
      <main className="loading" role="status">
        <span className="spinner" aria-hidden="true" />
        <strong>Abrindo Arkhe Enterprise</strong>
        <p>Consultando sua sessão e preparando o portal corporativo.</p>
      </main>
    );
  }

  if (!userQuery.data) {
    const loginHref = `${urls.core}/login?next=${encodeURIComponent(urls.enterprise)}`;
    return (
      <main className="loading">
        <ShieldCheck size={40} />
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
      <div className="enterprise-loading" role="status">
        <span className="spinner" />
        Carregando o portal Enterprise…
      </div>
    );
  }

  if (enterpriseQuery.isError) {
    return (
      <div className="enterprise-error" role="alert">
        <h1>Não foi possível abrir o portal</h1>
        <p>{enterpriseQuery.error.message}</p>
        <button className="ent-button secondary" onClick={() => enterpriseQuery.refetch()}>
          Tentar novamente
        </button>
      </div>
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
      href: `${urls.core}/verificar/e02`,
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
            mutation.mutate({ ...data.preferences, active: event.target.value })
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
        onClick={async () => {
          try {
            await api('logout', {});
            clearOnboardingDraft();
            queryClient.clear();
            window.location.href = `${urls.core}/login?next=${encodeURIComponent(urls.enterprise)}`;
          } catch {
            setLogoutError('Não foi possível encerrar a sessão. Tente novamente.');
          }
        }}
      >
        <LogOut size={18} />
      </button>
    </>
  );

  return (
    <EnterpriseContext.Provider
      value={{ data, persona, save: value => mutation.mutate(value), saving: mutation.isPending }}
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
              {mutation.error.message}
            </p>
          ) : null}
          {children}
        </main>
        <ArkheFooter
          left="Arkhe Enterprise · Evidência antes da autoridade · ADR-008: a persona adapta a apresentação."
          right={<a href={`${urls.core}/verificar`}>Verificador offline</a>}
        />
      </div>
    </EnterpriseContext.Provider>
  );
}
