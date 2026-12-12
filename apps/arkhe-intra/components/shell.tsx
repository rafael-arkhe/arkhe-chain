'use client';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ShieldCheck,
  Search,
  LayoutDashboard,
  Scale,
  FileText,
  ScanLine,
  Fingerprint,
  LogOut,
  ChevronDown,
  Check,
  Menu,
  X,
  KeyRound,
  FolderOpen,
  Users,
  Settings,
  Landmark,
  Layers3,
  FileCheck2,
  Plug,
  Layers,
} from 'lucide-react';
import {
  SURFACES,
  SURFACE_PALETTES,
  resolveSurfaceFromPathname,
  type SurfaceId,
} from '@arkhe/ui-tokens';
import { api } from '@/lib/client';
import { useUi, type GovTab } from '@/lib/ui-store';
import type { User, Dashboard } from '@/lib/types';
import type { EnterpriseState, Preferences } from '@/lib/enterprise-types';
import { Badge, Notice } from './ui';

const SHOW_COCKPIT_DEV =
  process.env.NODE_ENV !== 'production' ||
  process.env.NEXT_PUBLIC_ARKHE_DEV_COCKPIT === '1';

const CORE_LINKS = [
  ['/', 'Governança', LayoutDashboard],
  ['/documentos', 'Documentos', FileText],
  ['/juridico', 'Jurídico & Compliance', Scale],
  ['/verificar', 'Verificação offline', ScanLine],
  ['/auditoria', 'Trilha de auditoria', Fingerprint],
  ['/credenciais', 'Identidade & credenciais', KeyRound],
] as const;

const ENTERPRISE_LINKS = [
  ['/enterprise', 'Evidências', FolderOpen],
  ['/enterprise/perfis', 'Setor & personas', Users],
  ['/verificar/e02', 'Verificador E02', ShieldCheck],
  ['/enterprise/onboarding', 'Configuração', Settings],
] as const;

const GOVTECH_GROUPS: readonly {
  label: string;
  items: readonly { tab: GovTab; label: string; Icon: typeof Landmark; matches: readonly GovTab[] }[];
}[] = [
  {
    label: 'Operação',
    items: [
      { tab: 'overview', label: 'Visão geral', Icon: Landmark, matches: ['overview'] },
      { tab: 'cases', label: 'Processos', Icon: Layers3, matches: ['cases'] },
      { tab: 'queue', label: 'Aprovações', Icon: FileCheck2, matches: ['queue', 'execution'] },
    ],
  },
  {
    label: 'Governança',
    items: [
      { tab: 'policies', label: 'Políticas & alçadas', Icon: Scale, matches: ['policies'] },
      { tab: 'evidence', label: 'Evidências', Icon: Fingerprint, matches: ['evidence'] },
    ],
  },
  {
    label: 'Qualificação',
    items: [
      {
        tab: 'connectors',
        label: 'Qualificação',
        Icon: Plug,
        matches: ['connectors', 'pilot', 'verify'],
      },
    ],
  },
];

function surfaceIcon(surface: SurfaceId) {
  if (surface === 'govtech') return Landmark;
  return ShieldCheck;
}

function initials(name: string): string {
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map(part => part[0]?.toUpperCase() ?? '')
    .join('');
}

function EnterpriseSidebarPersona() {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ['enterprise'],
    queryFn: () => api<EnterpriseState>('enterprise'),
  });
  const mutation = useMutation({
    mutationFn: (value: Preferences) => api<Preferences>('enterprise/personas', value),
    onSuccess: preferences =>
      queryClient.setQueryData<EnterpriseState>(['enterprise'], previous =>
        previous ? { ...previous, preferences } : previous,
      ),
  });

  if (!query.data) return null;
  const data = query.data;
  const activePersona =
    data.personas.find(item => item.id === data.preferences.active) || data.personas[0];
  const availablePersonas = data.personas.filter(item =>
    data.preferences.available.includes(item.id),
  );

  return (
    <div className="sidebar-persona">
      <label className="sidebar-persona-label" htmlFor="sidebar-persona-select">
        Sua persona
      </label>
      <div className="sidebar-persona-select-wrap">
        <select
          id="sidebar-persona-select"
          aria-label="Persona ativa"
          disabled={mutation.isPending}
          value={activePersona.id}
          onChange={event =>
            mutation.mutate({ ...data.preferences, active: event.target.value })
          }
        >
          {availablePersonas.map(item => (
            <option key={item.id} value={item.id}>
              {item.name}
            </option>
          ))}
        </select>
        <ChevronDown size={15} className="sidebar-persona-chevron" aria-hidden="true" />
      </div>
      {mutation.isError ? (
        <p className="sidebar-persona-error" role="alert">
          {mutation.error.message}
        </p>
      ) : null}
    </div>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname(),
    router = useRouter(),
    queryClient = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false),
    [switcherOpen, setSwitcherOpen] = useState(false),
    [logoutError, setLogoutError] = useState('');
  const searchInput = useRef<HTMLInputElement>(null);
  const switcherRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const switcherItemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const pendingFocusIndexRef = useRef<number | null>(null);
  const search = useUi(s => s.search),
    setSearch = useUi(s => s.setSearch),
    govTab = useUi(s => s.govTab),
    selectGovTabFromSidebar = useUi(s => s.selectGovTabFromSidebar);

  const activeSurface: SurfaceId = resolveSurfaceFromPathname(pathname);
  const currentSurface = SURFACE_PALETTES[activeSurface];
  const ActiveSurfaceIcon = surfaceIcon(activeSurface);

  const publicAccess =
    pathname === '/login' ||
    pathname === '/registro' ||
    pathname === '/recuperar' ||
    pathname === '/verificar/e02' ||
    pathname === '/verificar/pix';

  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
    enabled: !publicAccess,
  });
  const dashboard = useQuery({
    queryKey: ['dashboard', 'status'],
    queryFn: () => api<Dashboard>('dashboard?mode=status'),
    enabled: Boolean(user.data) && !publicAccess,
  });

  useEffect(() => {
    document.documentElement.dataset.surface = activeSurface;
  }, [activeSurface]);

  useEffect(() => {
    setMenuOpen(false);
    setSwitcherOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!switcherOpen) return;
    const activeIndex = SURFACES.findIndex(surface => surface.id === activeSurface);
    const targetIndex = pendingFocusIndexRef.current ?? (activeIndex >= 0 ? activeIndex : 0);
    pendingFocusIndexRef.current = null;
    switcherItemRefs.current[targetIndex]?.focus();
  }, [switcherOpen, activeSurface]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        if (switcherOpen) {
          setSwitcherOpen(false);
          triggerRef.current?.focus();
        }
        if (menuOpen) setMenuOpen(false);
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        if (searchInput.current) {
          event.preventDefault();
          searchInput.current.focus();
          searchInput.current.select();
        }
      }
    }
    function onPointerDown(event: MouseEvent) {
      if (
        switcherOpen &&
        switcherRef.current &&
        !switcherRef.current.contains(event.target as Node)
      ) {
        setSwitcherOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('mousedown', onPointerDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('mousedown', onPointerDown);
    };
  }, [menuOpen, switcherOpen]);

  if (publicAccess) return <>{children}</>;
  if (user.isPending)
    return (
      <main className="loading" role="status" data-surface={activeSurface}>
        <span className="spinner" aria-hidden="true" />
        <strong>Abrindo seu ambiente</strong>
        <p>Consultando sua sessão e preparando os documentos.</p>
      </main>
    );
  if (!user.data)
    return (
      <main className="loading" data-surface={activeSurface}>
        <ShieldCheck size={40} />
        <h1>Seu ambiente verificável</h1>
        <p>Entre para acessar documentos e evidências.</p>
        <Link
          className="button"
          href={pathname.startsWith('/govtech') ? '/login?next=/govtech' : '/login'}
        >
          {pathname.startsWith('/govtech') ? 'Entrar no Arkhe GovTech' : 'Entrar no Arkhe-Intra'}
        </Link>
      </main>
    );

  return (
    <div className="arkhe-shell" data-surface={activeSurface}>
      <a className="skip" href="#conteudo">
        Pular para o conteúdo
      </a>
      <header className="topbar">
        <button
          type="button"
          className="icon-button mobile-menu"
          aria-label={menuOpen ? 'Fechar navegação' : 'Abrir navegação'}
          aria-expanded={menuOpen}
          aria-controls="primary-sidebar"
          onClick={() => setMenuOpen(open => !open)}
        >
          {menuOpen ? <X size={20} /> : <Menu size={20} />}
        </button>
        <Link className="brand" href="/">
          <span>
            <ShieldCheck size={24} />
          </span>
          Arkhe<span className="brand-light">-Intra</span>
        </Link>
        <span className="environment">AMBIENTE LOCAL</span>
        <form
          className="global-search"
          onSubmit={event => {
            event.preventDefault();
            router.push('/documentos');
          }}
        >
          <Search size={17} aria-hidden="true" />
          <input
            ref={searchInput}
            aria-label="Pesquisar documentos"
            placeholder="Pesquisar documentos…"
            value={search}
            onChange={event => setSearch(event.target.value)}
          />
          {search ? (
            <button
              type="button"
              className="clear-filter"
              aria-label="Limpar pesquisa"
              onClick={() => {
                setSearch('');
                searchInput.current?.focus();
              }}
            >
              <X size={14} />
            </button>
          ) : (
            <kbd title="Atalho Ctrl+K">Ctrl K</kbd>
          )}
        </form>
        <Link className="quick-verify" href="/verificar">
          <ScanLine size={18} />
          Verificar
        </Link>
        <div className="user-avatar" aria-hidden="true">
          {initials(user.data.name)}
        </div>
        <div className="user-info">
          <strong>{user.data.name}</strong>
          <small>
            {user.data.role === 'owner'
              ? 'Governança'
              : user.data.role === 'reviewer'
                ? 'Revisão de conteúdo'
                : 'Autoria'}
          </small>
        </div>
        <button
          type="button"
          className="icon-button"
          aria-label="Sair da conta"
          onClick={async () => {
            try {
              await api('logout', {});
              queryClient.clear();
              setMenuOpen(false);
              router.push('/login');
            } catch {
              setLogoutError('Não foi possível encerrar a sessão. Tente novamente.');
            }
          }}
        >
          <LogOut size={18} />
        </button>
      </header>
      <div className="status-banner">
        <Badge
          verdict={
            dashboard.data ? (dashboard.data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE'
          }
        />{' '}
        <span>
          <strong>Integridade da trilha local</strong> ·{' '}
          {dashboard.data ? `${dashboard.data.counts.events} eventos registrados` : 'Consultando…'}
        </span>
        <span className="banner-secondary">
          Rekor {dashboard.data?.rekorConfigured ? 'configurado' : 'não configurado'} · Sem
          atestação de tenant
        </span>
      </div>
      <div className="workspace">
        <aside id="primary-sidebar" className="sidebar" data-open={menuOpen}>
          <div className="surface-switcher" ref={switcherRef}>
            <button
              ref={triggerRef}
              type="button"
              className="surface-switcher-trigger"
              aria-haspopup="menu"
              aria-expanded={switcherOpen}
              aria-label={`Trocar superfície ativa: ${currentSurface.name}`}
              onClick={() => setSwitcherOpen(open => !open)}
              onKeyDown={event => {
                if (event.key === 'ArrowDown') {
                  event.preventDefault();
                  const activeIndex = SURFACES.findIndex(surface => surface.id === activeSurface);
                  const targetIndex = activeIndex >= 0 ? activeIndex : 0;
                  if (switcherOpen) {
                    switcherItemRefs.current[targetIndex]?.focus();
                  } else {
                    pendingFocusIndexRef.current = targetIndex;
                    setSwitcherOpen(true);
                  }
                } else if (event.key === 'ArrowUp') {
                  event.preventDefault();
                  const lastIndex = SURFACES.length - 1;
                  if (switcherOpen) {
                    switcherItemRefs.current[lastIndex]?.focus();
                  } else {
                    pendingFocusIndexRef.current = lastIndex;
                    setSwitcherOpen(true);
                  }
                }
              }}
            >
              <span className="surface-switcher-badge" aria-hidden="true">
                <ActiveSurfaceIcon size={18} />
              </span>
              <span className="surface-switcher-copy">
                <strong>{currentSurface.name}</strong>
                <small>{currentSurface.subtitle}</small>
              </span>
              <ChevronDown
                size={16}
                className={switcherOpen ? 'surface-switcher-chevron open' : 'surface-switcher-chevron'}
                aria-hidden="true"
              />
            </button>
            {switcherOpen ? (
              <div
                className="surface-switcher-menu"
                role="menu"
                aria-label="Superfícies Arkhe"
                onKeyDown={event => {
                  const count = SURFACES.length;
                  if (count === 0) return;
                  const currentIndex = switcherItemRefs.current.findIndex(
                    item => item === document.activeElement,
                  );
                  if (event.key === 'ArrowDown') {
                    event.preventDefault();
                    const nextIndex = currentIndex >= 0 ? (currentIndex + 1) % count : 0;
                    switcherItemRefs.current[nextIndex]?.focus();
                  } else if (event.key === 'ArrowUp') {
                    event.preventDefault();
                    const prevIndex =
                      currentIndex >= 0 ? (currentIndex - 1 + count) % count : count - 1;
                    switcherItemRefs.current[prevIndex]?.focus();
                  } else if (event.key === 'Home') {
                    event.preventDefault();
                    switcherItemRefs.current[0]?.focus();
                  } else if (event.key === 'End') {
                    event.preventDefault();
                    switcherItemRefs.current[count - 1]?.focus();
                  } else if (event.key === 'Escape') {
                    event.preventDefault();
                    event.stopPropagation();
                    setSwitcherOpen(false);
                    triggerRef.current?.focus();
                  }
                }}
              >
                {SURFACES.map((surface, index) => {
                  const selected = surface.id === activeSurface;
                  return (
                    <button
                      key={surface.id}
                      ref={element => {
                        switcherItemRefs.current[index] = element;
                      }}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      tabIndex={selected ? 0 : -1}
                      className={selected ? 'surface-switcher-item selected' : 'surface-switcher-item'}
                      data-surface-option={surface.id}
                      onClick={() => {
                        setSwitcherOpen(false);
                        setMenuOpen(false);
                        if (surface.id === 'govtech') {
                          selectGovTabFromSidebar('overview');
                        }
                        if (pathname !== surface.href) {
                          router.push(surface.href);
                        }
                      }}
                    >
                      <span>
                        <strong>{surface.name}</strong>
                        <small>{surface.subtitle}</small>
                      </span>
                      {selected ? <Check size={16} aria-hidden="true" /> : null}
                    </button>
                  );
                })}
              </div>
            ) : null}
          </div>

          {activeSurface === 'core' ? (
            <nav aria-label="Navegação Arkhe Core">
              <div className="nav-links">
                {CORE_LINKS.map(([href, label, Icon]) => {
                  const active = href === '/' ? pathname === '/' : pathname.startsWith(href);
                  return (
                    <Link
                      key={href}
                      href={href}
                      onClick={() => setMenuOpen(false)}
                      aria-current={active ? 'page' : undefined}
                      className={active ? 'active' : ''}
                    >
                      <Icon size={18} />
                      <span>{label}</span>
                    </Link>
                  );
                })}
              </div>
            </nav>
          ) : null}

          {activeSurface === 'enterprise' ? (
            <nav aria-label="Navegação Enterprise">
              <div className="nav-links">
                {ENTERPRISE_LINKS.map(([href, label, Icon]) => {
                  const active =
                    href === '/enterprise'
                      ? pathname === '/enterprise'
                      : pathname.startsWith(href);
                  return (
                    <Link
                      key={href}
                      href={href}
                      onClick={() => setMenuOpen(false)}
                      aria-current={active ? 'page' : undefined}
                      className={active ? 'active' : ''}
                    >
                      <Icon size={18} />
                      <span>{label}</span>
                    </Link>
                  );
                })}
              </div>
            </nav>
          ) : null}

          {activeSurface === 'govtech' ? (
            <nav aria-label="Módulos GovTech">
              {GOVTECH_GROUPS.map(group => (
                <div className="nav-group" key={group.label}>
                  <p className="nav-section">{group.label}</p>
                  <div className="nav-links">
                    {group.items.map(({ tab, label, Icon, matches }) => {
                      const active = matches.includes(govTab);
                      return (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => {
                            selectGovTabFromSidebar(tab);
                            setMenuOpen(false);
                            if (pathname !== '/govtech') {
                              router.push('/govtech');
                            }
                          }}
                          aria-current={active ? 'page' : undefined}
                          className={active ? 'nav-button active' : 'nav-button'}
                        >
                          <Icon size={18} />
                          <span>{label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </nav>
          ) : null}

          <div className="sidebar-footer">
            {activeSurface === 'enterprise' ? <EnterpriseSidebarPersona /> : null}
            <div className="sidebar-note">
              <div className="sidebar-note-head">
                <ShieldCheck size={17} />
                <strong>Confiança verificável</strong>
              </div>
              <p>Trilha imutável ancorada em registro público e assinatura local.</p>
              {SHOW_COCKPIT_DEV && activeSurface === 'core' ? (
                <Link className="sidebar-dev-link" href="/cockpit" onClick={() => setMenuOpen(false)}>
                  <Layers size={14} />
                  <span>Cockpit (dev)</span>
                </Link>
              ) : null}
            </div>
          </div>
        </aside>
        {menuOpen ? (
          <div
            className="sidebar-backdrop"
            aria-hidden="true"
            onClick={() => setMenuOpen(false)}
          />
        ) : null}
        <main id="conteudo" className="main-content">
          {logoutError ? <Notice error>{logoutError}</Notice> : null}
          {children}
        </main>
      </div>
      <footer>
        <strong>Arkhe-Intra</strong>
        <span>Digital workplace · Evidência antes da autoridade</span>
        <Link href="/verificar">Verificador offline</Link>
        <span>v0.1.0 · Local</span>
      </footer>
    </div>
  );
}
