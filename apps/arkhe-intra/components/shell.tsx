'use client';
import Link from 'next/link';
import * as Dialog from '@radix-ui/react-dialog';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  ShieldCheck,
  Search,
  LayoutDashboard,
  Scale,
  FileText,
  ScanLine,
  Fingerprint,
  Cpu,
  Wrench,
  Layers,
  LogOut,
  ChevronRight,
  Menu,
  X,
  KeyRound,
  ReceiptText,
  Users,
  Command,
} from 'lucide-react';
import {
  AppLauncher,
  resolveSurfaceUrls,
  useLogoutAction,
  type SurfaceUrlOverrides,
} from '@arkhe/ui';
import {
  api,
  buildLoginRedirectHref,
  formatUiError,
  resolveSessionBootstrapState,
  resolveShellStatusBannerState,
} from '@/lib/client';
import { buildGlobalSearchHref } from '@/lib/document-drafts';
import {
  buildDefaultCommandPaletteActions,
  DEFAULT_EPISTEMIC_TOP_BAR_STATE,
  DEFAULT_WORKSPACE_ID,
  resolveCommandPaletteHref,
  type CommandPaletteAction,
  type EpistemicTopBarState,
} from '@/lib/epistemic-top-bar';
import { canAccessRoute, type AppRoutePath, type User, type Dashboard } from '@/lib/types';
import { CommandPalette } from './CommandPalette';
import { useConnectivityState } from './providers';
import { Badge, LiveStatus, Notice } from './ui';

type NavSection = {
  readonly label: string;
  readonly links: ReadonlyArray<readonly [AppRoutePath, string, typeof LayoutDashboard]>;
};

const sections: ReadonlyArray<NavSection> = [
  {
    label: 'Trabalho',
    links: [
      ['/', 'Governança', LayoutDashboard],
      ['/juridico', 'Jurídico & Compliance', Scale],
      ['/documentos', 'Documentos', FileText],
      ['/equipe', 'Equipe & acesso', Users],
      ['/verificar', 'Verificação offline', ScanLine],
      ['/faturamento', 'Faturamento', ReceiptText],
      ['/auditoria', 'Trilha de auditoria', Fingerprint],
      ['/assistente', 'Inteligência local', Cpu],
      ['/credenciais', 'Identidade & credenciais', KeyRound],
    ],
  },
  {
    label: 'Evolução',
    links: [
      ['/desenvolvimento', 'Desenvolvimento Arkhe', Wrench],
      ['/avaliacoes', 'Avaliações de capacidade', Fingerprint],
      ['/usf', 'USF P7 Studio', Layers],
    ],
  },
];

function getConfiguredSurfaceUrls(): SurfaceUrlOverrides {
  const configured: SurfaceUrlOverrides = {};
  const core = process.env.NEXT_PUBLIC_ARKHE_CORE_URL?.trim();
  const enterprise = process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL?.trim();
  const govtech = process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL?.trim();
  if (core) configured.core = core;
  if (enterprise) configured.enterprise = enterprise;
  if (govtech) configured.govtech = govtech;
  return configured;
}

function initials(name: string): string {
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map(part => part[0]?.toUpperCase() ?? '')
    .join('');
}

function OfflineModeBanner() {
  const connectivity = useConnectivityState();
  if (!connectivity.offline) return null;
  return (
    <div
      className="offline-mode-banner"
      role="status"
      aria-live="polite"
      aria-atomic="true"
      data-testid="offline-mode-banner"
      data-connectivity-tau={connectivity.tau}
    >
      <strong>{connectivity.labelPtBr}</strong>
      <span>{connectivity.detailPtBr}</span>
    </div>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname(),
    router = useRouter(),
    searchParams = useSearchParams(),
    queryClient = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false),
    [isMobileViewport, setIsMobileViewport] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [workspaceId, setWorkspaceId] = useState<string>(DEFAULT_WORKSPACE_ID);
  const connectivity = useConnectivityState();
  const commandActions = useMemo(() => buildDefaultCommandPaletteActions(), []);
  const epistemicState = useMemo<EpistemicTopBarState>(
    () => ({
      ...DEFAULT_EPISTEMIC_TOP_BAR_STATE,
      tau: connectivity.offline ? 'HOLD' : DEFAULT_EPISTEMIC_TOP_BAR_STATE.tau,
      workspaceId,
    }),
    [connectivity.offline, workspaceId],
  );
  const handleSelectCommandAction = useCallback(
    (action: CommandPaletteAction) => {
      const target = action.target;
      if (!target) return;
      if (target.kind === 'workspace') {
        setWorkspaceId(target.workspaceId);
        return;
      }
      const href = resolveCommandPaletteHref(target);
      if (href) {
        router.push(href);
      }
    },
    [router],
  );
  const { logoutBusy, logoutError, handleLogout } = useLogoutAction({
    onLogout: async () => {
      await api('logout', {});
      queryClient.clear();
      setMenuOpen(false);
      router.push('/login');
    },
  });
  const searchInput = useRef<HTMLInputElement>(null);
  const mobileMenuTrigger = useRef<HTMLButtonElement>(null);
  const [search, setSearch] = useState(() =>
    pathname === '/documentos' ? (searchParams.get('q') ?? '') : '',
  );
  const publicAccess =
    pathname === '/arkhe-chain' ||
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
  const sessionState = resolveSessionBootstrapState(user);
  const dashboard = useQuery({
    queryKey: ['dashboard', 'status'],
    queryFn: () => api<Dashboard>('dashboard?mode=status'),
    enabled: sessionState === 'ready' && Boolean(user.data) && !publicAccess,
  });

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mediaQuery = window.matchMedia('(max-width: 1000px)');
    const syncViewport = () => {
      setIsMobileViewport(mediaQuery.matches);
      if (!mediaQuery.matches) {
        setMenuOpen(false);
      }
    };
    syncViewport();
    mediaQuery.addEventListener('change', syncViewport);
    return () => mediaQuery.removeEventListener('change', syncViewport);
  }, []);

  useEffect(() => {
    setMenuOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (pathname !== '/documentos') return;
    const nextQuery = searchParams.get('q') ?? '';
    setSearch(current => (current.trim() === nextQuery.trim() ? current : nextQuery));
  }, [pathname, searchParams]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen(open => !open);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  if (publicAccess)
    return (
      <>
        <OfflineModeBanner />
        {children}
      </>
    );
  if (sessionState === 'loading')
    return (
      <>
        <OfflineModeBanner />
        <main className="loading">
          <div role="status" aria-live="polite" aria-atomic="true">
            <span className="spinner" aria-hidden="true" />
            <strong>Abrindo seu ambiente</strong>
            <p>Consultando sua sessão e preparando os documentos.</p>
          </div>
        </main>
      </>
    );
  if (sessionState === 'session_error')
    return (
      <>
        <OfflineModeBanner />
        <main className="loading">
          <div role="alert" aria-live="assertive" aria-atomic="true">
            <ShieldCheck size={40} aria-hidden="true" />
            <h1>Não foi possível verificar sua sessão</h1>
            <p>{formatUiError(user.error, 'Não foi possível verificar sua sessão agora.')}</p>
            <button
              type="button"
              className="button"
              disabled={user.isFetching}
              aria-busy={user.isFetching || undefined}
              onClick={() => void user.refetch()}
            >
              {user.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}
            </button>
          </div>
        </main>
      </>
    );
  if (sessionState === 'unauthenticated' || !user.data)
    return (
      <>
        <OfflineModeBanner />
        <main className="loading">
          <ShieldCheck size={40} aria-hidden="true" />
          <h1>Seu ambiente verificável</h1>
          <p>Entre para acessar documentos e evidências.</p>
          <Link
            className="button"
            href={buildLoginRedirectHref(
              pathname,
              typeof window !== 'undefined' ? window.location.search : '',
            )}
          >
            Entrar no Arkhe-Intra
          </Link>
        </main>
      </>
    );

  const configuredSurfaceUrls = getConfiguredSurfaceUrls();
  const hasConfiguredSurfaces = Object.keys(configuredSurfaceUrls).length > 0;
  const bannerState = resolveShellStatusBannerState({
    data: dashboard.data,
    isError: dashboard.isError,
  });

  return (
    <>
      <a className="skip" href="#conteudo">
        Pular para o conteúdo
      </a>
      <OfflineModeBanner />
      <header className="topbar">
        <button
          ref={mobileMenuTrigger}
          type="button"
          className="icon-button mobile-menu"
          aria-label={menuOpen ? 'Fechar navegação' : 'Abrir navegação'}
          aria-expanded={menuOpen}
          aria-controls={menuOpen || !isMobileViewport ? 'primary-sidebar' : undefined}
          onClick={() => setMenuOpen(open => !open)}
        >
          {menuOpen ? <X size={20} /> : <Menu size={20} />}
        </button>
        {hasConfiguredSurfaces ? (
          <AppLauncher current="core" urls={resolveSurfaceUrls(configuredSurfaceUrls)} />
        ) : null}
        <Link className="brand" href="/">
          <span>
            <ShieldCheck size={26} />
          </span>
          Arkhe<span className="brand-light">-Intra</span>
        </Link>
        <span className="environment">AMBIENTE LOCAL</span>
        <div
          className="epistemic-top-bar"
          role="group"
          aria-label="Top Bar Epistêmica"
          data-testid="epistemic-top-bar"
        >
          <span
            className={
              epistemicState.tau === 'HOLD'
                ? 'epistemic-badge epistemic-badge--warn epistemic-tabular'
                : 'epistemic-badge epistemic-badge--fail-closed epistemic-tabular'
            }
            data-testid="epistemic-tau-badge"
            data-epistemic-tau={epistemicState.tau}
          >
            τ: {epistemicState.tau}
          </span>
          <span
            className="epistemic-badge epistemic-badge--fail-closed epistemic-tabular"
            data-testid="epistemic-freeze-gate"
            data-freeze-gate={epistemicState.freezeGate}
          >
            Freeze Gate: {epistemicState.freezeGate}
          </span>
          <span
            className="epistemic-badge epistemic-badge--fail-closed epistemic-tabular"
            data-testid="epistemic-bitllm-health"
            data-bitllm-health={epistemicState.bitllmHealth}
          >
            BitLLM: {epistemicState.bitllmHealth}
          </span>
          <span
            className="epistemic-badge epistemic-tabular"
            data-testid="epistemic-workspace-id"
            data-workspace-id={epistemicState.workspaceId}
          >
            WS: {epistemicState.workspaceId}
          </span>
          <button
            type="button"
            className="epistemic-command-trigger"
            data-testid="epistemic-command-palette-trigger"
            aria-label="Abrir Command Palette (Ctrl+K)"
            aria-haspopup="dialog"
            aria-expanded={paletteOpen}
            onClick={() => setPaletteOpen(true)}
          >
            <Command size={13} aria-hidden="true" />
            <kbd className="epistemic-tabular">Ctrl K</kbd>
          </button>
        </div>
        <form
          className="global-search"
          onSubmit={event => {
            event.preventDefault();
            router.push(buildGlobalSearchHref(search));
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
                if (pathname === '/documentos' && searchParams.has('q')) {
                  const nextParams = new URLSearchParams(searchParams.toString());
                  nextParams.delete('q');
                  const serialized = nextParams.toString();
                  router.push(serialized ? `/documentos?${serialized}` : buildGlobalSearchHref(''));
                }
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
          disabled={logoutBusy}
          aria-busy={logoutBusy || undefined}
          onClick={() => void handleLogout()}
        >
          <LogOut size={18} />
        </button>
      </header>
      <div className="status-banner">
        <LiveStatus message={bannerState.liveMessage}>
          <Badge verdict={bannerState.verdict} />{' '}
          <span>
            <strong>Integridade da trilha local</strong> · {bannerState.summaryText}
          </span>
        </LiveStatus>
        {bannerState.kind === 'error' ? (
          <button
            type="button"
            className="billing-retry-btn"
            disabled={dashboard.isFetching}
            onClick={() => void dashboard.refetch()}
          >
            Tentar novamente
          </button>
        ) : null}
        <span className="banner-secondary">
          <span
            className="banner-rekor-status"
            data-rekor-state={bannerState.rekorStatus.kind}
            aria-live={bannerState.kind === 'error' || bannerState.kind === 'ready' ? 'polite' : 'off'}
          >
            {bannerState.rekorStatus.label}
          </span>
          <span className="banner-secondary-sep" aria-hidden="true">
            ·
          </span>
          <span>Sem atestação de tenant</span>
        </span>
      </div>
      <div className="workspace">
        {isMobileViewport ? (
          <Dialog.Root open={menuOpen} onOpenChange={setMenuOpen}>
            <Dialog.Portal>
              <Dialog.Overlay className="sidebar-backdrop sidebar-drawer-backdrop" />
              <Dialog.Content
                id="primary-sidebar"
                className="sidebar sidebar-drawer"
                data-open={menuOpen}
                aria-describedby={undefined}
                onCloseAutoFocus={event => {
                  if (mobileMenuTrigger.current?.isConnected) {
                    event.preventDefault();
                    mobileMenuTrigger.current.focus();
                  }
                }}
              >
                <div className="sidebar-drawer-header">
                  <Dialog.Title asChild>
                    <p className="eyebrow">ESPAÇO DE TRABALHO FIDUCIÁRIO</p>
                  </Dialog.Title>
                  <Dialog.Close asChild>
                    <button
                      type="button"
                      className="icon-button sidebar-drawer-close"
                      aria-label="Fechar navegação"
                    >
                      <X size={18} />
                    </button>
                  </Dialog.Close>
                </div>
                <nav aria-label="Navegação principal">
                  {sections.map(section => {
                    const visibleLinks = section.links.filter(([href]) =>
                      canAccessRoute(href, user.data?.role),
                    );
                    if (visibleLinks.length === 0) return null;
                    return (
                      <div className="nav-group" key={section.label}>
                        <p className="nav-section">{section.label}</p>
                        <div className="nav-links">
                          {visibleLinks.map(([href, label, Icon]) => {
                            const active =
                              href === '/' ? pathname === '/' : pathname.startsWith(href);
                            return (
                              <Link
                                key={href}
                                href={href}
                                onClick={() => setMenuOpen(false)}
                                aria-current={active ? 'page' : undefined}
                                className={active ? 'active' : ''}
                              >
                                <Icon size={19} />
                                <span>{label}</span>
                                <ChevronRight size={13} className="nav-chevron" />
                              </Link>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </nav>
                <div className="sidebar-note">
                  <ShieldCheck size={25} />
                  <strong>Confiança verificável</strong>
                  <p>Cada estado informa o que foi efetivamente verificado.</p>
                  {canAccessRoute('/auditoria', user.data.role) ? (
                    <Link href="/auditoria" onClick={() => setMenuOpen(false)}>
                      Explorar evidências <ArrowRight size={14} aria-hidden="true" />
                    </Link>
                  ) : (
                    <Link href="/verificar" onClick={() => setMenuOpen(false)}>
                      Verificar evidências <ArrowRight size={14} aria-hidden="true" />
                    </Link>
                  )}
                </div>
              </Dialog.Content>
            </Dialog.Portal>
          </Dialog.Root>
        ) : (
          <aside id="primary-sidebar" className="sidebar" data-open={menuOpen}>
            <p className="eyebrow">ESPAÇO DE TRABALHO FIDUCIÁRIO</p>
            <nav aria-label="Navegação principal">
              {sections.map(section => {
                const visibleLinks = section.links.filter(([href]) =>
                  canAccessRoute(href, user.data?.role),
                );
                if (visibleLinks.length === 0) return null;
                return (
                  <div className="nav-group" key={section.label}>
                    <p className="nav-section">{section.label}</p>
                    <div className="nav-links">
                      {visibleLinks.map(([href, label, Icon]) => {
                        const active = href === '/' ? pathname === '/' : pathname.startsWith(href);
                        return (
                          <Link
                            key={href}
                            href={href}
                            onClick={() => setMenuOpen(false)}
                            aria-current={active ? 'page' : undefined}
                            className={active ? 'active' : ''}
                          >
                            <Icon size={19} />
                            <span>{label}</span>
                            <ChevronRight size={13} className="nav-chevron" />
                          </Link>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </nav>
            <div className="sidebar-note">
              <ShieldCheck size={25} />
              <strong>Confiança verificável</strong>
              <p>Cada estado informa o que foi efetivamente verificado.</p>
              {canAccessRoute('/auditoria', user.data.role) ? (
                <Link href="/auditoria">
                  Explorar evidências <ArrowRight size={14} aria-hidden="true" />
                </Link>
              ) : (
                <Link href="/verificar">
                  Verificar evidências <ArrowRight size={14} aria-hidden="true" />
                </Link>
              )}
            </div>
          </aside>
        )}
        <main id="conteudo" tabIndex={-1} className="main-content">
          {logoutError ? <Notice error>{logoutError}</Notice> : null}
          {children}
        </main>
      </div>
      <footer>
        <strong>Arkhe-Intra</strong>
        <span>Espaço de trabalho digital · Evidência antes da autoridade</span>
        <Link href="/verificar">Verificador offline</Link>
        {canAccessRoute('/usf', user.data.role) ? (
          <Link href="/usf">USF P7 Studio</Link>
        ) : null}
        <span>v0.1.0 · Local</span>
      </footer>
      <CommandPalette
        open={paletteOpen}
        actions={commandActions}
        workspaceId={epistemicState.workspaceId}
        onClose={() => setPaletteOpen(false)}
        onSelectAction={handleSelectCommandAction}
      />
    </>
  );
}
