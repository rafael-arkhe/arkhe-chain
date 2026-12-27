'use client';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useRef, useState } from 'react';
import { ArrowRight, Check, Layers3, Search, ShieldCheck, X } from 'lucide-react';
import { filterEnterpriseProfiles, useEnterprise } from '@/components/enterprise-context';
import { buildProfilesSearchHref, parseProfilesSearchQuery } from '@/lib/onboarding-draft';

type SaveFeedback = {
  tone: 'info' | 'warning';
  message: string;
};

function ProfilesPageContent() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { data, persona, save, saving } = useEnterprise();
  const [available, setAvailable] = useState(data.preferences.available);
  const [query, setQuery] = useState(() => parseProfilesSearchQuery(searchParams));
  const [saveFeedback, setSaveFeedback] = useState<SaveFeedback | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const syncedQuery = parseProfilesSearchQuery(searchParams);
    setQuery(prev => (prev.trim() === syncedQuery ? prev : syncedQuery));
  }, [searchParams]);

  const changed =
    JSON.stringify([...available].sort()) !==
    JSON.stringify([...data.preferences.available].sort());
  const filteredSectors = filterEnterpriseProfiles(data.sectors, query);
  const hasQuery = query.length > 0;

  const updateSearchQuery = (next: string) => {
    setQuery(next);
    router.replace(
      buildProfilesSearchHref(
        pathname || '/perfis',
        new URLSearchParams(searchParams.toString()),
        next,
      ),
      { scroll: false },
    );
  };

  const clearSearch = () => {
    updateSearchQuery('');
    searchInputRef.current?.focus();
  };

  const handleSaveDepartments = async () => {
    const nextActive = available.includes(persona.id) ? persona.id : available[0];
    setSaveFeedback(null);
    const result = await save({
      available,
      active: nextActive,
    });
    const activePersonaName =
      data.personas.find(item => item.id === nextActive)?.name ?? nextActive;
    if (result.persisted) {
      setSaveFeedback({
        tone: 'info',
        message: `Perfil "${activePersonaName}" aplicado e salvo.`,
      });
      return;
    }
    if (result.appliedInSession !== false) {
      setSaveFeedback({
        tone: 'warning',
        message: result.error
          ? `Perfil aplicado nesta sessão, mas não foi possível salvar no navegador. (${result.error})`
          : 'Perfil aplicado nesta sessão, mas não foi possível salvar no navegador.',
      });
    }
  };

  return (
    <>
      <div className="ent-heading">
        <div>
          <p className="ent-eyebrow">CONTEXTO / PERSONALIZAÇÃO</p>
          <h1>Seu setor. Sua perspectiva.</h1>
          <p>Escolha seus departamentos e alterne a visão no seletor do portal.</p>
        </div>
        <Link className="ent-button secondary" href="/onboarding">
          Configuração da organização
          <ArrowRight size={16} />
        </Link>
      </div>
      <section className="ent-panel">
        <div className="ent-section-title">
          <h2>
            <Layers3 size={20} />
            Meus departamentos
          </h2>
          <span className="ent-label">{available.length} SELECIONADO(S)</span>
        </div>
        <fieldset className="ent-fieldset" disabled={saving}>
          <legend>Selecionar departamentos</legend>
          <div className="ent-persona-grid">
            {data.personas.map(item => (
              <label
                className={'ent-choice ' + (available.includes(item.id) ? 'selected' : '')}
                key={item.id}
              >
                <input
                  type="checkbox"
                  checked={available.includes(item.id)}
                  onChange={event =>
                    setAvailable(values =>
                      event.target.checked
                        ? [...values, item.id]
                        : values.filter(id => id !== item.id),
                    )
                  }
                />
                <div>
                  <strong>
                    {item.name}
                    {persona.id === item.id ? <span className="ent-label">ATIVA</span> : null}
                  </strong>
                  <p>{item.description}</p>
                  <small>
                    Preferência de exportação: {item.preferredExports.join(', ').toUpperCase()}
                  </small>
                </div>
              </label>
            ))}
          </div>
        </fieldset>
        <p className="ent-muted">
          Os formatos acima são preferências da persona. A exportação de evidências disponível é
          JSON; o resumo pode ser impresso pelo navegador.
        </p>
        <button
          type="button"
          className="ent-button"
          disabled={!available.length || !changed || saving}
          onClick={() => void handleSaveDepartments()}
        >
          <Check size={16} />
          {saving ? 'Salvando…' : 'Salvar meus departamentos'}
        </button>
        <div className="ent-status-region" role="status" aria-live="polite">
          {saveFeedback ? (
            <p className={saveFeedback.tone === 'warning' ? 'ent-status-warning' : 'ent-info'}>
              {saveFeedback.message}
            </p>
          ) : null}
        </div>
        {!available.length ? (
          <p className="ent-alert" role="alert">
            Selecione pelo menos um departamento.
          </p>
        ) : null}
      </section>
      <section className="ent-panel">
        <div className="ent-section-title">
          <h2>
            <ShieldCheck size={20} />
            Catálogo de setores
          </h2>
          <span className="ent-label">12 SETORES + GENÉRICO · v0.2</span>
        </div>
        <p>
          Configurações propostas para orientar a implantação. O perfil confirmado fica imutável
          nesta instalação.
        </p>
        <div className="ent-search-toolbar">
          <label htmlFor="perfis-search">Buscar setores e perfis</label>
          <div className="ent-search-controls">
            <div className="ent-search-field">
              <Search size={16} aria-hidden="true" />
              <input
                id="perfis-search"
                ref={searchInputRef}
                className="ent-search-input"
                type="search"
                value={query}
                onChange={event => updateSearchQuery(event.target.value)}
                placeholder="Filtrar por nome, identificador ou característica…"
              />
            </div>
            {hasQuery ? (
              <button type="button" className="ent-button secondary" onClick={clearSearch}>
                <X size={16} aria-hidden="true" />
                Limpar filtro
              </button>
            ) : null}
          </div>
          <p className="ent-search-meta" aria-live="polite">
            {filteredSectors.length === 1
              ? `1 de ${data.sectors.length} setores exibido`
              : `${filteredSectors.length} de ${data.sectors.length} setores exibidos`}
          </p>
        </div>
        {filteredSectors.length === 0 ? (
          <div className="ent-empty-state">
            <p>
              Nenhum setor ou perfil encontrado para <strong>{query.trim()}</strong>.
            </p>
            <button type="button" className="ent-button secondary" onClick={clearSearch}>
              Limpar busca
            </button>
          </div>
        ) : (
          <div className="ent-sector-grid">
            {filteredSectors.map(sector => (
              <article className="ent-catalog-card" key={sector.id}>
                <div className="ent-section-title">
                  <h3>{sector.name}</h3>
                  {data.profile?.sectorId === sector.id ? (
                    <span className="ent-status published">Selecionado</span>
                  ) : null}
                </div>
                <p>Retenção proposta: {sector.retention}</p>
                <small>{sector.keys}</small>
                <div className="ent-tags">
                  <span>{sector.anchors}</span>
                  <span>{sector.batch}</span>
                  <span>
                    {sector.documentsPerMonth === null
                      ? sector.id === 'generic'
                        ? 'Quota a definir'
                        : 'Quota sob contrato'
                      : `${sector.documentsPerMonth.toLocaleString('pt-BR')} docs/mês propostos`}
                  </span>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </>
  );
}

export default function ProfilesPage() {
  return (
    <Suspense fallback={null}>
      <ProfilesPageContent />
    </Suspense>
  );
}
