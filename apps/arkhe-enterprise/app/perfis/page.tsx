'use client';
import Link from 'next/link';
import { useState } from 'react';
import { ArrowRight, Check, Layers3, ShieldCheck } from 'lucide-react';
import { useEnterprise } from '@/components/enterprise-context';

export default function ProfilesPage() {
  const { data, persona, save, saving } = useEnterprise();
  const [available, setAvailable] = useState(data.preferences.available);
  const changed =
    JSON.stringify([...available].sort()) !==
    JSON.stringify([...data.preferences.available].sort());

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
        <fieldset className="ent-fieldset">
          <legend>Selecione os departamentos disponíveis no seu portal</legend>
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
          className="ent-button"
          disabled={!available.length || !changed || saving}
          onClick={() =>
            save({
              available,
              active: available.includes(persona.id) ? persona.id : available[0],
            })
          }
        >
          <Check size={16} />
          {saving ? 'Salvando…' : 'Salvar meus departamentos'}
        </button>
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
        <div className="ent-sector-grid">
          {data.sectors.map(sector => (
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
      </section>
    </>
  );
}
