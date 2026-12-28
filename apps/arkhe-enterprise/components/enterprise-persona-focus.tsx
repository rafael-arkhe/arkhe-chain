'use client';
import { useMemo } from 'react';
import { ArrowRight, Layers3 } from 'lucide-react';
import type { Dashboard, User } from '@intra/lib/types';
import { stateNames } from '@intra/lib/types';
import {
  buildExecutiveFocusRows,
  buildFinanceFocusRows,
  type PersonaFocusRow,
} from '../lib/onboarding-draft';
import { useEnterprise } from './enterprise-context';

export function PersonaFocus({
  dashboard,
  user,
  coreUrl,
}: {
  dashboard: Dashboard;
  user?: User;
  coreUrl: string;
}) {
  const { persona } = useEnterprise();
  const docs = dashboard.documents;
  const financeRows = useMemo(
    () => (persona.id === 'finance' ? buildFinanceFocusRows(docs, coreUrl) : []),
    [persona.id, docs, coreUrl],
  );
  const executiveRows = useMemo(
    () => (persona.id === 'executive' ? buildExecutiveFocusRows(docs, coreUrl) : []),
    [persona.id, docs, coreUrl],
  );
  let title = '';
  let description = '';
  let rows: PersonaFocusRow[] = [];

  switch (persona.id) {
    case 'legal':
      title = 'Assinaturas e cadeia documental';
      description =
        'Acompanhe a autoria e as revisões registradas nos documentos acessíveis.';
      rows = docs
        .filter(doc => doc.signatures.length)
        .slice(0, 4)
        .map(doc => ({
          label: doc.title,
          detail: `${doc.signatures.length} assinatura(s) · ${stateNames[doc.state] || doc.state}`,
          href: `${coreUrl}/documentos/${doc.id}`,
        }));
      break;
    case 'finance':
      title = 'Documentos por etapa';
      description =
        'Visão do fluxo documental. Reconciliação financeira e custos não estão integrados.';
      rows = financeRows;
      break;
    case 'compliance':
      title = 'Revisão e aprovação de evidências';
      description = 'Acompanhe pendências documentais. Cobertura regulatória não é calculada.';
      rows = docs
        .filter(doc => ['review', 'reviewed', 'approved', 'anchoring'].includes(doc.state))
        .slice(0, 4)
        .map(doc => ({
          label: doc.title,
          detail: `${doc.department} · ${stateNames[doc.state]}`,
          href: `${coreUrl}/documentos/${doc.id}`,
        }));
      break;
    case 'engineering':
      title = 'Ferramentas de engenharia';
      description =
        'Acesse os fluxos de desenvolvimento e os verificadores já integrados ao projeto.';
      rows = [
        {
          label: 'Verificação E02',
          detail: 'Prova MMR e compromisso de ancoragem',
          href: `${coreUrl}/verificar/e02`,
        },
        {
          label: 'Verificador offline',
          detail: 'Conferência local do pacote exportado',
          href: `${coreUrl}/verificar`,
        },
      ];
      if (user?.role === 'owner') {
        rows.unshift({
          label: 'Pipeline de desenvolvimento',
          detail: 'Execução e revisão governada de propostas',
          href: `${coreUrl}/desenvolvimento`,
        });
      }
      break;
    case 'ops':
      title = 'Fila operacional da sua conta';
      description =
        'Ações pendentes do fluxo real. Métricas de SLA e incidentes não estão integradas.';
      rows = dashboard.tasks.slice(0, 4).map(doc => ({
        label: doc.title,
        detail: stateNames[doc.state] || doc.state,
        href: `${coreUrl}/documentos/${doc.id}`,
      }));
      break;
    case 'executive': {
      title = 'Visão documental por departamento';
      description =
        'Resumo da base acessível à sua conta. Este painel não estima ROI ou risco financeiro.';
      rows = executiveRows;
      break;
    }
    case 'audit':
      title = 'Rastreabilidade dos artefatos';
      description =
        'Confira os digests e abra o laudo de cada registro. A trilha global exige governança.';
      rows = docs.slice(0, 4).map(doc => ({
        label: doc.title,
        detail: `BLAKE3 · ${doc.digest.slice(0, 24)}…`,
        href: `${coreUrl}/certificados/${doc.id}`,
      }));
      break;
    default:
      title = 'Autoria e contribuições documentais';
      description =
        'Identifique a autoria e acompanhe as assinaturas. Não constitui registro de propriedade intelectual.';
      rows = docs.slice(0, 4).map(doc => ({
        label: doc.title,
        detail: `Autoria: ${doc.authorId} · ${doc.signatures.length} assinatura(s)`,
        href: `${coreUrl}/documentos/${doc.id}`,
      }));
  }

  return (
    <section className="ent-panel ent-persona-focus">
      <div className="ent-section-title">
        <h2>
          <Layers3 size={20} />
          {title}
        </h2>
        <span className="ent-label">{persona.name.toUpperCase()}</span>
      </div>
      <p className="ent-muted">{description}</p>
      {rows.length ? (
        <div className="ent-focus-grid">
          {rows.map(row => (
            <a className="ent-focus-row" key={row.label + row.href} href={row.href}>
              <div>
                <strong>{row.label}</strong>
                <small>{row.detail}</small>
              </div>
              <ArrowRight size={16} />
            </a>
          ))}
        </div>
      ) : (
        <p className="ent-info">
          Ainda não há registros para esta visão. Os documentos aparecerão conforme avançarem no
          fluxo.
        </p>
      )}
    </section>
  );
}
