'use client';
import Link from 'next/link';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { FileText, Plus, ArrowUpRight, Search, X } from 'lucide-react';
import { api } from '@/lib/client';
import type { Dashboard, User, Document } from '@/lib/types';
import { stateNames } from '@/lib/types';
import { useUi } from '@/lib/ui-store';
import { Badge, Empty, Notice, PageTitle, LoadingCards } from './ui';
export function DocumentCard({ document }: { document: Document }) {
  const version = document.versionNumber ?? 1;
  return (
    <Link href={'/documentos/' + document.id} className="document-card">
      <div className="card-meta">
        <span className="tag">{document.department}</span>
        <span className="version-badge">v{version}</span>
        <span className="state" data-state={document.state}>{stateNames[document.state] ?? document.state}</span>
      </div>
      <h3>{document.title}</h3>
      <p>{document.body.slice(0, 155)}{document.body.length > 155 ? '…' : ''}</p>
      <div className="card-bottom">
        <span className="mono">{document.digest.slice(0, 8)}… · v{version} (rev {document.revision})</span>
        <ArrowUpRight size={16} />
      </div>
    </Link>
  );
}
export function DocumentList({ legal = false }: { legal?: boolean }) {
  const dashboard = useQuery({ queryKey: ['dashboard'], queryFn: () => api<Dashboard>('dashboard') });
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const search = useUi(s => s.search), setSearch = useUi(s => s.setSearch);
  const [stateFilter, setStateFilter] = useState('all'), [sort, setSort] = useState('recent');
  const docs = dashboard.data?.documents.filter(doc => (!legal || /juríd|compliance|governan/i.test(doc.department)) && (stateFilter === 'all' || doc.state === stateFilter) && (doc.title + doc.body + doc.department).toLowerCase().includes(search.toLowerCase())).sort((a, b) => sort === 'title' ? a.title.localeCompare(b.title, 'pt-BR') : Date.parse(b.createdAt) - Date.parse(a.createdAt)) || [];
  return <><PageTitle eyebrow={legal ? 'HUB DE SERVIÇOS' : 'BIBLIOTECA CORPORATIVA'} title={legal ? 'Jurídico & Compliance' : 'Documentos & minutas'}>{user.data?.role === 'author' ? <Link className="button" href="/documentos/novo"><Plus size={17} />Criar documento</Link> : null}</PageTitle>{legal ? <div className="hero legal"><ScaleMark /><div><p className="eyebrow">GOVERNANÇA COM EVIDÊNCIA</p><h2>Clareza em cada compromisso.</h2><p>Políticas, contratos e aprovações com assinaturas verificáveis e histórico acessível.</p></div><Badge verdict="INCONCLUSIVE">Atestação institucional não configurada</Badge></div> : null}<div className="section-heading"><h2><FileText size={22} />{legal ? 'Repositório jurídico' : 'Todos os documentos'}</h2><span className="results-count" aria-live="polite">{docs.length} {docs.length === 1 ? "documento" : "documentos"}</span></div><div className="library-tools"><label className="filter"><Search size={18} /><input value={search} onChange={event => setSearch(event.target.value)} placeholder="Buscar título, conteúdo ou departamento" aria-label="Filtrar documentos" />{search ? <button className="clear-filter" type="button" aria-label="Limpar busca" onClick={() => setSearch('')}><X size={16} /></button> : null}</label><label className="compact-label"><span className="sr-only">Filtrar por estado</span><select aria-label="Filtrar por estado" value={stateFilter} onChange={event => setStateFilter(event.target.value)}><option value="all">Todos os estados</option>{Object.entries(stateNames).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label><label className="compact-label"><span className="sr-only">Ordenar documentos</span><select aria-label="Ordenar documentos" value={sort} onChange={event => setSort(event.target.value)}><option value="recent">Mais recentes</option><option value="title">Título de A a Z</option></select></label></div>{dashboard.isPending ? <LoadingCards /> : dashboard.error ? <Notice error>{dashboard.error.message}</Notice> : docs.length ? <div className="document-grid">{docs.map(document => <DocumentCard key={document.id} document={document} />)}</div> : <Empty title={search || stateFilter !== 'all' ? 'Nenhum documento com estes filtros' : 'Seu repositório está pronto para começar'}><p>{search || stateFilter !== 'all' ? 'Ajuste a busca ou selecione outro estado para continuar.' : 'Crie uma minuta para iniciar o fluxo de revisão e assinaturas.'}</p>{search || stateFilter !== 'all' ? <button className="button secondary" onClick={() => { setSearch(''); setStateFilter('all'); }}>Limpar filtros</button> : user.data?.role === 'author' ? <Link className="button" href="/documentos/novo"><Plus size={16} />Criar primeira minuta</Link> : null}</Empty>}</>;
}
function ScaleMark() { return <div className="hero-mark" aria-hidden="true">§</div>; }
