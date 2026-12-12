'use client';
import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Plus,
  ShieldCheck,
  Landmark,
  Layers3,
  Fingerprint,
  CircleCheck,
  CirclePause,
  Search,
  Download,
  ArrowLeft,
  FileCheck2,
  AlertTriangle,
  Plug,
  X,
  Check,
  Play,
  LockKeyhole,
  Upload,
} from 'lucide-react';
import { api, signLocally } from '@/lib/client';
import { useUi, type GovTab } from '@/lib/ui-store';
import {
  govNames as names,
  money,
  govDate as date,
  type GovCase as Case,
  type GovState as State,
} from '@/lib/govtech-types';
import { GovNewCase, GovPolicy, GovReview } from './govtech-forms';
import {
  GovQueue,
  GovExecution,
  GovPilotScreen,
  GovInspect,
  GovConfirm,
  GovCopyCode,
} from './govtech-operations';
import { verifyGovBundle } from '@/public/govtech/verify.mjs';

const OPERATION_SUBTABS: readonly [GovTab, string, typeof FileCheck2][] = [
  ['queue', 'Aprovações', FileCheck2],
  ['execution', 'Execuções', Play],
];

const QUALIFICATION_SUBTABS: readonly [GovTab, string, typeof Plug][] = [
  ['connectors', 'Conectividade', Plug],
  ['pilot', 'Plano do piloto', Landmark],
  ['verify', 'Verificar pacote', ShieldCheck],
];

export function GovtechApp() {
  const q = useQuery<State>({
    queryKey: ['govtech'],
    queryFn: () => api('govtech'),
    refetchInterval: 15000,
  });
  const qc = useQueryClient();
  const tab = useUi(s => s.govTab);
  const setTab = useUi(s => s.setGovTab);
  const govResetNonce = useUi(s => s.govResetNonce);
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState('');
  const [agency, setAgency] = useState('all');
  const [status, setStatus] = useState('all');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [busy, setBusy] = useState(false);
  const [checkpoint, setCheckpoint] = useState('');
  const [bundle, setBundle] = useState<unknown>(null);
  const [verification, setVerification] = useState('');
  const [reviewing, setReviewing] = useState(false);
  const [inspection, setInspection] = useState<Case | null>(null);
  const [confirmation, setConfirmation] = useState<{
    title: string;
    description: string;
    fn: () => Promise<unknown>;
    success: string;
  } | null>(null);

  useEffect(() => {
    setSelected(null);
    setCreating(false);
    setReviewing(false);
    setError('');
  }, [govResetNonce]);

  const data = q.data;
  const c = data?.cases.find(item => item.id === selected);
  const owner = data?.user.role === 'owner';
  const reviewer = owner || data?.user.role === 'reviewer';

  async function run(fn: () => Promise<unknown>, message: string) {
    setBusy(true);
    setError('');
    setSuccess('');
    try {
      await fn();
      setSuccess(message);
      await qc.invalidateQueries({ queryKey: ['govtech'] });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Falha na operação.');
    } finally {
      setBusy(false);
    }
  }

  function action(item: Case, act: string, extra = {}) {
    return api(`govtech/cases/${item.id}/action`, {
      revision: item.revision,
      action: act,
      ...extra,
    });
  }

  async function download(item: Case) {
    await run(async () => {
      const value = await api(`govtech/cases/${item.id}/export`);
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }),
      );
      const a = document.createElement('a');
      a.href = url;
      a.download = `arkhe-govtech-${item.id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    }, 'Pacote exportado. Retenha o checkpoint por um canal independente.');
  }

  if (q.isPending)
    return (
      <div className="gov-loading" role="status">
        Preparando o ambiente GovTech…
      </div>
    );
  if (!data)
    return (
      <div className="gov-loading" role="alert">
        <h1>Arkhe GovTech</h1>
        <p>{q.error?.message || 'Não foi possível carregar o ambiente.'}</p>
        <button type="button" className="gov-primary" onClick={() => q.refetch()}>
          Tentar novamente
        </button>
      </div>
    );

  const cases = data.cases.filter(
    item =>
      (agency === 'all' || item.agency === agency) &&
      (status === 'all' || item.status === status) &&
      `${item.title} ${item.reference}`.toLowerCase().includes(filter.toLowerCase()),
  );
  const changeTab = (next: GovTab) => {
    setTab(next);
    setSelected(null);
    setCreating(false);
    setReviewing(false);
    setError('');
  };
  const count = (s: string) => data.cases.filter(item => item.status === s).length;
  const agencyName = (id: string) => data.agencies.find(a => a.id === id)?.short || id;
  const rowsFor = (limit?: number) => (limit ? cases.slice(0, limit) : cases);

  const list = (limit?: number) => {
    const rows = rowsFor(limit);
    if (!rows.length)
      return (
        <div className="gov-empty">
          <Layers3 size={30} />
          <h3>Nenhum processo por aqui</h3>
          <p>
            {data.cases.length
              ? 'Ajuste os filtros para encontrar um processo.'
              : 'Crie uma proposta para iniciar o ciclo de autorização.'}
          </p>
          {!limit && data.user.role !== 'reviewer' && !data.cases.length && (
            <button
              type="button"
              className="gov-primary"
              onClick={() => {
                setCreating(true);
                setTab('cases');
              }}
            >
              Criar primeiro processo <Plus size={16} />
            </button>
          )}
        </div>
      );
    return (
      <div className="gov-table-wrap">
        <table className="gov-table">
          <thead>
            <tr>
              <th>Processo / finalidade</th>
              <th>Órgão</th>
              <th>Valor proposto</th>
              <th>Situação</th>
              <th>
                <span className="gov-sr">Abrir processo</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map(item => (
              <tr key={item.id}>
                <td>
                  <button
                    type="button"
                    className="gov-row-title"
                    onClick={() => {
                      setSelected(item.id);
                      setTab('cases');
                    }}
                  >
                    {item.title}
                  </button>
                  <small>
                    {item.reference} · {data.kinds.find(k => k.id === item.kind)?.name}
                  </small>
                </td>
                <td>
                  <span className="gov-agency">{agencyName(item.agency)}</span>
                </td>
                <td>{money(item.items.reduce((n, i) => n + i.amount, 0))}</td>
                <td>
                  <span className={`gov-badge ${item.status}`}>{names[item.status]}</span>
                </td>
                <td>
                  <button
                    type="button"
                    className="gov-icon"
                    aria-label={`Abrir ${item.title}`}
                    onClick={() => {
                      setSelected(item.id);
                      setTab('cases');
                    }}
                  >
                    <ArrowUpRight size={17} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  };

  return (
    <div className="gov-app">
      <div className="gov-context-bar">
        <div className="gov-context-meta">
          <span className="gov-mode">
            <span />
            AMBIENTE DE VALIDAÇÃO <span className="gov-mode-sep">/</span> UMA ORGANIZAÇÃO
          </span>
        </div>
        <div className="gov-context-right">
          {(tab === 'queue' || tab === 'execution') && (
            <div className="gov-subtabs" role="tablist" aria-label="Visões operacionais">
              {OPERATION_SUBTABS.map(([tid, tlabel, Icon]) => (
                <button
                  key={tid}
                  type="button"
                  role="tab"
                  aria-selected={tab === tid}
                  className={tab === tid ? 'selected' : ''}
                  onClick={() => changeTab(tid)}
                >
                  <Icon size={15} />
                  {tlabel}
                </button>
              ))}
            </div>
          )}
          {(tab === 'connectors' || tab === 'pilot' || tab === 'verify') && (
            <div className="gov-subtabs" role="tablist" aria-label="Qualificação e verificação">
              {QUALIFICATION_SUBTABS.map(([tid, tlabel, Icon]) => (
                <button
                  key={tid}
                  type="button"
                  role="tab"
                  aria-selected={tab === tid}
                  className={tab === tid ? 'selected' : ''}
                  onClick={() => changeTab(tid)}
                >
                  <Icon size={15} />
                  {tlabel}
                </button>
              ))}
            </div>
          )}
          <span className={`gov-live ${data.config.stopped ? 'stopped' : ''}`} role="status">
            <i aria-hidden="true" />
            {data.config.stopped ? 'Autorizações suspensas' : 'Gate disponível'}
          </span>
        </div>
      </div>

      <div className="gov-content">
        {error && (
          <div className="gov-message error" role="alert">
            <AlertTriangle size={18} />
            {error}
            <button type="button" aria-label="Fechar erro" onClick={() => setError('')}>
              <X size={16} />
            </button>
          </div>
        )}
        {success && (
          <div className="gov-message" role="status">
            <CircleCheck size={18} />
            {success}
            <button type="button" aria-label="Fechar mensagem" onClick={() => setSuccess('')}>
              <X size={16} />
            </button>
          </div>
        )}

        {tab === 'overview' && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">CENTRO DE GOVERNANÇA · GOVTECH / 01</p>
                <h1>
                  O público exige <em>evidência.</em>
                </h1>
                <p>Acompanhe cada proposta, da intenção ao efeito autorizado.</p>
              </div>
              <button
                type="button"
                className="gov-primary"
                disabled={data.user.role === 'reviewer'}
                onClick={() => {
                  changeTab('cases');
                  setCreating(true);
                }}
              >
                Novo processo <Plus size={17} />
              </button>
            </div>
            <ul className="gov-limits">
              <li>
                <strong>Simulador</strong>
                <span>Nenhum ato é enviado ao Estado.</span>
              </li>
              <li>
                <strong>Efeito externo</strong>
                <span>
                  {data.journal.some(item => item.externalEffect)
                    ? 'Há recibo com efeito externo.'
                    : 'Nenhum recibo libera efeito.'}
                </span>
              </li>
              <li>
                <strong>Qualificação</strong>
                <span>
                  {data.qualifications.filter(item => item.status === 'pending').length} de{' '}
                  {data.qualifications.length} pendentes.
                </span>
              </li>
              <li>
                <strong>Cadeia local</strong>
                <span>{data.integrity ? 'Íntegra nesta base.' : 'Integridade requer atenção.'}</span>
              </li>
            </ul>
            <div className="gov-metrics">
              {[
                {
                  label: 'Processos registrados',
                  value: data.cases.length,
                  detail: 'no seu escopo de acesso',
                  icon: Layers3,
                },
                {
                  label: 'Aguardando revisão',
                  value: count('review'),
                  detail: 'supervisão humana obrigatória',
                  icon: FileCheck2,
                },
                {
                  label: 'Execuções locais',
                  value: count('executed'),
                  detail: 'nenhum efeito em sistemas públicos',
                  icon: CircleCheck,
                },
                {
                  label: 'Eventos de evidência',
                  value: data.eventCount,
                  detail: data.integrity ? 'cadeia local íntegra' : 'integridade requer atenção',
                  icon: Fingerprint,
                },
              ].map(m => (
                <div className="gov-metric" key={m.label}>
                  <span>
                    {m.label}
                    <m.icon size={18} />
                  </span>
                  <strong>{m.value}</strong>
                  <small>
                    <i />
                    {m.detail}
                  </small>
                </div>
              ))}
            </div>
            <div className="gov-overview-grid">
              <section className="gov-panel">
                <div className="gov-panel-head">
                  <div>
                    <p className="gov-eyebrow">INTENÇÃO → AUTORIZAÇÃO → EFEITO</p>
                    <h2>Ciclo de confiança</h2>
                  </div>
                  <span className="gov-badge">6 camadas</span>
                </div>
                <ol className="gov-cycle" aria-label="Ciclo de confiança">
                  {[
                    ['01', 'Cognição', 'Proposta estruturada'],
                    ['02', 'Governança', 'Política por órgão'],
                    ['03', 'Autorização', 'Revisão independente'],
                    ['04', 'Evidência', 'Cadeia SHA-256 local'],
                    ['05', 'Verificação', 'Pacote offline'],
                    ['06', 'Execução', 'Journal do simulador'],
                  ].map(([n, title, sub]) => (
                    <li key={n}>
                      <span>{n}</span>
                      <strong>{title}</strong>
                      <small>{sub}</small>
                    </li>
                  ))}
                </ol>
                <div className="gov-panel-foot">
                  <LockKeyhole size={15} />
                  Nenhuma proposta despacha sem política, revisão e evidência.
                </div>
              </section>
              <section className="gov-accent-panel">
                <span className="gov-eyebrow">FRONTEIRA DE AUTORIDADE</span>
                <ShieldCheck size={34} />
                <h2>
                  Propor é diferente
                  <br />
                  de autorizar.
                </h2>
                <p>
                  Revisão com chave local e separação entre proponente e revisor. Integrações
                  estatais aguardam qualificação.
                </p>
                <button type="button" onClick={() => changeTab('connectors')}>
                  Ver estado das integrações <ArrowUpRight size={16} />
                </button>
              </section>
            </div>
            <section className="gov-panel">
              <div className="gov-panel-head">
                <div>
                  <p className="gov-eyebrow">FILA OPERACIONAL</p>
                  <h2>Processos recentes</h2>
                </div>
                <button type="button" className="gov-link" onClick={() => changeTab('cases')}>
                  Ver todos <ArrowUpRight size={15} />
                </button>
              </div>
              {list(5)}
            </section>
          </>
        )}

        {tab === 'cases' && !selected && !creating && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">PROCESSOS ADMINISTRATIVOS</p>
                <h1>
                  Da proposta ao <em>recibo.</em>
                </h1>
                <p>Fluxos de despesas, licitações e atendimento com revisão independente.</p>
              </div>
              <button
                type="button"
                className="gov-primary"
                disabled={data.user.role === 'reviewer'}
                onClick={() => setCreating(true)}
              >
                Novo processo <Plus size={17} />
              </button>
            </div>
            <div className="gov-filters">
              <label>
                <Search size={16} />
                <input
                  aria-label="Buscar processos"
                  placeholder="Buscar título ou referência…"
                  value={filter}
                  onChange={e => setFilter(e.target.value)}
                />
              </label>
              <select
                aria-label="Filtrar órgão"
                value={agency}
                onChange={e => setAgency(e.target.value)}
              >
                <option value="all">Todos os órgãos</option>
                {data.agencies.map(a => (
                  <option key={a.id} value={a.id}>
                    {a.short}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filtrar situação"
                value={status}
                onChange={e => setStatus(e.target.value)}
              >
                <option value="all">Todas as situações</option>
                {Object.entries(names).map(([id, n]) => (
                  <option key={id} value={id}>
                    {n}
                  </option>
                ))}
              </select>
              {(filter || agency !== 'all' || status !== 'all') && (
                <button
                  type="button"
                  className="gov-secondary"
                  onClick={() => {
                    setFilter('');
                    setAgency('all');
                    setStatus('all');
                  }}
                >
                  <X size={14} />
                  Limpar
                </button>
              )}
              <span>{cases.length} processos</span>
            </div>
            <section className="gov-panel">{list()}</section>
          </>
        )}

        {creating && (
          <GovNewCase
            data={data}
            busy={busy}
            cancel={() => setCreating(false)}
            submit={values =>
              run(async () => {
                const created = await api<Case>('govtech/cases', values);
                setCreating(false);
                setSelected(created.id);
              }, 'Rascunho registrado. Confira os dados e envie para revisão.')
            }
          />
        )}

        {tab === 'cases' && selected && c && (
          <>
            <button
              type="button"
              className="gov-link gov-back"
              onClick={() => {
                setSelected(null);
                setReviewing(false);
              }}
            >
              <ArrowLeft size={16} />
              Todos os processos
            </button>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">
                  {agencyName(c.agency)} / {c.reference}
                </p>
                <h1 className="gov-detail-title">{c.title}</h1>
                <p>
                  Criado em {date(c.createdAt)} · revisão {c.revision}
                </p>
              </div>
              <span className={`gov-badge ${c.status}`}>{names[c.status]}</span>
            </div>
            <div className="gov-detail-grid">
              <section className="gov-panel gov-pad">
                <h2>Proposta estruturada</h2>
                <dl className="gov-dl">
                  <div>
                    <dt>Modalidade</dt>
                    <dd>{data.kinds.find(k => k.id === c.kind)?.name}</dd>
                  </div>
                  <div>
                    <dt>Destino</dt>
                    <dd>{data.kinds.find(k => k.id === c.kind)?.target}</dd>
                  </div>
                </dl>
                <h3>Justificativa e contexto</h3>
                <p className="gov-body-text">{c.body}</p>
                <h3>Itens declarados</h3>
                {c.items.map((i, n) => (
                  <div className="gov-line-item" key={n}>
                    <span>{i.label}</span>
                    <strong>{money(i.amount)}</strong>
                  </div>
                ))}
                <div className="gov-total">
                  <span>Total proposto</span>
                  <strong>{money(c.items.reduce((n, i) => n + i.amount, 0))}</strong>
                </div>
                <h3>Compromissos da proposta</h3>
                <GovCopyCode label="SHA-256 da fonte" value={c.sourceDigest} />
                <GovCopyCode label="Digest da proposta" value={c.digest} />
                {c.proof && (
                  <div className="gov-proof">
                    <CircleCheck size={19} />
                    <div>
                      <strong>Predicado aritmético verificado</strong>
                      <p>
                        {money(c.proof.total)} ≤ {money(c.proof.limit)} · {c.items.length} itens
                      </p>
                      <small>
                        Verificação local em JavaScript. Não comprova autenticidade ou legalidade
                        dos insumos.
                      </small>
                    </div>
                  </div>
                )}
                {c.receipt && (
                  <div className="gov-proof">
                    <Fingerprint size={20} />
                    <div>
                      <strong>Recibo do simulador persistido</strong>
                      <code>{c.receipt.operationId}</code>
                      <p>Nenhum ato foi enviado a sistema público.</p>
                    </div>
                  </div>
                )}
                {c.rejection && (
                  <div className="gov-message error">Motivo da rejeição: {c.rejection}</div>
                )}
              </section>
              <aside className="gov-panel gov-pad">
                <p className="gov-eyebrow">PRÓXIMA ETAPA</p>
                <h2>{names[c.status]}</h2>
                <p className="gov-muted">
                  Ações são validadas novamente no servidor. A revisão exige outra pessoa e sua
                  chave de assinatura local.
                </p>
                <div className="gov-actions">
                  {c.status === 'draft' && c.authorId === data.user.id && (
                    <button
                      type="button"
                      disabled={busy}
                      className="gov-primary"
                      onClick={() =>
                        run(() => action(c, 'submit'), 'Enviado para revisão independente.')
                      }
                    >
                      <FileCheck2 size={16} />
                      Enviar para revisão
                    </button>
                  )}
                  {c.status === 'review' && reviewer && c.authorId !== data.user.id && (
                    <>
                      <button
                        type="button"
                        disabled={busy}
                        className="gov-primary"
                        onClick={() => setReviewing(true)}
                      >
                        <ShieldCheck size={16} />
                        Revisar e assinar
                      </button>
                      <form
                        onSubmit={e => {
                          e.preventDefault();
                          const reason = String(new FormData(e.currentTarget).get('reason'));
                          run(
                            () => action(c, 'reject', { reason }),
                            'Processo rejeitado com motivo registrado.',
                          );
                        }}
                      >
                        <label className="gov-field">
                          Motivo de rejeição
                          <textarea
                            name="reason"
                            minLength={5}
                            maxLength={1000}
                            required
                            placeholder="Explique a inconsistência encontrada…"
                          />
                        </label>
                        <button type="submit" className="gov-secondary" disabled={busy}>
                          Rejeitar proposta
                        </button>
                      </form>
                    </>
                  )}
                  {c.status === 'review' && c.authorId === data.user.id && (
                    <div className="gov-note">
                      Aguardando um revisor ou responsável pela governança. Você não pode aprovar
                      sua própria proposta.
                    </div>
                  )}
                  {c.status === 'authorized' && (
                    <>
                      {owner && (
                        <button
                          type="button"
                          disabled={busy || data.config.stopped}
                          className="gov-primary"
                          onClick={() =>
                            setConfirmation({
                              title: 'Confirmar execução local',
                              description: `Executar ${c.reference}, com total de ${money(c.items.reduce((n, i) => n + i.amount, 0))}, no simulador? A política e a parada serão revalidadas antes do efeito.`,
                              fn: () => action(c, 'execute'),
                              success:
                                'Execução local concluída; recibo e journal persistidos atomicamente.',
                            })
                          }
                        >
                          <Play size={16} />
                          Executar no simulador
                        </button>
                      )}
                      {c.authorId === data.user.id && (
                        <button
                          type="button"
                          className="gov-secondary"
                          disabled={busy}
                          onClick={() =>
                            run(
                              () => action(c, 'resubmit'),
                              'Nova revisão solicitada com a política atual.',
                            )
                          }
                        >
                          Solicitar nova revisão
                        </button>
                      )}
                    </>
                  )}
                  <button
                    type="button"
                    className="gov-secondary"
                    onClick={() => setInspection(c)}
                  >
                    <Fingerprint size={16} />
                    Inspecionar dossiê
                  </button>
                  {reviewer && (
                    <button
                      type="button"
                      disabled={busy}
                      className="gov-secondary"
                      onClick={() => download(c)}
                    >
                      <Download size={16} />
                      Exportar evidências
                    </button>
                  )}
                </div>
                <div className="gov-note">
                  <LockKeyhole size={18} />
                  <p>
                    Assinatura local Ed25519. Não equivale a e-CPF, cadeia ICP-Brasil ou mandato
                    estatal.
                  </p>
                </div>
              </aside>
            </div>
            {reviewing && (
              <GovReview
                serverError={error}
                busy={busy}
                cancel={() => setReviewing(false)}
                submit={pem =>
                  run(async () => {
                    const challenge = await api<{ statement: string }>(
                      `govtech/cases/${c.id}/challenge`,
                    );
                    const signature = await signLocally(pem, challenge.statement);
                    await action(c, 'approve', { statement: challenge.statement, signature });
                    setReviewing(false);
                  }, 'Revisão assinada e autorização local registradas.')
                }
              />
            )}
          </>
        )}

        {tab === 'policies' && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">GOVERNANÇA VERSIONADA</p>
                <h1>
                  Regras antes do <em>efeito.</em>
                </h1>
                <p>Alçadas em reais. Mudanças invalidam autorizações anteriores para despacho.</p>
              </div>
              <span className="gov-badge">Versão {data.config.revision}</span>
            </div>
            <div className="gov-stop">
              <div>
                <CirclePause size={26} />
                <div>
                  <h2>Parada de emergência</h2>
                  <p>
                    {data.config.stopped
                      ? 'Novas autorizações e execuções estão suspensas.'
                      : 'Controle local desta instalação. Evidências já registradas são preservadas.'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={!owner || busy}
                className={data.config.stopped ? 'gov-primary' : 'gov-danger'}
                onClick={() =>
                  setConfirmation({
                    title: data.config.stopped
                      ? 'Retomar processamento'
                      : 'Ativar parada de emergência',
                    description: data.config.stopped
                      ? 'A retomada muda a versão da configuração. Processos autorizados antes da alteração precisam de nova revisão.'
                      : 'Novas autorizações e execuções serão suspensas nesta instalação. O histórico e os recibos existentes serão preservados.',
                    fn: () =>
                      api('govtech/settings', {
                        action: 'stop',
                        revision: data.config.revision,
                        stopped: !data.config.stopped,
                      }),
                    success: data.config.stopped
                      ? 'Processamento retomado. Autorizações antigas exigirão nova revisão.'
                      : 'Parada de emergência ativada.',
                  })
                }
              >
                {data.config.stopped ? 'Retomar processamento' : 'Suspender processamento'}
              </button>
            </div>
            <div className="gov-policy-grid">
              {data.config.policies.map(p => (
                <GovPolicy
                  key={`${p.agency}-${data.config.revision}`}
                  p={p}
                  name={data.agencies.find(a => a.id === p.agency)!.name}
                  disabled={!owner || busy}
                  submit={values =>
                    setConfirmation({
                      title: 'Publicar nova versão da política',
                      description: `Órgão ${p.agency}: alterar a alçada máxima de ${money(p.limit)} para ${money((values as { limit: number }).limit)}. A atualização invalidará autorizações anteriores para despacho e exigirá nova revisão.`,
                      fn: () =>
                        api('govtech/settings', {
                          action: 'policy',
                          revision: data.config.revision,
                          agency: p.agency,
                          ...(values as object),
                        }),
                      success: 'Política atualizada. Autorizações existentes precisam de nova revisão.',
                    })
                  }
                />
              ))}
            </div>
            <div className="gov-note">
              Todos os processos deste perfil exigem revisão humana, inclusive abaixo do limiar de
              atenção. Os órgãos representam escopos de trabalho dentro de uma instalação; não são
              tenants isolados.
            </div>
          </>
        )}

        {tab === 'evidence' && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">TRILHA DE RESPONSABILIDADE</p>
                <h1>
                  Cada transição <em>conta.</em>
                </h1>
                <p>Eventos encadeados e journal do simulador, com evidência exportável.</p>
              </div>
              <span className={`gov-badge ${data.integrity ? 'executed' : 'rejected'}`}>
                {data.integrity ? 'Cadeia íntegra' : 'Integridade inválida'}
              </span>
            </div>
            {!reviewer ? (
              <div className="gov-empty">
                <LockKeyhole />
                <h2>Acesso reservado à revisão e governança</h2>
                <p>Suas propostas continuam disponíveis em Processos.</p>
              </div>
            ) : (
              <>
                <section className="gov-panel">
                  <div className="gov-panel-head">
                    <h2>Eventos recentes</h2>
                    <span>{data.eventCount} no histórico</span>
                  </div>
                  <div className="gov-events">
                    {data.events.map(e => (
                      <div key={e.seq}>
                        <span className="gov-event-num">{String(e.seq).padStart(3, '0')}</span>
                        <div>
                          <strong>
                            {({
                              created: 'Proposta registrada',
                              submit: 'Enviada para revisão',
                              approve: 'Autorização assinada',
                              execute: 'Execução local concluída',
                              reject: 'Proposta rejeitada',
                              'policy-updated': 'Política atualizada',
                              'emergency-stop': 'Parada atualizada',
                              resubmit: 'Nova revisão solicitada',
                              'pilot-updated': 'Plano de piloto atualizado',
                            } as Record<string, string>)[e.event.action] || e.event.action}
                          </strong>
                          <small>
                            {date(e.event.at)} · {e.event.actor}
                          </small>
                          <code>{e.hash}</code>
                        </div>
                        {e.event.caseId && (
                          <button
                            type="button"
                            className="gov-icon"
                            aria-label="Abrir processo do evento"
                            onClick={() => {
                              setSelected(e.event.caseId);
                              setTab('cases');
                            }}
                          >
                            <ArrowUpRight size={17} />
                          </button>
                        )}
                      </div>
                    ))}
                    {!data.events.length && (
                      <div className="gov-empty">
                        A primeira proposta inicia sua trilha de evidência.
                      </div>
                    )}
                  </div>
                </section>
                <section className="gov-panel">
                  <div className="gov-panel-head">
                    <h2>Journal de execução local</h2>
                    <span>{data.journal.length} recibos</span>
                  </div>
                  {data.journal.map(j => (
                    <div className="gov-journal" key={j.operationId}>
                      <CircleCheck size={20} />
                      <div>
                        <strong>
                          {j.target} · {money(j.total)}
                        </strong>
                        <code>{j.operationId}</code>
                        <small>
                          {date(j.at)} · efeito externo: não
                        </small>
                      </div>
                    </div>
                  ))}
                  {!data.journal.length && (
                    <div className="gov-empty">Nenhuma execução registrada.</div>
                  )}
                </section>
                <div className="gov-note">
                  A cadeia local detecta alterações contra um checkpoint confiável. Ela não
                  substitui MMR, ancoragem externa ou armazenamento imutável sob controle
                  independente.
                </div>
              </>
            )}
          </>
        )}

        {tab === 'connectors' && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">INTEGRAÇÃO COM O ESTADO</p>
                <h1>
                  Conectividade com <em>clareza.</em>
                </h1>
                <p>O que está disponível nesta instalação e o que exige habilitação externa.</p>
              </div>
            </div>
            <div className="gov-connectors">
              {data.connectors.map((conn, i) => (
                <section className="gov-panel gov-pad" key={conn.name}>
                  <div className="gov-connector-top">
                    <span className="gov-connector-icon">
                      <Plug size={24} />
                    </span>
                    <span className={`gov-badge ${i === 0 ? 'review' : ''}`}>{conn.state}</span>
                  </div>
                  <h2>{conn.name}</h2>
                  <p className="gov-muted">{conn.detail}</p>
                  <div className="gov-panel-foot">
                    {i === 0
                      ? 'Journal e recibos locais disponíveis'
                      : 'Integração de produção não habilitada'}
                  </div>
                </section>
              ))}
            </div>
            <section className="gov-panel gov-pad">
              <p className="gov-eyebrow">QUALIFICAÇÃO DO PILOTO</p>
              <h2>Antes de operar com efeitos reais</h2>
              <div className="gov-checklist">
                {data.qualifications.map((item, i) => (
                  <div key={item.id}>
                    <span>{String(i + 1).padStart(2, '0')}</span>
                    <span>
                      {item.title}
                      <small>{item.finding}</small>
                    </span>
                    <span className="gov-badge">Pendente</span>
                  </div>
                ))}
              </div>
              <p className="gov-note">
                Nenhum dos cinco critérios está satisfeito nesta instalação. O recibo local grava
                efeito externo falso e o conector estatal permanece simulado.
              </p>
            </section>
          </>
        )}

        {tab === 'verify' && (
          <>
            <div className="gov-pagehead">
              <div>
                <p className="gov-eyebrow">VERIFICAÇÃO INDEPENDENTE</p>
                <h1>
                  A evidência <em>viaja.</em>
                </h1>
                <p>
                  Verifique o pacote no navegador. O arquivo e a chave privada não são enviados ao
                  servidor.
                </p>
              </div>
              <a
                className="gov-secondary"
                href="/govtech/offline.html"
                target="_blank"
                rel="noreferrer"
              >
                <ArrowUpRight size={16} />
                Verificador independente
              </a>
            </div>
            <section className="gov-panel gov-pad gov-verify">
              <ShieldCheck size={38} />
              <h2>Conferir pacote de evidências</h2>
              <label className="gov-upload">
                <Upload size={22} />
                <strong>Selecionar pacote JSON</strong>
                <small>Arquivo exportado pelo GovTech · até 8 MiB</small>
                <input
                  type="file"
                  accept=".json,application/json"
                  aria-label="Selecionar pacote de evidências"
                  onChange={async e => {
                    try {
                      setVerification('');
                      setBundle(null);
                      const f = e.target.files?.[0];
                      if (!f) return;
                      if (f.size > 8388608) throw new Error('Arquivo maior que 8 MiB.');
                      setBundle(JSON.parse(await f.text()));
                      setSuccess(`Pacote ${f.name} carregado.`);
                    } catch (err) {
                      setError(err instanceof Error ? err.message : 'Arquivo inválido.');
                    }
                  }}
                />
              </label>
              <label className="gov-field">
                Checkpoint SHA-256 retido por canal independente
                <input
                  value={checkpoint}
                  onChange={e => setCheckpoint(e.target.value.trim())}
                  placeholder="64 caracteres hexadecimais"
                  maxLength={64}
                />
              </label>
              <button
                type="button"
                className="gov-primary"
                disabled={!bundle || busy}
                onClick={() =>
                  run(async () => {
                    setVerification('');
                    const result = await verifyGovBundle(bundle, checkpoint);
                    setVerification(
                      `${result.events} eventos verificados · ${names[result.status] || result.status}. ${result.scope}`,
                    );
                  }, 'Verificação local concluída.')
                }
              >
                <Check size={16} />
                Verificar integridade e assinatura
              </button>
              {verification && (
                <div className="gov-proof" role="status">
                  <CircleCheck />
                  <p>{verification}</p>
                </div>
              )}
              <p className="gov-muted">
                Não use apenas o checkpoint contido no próprio arquivo como fonte de confiança. Ele
                precisa ter sido retido pelo auditor antes da verificação.
              </p>
            </section>
          </>
        )}

        {tab === 'queue' && (
          <GovQueue
            data={data}
            open={id => {
              setSelected(id);
              setTab('cases');
            }}
          />
        )}
        {tab === 'execution' && (
          <GovExecution
            data={data}
            open={id => {
              setSelected(id);
              setTab('cases');
            }}
            inspect={setInspection}
          />
        )}
        {tab === 'pilot' && (
          <GovPilotScreen
            key={data.pilot?.revision}
            data={data}
            busy={busy}
            save={async plan => {
              setBusy(true);
              try {
                await api('govtech/pilot', plan);
                await qc.invalidateQueries({ queryKey: ['govtech'] });
                setSuccess('Plano de piloto salvo com nova versão.');
              } finally {
                setBusy(false);
              }
            }}
          />
        )}
        {inspection && (
          <GovInspect c={inspection} data={data} close={() => setInspection(null)} />
        )}
        {confirmation && (
          <GovConfirm
            title={confirmation.title}
            description={confirmation.description}
            error={error}
            busy={busy}
            close={() => setConfirmation(null)}
            confirm={() =>
              run(async () => {
                await confirmation.fn();
                setConfirmation(null);
              }, confirmation.success)
            }
          />
        )}
        <div className="gov-bottom">
          <span>
            <ShieldCheck size={14} /> Evidência antes da autoridade.
          </span>
          <span>Arkhe GovTech · perfil local v1 · sem despacho estatal</span>
        </div>
      </div>
    </div>
  );
}
