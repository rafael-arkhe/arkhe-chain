'use client';
import { AccountManagement } from '@/components/account-management';
import { ApiKeysTab } from '@/components/api-keys-tab';
import { useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Clock3, Copy, Download, Eye, EyeOff, Fingerprint, KeyRound, Mail, ShieldCheck, UserPlus, XCircle } from 'lucide-react';
import { api, signLocally } from '@/lib/client';
import type { User } from '@/lib/types';
import { Digest, Empty, LoadingCards, Notice, PageTitle } from '@/components/ui';

type RequestRow = { id: string; name: string; email: string; role: 'author' | 'reviewer'; publicKey: string; fingerprint: string; createdAt: string; status: 'pending' | 'approved' | 'rejected'; reviewedAt: string | null };
type InvitationRow = { id: string; email: string; role: 'author' | 'reviewer'; createdAt: string; expiresAt: number; consumedAt: string | null; revokedAt: string | null; status: 'pending' | 'consumed' | 'expired' | 'revoked' };
type Overview = { requests: RequestRow[]; invitations: InvitationRow[] };
type Invitation = { id: string; token: string; email: string; role: string; expiresAt: string };
type CurrentCredential = User & { fingerprint: string; status: 'active' };
type CredentialsTab = 'human' | 'api-keys';
const CREDENTIALS_TABS: readonly CredentialsTab[] = ['human', 'api-keys'];

function formatValidity(row: InvitationRow) {
  if (row.status !== 'pending') return '—';
  const remainingMs = row.expiresAt - Date.now();
  if (remainingMs <= 0) return 'Expirado';
  const hours = Math.ceil(remainingMs / 3600000);
  if (hours <= 48) return `Expira em ${hours}h`;
  return new Date(row.expiresAt).toLocaleDateString('pt-BR');
}

function invitationStatusLabel(status: InvitationRow['status']) {
  if (status === 'pending') return 'Pendente';
  if (status === 'consumed') return 'Consumido';
  if (status === 'revoked') return 'Revogado';
  return 'Expirado';
}

function invitationStatusClass(status: InvitationRow['status']) {
  if (status === 'pending') return 'pending';
  if (status === 'consumed') return 'active';
  return 'rejected';
}

export default function Credentials() {
  const client = useQueryClient();
  const [activeTab, setActiveTab] = useState<CredentialsTab>('human');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const current = useQuery({ queryKey: ['credential-me'], queryFn: () => api<CurrentCredential>('credentials/me') });
  const owner = user.data?.role === 'owner';
  const overview = useQuery({ queryKey: ['credentials'], queryFn: () => api<Overview>('credentials'), enabled: owner });
  const [invite, setInvite] = useState<Invitation | null>(null), [busy, setBusy] = useState(false), [error, setError] = useState(''), [success, setSuccess] = useState(''), [copied, setCopied] = useState(false);
  const [selected, setSelected] = useState('');
  const [showInvite, setShowInvite] = useState(false);
  const [confirmRevokeId, setConfirmRevokeId] = useState('');
  const pending = overview.data?.requests.filter(row => row.status === 'pending') || [];
  const invitations = overview.data?.invitations || [];
  const reviewing = pending.find(row => row.id === selected);
  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['credentials'] }),
      client.invalidateQueries({ queryKey: ['accounts'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
      client.invalidateQueries({ queryKey: ['dashboard'] }),
    ]);
  }
  async function operation(task: () => Promise<void>) {
    setBusy(true); setError(''); setSuccess('');
    try { await task(); await refresh(); } catch (error) { setError((error as Error).message); } finally { setBusy(false); }
  }
  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % CREDENTIALS_TABS.length;
    else if (event.key === 'ArrowLeft') nextIndex = (currentIndex - 1 + CREDENTIALS_TABS.length) % CREDENTIALS_TABS.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = CREDENTIALS_TABS.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveTab(CREDENTIALS_TABS[nextIndex]);
    tabRefs.current[nextIndex]?.focus();
  }
  return <><PageTitle eyebrow="IDENTIDADE / ACESSO / CONFIANÇA" title="Identidade & credenciais"><span className="tag"><KeyRound size={14} />Registro local</span>{owner ? <a className="button secondary" href="/api/credentials/trust"><Download size={16} />Exportar confiança</a> : null}</PageTitle>
    <div className="credential-tabs-bar" role="tablist" aria-label="Abas de credenciais">
      <button ref={el => { tabRefs.current[0] = el; }} type="button" role="tab" id="tab-human" aria-selected={activeTab === 'human'} aria-controls="panel-human" tabIndex={activeTab === 'human' ? 0 : -1} className={'credential-tab' + (activeTab === 'human' ? ' active' : '')} onClick={() => setActiveTab('human')} onKeyDown={event => handleTabKeyDown(event, 0)}>Identidade humana</button>
      <button ref={el => { tabRefs.current[1] = el; }} type="button" role="tab" id="tab-api-keys" aria-selected={activeTab === 'api-keys'} aria-controls="panel-api-keys" tabIndex={activeTab === 'api-keys' ? 0 : -1} className={'credential-tab' + (activeTab === 'api-keys' ? ' active' : '')} onClick={() => setActiveTab('api-keys')} onKeyDown={event => handleTabKeyDown(event, 1)}>Chaves de API</button>
    </div>
    {activeTab === 'api-keys' ? <div role="tabpanel" id="panel-api-keys" aria-labelledby="tab-api-keys"><ApiKeysTab /></div> : <div role="tabpanel" id="panel-human" aria-labelledby="tab-human">
    <p className="page-description credential-intro">Consulte sua identidade de assinatura e acompanhe como o acesso é concedido neste ambiente.</p>
    {current.isPending ? <LoadingCards /> : current.error ? <Notice error>{current.error.message}</Notice> : current.data ? <section className="panel credential-profile"><span className="credential-avatar"><Fingerprint size={30} /></span><div><p className="eyebrow">SUA CREDENCIAL</p><h2>{current.data.name}</h2><p>{current.data.email}</p><span className="role-chip">{current.data.role === 'owner' ? 'Governança' : current.data.role === 'author' ? 'Autoria' : 'Revisão independente'}</span></div><div className="credential-profile-key"><span className="credential-status active"><CheckCircle2 size={13} />Acesso ativo</span><small>Fingerprint BLAKE3 · chave Ed25519 SPKI</small><Digest value={current.data.fingerprint} /></div></section> : null}
    {error ? <Notice error>{error}</Notice> : null}{success ? <Notice>{success}</Notice> : null}
    {owner ? <>
      <AccountManagement />
      <div className="credential-admin-grid credential-invites-grid">
        <section id="convite-form" className="panel"><div className="credential-section-heading"><span className="feature-icon"><UserPlus size={23} /></span><div><h2>Convide uma pessoa</h2><p>Defina o e-mail e o papel antes do registro.</p></div></div>
          <form onSubmit={event => { event.preventDefault(); const form = event.currentTarget, data = new FormData(form); void operation(async () => { const result = await api<Invitation>('credentials/invitations', { email: data.get('email'), role: data.get('role') }); setInvite(result); setCopied(false); setShowInvite(false); form.reset(); }); }}><fieldset disabled={busy}><label>E-mail corporativo<input name="email" type="email" required maxLength={254} placeholder="pessoa@sua-organizacao.com" /></label><label>Papel autorizado<select name="role"><option value="author">Autoria · criar e submeter minutas</option><option value="reviewer">Revisão · revisar e assinar conteúdo</option></select></label><p className="field-hint">Este fluxo não concede governança. A conta só ficará ativa após sua aprovação Ed25519 da chave registrada.</p><button className="button full" disabled={busy}><Mail size={16} />{busy ? 'Processando…' : 'Gerar convite de registro'}</button></fieldset></form>
          {invite ? <div className="invitation-issued"><span className="credential-status active">Convite gerado</span><strong>{invite.email}</strong><p>Válido até {new Date(invite.expiresAt).toLocaleString('pt-BR')}. Um novo convite para o mesmo e-mail invalida o anterior.</p><label htmlFor="issued-invitation">Código de uso único</label><div className="password-field"><input id="issued-invitation" aria-label="Código de uso único" type={showInvite ? 'text' : 'password'} readOnly value={invite.token} autoComplete="off" /><button type="button" className="password-toggle" aria-label={showInvite ? 'Ocultar código do convite' : 'Mostrar código do convite'} aria-pressed={showInvite} onClick={() => setShowInvite(value => !value)}>{showInvite ? <EyeOff size={17} /> : <Eye size={17} />}</button></div><button className="button secondary full" type="button" onClick={async () => { try { await navigator.clipboard.writeText(invite.token); setCopied(true); } catch { setError('Não foi possível copiar o código. Confira a permissão do navegador.'); } }}><Copy size={15} />{copied ? 'Código copiado' : 'Copiar código do convite'}</button><small>Entregue este código por canal confiável e oriente a pessoa a abrir <strong>/registro</strong>. O código só aparece nesta sessão.</small></div> : null}
        </section>
        <section className="panel invitations-table-panel" aria-labelledby="issued-invitations-heading">
          <div className="invitations-table-header">
            <div>
              <h2 id="issued-invitations-heading">Convites emitidos</h2>
              <p>Acompanhe convites pendentes, consumidos, expirados ou revogados.</p>
            </div>
            <span className="pill">{invitations.filter(row => row.status === 'pending').length} pendentes</span>
          </div>
          {overview.isPending ? <div className="invitations-table-state"><LoadingCards /></div> : overview.error ? <div className="invitations-table-state"><Notice error>{overview.error.message}</Notice></div> : invitations.length ? (
            <div className="table-wrap">
              <table className="invitations-table">
                <thead>
                  <tr>
                    <th>E-mail</th>
                    <th>Papel</th>
                    <th>Status</th>
                    <th>Validade</th>
                    <th className="text-right">Ações</th>
                  </tr>
                </thead>
                <tbody>
                  {invitations.map(row => (
                    <tr key={row.id}>
                      <td className="invitations-email-cell">{row.email}</td>
                      <td>{row.role === 'author' ? 'Autoria' : 'Revisão'}</td>
                      <td>
                        <span className={'credential-status ' + invitationStatusClass(row.status)}>
                          {invitationStatusLabel(row.status)}
                        </span>
                      </td>
                      <td>{formatValidity(row)}</td>
                      <td className="text-right">
                        {row.status === 'pending' ? (
                          confirmRevokeId === row.id ? (
                            <div className="invitation-confirm-actions">
                              <button
                                type="button"
                                className="team-action-link danger"
                                disabled={busy}
                                onClick={() => void operation(async () => {
                                  await api(`credentials/invitations/${row.id}`, undefined, 'DELETE');
                                  setConfirmRevokeId('');
                                  if (invite?.id === row.id) setInvite(null);
                                  setSuccess(`Convite para ${row.email} revogado e registrado na trilha local.`);
                                })}
                              >
                                Confirmar
                              </button>
                              <button
                                type="button"
                                className="team-action-link muted"
                                disabled={busy}
                                onClick={() => setConfirmRevokeId('')}
                              >
                                Cancelar
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              className="team-action-link danger"
                              disabled={busy}
                              onClick={() => setConfirmRevokeId(row.id)}
                            >
                              Revogar
                            </button>
                          )
                        ) : (
                          <span className="invitations-no-action">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="invitations-table-state">
              <Empty title="Nenhum convite emitido"><p>Os convites gerados aparecerão aqui com status atualizado e opção de revogação.</p></Empty>
            </div>
          )}
        </section>
      </div>
      <section className="credential-requests"><div className="section-heading"><h2><Clock3 size={20} />Solicitações de ativação</h2><span>{pending.length} pendentes</span></div>
        {overview.isPending ? <LoadingCards /> : overview.error ? <Notice error>{overview.error.message}</Notice> : pending.length ? <div className="credential-review-grid"><div className="credential-request-list">{pending.map(row => <button key={row.id} type="button" className={'credential-request-item ' + (selected === row.id ? 'selected' : '')} onClick={() => { setSelected(row.id); setError(''); setSuccess(''); }}><span className="credential-request-avatar">{row.name.slice(0, 1).toUpperCase()}</span><span><strong>{row.name}</strong><small>{row.email}</small><span className="role-chip">{row.role === 'author' ? 'Autoria' : 'Revisão'}</span></span><span className="credential-status pending">Analisar</span></button>)}</div>
          {reviewing ? <form key={reviewing.id} className="panel credential-review" onSubmit={event => { event.preventDefault(); const form = event.currentTarget, file = new FormData(form).get('governanceKey') as File; void operation(async () => { if (file.size > 2048) throw new Error('Selecione uma chave Ed25519 PKCS#8 PEM válida.'); const challenge = await api<{ statement: string }>(`credentials/requests/${reviewing.id}/challenge`); const signature = await signLocally(await file.text(), challenge.statement); await api(`credentials/requests/${reviewing.id}/approve`, { signature }); setSelected(''); setSuccess('Credencial ativada com assinatura da governança. A identidade já pode acessar o ambiente.'); }); }}>
            <p className="eyebrow">CONFERÊNCIA DA IDENTIDADE</p><h2>{reviewing.name}</h2><dl><div><dt>E-mail</dt><dd>{reviewing.email}</dd></div><div><dt>Papel</dt><dd>{reviewing.role === 'author' ? 'Autoria' : 'Revisão independente'}</dd></div><div><dt>Solicitado em</dt><dd>{new Date(reviewing.createdAt).toLocaleString('pt-BR')}</dd></div></dl><label>Chave pública da pessoa<textarea readOnly rows={3} value={reviewing.publicKey} className="mono" /></label><small>Fingerprint BLAKE3 da chave SPKI</small><Digest value={reviewing.fingerprint} /><Notice>Confira a identidade e o fingerprint por um canal independente antes de ativar. A assinatura vincula esta pessoa, este papel e esta chave.</Notice><label>Sua chave de governança Ed25519 (.pem)<input type="file" accept=".pem" name="governanceKey" required disabled={busy} /></label><label className="checkbox"><input type="checkbox" required disabled={busy} />Conferi a identidade, o papel e a chave pública e autorizo esta ativação.</label><button className="button full" disabled={busy}><ShieldCheck size={16} />{busy ? 'Validando…' : 'Assinar e ativar credencial'}</button><button className="button secondary full reject-credential" type="button" disabled={busy} onClick={() => void operation(async () => { await api(`credentials/requests/${reviewing.id}/reject`, {}); setSelected(''); setSuccess('Solicitação rejeitada. Nenhum acesso foi concedido.'); })}><XCircle size={16} />Rejeitar solicitação</button>
          </form> : <div className="panel"><Empty title="Selecione uma solicitação"><p>Confira a identidade e o papel antes de assinar a ativação.</p></Empty></div>}
        </div> : <Empty title="Nenhuma ativação pendente"><p>As pessoas que concluírem o registro por convite aparecerão aqui para sua análise.</p></Empty>}
        {overview.data?.requests.some(row => row.status !== 'pending') ? <details className="panel credential-history"><summary>Ver decisões anteriores</summary><div className="table-wrap"><table><thead><tr><th>Identidade</th><th>Papel</th><th>Decisão</th><th>Data</th></tr></thead><tbody>{overview.data.requests.filter(row => row.status !== 'pending').map(row => <tr key={row.id}><td>{row.name}<small className="credential-table-email">{row.email}</small></td><td>{row.role === 'author' ? 'Autoria' : 'Revisão'}</td><td><span className={'credential-status ' + (row.status === 'approved' ? 'active' : 'rejected')}>{row.status === 'approved' ? 'Ativada' : 'Rejeitada'}</span></td><td>{row.reviewedAt ? new Date(row.reviewedAt).toLocaleString('pt-BR') : '—'}</td></tr>)}</tbody></table></div></details> : null}
      </section>
      <section className="trust-note credential-policy credential-policy-footer"><ShieldCheck size={24} /><p className="eyebrow">SEPARAÇÃO DE RESPONSABILIDADES</p><h2>Cadastro não é autoridade.</h2><ol className="flow-list"><li>Você define o destinatário e o papel no convite.</li><li>A pessoa registra o acesso e prova posse da chave.</li><li>Você confere identidade, papel e fingerprint.</li><li>Sua assinatura ativa a credencial e registra a decisão.</li></ol><p>O arquivo de confiança exportado contém apenas IDs, papéis e chaves públicas das contas ativas e vínculos históricos. Distribua-o por um canal independente e confiável.</p></section>
    </> : <section className="panel credential-help"><ShieldCheck size={28} /><h2>Seu papel acompanha sua identidade.</h2><p>Sua senha abre a sessão. Sua chave Ed25519 assina as transições permitidas pelo seu papel. Novos convites e ativações são responsabilidade da governança.</p><Notice>A chave privada não pode ser recuperada pelo Arkhe. Mantenha uma cópia segura e não compartilhe o arquivo com outras pessoas.</Notice></section>}
    </div>}
  </>;
}
