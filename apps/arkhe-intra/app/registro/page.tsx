'use client';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, CheckCircle2, Download, Fingerprint, KeyRound, LockKeyhole, ShieldCheck, UserRound } from 'lucide-react';
import { api, extractInviteTokenFromHash } from '@/lib/client';
import { generateRegistrationKey, importRegistrationKey, signPossession, downloadPrivateKey } from '@/lib/credential-keys';
import type { LocalSigningKey } from '@/lib/credential-keys';
import { Notice, Digest, PasswordField } from '@/components/ui';

type Invitation = { id: string; email: string; role: 'author' | 'reviewer'; challenge: string; expiresAt: string };
type Receipt = { id: string; status: 'pending'; email: string; role: string; fingerprint: string };
export default function Registration() {
  const [token, setToken] = useState(''), [invite, setInvite] = useState<Invitation | null>(null);
  const [busy, setBusy] = useState(false), [keyBusy, setKeyBusy] = useState(false), [error, setError] = useState('');
  const [publicKey, setPublicKey] = useState(''), [privatePem, setPrivatePem] = useState(''), [downloaded, setDownloaded] = useState(false);
  const [keyMode, setKeyMode] = useState<'generate' | 'import'>('generate');
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const signingKey = useRef<CryptoKey | null>(null);
  useEffect(() => {
    const hashToken = extractInviteTokenFromHash(window.location.hash);
    if (!hashToken) return;
    setToken(hashToken);
    window.history.replaceState(null, '', window.location.pathname);
  }, []);
  async function prepareKey(task: () => Promise<LocalSigningKey>) {
    setKeyBusy(true); setError(''); signingKey.current = null; setPublicKey(''); setPrivatePem(''); setDownloaded(false);
    try { const result = await task(); signingKey.current = result.key; setPublicKey(result.publicKey); setPrivatePem(result.privatePem || ''); }
    catch { setError('Não foi possível preparar a chave. Use Ed25519 PKCS#8 PEM em localhost ou HTTPS.'); }
    finally { setKeyBusy(false); }
  }
  const step = receipt ? 3 : invite ? 2 : 1;
  return <main className="registration-layout"><a className="skip" href="#registration-content">Pular para o cadastro</a>
    <aside className="registration-story"><Link className="brand" href="/login"><ShieldCheck size={33} />Arkhe-Intra</Link><div><p className="eyebrow">IDENTIDADE / ACESSO / CONFIANÇA</p><h1>Seu acesso começa<br />com uma identidade<br />verificável.</h1><p>Uma credencial conecta você ao ambiente. Uma chave vincula suas assinaturas. A governança define a autoridade de cada papel.</p><ol className="registration-principles"><li><UserRound size={19} /><div><strong>Identidade reconhecida</strong><span>E-mail e papel definidos no convite da governança.</span></div></li><li><Fingerprint size={19} /><div><strong>Assinatura sob seu controle</strong><span>Sua chave privada permanece com você.</span></div></li><li><ShieldCheck size={19} /><div><strong>Ativação com evidência</strong><span>O acesso só é liberado após aprovação assinada.</span></div></li></ol></div><small>Arkhe Environment · Registro local de credenciais</small></aside>
    <section className="registration-content" id="registration-content" tabIndex={-1}><div className="registration-top"><Link href="/login"><ArrowLeft size={15} />Voltar ao acesso</Link><span><LockKeyhole size={13} />AMBIENTE LOCAL</span></div>
      <ol className="registration-stepper" aria-label="Etapas do cadastro">{['Validar convite', 'Registrar identidade', 'Aguardar ativação'].map((label, index) => <li key={label} aria-current={step === index + 1 ? 'step' : undefined} className={step >= index + 1 ? 'current' : ''}><span>{step > index + 1 ? <Check size={14} /> : index + 1}</span>{label}</li>)}</ol>
      {receipt ? <div className="registration-success"><span className="registration-emblem"><CheckCircle2 size={36} /></span><p className="eyebrow">SOLICITAÇÃO REGISTRADA</p><h2>Sua identidade está pronta para análise.</h2><p>A posse da chave foi conferida. A governança ainda precisa validar sua identidade e assinar a ativação do acesso.</p><div className="identity-receipt"><span className="credential-status pending">Aguardando governança</span><dl><div><dt>E-mail</dt><dd>{receipt.email}</dd></div><div><dt>Papel solicitado</dt><dd>{receipt.role === 'author' ? 'Autoria' : 'Revisão independente'}</dd></div><div><dt>Protocolo</dt><dd className="mono">{receipt.id}</dd></div></dl><small>Fingerprint BLAKE3 da chave pública</small><Digest value={receipt.fingerprint} /></div><Notice>O envio não abre uma sessão nem concede autorização. Guarde sua chave e aguarde a confirmação da governança.</Notice><Link className="button full" href="/login">Voltar ao login<ArrowRight size={16} /></Link></div> : <>
        <span className="registration-emblem">{invite ? <Fingerprint size={29} /> : <KeyRound size={29} />}</span><p className="eyebrow">REGISTRO DE CREDENCIAL · ETAPA {invite ? '02' : '01'}</p><h2>{invite ? 'Conecte sua identidade à sua chave.' : 'Bem-vindo ao seu novo ambiente.'}</h2><p className="registration-lead">{invite ? 'Defina o acesso à conta e prepare a chave que identificará suas assinaturas.' : 'Use o convite recebido da governança para registrar seu acesso à intranet Arkhe.'}</p>
        {!invite ? <form className="registration-form" onSubmit={async event => { event.preventDefault(); setBusy(true); setError(''); try { setInvite(await api<Invitation>('registration/invitation', { token: token.trim() })); } catch (error) { setError((error as Error).message); } finally { setBusy(false); } }}><label htmlFor="invitation-token">Código do convite<input id="invitation-token" type="password" autoComplete="off" maxLength={128} required value={token} onChange={event => setToken(event.target.value)} disabled={busy} placeholder="Cole o código recebido em canal confiável" aria-describedby="invitation-help" /></label><p className="field-hint" id="invitation-help">O convite é individual, vale por 48 horas e só pode ser usado uma vez. Ele não ativa sua conta automaticamente.</p>{error ? <Notice error>{error}</Notice> : null}<button className="button full" disabled={busy || !token.trim()}>{busy ? 'Conferindo convite…' : 'Validar meu convite'}<ArrowRight size={16} /></button><div className="registration-help"><ShieldCheck size={20} /><div><strong>Ainda não recebeu um convite?</strong><p>Solicite à governança da sua intranet. O e-mail e o papel de acesso são definidos antes do cadastro.</p></div></div></form> : <form className="registration-form" aria-busy={busy} onSubmit={async event => {
          event.preventDefault(); if (!signingKey.current || busy || keyBusy) return;
          const formElement = event.currentTarget, form = new FormData(formElement), name = String(form.get('name')).trim(), password = String(form.get('password'));
          setError(''); if (password !== form.get('confirmation')) { setError('A confirmação da senha deve ser igual à senha informada.'); return; }
          if (privatePem && !downloaded) { setError('Baixe sua chave privada e confirme que guardou uma cópia segura.'); return; }
          setBusy(true);
          try {
            const statement = JSON.stringify({ domain: 'arkhe-intra/credential-possession/v1', invitationId: invite.id, challenge: invite.challenge, email: invite.email, role: invite.role, name, publicKey });
            const signature = await signPossession(signingKey.current, statement);
            const result = await api<Receipt>('registration', { token: token.trim(), name, password, publicKey, signature });
            signingKey.current = null; setPrivatePem(''); setToken(''); formElement.reset(); setReceipt(result);
          } catch (error) { setError((error as Error).message); } finally { setBusy(false); }
        }}>
          <div className="invitation-summary"><ShieldCheck size={19} /><div><strong>Convite validado</strong><span>{invite.email}</span></div><span className="role-chip">{invite.role === 'author' ? 'Autoria' : 'Revisão'}</span></div>
          <fieldset disabled={busy || keyBusy}><legend><span>01</span>Identificação e acesso</legend><label>Nome completo<input name="name" autoComplete="name" required minLength={2} maxLength={120} placeholder="Como você será identificado na intranet" /></label><label>E-mail corporativo<input type="email" value={invite.email} readOnly autoComplete="username" /></label><div className="registration-fields"><PasswordField id="registration-password" label="Crie uma senha" iconSize={17} inputProps={{ name: 'password', autoComplete: 'new-password', required: true, minLength: 12, maxLength: 128, placeholder: 'Pelo menos 12 caracteres' }} /><PasswordField id="registration-confirmation" label="Confirme a senha" iconSize={17} inputProps={{ name: 'confirmation', autoComplete: 'new-password', required: true, minLength: 12, maxLength: 128, placeholder: 'Repita sua senha' }} /></div><p className="field-hint">Prefira uma frase longa e exclusiva. Sua senha de acesso e sua chave de assinatura têm funções diferentes.</p></fieldset>
          <fieldset disabled={busy || keyBusy}><legend><span>02</span>Chave de assinatura Ed25519</legend><p className="field-hint">A chave privada é preparada neste navegador. Somente a chave pública e uma prova de posse são enviadas ao Arkhe.</p><div className="key-choice" role="group" aria-label="Origem da chave"><button type="button" aria-pressed={keyMode === 'generate'} onClick={() => { setKeyMode('generate'); signingKey.current = null; setPublicKey(''); setPrivatePem(''); setDownloaded(false); }}><KeyRound size={16} />Criar nova chave</button><button type="button" aria-pressed={keyMode === 'import'} onClick={() => { setKeyMode('import'); signingKey.current = null; setPublicKey(''); setPrivatePem(''); setDownloaded(false); }}><Fingerprint size={16} />Já tenho uma chave</button></div>
          {!publicKey ? <div className="key-preparation">{keyMode === 'generate' ? <><KeyRound size={29} /><strong>Uma chave exclusiva para suas assinaturas</strong><p>Gere a chave aqui e guarde o arquivo privado em local seguro.</p><button className="button secondary" type="button" onClick={() => void prepareKey(generateRegistrationKey)}>Gerar chave no navegador</button></> : <label>Chave privada Ed25519 (.pem)<input type="file" accept=".pem" onChange={event => { const file = event.target.files?.[0]; event.target.value = ''; if (!file) return; void prepareKey(async () => { if (file.size > 2048) throw new Error('Arquivo muito grande.'); return importRegistrationKey(await file.text()); }); }} /><span className="field-hint">PKCS#8 PEM. A leitura e a prova de posse acontecem localmente.</span></label>}</div> : <div className="key-ready"><div><CheckCircle2 size={18} /><strong>Chave preparada neste navegador</strong><span>Ed25519</span></div><label>Chave pública vinculada à solicitação<textarea rows={3} readOnly value={publicKey} className="mono" /></label>{privatePem ? <button className="button secondary full" type="button" onClick={() => { downloadPrivateKey(privatePem); setDownloaded(true); }}><Download size={16} />{downloaded ? 'Baixar chave privada novamente' : 'Baixar minha chave privada (.pem)'}</button> : <p className="field-hint">A chave privada importada não será enviada ao servidor.</p>}</div>}</fieldset>
          {keyBusy ? <div className="thinking" role="status"><span className="spinner" />Preparando sua chave…</div> : null}
          <label className="checkbox registration-consent"><input name="acknowledgement" type="checkbox" required disabled={busy || !publicKey || (!!privatePem && !downloaded)} />Guardei minha chave privada em local seguro e compreendo que o acesso depende da aprovação assinada da governança.</label>
          {error ? <Notice error>{error}</Notice> : null}<button className="button full" disabled={busy || keyBusy || !publicKey || (!!privatePem && !downloaded)}>{busy ? 'Registrando solicitação…' : 'Enviar credencial para análise'}<ArrowRight size={16} /></button><p className="registration-privacy"><LockKeyhole size={13} />Sem envio da chave privada · Sem ativação automática</p>
        </form>}
      </>}
    </section></main>;
}
