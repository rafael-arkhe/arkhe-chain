'use client';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  api,
  extractInviteTokenFromHash,
  readValidatedPemFile,
  validateRecoveryPasswordPair,
} from '@/lib/client';
import {
  generateRegistrationKey,
  importRegistrationKey,
  downloadPrivateKey,
  signPossession,
  type LocalSigningKey,
} from '@/lib/credential-keys';
import { Notice, PasswordField, PublicMain } from '@/components/ui';

export default function Recovery() {
  const [token, setToken] = useState('');
  const [key, setKey] = useState<LocalSigningKey | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    const hashToken = extractInviteTokenFromHash(window.location.hash);
    if (!hashToken) return;
    setToken(hashToken);
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }, []);

  return (
    <PublicMain className="main-content">
      <section className="panel">
        <h1>Recuperar acesso</h1>
        <p>
          Use o código entregue pela governança. Registre sua nova senha e prove posse da chave que
          passará a assinar suas decisões.
        </p>
        {error ? <Notice error>{error}</Notice> : null}
        {success ? <Notice>{success}</Notice> : null}
        <button
          className="button secondary"
          type="button"
          disabled={busy}
          onClick={async () => {
            try {
              setKey(await generateRegistrationKey());
              setSaved(false);
              setError('');
            } catch (cause) {
              setError(
                cause instanceof Error && cause.message
                  ? cause.message
                  : 'Não foi possível gerar a chave privada.',
              );
            }
          }}
        >
          Gerar nova chave Ed25519
        </button>
        <label>
          Ou importar sua chave (.pem)
          <input
            type="file"
            accept=".pem"
            disabled={busy}
            onChange={async event => {
              const file = event.target.files?.[0];
              if (!file) return;
              try {
                const pem = await readValidatedPemFile(file);
                setKey(await importRegistrationKey(pem));
                setSaved(true);
                setError('');
              } catch (cause) {
                setKey(null);
                setSaved(false);
                setError(
                  cause instanceof Error && cause.message
                    ? cause.message
                    : 'Não foi possível importar a chave privada.',
                );
              } finally {
                event.target.value = '';
              }
            }}
          />
        </label>
        {key?.privatePem ? (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() => {
              downloadPrivateKey(key.privatePem!);
              setSaved(true);
            }}
          >
            Baixar e guardar a nova chave privada
          </button>
        ) : null}
        {key ? (
          <label>
            Chave pública
            <textarea readOnly rows={3} value={key.publicKey} />
          </label>
        ) : null}
        <form
          onSubmit={async event => {
            event.preventDefault();
            const form = event.currentTarget;
            const data = new FormData(form);
            setBusy(true);
            setError('');
            setSuccess('');
            try {
              if (!key || !saved) {
                throw Error(
                  'Importe uma chave ou gere e guarde a nova chave antes de continuar.',
                );
              }
              const password = String(data.get('password') ?? '');
              const confirmPassword = String(data.get('confirmPassword') ?? '');
              const passwordCheck = validateRecoveryPasswordPair(password, confirmPassword);
              if (!passwordCheck.ok) {
                throw Error(passwordCheck.error);
              }
              const submittedToken = token.trim();
              const grant = await api<{
                grantId: string;
                targetId: string;
                revision: number;
                challenge: string;
              }>('recovery/inspect', { token: submittedToken });
              const statement = JSON.stringify({
                domain: 'arkhe-intra/recovery-possession/v1',
                grantId: grant.grantId,
                targetId: grant.targetId,
                revision: grant.revision,
                challenge: grant.challenge,
                publicKey: key.publicKey,
              });
              const signature = await signPossession(key.key, statement);
              await api('recovery/request', {
                token: submittedToken,
                password,
                publicKey: key.publicKey,
                signature,
              });
              form.reset();
              setToken('');
              setKey(null);
              setSaved(false);
              setSuccess(
                'Solicitação enviada. Aguarde a governança conferir sua identidade e aprovar a recuperação.',
              );
            } catch (cause) {
              setError((cause as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <fieldset disabled={busy}>
            <label>
              Código de recuperação
              <input
                name="token"
                type="password"
                required
                maxLength={43}
                autoComplete="off"
                value={token}
                onChange={event => setToken(event.target.value)}
              />
            </label>
            <PasswordField
              id="recovery-password"
              label="Nova senha"
              inputProps={{
                name: 'password',
                required: true,
                minLength: 12,
                maxLength: 128,
                autoComplete: 'new-password',
                'aria-describedby': 'recovery-password-hint',
              }}
            />
            <p className="field-hint" id="recovery-password-hint">
              Mínimo de 12 caracteres.
            </p>
            <PasswordField
              id="recovery-password-confirm"
              label="Confirmar nova senha"
              inputProps={{
                name: 'confirmPassword',
                required: true,
                minLength: 12,
                maxLength: 128,
                autoComplete: 'new-password',
              }}
            />
            <button className="button" disabled={busy || !key || !saved}>
              {busy ? 'Enviando…' : 'Solicitar recuperação'}
            </button>
          </fieldset>
        </form>
        <p>
          A chave privada fica no seu dispositivo. Este fluxo não ativa a conta nem troca sua chave
          sem aprovação assinada.
        </p>
        <Link href="/login">Voltar ao login</Link>
      </section>
    </PublicMain>
  );
}
