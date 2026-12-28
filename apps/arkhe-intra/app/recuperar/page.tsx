'use client';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  api,
  extractInviteTokenFromHash,
  formatUiError,
  validateRecoveryPasswordPair,
} from '@/lib/client';
import { downloadPrivateKey, signPossession } from '@/lib/credential-keys';
import { useLocalSigningKey } from '@/lib/use-local-signing-key';
import { CopyButton, Notice, PasswordField, PublicMain } from '@/components/ui';

export default function Recovery() {
  const [token, setToken] = useState('');
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const signingKey = useLocalSigningKey();
  const activeError = error || signingKey.error;
  const isBusy = busy || signingKey.busy;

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
        {activeError ? <Notice error>{activeError}</Notice> : null}
        {success ? <Notice>{success}</Notice> : null}
        <button
          className="button secondary"
          type="button"
          disabled={isBusy}
          onClick={async () => {
            setError('');
            setSaved(false);
            await signingKey.generate();
          }}
        >
          Gerar nova chave Ed25519
        </button>
        <label>
          Ou importar sua chave (.pem)
          <input
            type="file"
            accept=".pem"
            disabled={isBusy}
            onChange={async event => {
              const file = event.target.files?.[0];
              if (!file) return;
              setError('');
              try {
                const imported = await signingKey.importFile(file);
                setSaved(Boolean(imported));
              } finally {
                event.target.value = '';
              }
            }}
          />
        </label>
        {signingKey.privatePem ? (
          <button
            className="button secondary"
            type="button"
            disabled={isBusy}
            onClick={() => {
              const downloaded = downloadPrivateKey(signingKey.privatePem);
              if (!downloaded) {
                setError(
                  'Não foi possível baixar a nova chave privada neste ambiente. A solicitação permanece bloqueada até o download ser concluído.',
                );
                return;
              }
              setError('');
              setSaved(true);
            }}
          >
            Baixar e guardar a nova chave privada
          </button>
        ) : null}
        {signingKey.publicKey ? (
          <>
            <label>
              Chave pública
              <textarea readOnly rows={3} value={signingKey.publicKey} />
            </label>
            <CopyButton
              value={signingKey.publicKey}
              label="Copiar chave pública"
              copiedLabel="Chave pública copiada"
              copiedAnnouncement="Chave pública copiada para a área de transferência."
              failedAnnouncement="Não foi possível copiar a chave pública. Confira a permissão do navegador."
              disabled={isBusy}
              onCopyError={cause =>
                setError(
                  formatUiError(
                    cause,
                    'Não foi possível copiar a chave pública. Confira a permissão do navegador.',
                  ),
                )
              }
            />
          </>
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
              if (!signingKey.key || !saved) {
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
                publicKey: signingKey.publicKey,
              });
              const signature = await signPossession(signingKey.key, statement);
              await api('recovery/request', {
                token: submittedToken,
                password,
                publicKey: signingKey.publicKey,
                signature,
              });
              form.reset();
              setToken('');
              signingKey.reset();
              setSaved(false);
              setSuccess(
                'Solicitação enviada. Aguarde a governança conferir sua identidade e aprovar a recuperação.',
              );
            } catch (cause) {
              setError(
                formatUiError(
                  cause,
                  'Não foi possível enviar a solicitação de recuperação. Tente novamente.',
                ),
              );
            } finally {
              setBusy(false);
            }
          }}
        >
          <fieldset disabled={isBusy}>
            <PasswordField
              id="recovery-token"
              label="Código de recuperação"
              showLabel="Mostrar código de recuperação"
              hideLabel="Ocultar código de recuperação"
              inputProps={{
                name: 'token',
                required: true,
                maxLength: 43,
                autoComplete: 'off',
                value: token,
                onChange: event => setToken(event.target.value),
              }}
            />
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
            <button className="button" disabled={isBusy || !signingKey.key || !saved}>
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
