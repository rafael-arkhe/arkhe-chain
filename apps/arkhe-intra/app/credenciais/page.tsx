'use client';
import Link from 'next/link';
import { useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  CheckCircle2,
  Download,
  Fingerprint,
  KeyRound,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { ApiKeysTab } from '@/components/api-keys-tab';
import { api } from '@/lib/client';
import type { User } from '@/lib/types';
import { Digest, LoadingCards, Notice, PageTitle } from '@/components/ui';

type CurrentCredential = User & { fingerprint: string; status: 'active' };
type CredentialsTab = 'human' | 'api-keys';
const CREDENTIALS_TABS: readonly CredentialsTab[] = ['human', 'api-keys'];

export default function Credentials() {
  const [activeTab, setActiveTab] = useState<CredentialsTab>('human');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const current = useQuery({
    queryKey: ['credential-me'],
    queryFn: () => api<CurrentCredential>('credentials/me'),
  });
  const owner = user.data?.role === 'owner';

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % CREDENTIALS_TABS.length;
    else if (event.key === 'ArrowLeft')
      nextIndex = (currentIndex - 1 + CREDENTIALS_TABS.length) % CREDENTIALS_TABS.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = CREDENTIALS_TABS.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveTab(CREDENTIALS_TABS[nextIndex]);
    tabRefs.current[nextIndex]?.focus();
  }

  return (
    <>
      <PageTitle eyebrow="IDENTIDADE / ACESSO / CONFIANÇA" title="Identidade & credenciais">
        <span className="tag">
          <KeyRound size={14} />
          Registro local
        </span>
        {owner ? (
          <a className="button secondary" href="/api/credentials/trust">
            <Download size={16} />
            Exportar confiança v2
          </a>
        ) : null}
      </PageTitle>

      <div className="credential-tabs-bar" role="tablist" aria-label="Abas de credenciais">
        <button
          ref={el => {
            tabRefs.current[0] = el;
          }}
          type="button"
          role="tab"
          id="tab-human"
          aria-selected={activeTab === 'human'}
          aria-controls="panel-human"
          tabIndex={activeTab === 'human' ? 0 : -1}
          className={'credential-tab' + (activeTab === 'human' ? ' active' : '')}
          onClick={() => setActiveTab('human')}
          onKeyDown={event => handleTabKeyDown(event, 0)}
        >
          Identidade humana
        </button>
        <button
          ref={el => {
            tabRefs.current[1] = el;
          }}
          type="button"
          role="tab"
          id="tab-api-keys"
          aria-selected={activeTab === 'api-keys'}
          aria-controls="panel-api-keys"
          tabIndex={activeTab === 'api-keys' ? 0 : -1}
          className={'credential-tab' + (activeTab === 'api-keys' ? ' active' : '')}
          onClick={() => setActiveTab('api-keys')}
          onKeyDown={event => handleTabKeyDown(event, 1)}
        >
          Chaves de API
        </button>
      </div>

      {activeTab === 'api-keys' ? (
        <div role="tabpanel" id="panel-api-keys" aria-labelledby="tab-api-keys">
          <ApiKeysTab />
        </div>
      ) : (
        <div role="tabpanel" id="panel-human" aria-labelledby="tab-human">
          <p className="page-description credential-intro">
            Consulte sua identidade de assinatura local e gerencie suas chaves de acesso pessoal.
          </p>
          {current.isPending ? (
            <LoadingCards />
          ) : current.error ? (
            <Notice error>{current.error.message}</Notice>
          ) : current.data ? (
            <section className="panel credential-profile">
              <span className="credential-avatar">
                <Fingerprint size={30} />
              </span>
              <div>
                <p className="eyebrow">SUA CREDENCIAL</p>
                <h2>{current.data.name}</h2>
                <p>{current.data.email}</p>
                <span className="role-chip">
                  {current.data.role === 'owner'
                    ? 'Governança'
                    : current.data.role === 'author'
                      ? 'Autoria'
                      : 'Revisão independente'}
                </span>
              </div>
              <div className="credential-profile-key">
                <span className="credential-status active">
                  <CheckCircle2 size={13} />
                  Acesso ativo
                </span>
                <small>Fingerprint BLAKE3 · chave Ed25519 SPKI</small>
                <Digest value={current.data.fingerprint} />
              </div>
            </section>
          ) : null}

          {owner ? (
            <section className="panel equipe-callout">
              <div className="equipe-callout-copy">
                <span className="feature-icon">
                  <Users size={22} />
                </span>
                <div>
                  <p className="eyebrow">GESTÃO DO TENANT</p>
                  <h2>Equipe, convites em lote e papéis fiduciários</h2>
                  <p>
                    A administração de membros, emissão e revogação de convites, aprovações de
                    ativação e transições assinadas de papel agora vivem no hub dedicado{' '}
                    <strong>Equipe &amp; acesso</strong>.
                  </p>
                </div>
              </div>
              <Link className="button" href="/equipe">
                Abrir Equipe &amp; acesso
                <ArrowRight size={16} />
              </Link>
            </section>
          ) : (
            <section className="panel credential-help">
              <ShieldCheck size={28} />
              <h2>Seu papel acompanha sua identidade.</h2>
              <p>
                Sua senha abre a sessão. Sua chave Ed25519 assina as transições permitidas pelo seu
                papel. Novos convites e ativações são responsabilidade da governança.
              </p>
              <Notice>
                A chave privada não pode ser recuperada pelo Arkhe. Mantenha uma cópia segura e não
                compartilhe o arquivo com outras pessoas.
              </Notice>
            </section>
          )}
        </div>
      )}
    </>
  );
}
