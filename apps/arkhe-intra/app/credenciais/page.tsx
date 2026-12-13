'use client';
import Link from 'next/link';
import * as Tabs from '@radix-ui/react-tabs';
import { useState } from 'react';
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

export default function Credentials() {
  const [activeTab, setActiveTab] = useState<CredentialsTab>('human');
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const current = useQuery({
    queryKey: ['credential-me'],
    queryFn: () => api<CurrentCredential>('credentials/me'),
  });
  const owner = user.data?.role === 'owner';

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

      <Tabs.Root
        value={activeTab}
        onValueChange={value => setActiveTab(value as CredentialsTab)}
      >
        <Tabs.List className="credential-tabs-bar" aria-label="Abas de credenciais">
          <Tabs.Trigger value="human" className="credential-tab">
            Identidade humana
          </Tabs.Trigger>
          <Tabs.Trigger value="api-keys" className="credential-tab">
            Chaves de API
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="api-keys">
          <ApiKeysTab />
        </Tabs.Content>

        <Tabs.Content value="human">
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
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
