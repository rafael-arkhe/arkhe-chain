'use client';
import { createContext, useContext } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/client';
import type { EnterpriseState, Persona, Preferences } from '@/lib/enterprise-types';

type Context = {
  data: EnterpriseState;
  persona: Persona;
  save: (value: Preferences) => void;
  saving: boolean;
};

const EnterpriseContext = createContext<Context | null>(null);

export function useEnterprise() {
  const value = useContext(EnterpriseContext);
  if (!value) throw new Error('EnterpriseProvider ausente.');
  return value;
}

export function useVocabulary() {
  const { persona } = useEnterprise();
  return (key: string) => persona.vocabulary[key] || key;
}

export function EnterpriseProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ['enterprise'],
    queryFn: () => api<EnterpriseState>('enterprise'),
  });
  const mutation = useMutation({
    mutationFn: (value: Preferences) => api<Preferences>('enterprise/personas', value),
    onSuccess: preferences =>
      queryClient.setQueryData<EnterpriseState>(['enterprise'], previous =>
        previous ? { ...previous, preferences } : previous,
      ),
  });

  if (query.isPending)
    return (
      <div className="enterprise-loading" role="status">
        <span className="spinner" />
        Carregando o portal Enterprise…
      </div>
    );
  if (query.isError)
    return (
      <div className="enterprise-error" role="alert">
        <h1>Não foi possível abrir o portal</h1>
        <p>{query.error.message}</p>
        <button type="button" className="ent-button" onClick={() => query.refetch()}>
          Tentar novamente
        </button>
      </div>
    );

  const data = query.data;
  const persona =
    data.personas.find(value => value.id === data.preferences.active) || data.personas[0];

  return (
    <EnterpriseContext.Provider
      value={{
        data,
        persona,
        save: value => mutation.mutate(value),
        saving: mutation.isPending,
      }}
    >
      <div className="enterprise">
        {mutation.isError ? (
          <p className="ent-alert" role="alert">
            {mutation.error.message}
          </p>
        ) : null}
        <div className="ent-body">{children}</div>
        <div className="ent-footnote">
          ADR-008 · A persona adapta a apresentação. Suas permissões continuam vinculadas à sua
          conta.
        </div>
      </div>
    </EnterpriseContext.Provider>
  );
}
