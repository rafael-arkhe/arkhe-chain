'use client';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { Download, Printer, RotateCcw, ShieldCheck } from 'lucide-react';
import { api, buildCertificateExportHref, formatUiError } from '@/lib/client';
import { Badge, CopyButton, LoadingCards, Notice } from './ui';

type Verdict = 'PASS' | 'FAIL' | 'INCONCLUSIVE';
type Verification = {
  title: string;
  digest: string;
  checkedAt: string;
  verdict: Verdict;
  integrity: Verdict;
  state: Verdict;
  signatures: Verdict;
  anchor: Verdict;
  scope: string;
};

export function Certificate({ id }: { id: string }) {
  const query = useQuery({
    queryKey: ['verification', id],
    queryFn: () => api<Verification>(`documents/${id}/verify`),
  });
  if (query.isPending) return <LoadingCards />;
  if (!query.data) {
    return (
      <Notice error>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <span>{formatUiError(query.error, 'Não foi possível emitir o laudo.')}</span>
          <button
            type="button"
            className="button secondary"
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            <RotateCcw size={16} aria-hidden="true" />
            Tentar novamente
          </button>
        </div>
      </Notice>
    );
  }
  const result = query.data;
  return (
    <>
      <div className="print-toolbar">
        <Link className="button secondary" href={'/documentos/' + encodeURIComponent(id)}>
          Voltar ao documento
        </Link>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
          <a className="button secondary" href={buildCertificateExportHref(id)} download>
            <Download size={16} aria-hidden="true" />
            Baixar pacote JSON
          </a>
          <button type="button" className="button" onClick={() => window.print()}>
            <Printer size={16} aria-hidden="true" />
            Imprimir / salvar PDF
          </button>
        </div>
      </div>
      <article className="certificate">
        <header>
          <ShieldCheck size={34} aria-hidden="true" />
          <strong>ARKHE-INTRA</strong>
          <span>RELATÓRIO DE CONFERÊNCIA LOCAL</span>
        </header>
        <p className="eyebrow">EVIDÊNCIA CORPORATIVA · ESCOPO TÉCNICO</p>
        <h1>
          Laudo de integridade
          <br />
          e assinatura digital
        </h1>
        <div className="certificate-verdict">
          <Badge verdict={result.verdict} />
          <time dateTime={result.checkedAt}>
            {new Date(result.checkedAt).toLocaleString('pt-BR')}
          </time>
        </div>
        <h2>01 / Identificação do artefato</h2>
        <dl>
          <div>
            <dt>Documento</dt>
            <dd>{result.title}</dd>
          </div>
          <div>
            <dt>Identificador</dt>
            <dd
              className="mono"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}
            >
              <span>{id}</span>
              <span className="page-actions">
                <CopyButton
                  value={id}
                  className="arkhe-control-btn arkhe-control-btn--icon"
                  ariaLabel="Copiar identificador do documento"
                  title="Copiar identificador"
                  copiedAnnouncement="Identificador do documento copiado."
                  failedAnnouncement="Não foi possível copiar o identificador do documento."
                />
              </span>
            </dd>
          </div>
          <div>
            <dt>Digest BLAKE3</dt>
            <dd
              className="mono break-all"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}
            >
              <span>{result.digest}</span>
              <span className="page-actions">
                <CopyButton
                  value={result.digest}
                  className="arkhe-control-btn arkhe-control-btn--icon"
                  ariaLabel="Copiar digest BLAKE3"
                  title="Copiar digest BLAKE3"
                  copiedAnnouncement="Digest BLAKE3 copiado."
                  failedAnnouncement="Não foi possível copiar o digest BLAKE3."
                />
              </span>
            </dd>
          </div>
        </dl>
        <h2>02 / Resultados da conferência</h2>
        <table>
          <thead>
            <tr>
              <th scope="col">Verificação</th>
              <th scope="col">Resultado</th>
            </tr>
          </thead>
          <tbody>
            {(
              [
                ['Integridade do conteúdo', result.integrity],
                ['Transições de estado', result.state],
                ['Assinaturas e chaves cadastradas', result.signatures],
                ['Entrada Rekor / SET e inclusão', result.anchor],
              ] as const
            ).map(([label, verdict]) => (
              <tr key={label}>
                <td>{label}</td>
                <td>
                  <Badge verdict={verdict} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <h2>03 / Escopo e limitações</h2>
        <p>{result.scope}</p>
        <p>
          Este relatório técnico não é certificado pericial institucional, parecer jurídico,
          admissão WormGraph ou checkpoint testemunhado. A confiança nas chaves é a configurada
          neste servidor no momento da conferência.
        </p>
        <div className="certificate-end">
          <ShieldCheck size={22} aria-hidden="true" />
          <span>
            Gerado a partir de verificações do artefato, sem assinatura própria do laudo.
            <br />
            Use o pacote exportado para conferência independente.
          </span>
        </div>
      </article>
    </>
  );
}
