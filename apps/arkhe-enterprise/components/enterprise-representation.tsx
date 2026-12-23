'use client';
import { useEffect, useRef, useState } from 'react';
import { api, signLocally } from '@intra/lib/client';
import type { Preview } from '@intra/lib/enterprise-types';
import {
  formatAttachmentSummary,
  mergeIntermediateFiles,
  validatePemChainDraft,
  type PemChainDraft,
  type PemChainFileDraft,
} from '@/lib/onboarding-draft';
import { useEnterprise } from './enterprise-context';

async function readPemFileDraft(file: File): Promise<PemChainFileDraft> {
  try {
    const pem = await file.text();
    return { name: file.name, sizeBytes: file.size, pem };
  } catch {
    return { name: file.name, sizeBytes: file.size, pem: '' };
  }
}

type AttachmentFieldProps = {
  id: string;
  label: string;
  accept?: string;
  multiple?: boolean;
  disabled: boolean;
  files: File[];
  inputRef: (node: HTMLInputElement | null) => void;
  onSelect: (files: File[]) => void;
  onRemove: (index: number) => void;
};

function AttachmentField({
  id,
  label,
  accept,
  multiple = false,
  disabled,
  files,
  inputRef,
  onSelect,
  onRemove,
}: AttachmentFieldProps) {
  return (
    <div className="ent-upload-field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        ref={inputRef}
        type="file"
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        onChange={event => {
          const selected = event.target.files ? Array.from(event.target.files) : [];
          if (selected.length > 0) {
            onSelect(selected);
          }
          event.target.value = '';
        }}
      />
      {files.length > 0 ? (
        <ul className="ent-upload-list" aria-label={`Arquivos anexados em ${label}`}>
          {files.map((file, index) => {
            const summary = formatAttachmentSummary(file);
            return (
              <li key={`${summary.name}-${summary.sizeBytes}-${index}`} className="ent-upload-item">
                <span className="ent-upload-meta">
                  <strong>{summary.name}</strong>
                  <span>{summary.formattedSize}</span>
                </span>
                <button
                  type="button"
                  className="ent-upload-remove"
                  disabled={disabled}
                  aria-label={`Remover ${summary.name} de ${label}`}
                  onClick={() => onRemove(index)}
                >
                  Remover
                </button>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}

export function RepresentationDeclaration({
  preview,
  onRecorded,
}: {
  preview: Preview;
  onRecorded: (id: string) => void;
}) {
  const { data } = useEnterprise();
  const [kind, setKind] = useState<'ECnpj' | 'PowerOfAttorney'>('ECnpj');
  const [capacity, setCapacity] = useState<'administrator' | 'director' | 'attorney'>('administrator');
  const [files, setFiles] = useState<Record<string, File>>({});
  const [certificateFile, setCertificateFile] = useState<File | null>(null);
  const [intermediateFiles, setIntermediateFiles] = useState<File[]>([]);
  const [pemDraft, setPemDraft] = useState<PemChainDraft>({ leaf: null, intermediates: [] });
  const [readingPem, setReadingPem] = useState(false);
  const [key, setKey] = useState<File | null>(null);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [recorded, setRecorded] = useState(false);
  const recordedStatusRef = useRef<HTMLParagraphElement | null>(null);
  const fileInputRefs = useRef<Record<string, HTMLInputElement | null>>({});

  function resetFileInputs(fieldKey?: string) {
    if (fieldKey) {
      const input = fileInputRefs.current[fieldKey];
      if (input) input.value = '';
      return;
    }
    for (const input of Object.values(fileInputRefs.current)) {
      if (input) input.value = '';
    }
  }

  useEffect(() => {
    if (recorded) {
      recordedStatusRef.current?.focus();
    }
  }, [recorded]);

  useEffect(() => {
    let active = true;
    if (!certificateFile && intermediateFiles.length === 0) {
      setPemDraft({ leaf: null, intermediates: [] });
      setReadingPem(false);
      return;
    }
    setReadingPem(true);
    void Promise.all([
      certificateFile ? readPemFileDraft(certificateFile) : Promise.resolve(null),
      Promise.all(intermediateFiles.map(readPemFileDraft)),
    ]).then(([leaf, intermediates]) => {
      if (!active) return;
      setPemDraft({ leaf, intermediates });
      setReadingPem(false);
    });
    return () => {
      active = false;
    };
  }, [certificateFile, intermediateFiles]);

  const pemChain = validatePemChainDraft(pemDraft);
  const policy = data.representationPolicy;
  const supported = Boolean(
    policy.gatewayConfigured && policy.custodyConfigured && policy.powersVerified,
  );
  const required = [
    'constitution',
    'identity',
    ...(capacity === 'director' ? ['election'] : []),
    ...(capacity === 'attorney' || kind === 'PowerOfAttorney' ? ['power-of-attorney'] : []),
  ];
  const names: Record<string, string> = {
    constitution: 'Contrato social ou estatuto',
    identity: 'Documento de identidade do signatário',
    election: 'Ata de eleição',
    'power-of-attorney': 'Procuração com poderes específicos',
  };

  async function record() {
    setBusy(true);
    setError('');
    try {
      if (!supported) {
        throw new Error(
          'Os serviços de verificação ICP-Brasil e carimbo de tempo RFC 3161 não estão configurados no servidor.',
        );
      }
      if (!key || !certificateFile || !accepted || required.some(docKind => !files[docKind])) {
        throw new Error(
          'Selecione todos os documentos obrigatórios, o certificado ICP-Brasil (.pem), sua chave Ed25519 e confirme a declaração.',
        );
      }
      const validatedChain = validatePemChainDraft({
        leaf: await readPemFileDraft(certificateFile),
        intermediates: await Promise.all(intermediateFiles.map(readPemFileDraft)),
      });
      if (!validatedChain.ready || !validatedChain.certificatePem) {
        throw new Error(
          validatedChain.errors[0] || 'Cadeia PEM ICP-Brasil inválida antes do challenge.',
        );
      }
      const { certificatePem, intermediatePems } = validatedChain;
      const documents = await Promise.all(
        required.map(async docKind => {
          if (files[docKind].size === 0 || files[docKind].size > 20 * 1024 * 1024) {
            throw new Error('Cada documento deve ter entre 1 byte e 20 MiB.');
          }
          const digest = await crypto.subtle.digest('SHA-256', await files[docKind].arrayBuffer());
          return {
            kind: docKind,
            sha256: [...new Uint8Array(digest)]
              .map(byte => byte.toString(16).padStart(2, '0'))
              .join(''),
          };
        }),
      );
      const challenge = await api<{ id: string; statement: string }>(
        'enterprise/representation/challenge',
        { previewHash: preview.previewHash, kind, capacity, documents },
      );
      if (key.size > 16384) throw new Error('Chave inválida.');
      const signature = await signLocally(await key.text(), challenge.statement);
      const result = await api<{ id: string }>('enterprise/representation/record', {
        challengeId: challenge.id,
        signature,
        certificatePem,
        ...(intermediatePems.length ? { intermediatePems } : {}),
      });
      onRecorded(result.id);
      setRecorded(true);
      setKey(null);
      setCertificateFile(null);
      setIntermediateFiles([]);
      setFiles({});
      resetFileInputs();
    } catch (failure) {
      resetFileInputs();
      setError((failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="ent-panel">
      <h3>Base de representação do signatário</h3>
      <p className="ent-muted">
        Cadastro CNPJ e poderes de representação ICP-Brasil são verificações distintas.
      </p>
      {!supported ? (
        <p className="ent-info">
          A verificação de representação ICP-Brasil está indisponível nesta instalação porque os
          serviços obrigatórios do servidor não estão configurados (
          {[
            !policy.gatewayConfigured ? 'verificador ICP-Brasil (arkhe-pix-gateway)' : null,
            !policy.custodyConfigured ? 'carimbo de tempo RFC 3161 (arkhe-custody)' : null,
          ]
            .filter(Boolean)
            .join(' e ') || 'política de verificação de poderes'}
          ). A confirmação do perfil permanece desabilitada.
        </p>
      ) : recorded ? (
        <p ref={recordedStatusRef} className="ent-info" role="status" tabIndex={-1}>
          Representação ICP-Brasil ({kind === 'ECnpj' ? 'e-CNPJ' : 'Procuração'}) verificada pelo
          servidor e selada com carimbo do tempo externo RFC 3161.
        </p>
      ) : (
        <>
          <p className="ent-muted">
            Somente os hashes SHA-256 dos documentos anexos são enviados. O certificado ICP-Brasil é
            validado pelo servidor e apenas o resumo criptográfico recebe carimbo do tempo RFC 3161.
            A chave privada Ed25519 permanece no navegador.
          </p>
          <label>
            Modalidade de comprovação ICP-Brasil
            <select
              value={kind}
              onChange={event => setKind(event.target.value as 'ECnpj' | 'PowerOfAttorney')}
              disabled={busy}
            >
              <option value="ECnpj">e-CNPJ ICP-Brasil</option>
              <option value="PowerOfAttorney">Procuração com escopo verificado (ICP-Brasil)</option>
            </select>
          </label>
          <label>
            Condição declarada
            <select
              value={capacity}
              onChange={event =>
                setCapacity(event.target.value as 'administrator' | 'director' | 'attorney')
              }
              disabled={busy}
            >
              <option value="administrator">Sócio-administrador</option>
              <option value="director">Diretor eleito</option>
              <option value="attorney">Procurador</option>
            </select>
          </label>
          {required.map(docKind => (
            <AttachmentField
              key={docKind}
              id={`ent-doc-${docKind}`}
              label={names[docKind]}
              disabled={busy}
              files={files[docKind] ? [files[docKind]] : []}
              inputRef={node => {
                fileInputRefs.current[docKind] = node;
              }}
              onSelect={selected => {
                const file = selected[0];
                if (file) setFiles(values => ({ ...values, [docKind]: file }));
              }}
              onRemove={() => {
                setFiles(values => {
                  const next = { ...values };
                  delete next[docKind];
                  return next;
                });
                resetFileInputs(docKind);
              }}
            />
          ))}
          <AttachmentField
            id="ent-cert-icp"
            label="Certificado ICP-Brasil (.pem)"
            accept=".pem,.crt,.cer"
            disabled={busy}
            files={certificateFile ? [certificateFile] : []}
            inputRef={node => {
              fileInputRefs.current.certificate = node;
            }}
            onSelect={selected => setCertificateFile(selected[0] || null)}
            onRemove={() => {
              setCertificateFile(null);
              resetFileInputs('certificate');
            }}
          />
          <AttachmentField
            id="ent-cert-intermediates"
            label="Certificados intermediários ICP-Brasil (.pem, opcional)"
            accept=".pem,.crt,.cer"
            multiple
            disabled={busy}
            files={intermediateFiles}
            inputRef={node => {
              fileInputRefs.current.intermediates = node;
            }}
            onSelect={selected =>
              setIntermediateFiles(values => mergeIntermediateFiles(values, selected))
            }
            onRemove={index => {
              setIntermediateFiles(values => values.filter((_, itemIndex) => itemIndex !== index));
              resetFileInputs('intermediates');
            }}
          />
          <div
            className={`ent-pem-summary ${pemChain.status}`}
            aria-labelledby="ent-pem-summary-heading"
          >
            <div className="ent-pem-summary-header">
              <h4 id="ent-pem-summary-heading">Pré-validação da cadeia PEM</h4>
              <span
                className={`ent-pem-badge ${pemChain.status}`}
                role={pemChain.status === 'invalid' ? 'alert' : 'status'}
                aria-live="polite"
              >
                {readingPem ? 'Lendo certificados PEM…' : pemChain.statusLabel}
              </span>
            </div>
            <dl className="ent-pem-metrics">
              <div>
                <dt>Blocos PEM detectados</dt>
                <dd>
                  {pemChain.blockCount} ({pemChain.leafBlockCount} titular ·{' '}
                  {pemChain.intermediateBlockCount} intermediário(s))
                </dd>
              </div>
              <div>
                <dt>Ordem (leaf → intermediários)</dt>
                <dd>{pemChain.orderSummary}</dd>
              </div>
            </dl>
            {pemChain.chainOrder.length > 0 ? (
              <ol
                className="ent-pem-order"
                aria-label="Ordem da cadeia PEM (titular para intermediários)"
              >
                {pemChain.chainOrder.map(entry => (
                  <li
                    key={`${entry.role}-${entry.orderIndex}-${entry.name}`}
                    className={entry.valid ? 'ent-pem-entry valid' : 'ent-pem-entry invalid'}
                  >
                    <span className="ent-pem-entry-role">
                      {entry.role === 'leaf'
                        ? 'Titular (leaf)'
                        : `Intermediário ${entry.orderIndex}`}
                    </span>
                    <span className="ent-pem-entry-name">{entry.name}</span>
                    <span className="ent-pem-entry-meta">
                      {entry.blockCount} bloco(s) · {entry.formattedSize} ·{' '}
                      {entry.valid ? 'Válido' : 'Inválido'}
                    </span>
                  </li>
                ))}
              </ol>
            ) : null}
            {pemChain.status === 'invalid' && pemChain.errors.length > 0 ? (
              <ul className="ent-pem-errors" role="alert">
                {pemChain.errors.map((message, index) => (
                  <li key={`${index}-${message}`}>{message}</li>
                ))}
              </ul>
            ) : null}
          </div>
          <AttachmentField
            id="ent-account-key"
            label="Chave Ed25519 da sua conta (.pem)"
            accept=".pem"
            disabled={busy}
            files={key ? [key] : []}
            inputRef={node => {
              fileInputRefs.current.key = node;
            }}
            onSelect={selected => setKey(selected[0] || null)}
            onRemove={() => {
              setKey(null);
              resetFileInputs('key');
            }}
          />
          <label className="ent-check">
            <input
              type="checkbox"
              checked={accepted}
              onChange={event => setAccepted(event.target.checked)}
              disabled={busy}
            />
            <span>
              Declaro representar a organização na condição indicada e autorizo a verificação da
              cadeia ICP-Brasil e a selagem do resumo com carimbo do tempo RFC 3161.
            </span>
          </label>
          <button
            type="button"
            className="ent-button secondary"
            disabled={busy || readingPem || !pemChain.ready}
            onClick={() => void record()}
          >
            {busy ? 'Verificando e selando…' : 'Verificar representação ICP-Brasil e selar RFC 3161'}
          </button>
        </>
      )}
      {error ? (
        <p className="ent-alert" role="alert">
          {error}
        </p>
      ) : null}
    </section>
  );
}
