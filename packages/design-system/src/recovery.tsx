'use client';
import { useId } from 'react';
import { AlertTriangle, FileSearch } from 'lucide-react';

export interface ArkheNotFoundViewProps {
  eyebrow?: string;
  title?: string;
  description?: string;
  homeHref?: string;
  homeLabel?: string;
}

export function ArkheNotFoundView({
  eyebrow = 'PÁGINA NÃO ENCONTRADA',
  title = 'Este endereço não está disponível',
  description = 'O endereço solicitado não existe ou não está ativo nesta instalação. Os registros já salvos permanecem protegidos.',
  homeHref = '/',
  homeLabel = 'Voltar para o início',
}: ArkheNotFoundViewProps) {
  const headingId = useId();
  return (
    <section
      className="panel status-page arkhe-status-card"
      role="status"
      aria-live="polite"
      aria-labelledby={headingId}
    >
      <div className="arkhe-status-icon" aria-hidden="true">
        <FileSearch size={28} />
      </div>
      <p className="eyebrow arkhe-status-eyebrow">{eyebrow}</p>
      <h1 id={headingId}>{title}</h1>
      <p className="arkhe-status-description">{description}</p>
      <div className="arkhe-status-actions">
        <a className="button arkhe-status-btn" href={homeHref}>
          {homeLabel}
        </a>
      </div>
    </section>
  );
}

export interface ArkheErrorViewProps {
  eyebrow?: string;
  title?: string;
  description?: string;
  retryLabel?: string;
  onRetry?: () => void;
  homeHref?: string;
  homeLabel?: string;
}

export function ArkheErrorView({
  eyebrow = 'FALHA TEMPORÁRIA',
  title = 'Não foi possível abrir esta página',
  description = 'Ocorreu uma falha inesperada ao exibir este conteúdo. Os registros já salvos permanecem protegidos.',
  retryLabel = 'Tentar novamente',
  onRetry,
  homeHref = '/',
  homeLabel = 'Voltar para o início',
}: ArkheErrorViewProps) {
  const headingId = useId();
  return (
    <section
      className="panel status-page arkhe-status-card"
      role="alert"
      aria-live="assertive"
      aria-labelledby={headingId}
    >
      <div className="arkhe-status-icon error" aria-hidden="true">
        <AlertTriangle size={28} />
      </div>
      <p className="eyebrow arkhe-status-eyebrow">{eyebrow}</p>
      <h1 id={headingId}>{title}</h1>
      <p className="arkhe-status-description">{description}</p>
      <div className="arkhe-status-actions">
        {onRetry ? (
          <button type="button" className="button arkhe-status-btn" onClick={onRetry}>
            {retryLabel}
          </button>
        ) : null}
        {homeHref ? (
          <a
            className={
              onRetry ? 'button secondary arkhe-status-btn-secondary' : 'button arkhe-status-btn'
            }
            href={homeHref}
          >
            {homeLabel}
          </a>
        ) : null}
      </div>
    </section>
  );
}

export interface ArkheLoadingSkeletonProps {
  eyebrow?: string;
  title?: string;
  description?: string;
  cards?: number;
}

export function ArkheLoadingSkeleton({
  eyebrow = 'CARREGANDO',
  title = 'Preparando seu conteúdo',
  description = 'Estamos consultando os registros e as evidências do seu ambiente.',
  cards = 2,
}: ArkheLoadingSkeletonProps) {
  const cardCount = Math.max(0, Math.min(cards, 6));
  return (
    <section
      className="panel status-page arkhe-status-card arkhe-loading-card"
      role="status"
      aria-live="polite"
      aria-busy="true"
    >
      <span className="spinner arkhe-loading-spinner" aria-hidden="true" />
      <p className="eyebrow arkhe-status-eyebrow">{eyebrow}</p>
      <h2>{title}</h2>
      <p className="arkhe-status-description">{description}</p>
      {cardCount > 0 ? (
        <div className="skeleton-grid arkhe-loading-grid" aria-hidden="true">
          {Array.from({ length: cardCount }, (_, index) => (
            <div key={index} className="skeleton-card arkhe-loading-tile" />
          ))}
        </div>
      ) : null}
    </section>
  );
}
