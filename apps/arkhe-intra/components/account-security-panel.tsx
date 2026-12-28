'use client';

import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, ShieldCheck } from 'lucide-react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import {
  SECURITY_ALERT_KIND_LABELS,
  SECURITY_ALERT_SEVERITIES,
  api,
  filterSecurityAlerts,
  formatSecurityAlertsCsv,
  formatUiError,
  resolveTotpSectionState,
  summarizeSecurityAlertsBySeverity,
  type SecurityAlertSeverityFilter,
} from '@/lib/client';
import { encodeTotpQrSvgPath } from '@/lib/totp-qr';
import type {
  SuspiciousActivityAlert,
  TotpSetupPayload,
  TotpStatus,
} from '@/lib/types';
import {
  CopyButton,
  Empty,
  Notice,
  QueryPanelState,
  SearchFilterField,
} from '@/components/ui';

export interface AccountSecurityPanelProps {
  /** Limite máximo de alertas recentes exibidos no painel (padrão: 10). */
  readonly alertsLimit?: number;
  /** Callback opcional acionado após alteração bem-sucedida do estado de 2FA. */
  readonly onSecurityMutated?: () => void | Promise<void>;
}

export type TotpBadgeStatus = 'loading' | 'error' | 'enabled' | 'disabled';

export type TotpBadgeState = {
  readonly status: TotpBadgeStatus;
  readonly label: string;
  readonly className: string;
};

export type TotpQueryStateSnapshot = {
  readonly isPending: boolean;
  readonly isError: boolean;
  readonly data?: Pick<TotpStatus, 'enabled'> | null;
};

function alertSeverityLabel(severity: SuspiciousActivityAlert['severity']) {
  if (severity === 'high') return 'Alta';
  if (severity === 'medium') return 'Média';
  return 'Baixa';
}

function alertSeverityClass(severity: SuspiciousActivityAlert['severity']) {
  if (severity === 'high') return 'credential-status rejected';
  if (severity === 'medium') return 'credential-status pending';
  return 'credential-status neutral';
}

/**
 * Resolve o estado do selo de 2FA de forma fail-closed:
 * enquanto a consulta estiver pendente, em erro ou sem dados válidos,
 * nunca declara "2FA inativo" nem "2FA ativo".
 */
export function resolveTotpBadgeState(query: TotpQueryStateSnapshot): TotpBadgeState {
  if (query.isPending) {
    return {
      status: 'loading',
      label: 'Verificando 2FA…',
      className: 'credential-status neutral',
    };
  }
  if (query.isError || !query.data || typeof query.data.enabled !== 'boolean') {
    return {
      status: 'error',
      label: 'Status 2FA indisponível',
      className: 'credential-status rejected',
    };
  }
  if (query.data.enabled) {
    return {
      status: 'enabled',
      label: '2FA ativo',
      className: 'credential-status active',
    };
  }
  return {
    status: 'disabled',
    label: '2FA inativo',
    className: 'credential-status neutral',
  };
}

export function AccountSecurityPanel({
  alertsLimit = 10,
  onSecurityMutated,
}: AccountSecurityPanelProps = {}) {
  const client = useQueryClient();
  const effectiveAlertsLimit =
    Number.isInteger(alertsLimit) && alertsLimit > 0 ? alertsLimit : 10;

  const totpStatus = useQuery({
    queryKey: ['security-totp'],
    queryFn: () => api<TotpStatus>('security/totp'),
  });
  const securityAlerts = useQuery({
    queryKey: ['security-alerts', effectiveAlertsLimit],
    queryFn: () =>
      api<{ alerts: SuspiciousActivityAlert[] }>(
        `security/alerts?limit=${effectiveAlertsLimit}`,
      ),
  });

  const [totpSetup, setTotpSetup] = useState<TotpSetupPayload | null>(null);
  const [totpCodeInput, setTotpCodeInput] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [securityBusy, setSecurityBusy] = useState(false);
  const [securityError, setSecurityError] = useState('');
  const [securitySuccess, setSecuritySuccess] = useState('');
  const [alertQuery, setAlertQuery] = useState('');
  const [alertSeverity, setAlertSeverity] = useState<SecurityAlertSeverityFilter>('all');
  const [alertsExportStatus, setAlertsExportStatus] = useState('');

  const allAlerts = securityAlerts.data?.alerts ?? [];
  const alertSeveritySummary = summarizeSecurityAlertsBySeverity(allAlerts);
  const filteredAlerts = filterSecurityAlerts(allAlerts, {
    q: alertQuery,
    severity: alertSeverity,
  });
  const hasActiveAlertFilters = alertQuery.trim().length > 0 || alertSeverity !== 'all';

  function clearAlertFilters() {
    setAlertQuery('');
    setAlertSeverity('all');
  }

  function handleExportAlertsCsv() {
    if (filteredAlerts.length === 0) return;
    const csv = formatSecurityAlertsCsv(filteredAlerts);
    const stamp = new Date().toISOString().slice(0, 10);
    const downloaded = triggerBlobDownload(
      `\uFEFF${csv}`,
      'text/csv;charset=utf-8;',
      `alertas-seguranca-${stamp}.csv`,
    );
    if (downloaded) {
      setAlertsExportStatus(
        `CSV exportado com ${filteredAlerts.length} ${filteredAlerts.length === 1 ? 'alerta' : 'alertas'}.`,
      );
    } else {
      setAlertsExportStatus('Não foi possível exportar o CSV de alertas neste ambiente.');
    }
  }

  const totpState = resolveTotpSectionState({
    isPending: totpStatus.isPending,
    error: totpStatus.error,
    enabled: totpStatus.data?.enabled,
  });
  const totpBadge = resolveTotpBadgeState({
    isPending: totpStatus.isPending,
    isError: Boolean(totpStatus.error),
    data: totpStatus.data,
  });
  const totpQr = totpSetup ? encodeTotpQrSvgPath(totpSetup.otpauthUri) : null;

  async function refreshSecurity() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['security-totp'] }),
      client.invalidateQueries({ queryKey: ['security-alerts'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
    ]);
    await onSecurityMutated?.();
  }

  async function startTotpSetup() {
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      const payload = await api<TotpSetupPayload>('security/totp/setup', {});
      setTotpSetup(payload);
      setTotpCodeInput('');
      setSecuritySuccess(
        'Segredo 2FA (TOTP) gerado. Cadastre-o no seu aplicativo autenticador e informe o código para ativar.',
      );
      await refreshSecurity();
    } catch (err) {
      setSecurityError(
        formatUiError(err, 'Não foi possível iniciar a configuração do 2FA. Tente novamente.'),
      );
    } finally {
      setSecurityBusy(false);
    }
  }

  async function enableTotp(event: FormEvent) {
    event.preventDefault();
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      await api<TotpStatus>('security/totp/enable', { code: totpCodeInput });
      setTotpSetup(null);
      setTotpCodeInput('');
      setSecuritySuccess('Autenticação em dois fatores (2FA TOTP) ativada com sucesso.');
      await refreshSecurity();
    } catch (err) {
      setSecurityError(formatUiError(err, 'Não foi possível ativar o 2FA. Tente novamente.'));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleDisableTotp(event: FormEvent) {
    event.preventDefault();
    setSecurityBusy(true);
    setSecurityError('');
    setSecuritySuccess('');
    try {
      await api<TotpStatus>('security/totp/disable', { code: totpDisableCode });
      setTotpDisableCode('');
      setSecuritySuccess('Autenticação em dois fatores (2FA TOTP) desativada.');
      await refreshSecurity();
    } catch (err) {
      setSecurityError(formatUiError(err, 'Não foi possível desativar o 2FA. Tente novamente.'));
    } finally {
      setSecurityBusy(false);
    }
  }

  return (
    <section className="panel" aria-labelledby="security-2fa-heading">
      <div className="directory-header">
        <div className="directory-title-group">
          <h2 id="security-2fa-heading">Segurança da conta · 2FA (TOTP) e alertas de login</h2>
          <span className={totpBadge.className} data-totp-badge-status={totpBadge.status}>
            <ShieldCheck size={13} aria-hidden="true" />
            {totpBadge.label}
          </span>
        </div>
      </div>
      <p className="page-description">
        Proteja seu acesso com verificação em dois fatores compatível com RFC 6238 (HMAC-SHA1/SHA256)
        e acompanhe alertas automáticos de tentativas suspeitas de login.
      </p>
      {securityError ? <Notice error>{securityError}</Notice> : null}
      {securitySuccess ? <Notice>{securitySuccess}</Notice> : null}

      <QueryPanelState
        isPending={totpStatus.isPending}
        isError={Boolean(totpStatus.error) || !totpStatus.data}
        error={totpStatus.error}
        errorMessage="Não foi possível carregar o status do 2FA (TOTP)."
        onRetry={() => void totpStatus.refetch()}
        retryDisabled={totpStatus.isFetching}
      >
        {totpState === 'enabled' && totpStatus.data ? (
          <form onSubmit={handleDisableTotp} className="totp-stack">
              <p>
                2FA (TOTP) ativo · algoritmo <strong>{totpStatus.data.algorithm}</strong> ·{' '}
                {totpStatus.data.digits} dígitos · intervalo de {totpStatus.data.period}s.
              </p>
              <label htmlFor="totp-disable-code">
                Código TOTP atual para desativar 2FA
                <input
                  id="totp-disable-code"
                  name="totpDisableCode"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={8}
                  required
                  disabled={securityBusy}
                  value={totpDisableCode}
                  onChange={event => setTotpDisableCode(event.target.value)}
                  placeholder="000000"
                />
              </label>
              <div>
                <button type="submit" className="button secondary" disabled={securityBusy}>
                  {securityBusy ? 'Desativando…' : 'Desativar 2FA'}
                </button>
              </div>
          </form>
        ) : totpState === 'disabled' ? (
          <div className="totp-stack">
              {!totpSetup ? (
                <div>
                  <button
                    type="button"
                    className="button"
                    disabled={securityBusy}
                    onClick={startTotpSetup}
                  >
                    <ShieldCheck size={16} aria-hidden="true" />
                    {securityBusy ? 'Gerando segredo…' : 'Configurar 2FA (TOTP)'}
                  </button>
                </div>
              ) : (
                <form onSubmit={enableTotp} className="totp-stack">
                  {totpQr?.ok ? (
                    <div className="totp-qr-block">
                      <p>
                        <strong>Escaneie o QR code no aplicativo autenticador:</strong>
                      </p>
                      <div className="totp-qr-frame">
                        <svg
                          className="totp-qr-svg"
                          role="img"
                          aria-label="QR code para configuração 2FA (TOTP)"
                          viewBox={`0 0 ${totpQr.viewBoxSize} ${totpQr.viewBoxSize}`}
                          shapeRendering="crispEdges"
                        >
                          <rect
                            className="totp-qr-bg"
                            x={0}
                            y={0}
                            width={totpQr.viewBoxSize}
                            height={totpQr.viewBoxSize}
                          />
                          <path className="totp-qr-modules" d={totpQr.pathData} />
                        </svg>
                      </div>
                      <p className="field-hint">
                        Gerado localmente no navegador, sem chamadas externas. Se preferir, copie a
                        chave Base32 ou a URI abaixo.
                      </p>
                    </div>
                  ) : (
                    <Notice error>
                      {totpQr?.reason === 'payload_too_long'
                        ? 'Não foi possível gerar o QR code local porque a URI otpauth:// excede o limite de 512 bytes. Utilize a chave secreta Base32 ou a URI abaixo para configurar manualmente.'
                        : 'Não foi possível gerar o QR code local porque a URI otpauth:// recebida é inválida. Utilize a chave secreta Base32 abaixo ou reinicie a configuração.'}
                    </Notice>
                  )}
                  <div>
                    <p>
                      <strong>Chave secreta Base32 (exibida apenas uma vez):</strong>
                    </p>
                    <div className="totp-code-row">
                      <code className="totp-secret-code">{totpSetup.secret}</code>
                      <CopyButton
                        value={totpSetup.secret}
                        label="Copiar segredo Base32"
                        copiedLabel="Segredo copiado"
                        copiedAnnouncement="Segredo Base32 copiado para a área de transferência."
                        failedAnnouncement="Não foi possível copiar o segredo Base32. Confira a permissão do navegador."
                        onCopyError={() =>
                          setSecurityError(
                            'Não foi possível copiar o segredo Base32. Confira a permissão do navegador.',
                          )
                        }
                      />
                    </div>
                  </div>
                  <div>
                    <p>
                      <strong>URI otpauth:// para aplicativo autenticador:</strong>
                    </p>
                    <div className="totp-code-row">
                      <code className="totp-secret-code">{totpSetup.otpauthUri}</code>
                      <CopyButton
                        value={totpSetup.otpauthUri}
                        label="Copiar URI otpauth"
                        copiedLabel="URI copiada"
                        copiedAnnouncement="URI otpauth copiada para a área de transferência."
                        failedAnnouncement="Não foi possível copiar a URI otpauth. Confira a permissão do navegador."
                        onCopyError={() =>
                          setSecurityError(
                            'Não foi possível copiar a URI otpauth. Confira a permissão do navegador.',
                          )
                        }
                      />
                    </div>
                  </div>
                  <label htmlFor="totp-confirm-code">
                    Código de confirmação do aplicativo autenticador
                    <input
                      id="totp-confirm-code"
                      name="totpConfirmCode"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={8}
                      required
                      disabled={securityBusy}
                      value={totpCodeInput}
                      onChange={event => setTotpCodeInput(event.target.value)}
                      placeholder="000000"
                    />
                  </label>
                  <div className="totp-actions-row">
                    <button type="submit" className="button" disabled={securityBusy}>
                      {securityBusy ? 'Validando…' : 'Confirmar e ativar 2FA'}
                    </button>
                    <button
                      type="button"
                      className="button secondary"
                      disabled={securityBusy}
                      onClick={() => {
                        setTotpSetup(null);
                        setTotpCodeInput('');
                      }}
                    >
                      Cancelar
                    </button>
                  </div>
                </form>
              )}
            </div>
        ) : null}
      </QueryPanelState>

      <div className="totp-stack">
        <h3>Alertas recentes de login e atividade suspeita</h3>
        <QueryPanelState
          isPending={securityAlerts.isPending}
          isError={Boolean(securityAlerts.error)}
          error={securityAlerts.error}
          errorMessage="Não foi possível carregar os alertas de segurança."
          onRetry={() => void securityAlerts.refetch()}
          retryDisabled={securityAlerts.isFetching}
        >
          {allAlerts.length ? (
            <>
              <div
                className="api-tokens-toolbar"
                role="search"
                aria-label="Filtrar alertas de segurança"
              >
                <div className="api-tokens-toolbar-controls">
                  <SearchFilterField
                    id="security-alerts-search"
                    name="securityAlertsSearch"
                    className="api-tokens-search"
                    value={alertQuery}
                    onChange={setAlertQuery}
                    placeholder="Buscar por evento, descrição, IP ou origem"
                    ariaLabel="Buscar alertas de segurança"
                    clearLabel="Limpar busca de alertas"
                    searchIconSize={16}
                    clearIconSize={15}
                  />
                  <label className="api-tokens-filter-field">
                    <span className="api-tokens-filter-label">Severidade</span>
                    <select
                      aria-label="Filtrar alertas por severidade"
                      value={alertSeverity}
                      onChange={event => {
                        const value = event.target.value;
                        const isClosedSeverity = (
                          SECURITY_ALERT_SEVERITIES as readonly string[]
                        ).includes(value);
                        setAlertSeverity(
                          isClosedSeverity ? (value as SecurityAlertSeverityFilter) : 'all',
                        );
                      }}
                    >
                      <option value="all">Todas ({alertSeveritySummary.total})</option>
                      <option value="high">Alta ({alertSeveritySummary.high})</option>
                      <option value="medium">Média ({alertSeveritySummary.medium})</option>
                      <option value="low">Baixa ({alertSeveritySummary.low})</option>
                    </select>
                  </label>
                  {hasActiveAlertFilters ? (
                    <button
                      type="button"
                      className="button secondary api-tokens-clear-btn"
                      onClick={clearAlertFilters}
                    >
                      Limpar filtros
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="button secondary api-tokens-clear-btn"
                    disabled={filteredAlerts.length === 0}
                    onClick={handleExportAlertsCsv}
                  >
                    <Download size={14} aria-hidden="true" />
                    Exportar CSV
                  </button>
                </div>
                <span className="api-tokens-filter-count" aria-live="polite">
                  Exibindo {filteredAlerts.length} de {allAlerts.length}{' '}
                  {allAlerts.length === 1 ? 'alerta' : 'alertas'}
                </span>
              </div>
              <p className="field-hint" role="status" aria-live="polite">
                {alertsExportStatus}
              </p>
              {filteredAlerts.length === 0 ? (
                <div className="api-tokens-filtered-empty">
                  <Empty title="Nenhum alerta corresponde aos filtros">
                    <p>
                      Ajuste a busca textual ou a severidade selecionada para visualizar outros
                      alertas de segurança.
                    </p>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={clearAlertFilters}
                    >
                      Limpar filtros
                    </button>
                  </Empty>
                </div>
              ) : (
                <div className="table-wrap directory-table-wrap">
                  <table className="directory-table">
                    <thead>
                      <tr>
                        <th scope="col">Evento</th>
                        <th scope="col">Severidade</th>
                        <th scope="col">Descrição</th>
                        <th scope="col">Origem / IP</th>
                        <th scope="col">Data</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAlerts.map(alert => {
                        const kindLabel = SECURITY_ALERT_KIND_LABELS[alert.kind] || alert.kind;
                        const sourceValue = alert.ip || alert.origin;
                        return (
                          <tr key={alert.id}>
                            <td>{kindLabel}</td>
                            <td>
                              <span className={alertSeverityClass(alert.severity)}>
                                {alertSeverityLabel(alert.severity)}
                              </span>
                            </td>
                            <td>{alert.message}</td>
                            <td>
                              {sourceValue ? (
                                <span className="nonce-id-cell">
                                  <code>{sourceValue}</code>
                                  <CopyButton
                                    value={sourceValue}
                                    ariaLabel={`Copiar origem/IP do alerta ${kindLabel} (${sourceValue})`}
                                    title="Copiar origem/IP"
                                    copiedAnnouncement={`Origem/IP ${sourceValue} copiada para a área de transferência.`}
                                    failedAnnouncement="Não foi possível copiar a origem/IP. Confira a permissão do navegador."
                                    className="nonce-copy-btn"
                                    iconSize={13}
                                    onCopyError={() =>
                                      setSecurityError(
                                        'Não foi possível copiar a origem/IP. Confira a permissão do navegador.',
                                      )
                                    }
                                  />
                                </span>
                              ) : (
                                '–'
                              )}
                            </td>
                            <td>
                              {new Date(alert.detectedAt).toLocaleString('pt-BR', {
                                day: '2-digit',
                                month: '2-digit',
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          ) : (
            <Empty title="Nenhuma atividade suspeita registrada">
              Falhas consecutivas, tentativas de reutilização de código 2FA e acessos de novos
              dispositivos aparecerão aqui.
            </Empty>
          )}
        </QueryPanelState>
      </div>
    </section>
  );
}
