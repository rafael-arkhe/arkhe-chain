import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

/**
 * Carrega funções puras dos módulos TypeScript para testes diretos em Node
 * sem exigir transpilação extra.
 */
function loadPureFunction(relativePath, name, jsSignature) {
  const source = readFileSync(join(root, relativePath), 'utf8');
  const pattern = new RegExp(`export function ${name}\\([\\s\\S]*?\\n\\}`);
  const match = source.match(pattern);
  assert.ok(match, `${relativePath} deve exportar ${name}`);
  const body = match[0].replace(
    new RegExp(`^export function ${name}\\([\\s\\S]*?\\)\\s*:\\s*[^{]+\\{`),
    `return function ${name}(${jsSignature}) {`,
  );
  return new Function(body)();
}

test('resolveFocusTrapTarget cicla Tab e Shift+Tab dentro dos limites do contêiner', () => {
  const resolveFocusTrapTarget = loadPureFunction(
    'components/focus.ts',
    'resolveFocusTrapTarget',
    'currentIndex, shiftKey, count',
  );

  assert.equal(resolveFocusTrapTarget(0, false, 0), null);
  assert.equal(resolveFocusTrapTarget(-1, false, 3), 0);
  assert.equal(resolveFocusTrapTarget(-1, true, 3), 2);
  assert.equal(resolveFocusTrapTarget(0, true, 3), 2);
  assert.equal(resolveFocusTrapTarget(2, false, 3), 0);
  assert.equal(resolveFocusTrapTarget(1, false, 3), null);
  assert.equal(resolveFocusTrapTarget(1, true, 3), null);
});

test('resolveDrawerModalState promove drawer não modal a modal em viewports estreitos (< 1000px)', () => {
  const resolveDrawerModalState = loadPureFunction(
    'components/drawer.tsx',
    'resolveDrawerModalState',
    'mode, isNarrowViewport',
  );

  assert.deepEqual(resolveDrawerModalState('non-modal', false), {
    isModal: false,
    trapFocus: false,
    ariaModal: undefined,
  });
  assert.deepEqual(resolveDrawerModalState('non-modal', true), {
    isModal: true,
    trapFocus: true,
    ariaModal: 'true',
  });
  assert.deepEqual(resolveDrawerModalState('modal', false), {
    isModal: true,
    trapFocus: true,
    ariaModal: 'true',
  });
});

test('resolveNextLiveMessage deduplica mensagens repetidas de ciclos de polling', () => {
  const resolveNextLiveMessage = loadPureFunction(
    'components/live-status.tsx',
    'resolveNextLiveMessage',
    'previous, next',
  );

  assert.deepEqual(resolveNextLiveMessage('', 'Em execução'), {
    changed: true,
    value: 'Em execução',
  });
  assert.deepEqual(resolveNextLiveMessage('Em execução', '  Em execução  '), {
    changed: false,
    value: 'Em execução',
  });
  assert.deepEqual(resolveNextLiveMessage('Em execução', 'Sandbox aprovado'), {
    changed: true,
    value: 'Sandbox aprovado',
  });
});

test('ArkheDrawer, LiveStatus e CopyButton são exportados pelo barrel components/ui.tsx com contratos ARIA completos', () => {
  const uiBarrel = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(uiBarrel.includes('ArkheDrawer'), 'ui.tsx deve exportar ArkheDrawer');
  assert.ok(uiBarrel.includes('canCloseArkheDrawer'), 'ui.tsx deve exportar canCloseArkheDrawer');
  assert.ok(uiBarrel.includes('LiveStatus'), 'ui.tsx deve exportar LiveStatus');
  assert.ok(uiBarrel.includes('CopyButton'), 'ui.tsx deve exportar CopyButton');
  assert.ok(uiBarrel.includes('useFocusTrap'), 'ui.tsx deve exportar useFocusTrap');
  assert.ok(uiBarrel.includes('useFocusRestoration'), 'ui.tsx deve exportar useFocusRestoration');

  const drawerSrc = readFileSync(join(root, 'components/drawer.tsx'), 'utf8');
  assert.ok(drawerSrc.includes('useFocusTrap'), 'ArkheDrawer deve usar useFocusTrap');
  assert.ok(drawerSrc.includes('useFocusRestoration'), 'ArkheDrawer deve usar useFocusRestoration');
  assert.ok(drawerSrc.includes("event.key !== 'Escape'"), 'ArkheDrawer deve fechar ao pressionar Escape');
  assert.ok(drawerSrc.includes('mobileModalBreakpoint = 1000'), 'ArkheDrawer deve promover a modal abaixo de 1000px');

  const liveStatusSrc = readFileSync(join(root, 'components/live-status.tsx'), 'utf8');
  assert.ok(liveStatusSrc.includes('role="status"'), 'LiveStatus deve renderizar role="status"');
  assert.ok(liveStatusSrc.includes('aria-live="polite"'), 'LiveStatus deve definir aria-live="polite"');
  assert.ok(liveStatusSrc.includes('aria-atomic="true"'), 'LiveStatus deve definir aria-atomic="true"');

  const copyButtonSrc = readFileSync(join(root, 'components/copy-button.tsx'), 'utf8');
  assert.ok(copyButtonSrc.includes('role="status"'), 'CopyButton deve manter região role="status" persistente');
  assert.ok(copyButtonSrc.includes('aria-live="polite"'), 'CopyButton deve anunciar educadamente');
  assert.ok(copyButtonSrc.includes('copyTextToClipboard'), 'CopyButton deve usar o helper canônico copyTextToClipboard');
});

test('equipe/page.tsx adota SlideOverDialog, botão nativo de membro, labels visíveis, estados ARIA e CopyButton', () => {
  const equipe = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  assert.equal(
    equipe.includes("window.addEventListener('keydown'"),
    false,
    'Listener manual de Escape na window deve ser removido',
  );
  assert.ok(equipe.includes('<SlideOverDialog'), 'equipe deve adotar SlideOverDialog');
  assert.equal(equipe.includes('<ArkheDrawer'), false, 'equipe não deve duplicar drawer com ArkheDrawer');
  assert.equal(
    equipe.includes('navigator.clipboard'),
    false,
    'equipe deve delegar cópia de área de transferência exclusivamente ao CopyButton',
  );
  const csvExportBlock = equipe.match(/async function handleExportMembersCsv\([\s\S]*?\n  \}/);
  assert.ok(csvExportBlock, 'equipe deve definir handleExportMembersCsv');
  const allAnnounceCalls = equipe.match(/\bannounce\(/g) ?? [];
  const csvAnnounceCalls = csvExportBlock[0].match(/\bannounce\(/g) ?? [];
  assert.ok(csvAnnounceCalls.length > 0, 'equipe deve anunciar resultado da exportação CSV via useAnnounce()');
  assert.equal(
    allAnnounceCalls.length,
    csvAnnounceCalls.length,
    'equipe deve restringir useAnnounce() à exportação CSV sem duplicar anúncios do CopyButton',
  );
  assert.ok(equipe.includes('className="equipe-member-trigger"'), 'Tabela de membros deve usar botão nativo');
  assert.ok(equipe.includes('aria-expanded={showBatchForm}'), 'Botão de lote deve expor aria-expanded');
  assert.ok(
    equipe.includes("aria-controls={showBatchForm ? 'equipe-batch-dialog' : undefined}"),
    'Botão de lote deve expor aria-controls',
  );
  assert.ok(equipe.includes('<label htmlFor={emailId}>'), 'Campo de e-mail em lote deve ter label visível');
  assert.ok(equipe.includes('<label htmlFor={roleId}>'), 'Campo de papel em lote deve ter label visível');
  assert.ok(equipe.includes('aria-pressed={visible}'), 'Botão de revelar código deve expor aria-pressed');
  assert.ok(equipe.includes('aria-pressed={selectedActivationId === row.id}'), 'Botões de ativação devem expor aria-pressed');
  assert.ok(equipe.includes('<CopyButton'), 'equipe deve adotar CopyButton');
});

test('account-management, bancada, desenvolvimento, shell e development.css aplicam os primitivos consolidados e contraste', () => {
  const accountMgmt = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assert.ok(accountMgmt.includes('<SlideOverDialog'), 'account-management deve adotar SlideOverDialog');
  assert.equal(accountMgmt.includes('<ArkheDrawer'), false, 'account-management não deve usar ArkheDrawer');
  assert.ok(accountMgmt.includes('<CopyButton'), 'account-management deve adotar CopyButton');
  assert.equal(
    accountMgmt.includes('useAnnounce'),
    false,
    'account-management não deve duplicar anúncios do CopyButton com useAnnounce',
  );

  const bancada = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  assert.ok(
    bancada.includes("import { redirect } from 'next/navigation'"),
    'bancada deve redirecionar no servidor para /desenvolvimento',
  );
  assert.match(
    bancada,
    /redirect\(\s*buildBancadaRedirectUrl\(/,
    'bancada deve delegar para /desenvolvimento via buildBancadaRedirectUrl',
  );
  assert.equal(bancada.includes('useAnnounce'), false, 'bancada não deve usar useAnnounce em rota de redirect');

  const desenvolvimento = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.ok(desenvolvimento.includes('<LiveStatus'), 'desenvolvimento deve adotar LiveStatus');
  assert.equal(
    desenvolvimento.includes('useAnnounce'),
    false,
    'desenvolvimento não deve duplicar LiveStatus com useAnnounce',
  );

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shell.includes('<LiveStatus'), 'shell deve adotar LiveStatus no status-banner');
  assert.equal(shell.includes('useAnnounce'), false, 'shell não deve duplicar LiveStatus com useAnnounce');
  assert.ok(shell.includes('@radix-ui/react-dialog'), 'shell deve manter Radix Dialog no drawer mobile');

  const devCss = readFileSync(join(root, 'app/development.css'), 'utf8');
  assert.match(
    devCss,
    /\.nav-section\{[^}]*color:var\(--arkhe-sidebar-muted\)/,
    'development.css deve estilizar .nav-section com --arkhe-sidebar-muted',
  );
});

test('canCloseArkheDrawer bloqueia fechamento enquanto busy está ativo', () => {
  const canCloseArkheDrawer = loadPureFunction(
    'components/drawer.tsx',
    'canCloseArkheDrawer',
    'busy',
  );

  assert.equal(canCloseArkheDrawer(), true);
  assert.equal(canCloseArkheDrawer(undefined), true);
  assert.equal(canCloseArkheDrawer(false), true);
  assert.equal(canCloseArkheDrawer(true), false);

  const drawerSrc = readFileSync(join(root, 'components/drawer.tsx'), 'utf8');
  assert.ok(
    drawerSrc.includes('readonly busy?: boolean'),
    'ArkheDrawerProps deve declarar readonly busy?: boolean',
  );
  assert.match(
    drawerSrc,
    /'aria-busy':\s*busy\s*\?\s*(?:'true'|\('true' as const\))\s*:\s*undefined/,
    'ArkheDrawer deve expor aria-busy quando busy estiver ativo',
  );
  assert.equal(
    drawerSrc.includes('onEscape: () => onCloseRef.current()'),
    false,
    'useFocusTrap não deve chamar onCloseRef.current() incondicionalmente no Escape',
  );
  const canCloseMatches = drawerSrc.match(/canCloseArkheDrawer\(/g) ?? [];
  assert.ok(
    canCloseMatches.length >= 2,
    'ArkheDrawer deve consultar canCloseArkheDrawer no useFocusTrap e no listener keydown não-modal',
  );
});

test('auditoria/page.tsx passa busy ao ArkheDrawer e desabilita fechar, inputs PEM e retry durante mutações', () => {
  const auditoria = readFileSync(join(root, 'app/auditoria/page.tsx'), 'utf8');

  assert.match(
    auditoria,
    /const\s+\[retryingJobId,\s*setRetryingJobId\]\s*=\s*useState<string\s*\|\s*null>\(null\)/,
    'auditoria/page.tsx deve manter estado retryingJobId',
  );
  const retryBlock = auditoria.match(/async function handleRetryJob\([\s\S]*?\n  \}/);
  assert.ok(retryBlock, 'auditoria/page.tsx deve definir handleRetryJob');
  assert.ok(
    retryBlock[0].includes('setRetryingJobId(jobId)') &&
      retryBlock[0].includes('finally') &&
      retryBlock[0].includes('setRetryingJobId(null)'),
    'handleRetryJob deve controlar retryingJobId com try/finally',
  );

  assert.match(
    auditoria,
    /const\s+drawerBusy\s*=\s*exportBusy\s*\|\|\s*signingJobId\s*!==\s*null\s*\|\|\s*retryingJobId\s*!==\s*null/,
    'auditoria/page.tsx deve derivar drawerBusy de exportBusy, signingJobId e retryingJobId',
  );
  assert.match(
    auditoria,
    /<ArkheDrawer[\s\S]*?busy=\{drawerBusy\}/,
    'ArkheDrawer em auditoria/page.tsx deve receber busy={drawerBusy}',
  );
  assert.equal(
    auditoria.includes('onClose={() => setDrawerOpen(false)}'),
    false,
    'ArkheDrawer não deve usar onClose incondicional sem checar drawerBusy',
  );
  assert.match(
    auditoria,
    /aria-label="Fechar painel"[\s\S]*?disabled=\{drawerBusy\}/,
    'Botão Fechar painel deve ficar desabilitado enquanto drawerBusy estiver ativo',
  );
  assert.match(
    auditoria,
    /<input[\s\S]*?type="file"[\s\S]*?disabled=\{exportBusy\}[\s\S]*?setGovernancePemFile/,
    'Input PEM de criação deve ficar desabilitado enquanto exportBusy estiver ativo',
  );
  assert.match(
    auditoria,
    /<input[\s\S]*?type="file"[\s\S]*?disabled=\{signingJobId === job\.id\}[\s\S]*?setManualPemFile/,
    'Input PEM manual deve ficar desabilitado enquanto signingJobId === job.id',
  );
  assert.match(
    auditoria,
    /disabled=\{retryingJobId === job\.id\}[\s\S]*?handleRetryJob\(job\.id\)[\s\S]*?Reenfileirando…/,
    'Botão Tentar novamente deve ficar desabilitado com rótulo Reenfileirando… enquanto retryingJobId === job.id',
  );
});

test('test_copy_button_standardizes_clipboard_failure_and_timer_cleanup', async () => {
  const {
    CLIPBOARD_UNAVAILABLE_ERROR,
    CLIPBOARD_WRITE_ERROR,
    copyTextToClipboard,
  } = await import('../lib/client.ts');

  // 1. Simula navigator.clipboard = undefined e writeText rejeitado sem rejeição não tratada
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  try {
    Object.defineProperty(globalThis, 'navigator', {
      value: { clipboard: undefined },
      configurable: true,
    });
    const unavailable = await copyTextToClipboard('valor-teste');
    assert.deepEqual(unavailable, { ok: false, error: CLIPBOARD_UNAVAILABLE_ERROR });

    Object.defineProperty(globalThis, 'navigator', {
      value: {
        clipboard: {
          async writeText() {
            throw new Error('NotAllowedError');
          },
        },
      },
      configurable: true,
    });
    const rejected = await copyTextToClipboard('valor-teste');
    assert.deepEqual(rejected, { ok: false, error: CLIPBOARD_WRITE_ERROR });
  } finally {
    if (originalNavigator) {
      Object.defineProperty(globalThis, 'navigator', originalNavigator);
    } else {
      delete globalThis.navigator;
    }
  }

  // 2. Contrato consumidor em components/copy-button.tsx
  const copyButtonSrc = readFileSync(join(root, 'components/copy-button.tsx'), 'utf8');
  assert.match(
    copyButtonSrc,
    /import\s*\{[^}]*\bcopyTextToClipboard\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'CopyButton deve importar copyTextToClipboard de @/lib/client',
  );
  assert.equal(
    copyButtonSrc.includes('navigator.clipboard'),
    false,
    'CopyButton não deve acessar navigator.clipboard diretamente',
  );
  assert.match(
    copyButtonSrc,
    /const\s+result\s*=\s*await\s+copyTextToClipboard\(\s*value\s*\);/,
    'CopyButton deve delegar cópia para copyTextToClipboard(value)',
  );
  assert.match(
    copyButtonSrc,
    /if\s*\(\s*result\.ok\s*\)[\s\S]*?setStatus\(\s*'copied'\s*\)[\s\S]*?else\s*\{[\s\S]*?setStatus\(\s*'failed'\s*\)[\s\S]*?setAnnouncement\(/,
    'CopyButton deve resetar status para failed e anunciar erro amigável em pt-BR quando result.ok for false',
  );
  assert.match(
    copyButtonSrc,
    /mountedRef\s*=\s*useRef\(\s*true\s*\)/,
    'CopyButton deve rastrear mountedRef para evitar atualização/timer após desmontagem',
  );
  assert.match(
    copyButtonSrc,
    /useEffect\(\(\)\s*=>\s*\{[\s\S]*?return\s*\(\)\s*=>\s*\{[\s\S]*?mountedRef\.current\s*=\s*false;[\s\S]*?clearTimeout\(\s*timerRef\.current\s*\)/,
    'CopyButton deve limpar timerRef.current e marcar mountedRef = false no useEffect de desmontagem',
  );
});
