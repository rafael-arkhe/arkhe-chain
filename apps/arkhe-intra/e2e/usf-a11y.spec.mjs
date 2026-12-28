import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect } from '@playwright/test';
import { loginAs } from './helpers.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const WCAG22_AA_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

function loadAxeBuilder() {
  const candidates = [
    createRequire(import.meta.url),
    createRequire(resolve(__dirname, '../../arkhe-enterprise/package.json')),
  ];
  for (const req of candidates) {
    try {
      const mod = req('@axe-core/playwright');
      return mod.default ?? mod.AxeBuilder ?? mod;
    } catch {
      // tenta próximo candidato
    }
  }
  throw new Error(
    'Não foi possível resolver @axe-core/playwright para a suíte WCAG 2.2 AA de /usf.',
  );
}

const AxeBuilder = loadAxeBuilder();

async function assertNoWcag22AaViolations(page, contextLabel) {
  const results = await new AxeBuilder({ page }).withTags(WCAG22_AA_TAGS).analyze();
  const violations = results.violations ?? [];
  const summary = violations
    .map(v => {
      const targets = (v.nodes ?? [])
        .slice(0, 3)
        .map(node => (Array.isArray(node.target) ? node.target.join(' ') : String(node.target)))
        .join(', ');
      return `- [${v.impact ?? 'unknown'}] ${v.id}: ${v.help} (${targets})`;
    })
    .join('\n');
  expect(
    violations,
    `axe-core WCAG 2.2 AA encontrou ${violations.length} violação(ões) em "${contextLabel}":\n${summary}`,
  ).toEqual([]);
}

test.describe('USF P7 (/usf) — acessibilidade axe-core WCAG 2.2 AA em modais e ações de exportação', () => {
  test('visão inicial, barra normativa, ação de exportação JSON e modais do Workspace cumprem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    await expect(page.getByRole('heading', { name: /USF P7 · Unified Studio/i })).toBeVisible();
    await expect(page.getByText('Sem autoridade de segurança').first()).toBeVisible();
    await expect(page.getByText(/Freeze Gate:\s*NOT_AUTHORIZED/i).first()).toBeVisible();
    await expect(page.getByText(/ORIGINAL_RC4_SOURCE_127ED848:\s*NOT_RECOVERED/i).first()).toBeVisible();
    await expect(
      page.getByRole('heading', { name: /Telemetria Viva · Matriz AC-01\.\.AC-16/i }),
    ).toBeVisible();
    await expect(page.getByText(/INDISPONIVEL_FAIL_CLOSED/i).first()).toBeVisible();

    const copyAuditBtn = page.getByRole('button', {
      name: /Copiar pacote de auditoria USF P7 \(JSON\)/i,
    });
    await expect(copyAuditBtn).toBeVisible();

    await assertNoWcag22AaViolations(page, '/usf (workspace + exportação de auditoria)');

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-studio-baseline.png', fullPage: false });
    }

    // Modal: Contrato v0.2 (SlideOverDialog)
    const contractTrigger = page.getByRole('button', { name: /Contrato v0\.2/i });
    await contractTrigger.click();
    const contractDialog = page.getByRole('dialog');
    await expect(contractDialog).toBeVisible();
    await expect(contractDialog).toContainText('Sem autoridade de segurança');
    await expect(contractDialog).toContainText('NOT_AUTHORIZED');
    await assertNoWcag22AaViolations(page, '/usf modal Contrato v0.2');
    await page.keyboard.press('Escape');
    await expect(contractDialog).toHaveCount(0);

    // Modal: Nova execução isolada (SlideOverDialog com formulário)
    const execTrigger = page.getByRole('button', { name: /Nova execução isolada/i });
    await execTrigger.click();
    const execDialog = page.getByRole('dialog');
    await expect(execDialog).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal Nova execução isolada');
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-studio-modal.png', fullPage: false });
    }
    await page.keyboard.press('Escape');
    await expect(execDialog).toHaveCount(0);
  });

  test('modais de Conformidade (Freeze Gate e Prévia ConformanceReport) e cópia JSON cumprem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');
    await page.goto('/usf?view=conformance');

    await expect(page.getByRole('heading', { name: /Executor de Conformidade/i })).toBeVisible();

    // Modal: Critérios de Congelamento (Freeze Gate)
    await page.getByRole('button', { name: /Freeze Gate/i }).first().click();
    const freezeDialog = page.getByRole('dialog');
    await expect(freezeDialog).toBeVisible();
    await expect(freezeDialog).toContainText('NOT_AUTHORIZED');
    await expect(freezeDialog).toContainText('Sem autoridade de segurança');
    await assertNoWcag22AaViolations(page, '/usf modal Critérios de Congelamento (Freeze Gate)');
    await page.keyboard.press('Escape');
    await expect(freezeDialog).toHaveCount(0);

    // Modal: Prévia ConformanceReport (4.9) + botão Copiar JSON
    await page.getByRole('button', { name: /ConformanceReport/i }).first().click();
    const reportDialog = page.getByRole('dialog');
    await expect(reportDialog).toBeVisible();
    await expect(reportDialog.getByRole('button', { name: /Copiar JSON/i })).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal Prévia ConformanceReport (4.9)');
    await page.keyboard.press('Escape');
    await expect(reportDialog).toHaveCount(0);
  });

  test('revisão XCF (Exportar JSON, modal de testes derivados e ArkheDrawer) e ConfirmDialog de Execução cumprem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');
    await page.goto('/usf?view=xcf');

    const exportJsonBtn = page.getByRole('button', { name: /Exportar JSON/i });
    await expect(exportJsonBtn).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf?view=xcf (ações de exportação)');

    // Modal: Cobertura de Testes Derivados (XCF) + Copiar resumo JSON
    await page.getByRole('button', { name: /Testes Derivados/i }).first().click();
    const xcfTestsDialog = page.getByRole('dialog');
    await expect(xcfTestsDialog).toBeVisible();
    await expect(xcfTestsDialog.getByRole('button', { name: /Copiar resumo JSON/i })).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal Cobertura de Testes Derivados (XCF)');
    await page.keyboard.press('Escape');
    await expect(xcfTestsDialog).toHaveCount(0);

    // Drawer: Inspeção de achado XCF (ArkheDrawer)
    const inspectXcfBtn = page.getByRole('button', { name: /Inspecionar/i }).first();
    await inspectXcfBtn.click();
    const xcfDrawer = page.locator('dialog.usf-drawer[open], [role="dialog"].usf-drawer');
    await expect(xcfDrawer).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf ArkheDrawer Inspeção XCF');
    await page.keyboard.press('Escape');
    await expect(xcfDrawer).toHaveCount(0);

    // ConfirmDialog: Simular tentativa de escape (FS-CONF-001) na visão Execução
    await page.goto('/usf?view=execution');
    await page.getByRole('button', { name: /Simular Violação \(FS-CONF-001\)/i }).first().click();
    const confirmDialog = page.getByRole('dialog');
    await expect(confirmDialog).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf ConfirmDialog FS-CONF-001');
    await page.keyboard.press('Escape');
    await expect(confirmDialog).toHaveCount(0);
  });

  test('UsfSubTabs: navegação por teclado (ArrowRight/ArrowLeft/Home/End), roving tabIndex, aria-controls/tabpanel e WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');
    await page.goto('/usf?view=policy');

    const tablist = page.getByRole('tablist', { name: /Abas do Policy & Mount Manager/i });
    await expect(tablist).toBeVisible();

    const tabs = tablist.getByRole('tab');
    await expect(tabs).toHaveCount(4);

    // Estado inicial: aba 0 ativa com tabIndex=0, demais com tabIndex=-1
    const firstTab = tabs.nth(0);
    const secondTab = tabs.nth(1);
    const lastTab = tabs.nth(3);

    await expect(firstTab).toHaveAttribute('aria-selected', 'true');
    await expect(firstTab).toHaveAttribute('tabindex', '0');
    await expect(secondTab).toHaveAttribute('aria-selected', 'false');
    await expect(secondTab).toHaveAttribute('tabindex', '-1');
    await expect(lastTab).toHaveAttribute('tabindex', '-1');

    const firstControls = await firstTab.getAttribute('aria-controls');
    const firstId = await firstTab.getAttribute('id');
    expect(firstControls).toBeTruthy();
    expect(firstId).toBeTruthy();

    const firstPanel = page.locator(`#${firstControls}`);
    await expect(firstPanel).toHaveAttribute('role', 'tabpanel');
    await expect(firstPanel).toHaveAttribute('aria-labelledby', firstId);

    // ArrowRight move foco e ativa aba 1
    await firstTab.focus();
    await page.keyboard.press('ArrowRight');
    await expect(secondTab).toBeFocused();
    await expect(secondTab).toHaveAttribute('aria-selected', 'true');
    await expect(secondTab).toHaveAttribute('tabindex', '0');
    await expect(firstTab).toHaveAttribute('tabindex', '-1');

    const secondControls = await secondTab.getAttribute('aria-controls');
    const secondId = await secondTab.getAttribute('id');
    expect(secondControls).toBeTruthy();
    expect(secondId).toBeTruthy();
    await expect(page.locator(`#${secondControls}`)).toHaveAttribute('role', 'tabpanel');
    await expect(page.locator(`#${secondControls}`)).toHaveAttribute('aria-labelledby', secondId);

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-subtabs-focus.png', fullPage: false });
    }

    // End salta para última aba (index 3)
    await page.keyboard.press('End');
    await expect(lastTab).toBeFocused();
    await expect(lastTab).toHaveAttribute('aria-selected', 'true');
    await expect(lastTab).toHaveAttribute('tabindex', '0');

    // ArrowLeft volta para aba 2
    await page.keyboard.press('ArrowLeft');
    await expect(tabs.nth(2)).toBeFocused();
    await expect(tabs.nth(2)).toHaveAttribute('aria-selected', 'true');

    // Home retorna para primeira aba (index 0)
    await page.keyboard.press('Home');
    await expect(firstTab).toBeFocused();
    await expect(firstTab).toHaveAttribute('aria-selected', 'true');
    await expect(firstTab).toHaveAttribute('tabindex', '0');

    await assertNoWcag22AaViolations(page, '/usf?view=policy (UsfSubTabs teclado + tabpanel)');

    // Verifica também outra visão migrada (/usf?view=conformance) com axe-core
    await page.goto('/usf?view=conformance');
    const confTablist = page.getByRole('tablist', { name: /Abas do Executor de Conformidade/i });
    const confTabs = confTablist.getByRole('tab');
    await expect(confTabs).toHaveCount(3);
    await confTabs.nth(0).focus();
    await page.keyboard.press('ArrowRight');
    await expect(confTabs.nth(1)).toBeFocused();
    await expect(confTabs.nth(1)).toHaveAttribute('aria-selected', 'true');
    await assertNoWcag22AaViolations(page, '/usf?view=conformance (UsfSubTabs teclado + tabpanel)');
  });

  test('sub-hub AGI (4 visões em Radix Tabs e 4 modais fail-closed) cumpre WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    const agiSection = page.getByRole('region', { name: /USF P7 · AGI Studio/i });
    await expect(agiSection).toBeVisible();

    // 4 visões AGI via @radix-ui/react-tabs
    const agiTabs = [
      { label: /AGI 1\. Cognição & Memória/i, heading: /Cognição & Memória/i, slug: 'cognition' },
      { label: /AGI 2\. Execução & Contenção/i, heading: /Execução & Contenção Fail-Closed/i, slug: 'containment' },
      { label: /AGI 3\. Avaliação F1-F6 & Provas/i, heading: /Avaliação F1-F6, Calibração & Provas Formais/i, slug: 'evaluation' },
      { label: /AGI 4\. Governança ASI L7-L10/i, heading: /Governança ASI L7-L10, ModelRegistry & Federação/i, slug: 'governance' },
    ];

    for (const tab of agiTabs) {
      await agiSection.getByRole('tab', { name: tab.label }).click();
      await expect(agiSection.getByRole('heading', { name: tab.heading })).toBeVisible();
      await assertNoWcag22AaViolations(page, `/usf AGI tab ${tab.slug}`);
    }

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await agiSection.scrollIntoViewIfNeeded();
      await page.screenshot({ path: '/tmp/usf-agi-studio.png', fullPage: false });
    }

    // Modal 1: agi-dispatch-action (validação inline fail-closed + Escape)
    const dispatchBtn = agiSection.getByRole('button', { name: /Despachar Ação AGI/i });
    await dispatchBtn.click();
    const dispatchDialog = page.locator('#agi-dispatch-action');
    await expect(dispatchDialog).toBeVisible();
    await dispatchDialog.getByRole('button', { name: /Validar e Despachar/i }).click();
    await expect(dispatchDialog.getByRole('alert')).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-dispatch-action');
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-agi-modal-dispatch.png', fullPage: false });
    }
    await page.keyboard.press('Escape');
    await expect(dispatchDialog).toHaveCount(0);

    // Modal 2: agi-containment-control (motivo obrigatório + Escape)
    const containmentBtn = agiSection.getByRole('button', { name: /Controle de Contenção/i });
    await containmentBtn.click();
    const containmentDialog = page.locator('#agi-containment-control');
    await expect(containmentDialog).toBeVisible();
    await containmentDialog.getByRole('button', { name: /Executar Contenção/i }).click();
    await expect(containmentDialog.getByRole('alert')).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-containment-control');
    await page.keyboard.press('Escape');
    await expect(containmentDialog).toHaveCount(0);

    // Modal 3: agi-evidence-inspector (CopyButton + aria-live="polite" + Escape)
    const evidenceBtn = agiSection.getByRole('button', { name: /Inspetor de Evidência/i });
    await evidenceBtn.click();
    const evidenceDialog = page.locator('#agi-evidence-inspector');
    await expect(evidenceDialog).toBeVisible();
    await expect(evidenceDialog.getByRole('button', { name: /Copiar recibo JCS/i })).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-evidence-inspector');
    await page.keyboard.press('Escape');
    await expect(evidenceDialog).toHaveCount(0);

    // Modal 4: agi-model-promotion (bloqueio Freeze Gate + Escape)
    const promotionBtn = agiSection.getByRole('button', { name: /Promoção no ModelRegistry/i });
    await promotionBtn.click();
    const promotionDialog = page.locator('#agi-model-promotion');
    await expect(promotionDialog).toBeVisible();
    await promotionDialog.getByRole('button', { name: /Validar Proposta/i }).click();
    await expect(promotionDialog.getByRole('alert')).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-model-promotion');
    await page.keyboard.press('Escape');
    await expect(promotionDialog).toHaveCount(0);
  });
});
