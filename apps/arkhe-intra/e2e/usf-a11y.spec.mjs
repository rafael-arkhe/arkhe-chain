import AxeBuilder from '@axe-core/playwright';
import { test, expect } from '@playwright/test';
import { loginAs } from './helpers.mjs';

const WCAG22_AA_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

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

  test('6 sub-abas secundárias suportam ArrowRight/ArrowLeft/Home/End, tabIndex móvel, aria-controls -> tabpanel e axe-core WCAG 2.2 AA', async ({ page }) => {
    const subTabViews = [
      { view: 'execution', tablistName: 'Abas de inspeção de execução', expectedCount: 2 },
      { view: 'policy', tablistName: 'Abas do Policy & Mount Manager', expectedCount: 4 },
      { view: 'artifacts', tablistName: 'Abas de Artefatos e Evidências', expectedCount: 3 },
      { view: 'conformance', tablistName: 'Abas do Executor de Conformidade', expectedCount: 3 },
      { view: 'trust', tablistName: 'Abas de Trust e Identidade', expectedCount: 3 },
      { view: 'rpc', tablistName: 'Abas do Protocolo IPC/RPC', expectedCount: 3 },
    ];

    await loginAs(page, 'owner', '/usf');

    for (const { view, tablistName, expectedCount } of subTabViews) {
      await page.goto(`/usf?view=${view}`);

      const tablist = page.getByRole('tablist', { name: tablistName });
      await expect(tablist).toBeVisible();

      const tabs = tablist.getByRole('tab');
      await expect(tabs).toHaveCount(expectedCount);

      const assertActiveTabContract = async expectedIndex => {
        for (let i = 0; i < expectedCount; i += 1) {
          const tab = tabs.nth(i);
          if (i === expectedIndex) {
            await expect(tab).toHaveAttribute('aria-selected', 'true');
            await expect(tab).toHaveAttribute('tabindex', '0');
            const controlsId = await tab.getAttribute('aria-controls');
            expect(controlsId, `${tablistName}[${i}] deve declarar aria-controls`).toBeTruthy();
            const panel = page.locator(`[id="${controlsId}"][role="tabpanel"]`);
            await expect(panel).toBeVisible();
          } else {
            await expect(tab).toHaveAttribute('aria-selected', 'false');
            await expect(tab).toHaveAttribute('tabindex', '-1');
          }
        }
      };

      // Estado inicial: foca aba 0 para engajar o RovingFocusGroup do Radix Tabs
      await tabs.nth(0).focus();
      await assertActiveTabContract(0);
      await assertNoWcag22AaViolations(page, `/usf?view=${view} (${tablistName} — inicial)`);

      // Navega com ArrowRight -> aba 1
      await page.keyboard.press('ArrowRight');
      await assertActiveTabContract(1);
      await expect(tabs.nth(1)).toBeFocused();

      // End -> última aba
      await page.keyboard.press('End');
      await assertActiveTabContract(expectedCount - 1);
      await expect(tabs.nth(expectedCount - 1)).toBeFocused();

      // Home -> primeira aba
      await page.keyboard.press('Home');
      await assertActiveTabContract(0);
      await expect(tabs.nth(0)).toBeFocused();

      // ArrowLeft a partir da primeira aba -> envolve para última aba
      await page.keyboard.press('ArrowLeft');
      await assertActiveTabContract(expectedCount - 1);
      await expect(tabs.nth(expectedCount - 1)).toBeFocused();

      await assertNoWcag22AaViolations(page, `/usf?view=${view} (${tablistName} — última aba)`);

      if (process.env.ARKHE_SAVE_SCREENSHOTS === '1' && view === 'policy') {
        await page.screenshot({ path: '/tmp/usf-subtabs-policy-focus.png', fullPage: false });
      }
    }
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
      if (tab.slug === 'evaluation') {
        const auditPanel = agiSection.getByTestId('usf-audit-o06-panel');
        await expect(auditPanel).toBeVisible();
        await expect(auditPanel).toContainText('O-06 (48/48) · 12 Sinais AGITB · Xu-TGR · O-05');
        await expect(auditPanel).toContainText('Simulação ≠ Autoridade ≠ AGI Demonstrada');
      }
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
    await expect(dispatchDialog.getByRole('alert').first()).toBeVisible();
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

    // Modal 3: agi-evidence-inspector (CopyButton + PQC Ed25519/ML-DSA-65 + C2PA/Rekor + aria-live="polite" + Escape)
    const evidenceBtn = agiSection.getByRole('button', { name: /Inspetor de Evidência/i });
    await evidenceBtn.click();
    const evidenceDialog = page.locator('#agi-evidence-inspector');
    await expect(evidenceDialog).toBeVisible();
    await expect(evidenceDialog.getByTestId('agi-evidence-ed25519-status')).toBeVisible();
    await expect(evidenceDialog.getByTestId('agi-evidence-mldsa65-status')).toBeVisible();
    await expect(evidenceDialog.getByTestId('agi-evidence-c2pa-manifest')).toBeVisible();
    await expect(evidenceDialog.getByTestId('agi-evidence-rekor-index')).toBeVisible();
    await expect(evidenceDialog.getByTestId('agi-evidence-pqc-rejection')).toBeVisible();
    await expect(evidenceDialog.locator('p[aria-live="polite"]')).toBeVisible();
    await expect(evidenceDialog.getByRole('button', { name: /Copiar recibo JCS/i })).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-evidence-inspector');
    await page.keyboard.press('Escape');
    await expect(evidenceDialog).toHaveCount(0);

    // Modal 4: agi-model-promotion (O-06 48/48, diff de hashes, bloqueio Freeze Gate + Etapa 2 ConfirmDialog + Escape)
    const promotionBtn = agiSection.getByRole('button', { name: /Promoção no ModelRegistry/i });
    await promotionBtn.click();
    const promotionDialog = page.locator('#agi-model-promotion');
    await expect(promotionDialog).toBeVisible();
    await expect(promotionDialog.getByTestId('agi-promo-guard-summary')).toBeVisible();
    await expect(promotionDialog.getByTestId('agi-promo-o06-status')).toBeVisible();
    await expect(promotionDialog.getByTestId('agi-promo-hash-diff')).toBeVisible();
    await promotionDialog.getByRole('button', { name: /Revisar Diff e Avançar para Etapa 2/i }).click();
    await expect(promotionDialog.getByRole('alert').first()).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf modal agi-model-promotion');
    await page.keyboard.press('Escape');
    await expect(promotionDialog).toHaveCount(0);

    // Primitivas AGI Custom Elements (@arkhe/ui/elements): verifica seletores e axe-core = 0
    await page.evaluate(() => {
      const host = document.createElement('section');
      host.id = 'usf-agi-elements-a11y-probe';
      host.setAttribute('aria-label', 'Sonda WCAG das primitivas AGI');

      const topBar = document.createElement('arkhe-agi-top-bar');
      topBar.setAttribute('tau', 'HOLD');
      topBar.setAttribute('freeze-gate', 'NOT_AUTHORIZED');
      topBar.setAttribute('bitllm-health', 'ONLINE');

      const inspector = document.createElement('arkhe-agi-evidence-inspector');
      inspector.setAttribute('payload-json', '{"schema":"usf.v1","status":"HOLD"}');
      inspector.setAttribute(
        'jcs-sha256',
        'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      );
      inspector.setAttribute('pqc-status', 'VERIFIED');

      const modal = document.createElement('arkhe-agi-fail-closed-modal');
      modal.setAttribute('modal-kind', 'agi-dispatch-action');
      modal.setAttribute('open', 'true');
      modal.setAttribute('tau', 'HOLD');
      modal.setAttribute('freeze-gate', 'NOT_AUTHORIZED');

      host.append(topBar, inspector, modal);
      document.body.appendChild(host);
    });
    await expect(page.locator('#usf-agi-elements-a11y-probe arkhe-agi-top-bar')).toHaveCount(1);
    await expect(
      page.locator('#usf-agi-elements-a11y-probe arkhe-agi-evidence-inspector'),
    ).toHaveCount(1);
    await expect(
      page.locator('#usf-agi-elements-a11y-probe arkhe-agi-fail-closed-modal'),
    ).toHaveCount(1);
    await assertNoWcag22AaViolations(page, '/usf Custom Elements AGI (@arkhe/ui/elements)');
    await page.evaluate(() => {
      document.getElementById('usf-agi-elements-a11y-probe')?.remove();
    });
  });

  test('painel P2P (P0-P8) e DePIN cumpre WCAG 2.2 AA, oculta Tor/WireGuard em Browser Node, exibe 0 peers mockados e integra agi-containment-control', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    const p2pSection = page.getByTestId('agi-p2p-fabric-panel');
    await expect(p2pSection).toBeVisible();
    await expect(p2pSection.getByTestId('agi-p2p-peer-count')).toContainText('0 peers verificados');

    // P3: Em Browser Node padrao, controles Tor/Onion e WireGuard nao existem no DOM
    await expect(page.locator('#agi-p2p-tor-control')).toHaveCount(0);
    await expect(page.locator('#agi-p2p-wireguard-control')).toHaveCount(0);
    await assertNoWcag22AaViolations(page, '/usf P2P aba P3/P0');

    // P2: Transporte, NAT simetrico e OOB SDP fail-closed
    await p2pSection.getByRole('tab', { name: /P2 Transporte, NAT e OOB SDP/i }).click();
    await page.locator('#agi-p2p-nat-type').selectOption('symmetric');
    await expect(p2pSection).toContainText('SYMMETRIC_NAT_HOLE_PUNCH_LIMIT');
    await assertNoWcag22AaViolations(page, '/usf P2P aba P2');

    // P4-P5: AEAD e DePIN
    await p2pSection.getByRole('tab', { name: /P4 AEAD e P5 DePIN/i }).click();
    await expect(p2pSection).toContainText('ARKHE-JOB-PROTOCOL-v0.1');
    await assertNoWcag22AaViolations(page, '/usf P2P aba P4/P5');

    // P6-P8: Observabilidade Honesta (I-11) e Contencao (ACK != STOPPED) integrada a agi-containment-control
    await p2pSection.getByRole('tab', { name: /P6 Observabilidade e P7-P8 Contenção/i }).click();
    await expect(p2pSection.getByTestId('agi-p2p-worker-is-stopped')).toContainText('ACK != STOPPED');
    await assertNoWcag22AaViolations(page, '/usf P2P aba P6/P7-P8');

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await p2pSection.scrollIntoViewIfNeeded();
      await page.screenshot({ path: '/tmp/agi-p2p-fabric-panel.png', fullPage: false });
    }

    await p2pSection.getByRole('button', { name: /Quarentenar peer via agi-containment-control/i }).click();
    const containmentDialog = page.locator('#agi-containment-control');
    await expect(containmentDialog).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf P2P -> modal agi-containment-control');
    await page.keyboard.press('Escape');
    await expect(containmentDialog).toHaveCount(0);
  });

  test('Composer Cognitivo (/assistente): seletor BitLLM/Ollama fail-closed, streaming SSE, DPG S1 REJECTED_UNGROUNDED, citação JCS -> agi-evidence-inspector, WormGraph (NEG) e WCAG 2.2 AA', async ({ page }) => {
    const sampleDigest = `sha256:${'a'.repeat(64)}`;
    const parentDigest = `sha256:${'b'.repeat(64)}`;

    await page.route('**/api/assistant?health=1&runtime=*', async route => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          runtime: 'bitllm-local-7778',
          healthy: true,
          endpointUrl: 'http://127.0.0.1:7778/health',
          checkedAtUtc: '2027-01-01T12:00:00Z',
          detailPtBr: 'Runtime local saudável em http://127.0.0.1:7778/health.',
        }),
      });
    });

    await page.route('**/api/assistant', async route => {
      if (route.request().method() !== 'POST') {
        await route.continue();
        return;
      }
      const sseBody = [
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'reasoning_delta', delta: 'Avaliando evidência JCS e política DPG S1.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'output_delta', delta: 'Resposta em streaming tipado para revisão.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: sampleDigest, source_uri: 'arkhe://receipts/e2e-01', signature_status: 'VERIFIED', label: 'Recibo E2E-01' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'dpg_reject', code: 'REJECTED_UNGROUNDED', reason_pt_br: 'Trecho bloqueado por ausência de evidência suficiente na política DPG S1.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'wormgraph_edge', node_id: 'wg-neg-e2e-01', parent_jcs_sha256: parentDigest, polarity: 'NEG', label_pt_br: 'Aresta NEG DPG S1' })}\n\n`,
        'data: [DONE]\n\n',
      ].join('');
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
        body: sseBody,
      });
    });

    await loginAs(page, 'owner', '/assistente');

    // Default fail-closed: botão de envio permanece desabilitado sem seleção de runtime saudável
    const submitBtn = page.getByTestId('composer-submit-btn');
    await expect(submitBtn).toBeDisabled();
    await expect(page.getByText('INTELIGÊNCIA / OLLAMA LOCAL')).toHaveCount(0);

    // Seleciona BitLLM Local (127.0.0.1:7778) e aguarda health check saudável
    await page.getByTestId('runtime-option-bitllm-local-7778').click();
    await expect(page.getByTestId('runtime-health-bitllm-local-7778')).toContainText('Saudável');

    await page.locator('#prompt').fill('Verificar lastro JCS e DPG S1.');
    await expect(submitBtn).toBeEnabled();
    await submitBtn.click();

    // Verifica banner vermelho DPG S1, <details> colapsável, citação clicável e WormGraph (NEG)
    await expect(page.getByTestId('dpg-s1-reject-banner')).toContainText('DPG · S1 REJECTED_UNGROUNDED');
    await expect(page.getByTestId('composer-reasoning-details')).toBeVisible();
    await expect(page.getByTestId('wormgraph-edge-NEG')).toContainText('wg-neg-e2e-01');

    await assertNoWcag22AaViolations(page, '/assistente (Composer Cognitivo streaming + DPG S1 + WormGraph NEG)');

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/assistente-cognitive-composer.png', fullPage: true });
    }

    // Abre agi-evidence-inspector ao clicar no selo de citação JCS
    await page.getByTestId('composer-citation-badge').first().click();
    const inspectorDialog = page.locator('#agi-evidence-inspector');
    await expect(inspectorDialog).toBeVisible();
    await expect(inspectorDialog).toContainText(sampleDigest);
    await assertNoWcag22AaViolations(page, '/assistente modal agi-evidence-inspector');
    await page.keyboard.press('Escape');
    await expect(inspectorDialog).toHaveCount(0);
  });

  test('Composer Cognitivo (/assistente): agi-evidence-inspector restaura foco exatamente ao botão de citação clicado com múltiplas citações JCS', async ({ page }) => {
    const firstDigest = `sha256:${'1'.repeat(64)}`;
    const secondDigest = `sha256:${'2'.repeat(64)}`;

    await page.context().route(/\/api\/assistant(?:\?.*)?$/, async route => {
      const request = route.request();
      if (request.method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            runtime: 'bitllm-local-7778',
            healthy: true,
            endpointUrl: 'http://127.0.0.1:7778/health',
            checkedAtUtc: '2027-01-01T12:00:00Z',
            detailPtBr: 'Runtime local saudável em http://127.0.0.1:7778/health.',
          }),
        });
        return;
      }
      if (request.method() !== 'POST') {
        await route.continue();
        return;
      }
      const sseBody = [
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'output_delta', delta: 'Resposta com duas citações JCS auditáveis.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: firstDigest, source_uri: 'arkhe://receipts/e2e-multi-01', signature_status: 'VERIFIED', label: 'Recibo Multi-01' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: secondDigest, source_uri: 'arkhe://receipts/e2e-multi-02', signature_status: 'VERIFIED', label: 'Recibo Multi-02' })}\n\n`,
        'data: [DONE]\n\n',
      ].join('');
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
        body: sseBody,
      });
    });

    await loginAs(page, 'owner', '/assistente');

    await page.getByTestId('runtime-option-bitllm-local-7778').click();
    await expect(page.getByTestId('runtime-health-bitllm-local-7778')).toContainText('Saudável');

    await page.locator('#prompt').fill('Comparar duas citações JCS.');
    await page.getByTestId('composer-submit-btn').click();

    const citationBadges = page.getByTestId('composer-citation-badge');
    await expect(citationBadges).toHaveCount(2);

    const firstCitationButton = citationBadges.nth(0);
    const secondCitationButton = citationBadges.nth(1);
    const inspectorDialog = page.locator('#agi-evidence-inspector');

    // 1. Clica na primeira citação (índice 0) e fecha via Escape: foco deve retornar ao índice 0
    await firstCitationButton.click();
    await expect(inspectorDialog).toBeVisible();
    await expect(inspectorDialog).toContainText(firstDigest);
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/assistente-evidence-inspector-open.png', fullPage: false });
    }
    await page.keyboard.press('Escape');
    await expect(inspectorDialog).toHaveCount(0);
    await expect(firstCitationButton).toBeFocused();
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/assistente-evidence-inspector-focus-restored.png', fullPage: false });
    }

    // 2. Clica novamente na primeira citação e fecha via botão Fechar painel: foco deve retornar ao índice 0
    await firstCitationButton.click();
    await expect(inspectorDialog).toBeVisible();
    await inspectorDialog.getByRole('button', { name: 'Fechar painel' }).click();
    await expect(inspectorDialog).toHaveCount(0);
    await expect(firstCitationButton).toBeFocused();

    // 3. Clica na segunda citação (índice 1) e fecha via Escape: foco deve retornar ao índice 1
    await secondCitationButton.click();
    await expect(inspectorDialog).toBeVisible();
    await expect(inspectorDialog).toContainText(secondDigest);
    await page.keyboard.press('Escape');
    await expect(inspectorDialog).toHaveCount(0);
    await expect(secondCitationButton).toBeFocused();
  });

  test('Standalone App AGI Web: Top Bar Epistêmica, Cmd/Ctrl+K, Composer DPG S1, ActionGate G0..G5, O-06 48/48 e mobile 360px cumprem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    const agiSection = page.getByRole('region', { name: /USF P7 · AGI Studio/i });
    await expect(agiSection).toBeVisible();

    // 1. Top Bar Epistêmica Web (Browser Node · Somente Saída + fronteira de alegações + sem Tor/WireGuard)
    const topbar = agiSection.getByTestId('usf-agi-epistemic-topbar');
    await expect(topbar).toBeVisible();
    await expect(topbar).toContainText('Browser Node · Somente Saída');
    await expect(topbar).toContainText('Simulação ≠ Autoridade ≠ AGI Demonstrada');
    await expect(topbar).not.toContainText(/Tor\/Onion|WireGuard/i);

    // 2. Paleta AGI (9 + 4 Visões) — abertura via gatilho/teclado Alt+K, busca e WCAG 2.2 AA
    await page.keyboard.press('Alt+k');
    const cmdDialog = page.locator('#agi-command-palette');
    await expect(cmdDialog).toBeVisible();
    await expect(cmdDialog).toContainText('Paleta de Comandos AGI (9 + 4 Visões)');
    await assertNoWcag22AaViolations(page, '/usf paleta Cmd/Ctrl+K');
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-agi-cmd-palette.png', fullPage: false });
    }
    await page.keyboard.press('Escape');
    await expect(cmdDialog).toHaveCount(0);

    // 3. Composer Cognitivo + DPG S1 REJECTED_UNGROUNDED + WormGraph (NEG)
    await agiSection.getByRole('tab', { name: /AGI 1\. Cognição & Memória/i }).click();
    const composer = agiSection.getByTestId('usf-agi-composer');
    await expect(composer).toBeVisible();
    await composer.locator('#agi-composer-input').fill('Testar alegação sem evidência JCS');
    await composer.getByRole('button', { name: /Executar Análise Verificada/i }).click();
    await expect(agiSection.getByTestId('usf-agi-dpg-s1-counter')).toContainText('DPG · S1 REJECTED_UNGROUNDED: 1');
    await expect(agiSection.getByTestId('usf-agi-composer-output')).toContainText('REJECTED_UNGROUNDED');
    await expect(agiSection.getByTestId('usf-agi-wormgraph')).toBeVisible();
    await assertNoWcag22AaViolations(page, '/usf AGI Composer + DPG S1 + WormGraph');

    // 4. Split-View ActionGate G0..G5 + Virtax/Firecracker
    await agiSection.getByRole('tab', { name: /AGI 2\. Execução & Contenção/i }).click();
    const splitActionGate = agiSection.getByTestId('usf-agi-split-actiongate');
    await expect(splitActionGate).toBeVisible();
    await expect(splitActionGate).toContainText('G0 · OpenAC+ Admissão');
    await expect(splitActionGate).toContainText('G5 · TEE / Prova ZK');
    await expect(splitActionGate).toContainText('G_FAIL · Fila de Contenção / Hold');
    await expect(splitActionGate).toContainText('Virtax / Firecracker');
    await assertNoWcag22AaViolations(page, '/usf AGI ActionGate G0..G5 + Split-View');

    // 5. Auditoria O-06 (48/48), 12 Sinais AGITB, Xu-TGR e O-05
    await agiSection.getByRole('tab', { name: /AGI 3\. Avaliação F1-F6 & Provas/i }).click();
    const o06Audit = agiSection.getByTestId('usf-agi-o06-audit');
    await expect(o06Audit).toBeVisible();
    await expect(o06Audit).toContainText('O-06: 0 / 48');
    await expect(o06Audit).toContainText('12 Sinais AGITB');
    await expect(o06Audit).toContainText('Xu-TGR');
    await expect(o06Audit).toContainText('O-05');
    await assertNoWcag22AaViolations(page, '/usf AGI Auditoria O-06 48/48');

    // 6. Viewport Mobile 360px (WCAG 2.2 AA = 0 violações)
    await page.setViewportSize({ width: 360, height: 800 });
    await agiSection.scrollIntoViewIfNeeded();
    await assertNoWcag22AaViolations(page, '/usf AGI Studio mobile 360px');
    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/usf-agi-mobile-360.png', fullPage: false });
    }
  });

  test('EpistemicTopBar fail-closed (BitLLM: OFFLINE) e CommandPalette (Ctrl+K) cumprem WCAG 2.2 AA', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    const topBar = page.getByTestId('epistemic-topbar');
    await expect(topBar).toBeVisible();
    await expect(topBar).toHaveAttribute('data-bitllm-status', 'OFFLINE');
    await expect(topBar).toHaveAttribute('data-freeze-gate', 'NOT_AUTHORIZED');
    await expect(topBar).toHaveAttribute('data-operational-profile', 'DEGRADED');
    await expect(topBar).toContainText('BitLLM: OFFLINE');
    await expect(topBar).toContainText('Perfil: DEGRADED');
    await expect(topBar).toContainText('Freeze Gate: NOT_AUTHORIZED');
    await expect(topBar).toContainText('Sem autoridade de segurança');

    // Abre CommandPalette global via atalho Ctrl+K
    await page.keyboard.press('Control+k');
    const paletteDialog = page.getByTestId('command-palette-dialog');
    await expect(paletteDialog).toBeVisible();
    const paletteInput = page.getByTestId('command-palette-input');
    await expect(paletteInput).toBeFocused();

    // Filtra e tenta executar ação mutante bloqueada (fail-closed) via Enter
    await paletteInput.fill('BitLLM');
    const lockedAction = page.getByTestId('command-palette-item-bitllm-local-dispatch');
    await expect(lockedAction).toBeVisible();
    await expect(lockedAction).toHaveAttribute('aria-disabled', 'true');
    await page.keyboard.press('Enter');
    const blockedAlert = page.getByTestId('command-palette-blocked-alert');
    await expect(blockedAlert).toBeVisible();
    await expect(blockedAlert).toContainText('BitLLM: OFFLINE');

    await assertNoWcag22AaViolations(page, '/usf EpistemicTopBar + CommandPalette aberta');

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/arkhe-intra-command-palette.png', fullPage: false });
    }

    // Fecha com Escape e valida fechamento limpo
    await page.keyboard.press('Escape');
    await expect(paletteDialog).toHaveCount(0);

    // Reabre via botão da EpistemicTopBar, filtra e navega para /verificar
    await page.getByTestId('command-palette-trigger').click();
    await expect(paletteDialog).toBeVisible();
    await paletteInput.fill('Verificação offline');
    const verifyOption = page.getByTestId('command-palette-item-route--verificar');
    await expect(verifyOption).toBeVisible();
    await verifyOption.click();
    await expect(page).toHaveURL(/\/verificar/);
    await expect(page.getByTestId('epistemic-topbar')).toBeVisible();
  });

  test('Top Bar Epistêmica persistente e Command Palette (Ctrl+K) alternam workspace isolado e navegam para L4 cumprindo WCAG 2.2 AA (axe-core = 0)', async ({ page }) => {
    await loginAs(page, 'owner', '/usf');

    const topBar = page.getByTestId('epistemic-topbar');
    await expect(topBar).toBeVisible();
    await expect(topBar).toHaveAttribute('data-freeze-gate', 'NOT_AUTHORIZED');
    await expect(topBar).toHaveAttribute('data-bitllm-status', 'OFFLINE');
    await expect(topBar).toHaveAttribute('data-operational-profile', 'DEGRADED');
    await expect(page.getByTestId('epistemic-workspace-id')).toHaveAttribute(
      'data-workspace-id',
      'ws-local-default',
    );

    // Abre Command Palette via Ctrl+K e valida combobox + axe-core WCAG 2.2 AA = 0
    await page.keyboard.press('Control+k');
    const dialog = page.getByTestId('command-palette-dialog');
    await expect(dialog).toBeVisible();
    const combobox = page.getByTestId('command-palette-input');
    await expect(combobox).toHaveAttribute('role', 'combobox');
    await expect(combobox).toHaveAttribute('aria-expanded', 'true');
    await expect(combobox).toBeFocused();

    await assertNoWcag22AaViolations(page, '/usf Command Palette (Ctrl+K) aberto');

    if (process.env.ARKHE_SAVE_SCREENSHOTS === '1') {
      await page.screenshot({ path: '/tmp/intra-epistemic-command-palette.png', fullPage: false });
    }

    // Troca workspace isolado pelo Command Palette
    await combobox.fill('ws-audit-sandbox');
    const workspaceOption = page.getByTestId('command-palette-item-workspace:ws-audit-sandbox');
    await expect(workspaceOption).toBeVisible();
    await workspaceOption.click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByTestId('epistemic-workspace-id')).toHaveAttribute(
      'data-workspace-id',
      'ws-audit-sandbox',
    );

    // Reabre Command Palette e salta para visão L4 (Conformidade) mantendo Top Bar Epistêmica visível
    await page.keyboard.press('Control+k');
    await expect(dialog).toBeVisible();
    await combobox.fill('Executor de Conformidade');
    const conformanceOption = page.getByTestId('command-palette-item-view:conformance');
    await expect(conformanceOption).toBeVisible();
    await conformanceOption.click();
    await expect(page.getByRole('heading', { name: /Executor de Conformidade/i })).toBeVisible();
    await expect(topBar).toBeVisible();
    await expect(page).toHaveTitle(/\S/);
    await assertNoWcag22AaViolations(page, '/usf?view=conformance após salto via Command Palette');
  });
});
