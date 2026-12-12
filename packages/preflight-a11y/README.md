# @arkhe/preflight-a11y

Pacote Angular compartilhado com primitivos standalone de acessibilidade (WCAG 2.2) e tokens CSS para os aplicativos Arkhe Preflight em `arkhe-chain` e `arkhe-solana`.

## Primitivos exportados

- `ArkheFileUploadComponent` (`<arkhe-file-upload>`): substitui `<input type="file" class="hidden">` por `<input type="file" class="sr-only">` acessível por teclado dentro de `<label>` com indicador visual `focus-within` (WCAG 2.2 SC 2.1.1, G202, H44).
- `ArkheModalDialogComponent` (`<arkhe-modal-dialog>`): diálogo modal baseado em `@angular/cdk/a11y` (`cdkTrapFocus` + `cdkTrapFocusAutoCapture`), com `role="dialog"`, `aria-modal="true"`, `aria-labelledby`, fechamento por `Escape`, restauração de foco para o elemento acionador e botão de fechar rotulado (WCAG 2.2 SC 2.1.2, SC 2.4.3, SC 4.1.2, ARIA14, ARIA16).
- `ArkheFormFieldComponent` (`<arkhe-form-field>`): campo de texto e área de texto com `<label for="...">` explícito, contraste de placeholder `placeholder-slate-400` (>= 4,5:1) e preservação do contorno `:focus-visible` (WCAG 2.2 SC 1.3.1, SC 1.4.3, SC 2.4.7, SC 3.3.2).
- `@arkhe/preflight-a11y/a11y.css`: folha de estilos compartilhada com regras globais `:focus-visible`, utilitário `.arkhe-sr-only` e tokens CSS customizáveis (`--arkhe-a11y-focus-color`, `--arkhe-a11y-focus-width`, `--arkhe-a11y-focus-offset`, `--arkhe-a11y-placeholder-color`).

## Compilação e publicação

```bash
pnpm --filter @arkhe/preflight-a11y build
pnpm --filter @arkhe/preflight-a11y test
```

O pacote é publicado em `https://npm.pkg.github.com` a partir do diretório `dist/` gerado pelo `ng-packagr`.
