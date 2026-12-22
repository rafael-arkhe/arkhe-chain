import { Directive } from '@angular/core';

/**
 * Contrato WCAG 2.2 para botões e controles interativos em tema escuro:
 * - SC 1.4.11 (Non-text Contrast, Level AA): `.melodic-control-border` (>= 3:1 sobre superfícies escuras)
 * - SC 2.5.8 (Target Size Minimum, Level AA): `min-w-[24px] min-h-[24px]` (>= 24x24 CSS px)
 */
export interface ControlButtonA11yContract {
  readonly borderClass: 'melodic-control-border';
  readonly minWidthClass: 'min-w-[24px]';
  readonly minHeightClass: 'min-h-[24px]';
}

export const CONTROL_BUTTON_A11Y_CONTRACT: ControlButtonA11yContract = {
  borderClass: 'melodic-control-border',
  minWidthClass: 'min-w-[24px]',
  minHeightClass: 'min-h-[24px]',
};

/**
 * Diretiva standalone que padroniza contraste de borda (SC 1.4.11) e tamanho
 * mínimo de alvo (SC 2.5.8) via host bindings em controles interativos.
 */
@Directive({
  selector: '[appControlButton]',
  host: {
    class: 'melodic-control-border min-w-[24px] min-h-[24px]',
  },
})
export class ArkheControlButtonDirective {
  readonly contract = CONTROL_BUTTON_A11Y_CONTRACT;
}
