import {Directive, input} from '@angular/core';

/**
 * Diretiva standalone que torna contêineres roláveis acessíveis por teclado
 * (WCAG 2.2 SC 2.1.1 / SC 4.1.2), aplicando `tabindex="0"`, `role="region"`
 * e `aria-label` descritivo.
 */
@Directive({
  selector: '[arkheScrollRegion]',
  standalone: true,
  host: {
    class: 'arkhe-scroll-region',
    role: 'region',
    tabindex: '0',
    '[attr.aria-label]': 'label()',
  },
})
export class ArkheScrollRegionDirective {
  readonly label = input.required<string>({alias: 'arkheScrollRegion'});
}
