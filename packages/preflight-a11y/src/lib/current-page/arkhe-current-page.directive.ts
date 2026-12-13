import {Directive, input} from '@angular/core';

@Directive({
  selector: '[arkheCurrentPage]',
  standalone: true,
  host: {
    '[attr.aria-current]': 'active() ? "page" : null',
  },
})
export class ArkheCurrentPageDirective {
  readonly active = input.required<boolean>({alias: 'arkheCurrentPage'});
}
