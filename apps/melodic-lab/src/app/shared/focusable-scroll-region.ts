import { Directive, input } from '@angular/core';

@Directive({
  selector: '[appFocusableScrollRegion]',
  host: {
    tabindex: '0',
    role: 'region',
    '[attr.aria-label]': 'ariaLabel()',
    class:
      'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-dark-focus-ring,#22d3ee)]',
  },
})
export class FocusableScrollRegion {
  readonly ariaLabel = input.required<string>({ alias: 'appFocusableScrollRegion' });
}
