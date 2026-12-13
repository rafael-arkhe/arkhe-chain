import {Directive, input} from '@angular/core';

@Directive({
  selector: 'button[arkheToggleButton]',
  standalone: true,
  host: {
    '[attr.aria-pressed]': 'pressed() ? "true" : "false"',
  },
})
export class ArkheToggleButtonDirective {
  readonly pressed = input.required<boolean>({alias: 'arkheToggleButton'});
}
