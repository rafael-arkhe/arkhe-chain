import { Injectable } from '@angular/core';
import { createAngularI18n } from '@arkhe/i18n-pt-br/angular';
import melodicCatalog from '@arkhe/i18n-pt-br/catalogs/melodic';

@Injectable({ providedIn: 'root' })
export class I18nService {
  private readonly adapter = createAngularI18n(melodicCatalog);

  readonly locale = this.adapter.locale;

  constructor() {
    this.adapter.syncDocumentLang();
  }

  t(key: keyof typeof melodicCatalog, params?: Record<string, string | number>): string {
    return this.adapter.translate(key, params);
  }
}
