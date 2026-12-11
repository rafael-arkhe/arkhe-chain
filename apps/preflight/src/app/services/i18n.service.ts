import { Injectable } from '@angular/core';
import { createAngularI18n } from '@arkhe/i18n-pt-br/angular';
import preflightCatalog from '@arkhe/i18n-pt-br/catalogs/preflight';

@Injectable({ providedIn: 'root' })
export class I18nService {
  private readonly adapter = createAngularI18n(preflightCatalog);

  readonly locale = this.adapter.locale;

  constructor() {
    this.adapter.syncDocumentLang();
  }

  t(key: keyof typeof preflightCatalog, params?: Record<string, string | number>): string {
    return this.adapter.translate(key, params);
  }
}
