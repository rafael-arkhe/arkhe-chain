import assert from 'node:assert/strict';
import { createAngularI18n } from '@arkhe/i18n-pt-br/angular';
import melodicCatalog from '@arkhe/i18n-pt-br/catalogs/melodic' with { type: 'json' };

export const CANONICAL_APP = {
  packageName: '@arkhe/melodic-lab',
  canonicalRepo: 'rafael-arkhe/arkhe-chain',
  canonicalPath: 'apps/melodic-lab',
  i18nDomain: 'melodic',
};

const i18n = createAngularI18n(melodicCatalog);

if (process.argv.includes('--check')) {
  assert.equal(i18n.locale, 'pt-br');
  assert.equal(i18n.syncDocumentLang(), 'pt-BR');
  assert.ok(i18n.t('meta.title').includes('Arkhe Melodic Pipeline'));
  assert.equal(i18n.t('tabs.workbench'), 'Bancada Forense');
  console.log(
    `[canonical-consumer] ${CANONICAL_APP.packageName} -> ${CANONICAL_APP.canonicalRepo}/${CANONICAL_APP.canonicalPath} (pt-BR OK)`,
  );
} else {
  console.log(JSON.stringify({ ...CANONICAL_APP, locale: i18n.locale, title: i18n.t('meta.title') }, null, 2));
}
