import '@arkhe/design-system/styles/tokens.css';
import '@arkhe/design-system/styles/base.css';
import e02Catalog from '@arkhe/i18n-pt-br/catalogs/e02';
import { Providers } from '@/components/providers';

export const metadata = { title: e02Catalog['meta.snapshotTitle'] };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="pt-BR">
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
