import e02Catalog from '@arkhe/i18n-pt-br/catalogs/e02';
import { Providers } from '@/components/providers';
import '@arkhe/ui-tokens/tokens.css';
import './globals.css';
import './refinements.css';

export const metadata = { title: e02Catalog['meta.snapshotTitle'] };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="pt-BR" data-surface="core">
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
