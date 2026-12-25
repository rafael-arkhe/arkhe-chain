import {
  ApplicationConfig,
  CSP_NONCE,
  inject,
  mergeApplicationConfig,
  provideAppInitializer,
  REQUEST_CONTEXT,
} from '@angular/core';
import {Meta} from '@angular/platform-browser';
import {provideRouter} from '@angular/router';
import {provideServerRendering, withRoutes} from '@angular/ssr';
import {appConfig} from './app.config';
import {routes} from './app.routes';
import {serverRoutes} from './app.routes.server';

const serverConfig: ApplicationConfig = {
  providers: [
    provideRouter(routes),
    provideServerRendering(withRoutes(serverRoutes)),
    {
      provide: CSP_NONCE,
      useFactory: () =>
        (inject(REQUEST_CONTEXT, {optional: true}) as {cspNonce?: string} | null)?.cspNonce ?? null,
    },
    provideAppInitializer(() => {
      const ctx = inject(REQUEST_CONTEXT, {optional: true}) as {csrfToken?: string} | null;
      const csrfToken = typeof ctx?.csrfToken === 'string' ? ctx.csrfToken.trim() : '';
      if (csrfToken) {
        inject(Meta).updateTag({name: 'arkhe-csrf-token', content: csrfToken});
      }
    }),
  ],
};

export const config = mergeApplicationConfig(appConfig, serverConfig);
