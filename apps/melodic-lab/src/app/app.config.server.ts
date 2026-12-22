import {ApplicationConfig, CSP_NONCE, inject, mergeApplicationConfig, REQUEST_CONTEXT} from '@angular/core';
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
  ],
};

export const config = mergeApplicationConfig(appConfig, serverConfig);
