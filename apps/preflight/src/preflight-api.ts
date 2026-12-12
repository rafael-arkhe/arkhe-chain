import express from 'express';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface PreflightVersionMetadata {
  version: string;
  releaseDate: string;
  downloadFilename: string;
}

export interface ResolvedPreflightAssets {
  scriptPath: string;
  manifestPath: string;
  metadata: PreflightVersionMetadata;
}

export interface PreflightApiOptions {
  browserDistFolder?: string;
  moduleDir?: string;
  scriptContent?: string;
  metadata?: PreflightVersionMetadata;
}

export function resolvePreflightAssets(options: PreflightApiOptions = {}): ResolvedPreflightAssets {
  const moduleDir = options.moduleDir ?? import.meta.dirname;
  const candidateDirs: string[] = [];

  if (options.browserDistFolder) {
    candidateDirs.push(join(options.browserDistFolder, 'verification', 'preflight'));
  }
  candidateDirs.push(
    resolve(moduleDir, '..', '..', '..', 'verification', 'preflight'),
    resolve(moduleDir, '..', '..', 'verification', 'preflight'),
    resolve(process.cwd(), 'verification', 'preflight'),
    resolve(process.cwd(), '..', '..', 'verification', 'preflight'),
  );

  for (const dir of candidateDirs) {
    const scriptPath = join(dir, 'arkhe_preflight.py');
    const manifestPath = join(dir, 'version.json');
    if (existsSync(scriptPath) && existsSync(manifestPath)) {
      const parsed = JSON.parse(readFileSync(manifestPath, 'utf-8')) as Partial<PreflightVersionMetadata>;
      if (
        typeof parsed.version !== 'string' ||
        !parsed.version.trim() ||
        typeof parsed.releaseDate !== 'string' ||
        !parsed.releaseDate.trim() ||
        typeof parsed.downloadFilename !== 'string' ||
        !parsed.downloadFilename.trim()
      ) {
        throw new Error(`Manifesto inválido em ${manifestPath}`);
      }
      return {
        scriptPath,
        manifestPath,
        metadata: {
          version: parsed.version.trim(),
          releaseDate: parsed.releaseDate.trim(),
          downloadFilename: parsed.downloadFilename.trim(),
        },
      };
    }
  }

  throw new Error('Não foi possível localizar verification/preflight/arkhe_preflight.py e version.json.');
}

export function preflightApi(options: PreflightApiOptions = {}): express.Router {
  const router = express.Router();

  router.get('/health', (_req, res) => {
    const metadata = options.metadata ?? resolvePreflightAssets(options).metadata;
    res.json({
      status: 'ok',
      app: `Arkhe Preflight v${metadata.version} Provenance Engine`,
      version: metadata.version,
      releaseDate: metadata.releaseDate,
    });
  });

  router.get('/script/download', (_req, res) => {
    if (options.scriptContent !== undefined && options.metadata) {
      res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${options.metadata.downloadFilename}"`);
      res.send(options.scriptContent);
      return;
    }
    const { scriptPath, metadata } = resolvePreflightAssets(options);
    res.download(scriptPath, metadata.downloadFilename);
  });

  return router;
}
