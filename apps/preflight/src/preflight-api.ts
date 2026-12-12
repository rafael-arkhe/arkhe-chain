import express from 'express';
import { join } from 'node:path';
import type { VerifierMetadata } from './verifier-metadata';

export function preflightApi(metadata: VerifierMetadata, scriptDir = process.cwd()) {
  const router = express.Router();

  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      app: metadata.appName,
      version: metadata.version,
      releaseDate: metadata.releaseDate,
    });
  });

  router.get('/script/download', (_req, res) => {
    const scriptPath = join(scriptDir, metadata.scriptFilename);
    res.download(scriptPath, metadata.scriptFilename);
  });

  return router;
}
