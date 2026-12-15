#!/usr/bin/env node
/**
 * @arkhe/i18n-kit CLI
 *
 * Usage:
 *   arkhe-i18n [build] [--repo-root <dir>]
 *   arkhe-i18n check | --check [--repo-root <dir>]
 *   arkhe-i18n ingest | --ingest <file> --domain <domain> --screen <id> [--output <relPath>] [--repo-root <dir>]
 *   arkhe-i18n migrate [--write] [--repo-root <dir>]
 */

import path from "node:path";
import { ingestStitchScreen, runBuildOrCheck } from "../src/engine.mjs";
import { migrateCatalogsToV2 } from "../src/migrate.mjs";

function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function main() {
  const args = process.argv.slice(2);
  const repoRootArg = getFlagValue(args, "--repo-root");
  const repoRoot = repoRootArg ? path.resolve(repoRootArg) : process.cwd();

  if (args.includes("migrate") || args.includes("--migrate")) {
    const write = args.includes("--write");
    const summary = migrateCatalogsToV2(repoRoot, { write });
    console.log(
      `i18n migrate (${write ? "WRITE" : "DRY-RUN"}) processed ${summary.length} catalog(s):`
    );
    for (const item of summary) {
      console.log(
        `  - ${item.file}: ${item.totalKeys} keys (${item.uiKeys} ui, ${item.codeKeys} code)`
      );
    }
    return;
  }

  if (args.includes("ingest") || args.includes("--ingest")) {
    const flag = args.includes("--ingest") ? "--ingest" : "ingest";
    const fileArg = getFlagValue(args, flag);
    const domain = getFlagValue(args, "--domain");
    const screen = getFlagValue(args, "--screen");
    const outputRel = getFlagValue(args, "--output");

    if (!fileArg || !domain || !screen) {
      console.error(
        "Usage: arkhe-i18n ingest <htmlPath> --domain <domain> --screen <screenId> [--output <relPath>] [--repo-root <dir>]"
      );
      process.exit(1);
    }

    const res = ingestStitchScreen({
      repoRoot,
      filePath: fileArg,
      domain,
      screen,
      outputRel,
    });
    console.log(`Ingested ${res.output} -> ${res.template} (theme: ${res.theme})`);
    return;
  }

  const isCheck = args.includes("check") || args.includes("--check");
  const result = runBuildOrCheck({ repoRoot, isCheck });

  if (!result.ok) {
    console.error(`\ni18n ${isCheck ? "check" : "build"} FAILED with ${result.errors.length} error(s):`);
    for (const err of result.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (isCheck) {
    console.log(
      `i18n check PASSED: ${result.renderedCount} HTML target(s), ${result.bundleCount} runtime bundle(s), ${result.catalogCount} catalog(s) verified with 0 errors and 0 drift.`
    );
  } else {
    console.log(
      `i18n build COMPLETE: ${result.renderedCount} HTML target(s), ${result.bundleCount} runtime bundle(s) processed (${result.updatedCount} file(s) written).`
    );
  }
}

main();
