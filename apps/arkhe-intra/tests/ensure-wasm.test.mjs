import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { ensureWasm } from '../scripts/ensure-wasm.mjs';

test('ensureWasm skips build when Node WASM artifact already exists', () => {
  const dir = mkdtempSync(join(tmpdir(), 'arkhe-ensure-wasm-present-'));
  try {
    const pkgDir = join(dir, 'verification/crates/arkhe-verify-wasm/pkg');
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(join(pkgDir, 'arkhe_verify_wasm.js'), '// stub\n');
    let invoked = 0;
    const outcome = ensureWasm({
      workspaceRoot: dir,
      runner: () => {
        invoked += 1;
        return { status: 0 };
      },
      logger: { log() {} },
    });
    assert.equal(outcome.built, false);
    assert.equal(invoked, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ensureWasm invokes scripts/build_verifier.py when WASM artifact is missing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'arkhe-ensure-wasm-build-'));
  try {
    const calls = [];
    const outcome = ensureWasm({
      workspaceRoot: dir,
      includeWeb: true,
      runner: (cmd, args) => {
        calls.push([cmd, args]);
        if (args[0] === '--version') return { status: 0 };
        const nodePkg = join(dir, 'verification/crates/arkhe-verify-wasm/pkg');
        const webPkg = join(dir, 'apps/arkhe-intra/public/verifier');
        mkdirSync(nodePkg, { recursive: true });
        mkdirSync(webPkg, { recursive: true });
        writeFileSync(join(nodePkg, 'arkhe_verify_wasm.js'), '// node stub\n');
        writeFileSync(join(webPkg, 'arkhe_verify_wasm.js'), '// web stub\n');
        return { status: 0 };
      },
      logger: { log() {} },
    });
    assert.equal(outcome.built, true);
    assert.equal(calls.length, 2);
    assert.equal(calls[1][1][0], resolve(dir, 'scripts/build_verifier.py'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ensureWasm fails closed when build_verifier.py fails', () => {
  const dir = mkdtempSync(join(tmpdir(), 'arkhe-ensure-wasm-fail-'));
  try {
    assert.throws(
      () => ensureWasm({
        workspaceRoot: dir,
        runner: (_cmd, args) => ({ status: args[0] === '--version' ? 0 : 1 }),
        logger: { log() {} },
      }),
      /scripts\/build_verifier\.py exited with status 1/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
