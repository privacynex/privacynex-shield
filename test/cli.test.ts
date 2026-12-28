import assert from 'node:assert/strict';
import { access, mkdtemp, mkdir, symlink, realpath } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

test('initializer refuses a dangling target symlink without writing through it', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'pnx-shield-cli-'));
  const functionsDir = path.join(root, 'functions');
  const publicDir = path.join(root, 'public');
  const outsideDir = path.join(root, 'outside');
  await mkdir(outsideDir);
  await symlink(outsideDir, functionsDir);

  const result = spawnSync(process.execPath, [
    'bin/pnx-shield.mjs',
    'init',
    '--functions',
    functionsDir,
    '--public',
    publicDir,
  ], {
    cwd: process.cwd(),
    encoding: 'utf8',
  });

  assert.notEqual(result.status, 0);
  await assert.rejects(access(path.join(outsideDir, '_middleware.ts')));
});


test('optional initializer copies a complete local ALTCHA scaffold and license', async () => {
  const root = await realpath(await mkdtemp(path.join(tmpdir(), 'pnx-altcha-cli-')));
  const functionsDir = path.join(root, 'functions');
  const publicDir = path.join(root, 'public');
  const result = spawnSync(process.execPath, ['bin/pnx-shield.mjs', 'init', '--altcha', '--functions', functionsDir, '--public', publicDir], { cwd: process.cwd(), encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  for (const file of ['api/shield-altcha.ts', 'api/shield-verify.ts', '_middleware.ts']) await access(path.join(functionsDir, file));
  for (const file of ['altcha.js', 'ALTCHA-LICENSE.txt', 'shield.js', 'pow-worker.js']) await access(path.join(publicDir, 'pnx-shield', file));
  const repeat = spawnSync(process.execPath, ['bin/pnx-shield.mjs', 'init', '--altcha', '--functions', functionsDir, '--public', publicDir], { cwd: process.cwd(), encoding: 'utf8' });
  assert.notEqual(repeat.status, 0);
  assert.match(repeat.stderr, /Refusing to overwrite/);
});

test('assets copies only browser files without a Pages project', async () => {
  const root = await realpath(await mkdtemp(path.join(tmpdir(), 'pnx-assets-')));
  const cli = path.resolve('bin/pnx-shield.mjs');
  const run = () => spawnSync(process.execPath, [cli, 'assets', '--public', 'static'], { cwd: root, encoding: 'utf8' });
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  for (const name of ['shield.js', 'pow-worker.js']) await access(path.join(root, 'static/pnx-shield', name));
  await assert.rejects(access(path.join(root, 'functions')));
  assert.match(run().stderr, /Refusing to overwrite/);
});
