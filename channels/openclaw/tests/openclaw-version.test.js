import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { TESTED_OPENCLAW } from '../channel.js';
import { expectedOpenClawVersion, assertOpenClawVersion, openClawTestPackage } from './openclaw-version.js';

test('shipped build metadata names the tested release', () => {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(TESTED_OPENCLAW, '2026.12.10');
  assert.equal(manifest.openclaw.build.openclawVersion, TESTED_OPENCLAW);
  assert.equal(manifest.openclaw.build.pluginSdkVersion, TESTED_OPENCLAW);
});

test('default target accepts the exact tested release', () => {
  assert.equal(TESTED_OPENCLAW, '2026.12.10');
  assert.equal(expectedOpenClawVersion({}), '2026.12.10');
  assertOpenClawVersion('2026.12.10', expectedOpenClawVersion({}));
});
test('default target rejects a different installed release', () => {
  assert.throws(() => assertOpenClawVersion('2026.12.6', expectedOpenClawVersion({})), assert.AssertionError);
  assert.throws(() => assertOpenClawVersion('2026.11.5', expectedOpenClawVersion({})), assert.AssertionError);
});
test('openClawTestPackage accepts matching default tested package and rejects mismatches', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'enclos-openclaw-version-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const manifest = path.join(dir, 'package.json');
  writeFileSync(manifest, JSON.stringify({ name: 'openclaw', version: '2026.12.10' }));
  assert.deepEqual(openClawTestPackage({ ENCLOS_OPENCLAW_PACKAGE: dir }), {
    installed: dir,
    installedVersion: '2026.12.10',
  });
  writeFileSync(manifest, JSON.stringify({ name: 'openclaw', version: '2026.12.6' }));
  assert.throws(() => openClawTestPackage({ ENCLOS_OPENCLAW_PACKAGE: dir }), assert.AssertionError);
});
test('explicit stable target accepts its exact installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.12.2' });
  assert.equal(target, '2026.12.2');
  assertOpenClawVersion('2026.12.2', target);
});
test('explicit target rejects a different installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.12.2' });
  assert.throws(() => assertOpenClawVersion('2026.11.5', target), assert.AssertionError);
});
test('explicit minimum target accepts 2026.11.5 and rejects 2026.12.2', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.11.5' });
  assert.equal(target, '2026.11.5');
  assertOpenClawVersion('2026.11.5', target);
  assert.throws(() => assertOpenClawVersion('2026.12.2', target), assert.AssertionError);
});
test('explicit empty or malformed targets fail instead of falling back', () => {
  for (const target of ['', ' ', 'latest', '^2026.12.2', '2026.12.2\n', ' 2026.12.2', '2026.12.2-', null]) {
    assert.throws(() => expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: target }), /nonempty exact release version/);
  }
});
