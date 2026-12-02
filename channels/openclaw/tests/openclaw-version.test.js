import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { TESTED_OPENCLAW } from '../channel.js';
import { expectedOpenClawVersion, assertOpenClawVersion } from './openclaw-version.js';

test('shipped build metadata names the tested release', () => {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(manifest.openclaw.build.openclawVersion, TESTED_OPENCLAW);
  assert.equal(manifest.openclaw.build.pluginSdkVersion, TESTED_OPENCLAW);
});

test('default target accepts the exact tested release', () => {
  assert.equal(expectedOpenClawVersion({}), TESTED_OPENCLAW);
  assertOpenClawVersion(TESTED_OPENCLAW, expectedOpenClawVersion({}));
});
test('default target rejects a different installed release', () => {
  assert.throws(() => assertOpenClawVersion('2026.11.5', expectedOpenClawVersion({})), assert.AssertionError);
});
test('explicit stable target accepts its exact installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.12.1' });
  assert.equal(target, '2026.12.1');
  assertOpenClawVersion('2026.12.1', target);
});
test('explicit target rejects a different installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.12.1' });
  assert.throws(() => assertOpenClawVersion('2026.11.5', target), assert.AssertionError);
});
test('explicit minimum target accepts 2026.11.5 and rejects 2026.12.1', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.11.5' });
  assert.equal(target, '2026.11.5');
  assertOpenClawVersion('2026.11.5', target);
  assert.throws(() => assertOpenClawVersion('2026.12.1', target), assert.AssertionError);
});
test('explicit empty or malformed targets fail instead of falling back', () => {
  for (const target of ['', ' ', 'latest', '^2026.12.1', '2026.12.1\n', ' 2026.12.1', '2026.12.1-', null]) {
    assert.throws(() => expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: target }), /nonempty exact release version/);
  }
});
