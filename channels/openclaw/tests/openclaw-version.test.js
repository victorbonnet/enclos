import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TESTED_OPENCLAW } from '../channel.js';
import { expectedOpenClawVersion, assertOpenClawVersion } from './openclaw-version.js';

test('default target accepts the exact tested release', () => {
  assert.equal(expectedOpenClawVersion({}), TESTED_OPENCLAW);
  assertOpenClawVersion(TESTED_OPENCLAW, expectedOpenClawVersion({}));
});
test('default target rejects a different installed release', () => {
  assert.throws(() => assertOpenClawVersion('2026.11.5', expectedOpenClawVersion({})), assert.AssertionError);
});
test('explicit stable target accepts its exact installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.11.12' });
  assert.equal(target, '2026.11.12');
  assertOpenClawVersion('2026.11.12', target);
});
test('explicit target rejects a different installed release', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.11.12' });
  assert.throws(() => assertOpenClawVersion('2026.11.5', target), assert.AssertionError);
});
test('explicit minimum target accepts 2026.11.5 and rejects 2026.11.12', () => {
  const target = expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: '2026.11.5' });
  assert.equal(target, '2026.11.5');
  assertOpenClawVersion('2026.11.5', target);
  assert.throws(() => assertOpenClawVersion('2026.11.12', target), assert.AssertionError);
});
test('explicit empty or malformed targets fail instead of falling back', () => {
  for (const target of ['', ' ', 'latest', '^2026.11.12', '2026.11.12\n', ' 2026.11.12', '2026.11.12-', null]) {
    assert.throws(() => expectedOpenClawVersion({ ENCLOS_OPENCLAW_EXPECTED_VERSION: target }), /nonempty exact release version/);
  }
});
