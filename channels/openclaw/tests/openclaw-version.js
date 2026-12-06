import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { TESTED_OPENCLAW } from '../channel.js';

// An explicit exact-version expectation is independent of the observed package.
export function expectedOpenClawVersion(env = process.env) {
  const target = env.ENCLOS_OPENCLAW_EXPECTED_VERSION;
  if (target === undefined) return TESTED_OPENCLAW;
  if (typeof target !== 'string' || !/^\d{4}\.\d{1,2}\.\d+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/.test(target)) {
    throw new Error('ENCLOS_OPENCLAW_EXPECTED_VERSION must be a nonempty exact release version');
  }
  return target;
}

export function assertOpenClawVersion(installed, expected = expectedOpenClawVersion()) {
  assert.equal(installed, expected, 'installed OpenClaw must match the expected exact version');
}

// Run at file scope in every SDK-importing test process, before registering
// any probes. A supplied expectation makes an SDK install mandatory.
export function openClawTestPackage(env = process.env) {
  const expectedVersion = expectedOpenClawVersion(env);
  if (!env.ENCLOS_OPENCLAW_PACKAGE) {
    assert.equal(env.ENCLOS_OPENCLAW_EXPECTED_VERSION, undefined,
      'ENCLOS_OPENCLAW_PACKAGE is required when ENCLOS_OPENCLAW_EXPECTED_VERSION is set');
    return { installed: undefined, installedVersion: undefined };
  }

  const installed = path.resolve(env.ENCLOS_OPENCLAW_PACKAGE);
  const file = path.join(installed, 'package.json');
  let metadata;
  try {
    metadata = JSON.parse(readFileSync(file, 'utf8'));
  } catch (cause) {
    throw new Error(`cannot read installed OpenClaw package metadata at ${file}`, { cause });
  }
  assert.equal(metadata?.name, 'openclaw', 'installed package metadata must name openclaw');
  assertOpenClawVersion(metadata.version, expectedVersion);
  return { installed, installedVersion: metadata.version };
}
