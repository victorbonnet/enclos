import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { TESTED_OPENCLAW } from '../channel.js';

const wrongVersion = '1900.1.1';
const importMarker = 'SDK fixture evaluated';
const runner = fileURLToPath(new URL('../scripts/test-required-sdk.mjs', import.meta.url));

function scratch(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'enclos-sdk-assurance-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runNode(args, { installed, expected } = {}) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  delete env.ENCLOS_OPENCLAW_PACKAGE;
  delete env.ENCLOS_OPENCLAW_EXPECTED_VERSION;
  if (installed !== undefined) env.ENCLOS_OPENCLAW_PACKAGE = installed;
  if (expected !== undefined) env.ENCLOS_OPENCLAW_EXPECTED_VERSION = expected;
  const result = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 30_000 });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return { status: result.status, output: result.stdout + result.stderr };
}

for (const name of ['native-sdk', 'native-approvals']) {
  const file = fileURLToPath(new URL(`./${name}.test.js`, import.meta.url));
  const run = options => runNode(['--test', '--test-reporter=tap', file], options);

  test(`${name} standalone fails when a required package is missing`, t => {
    for (const installed of [undefined, '', path.join(scratch(t), 'missing')]) {
      const { status, output } = run({ installed, expected: TESTED_OPENCLAW });
      assert.equal(status, 1, output);
      assert.match(output, /ENCLOS_OPENCLAW_PACKAGE|cannot read installed OpenClaw package metadata/);
      assert.doesNotMatch(output, /# SKIP/);
    }
  });

  test(`${name} standalone checks metadata before evaluating the SDK`, t => {
    const installed = scratch(t);
    const sdk = path.join(installed, 'dist/plugin-sdk');
    mkdirSync(sdk, { recursive: true });
    const subpaths = ['config-mutation', 'channel-core', 'routing', 'approval-delivery-runtime',
      'approval-handler-runtime', 'approval-gateway-runtime', 'channel-runtime-context'];
    const exports = {};
    for (const subpath of subpaths) {
      exports[`./plugin-sdk/${subpath}`] = `./dist/plugin-sdk/${subpath}.js`;
      writeFileSync(path.join(sdk, `${subpath}.js`), `throw new Error('${importMarker}');`);
    }
    const manifest = path.join(installed, 'package.json');
    const writeManifest = (version, name = 'openclaw') =>
      writeFileSync(manifest, JSON.stringify({ name, version, type: 'module', exports }));

    writeFileSync(manifest, '{');
    let result = run({ installed, expected: TESTED_OPENCLAW });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /cannot read installed OpenClaw package metadata/);
    assert.ok(!result.output.includes(importMarker), result.output);

    writeManifest(TESTED_OPENCLAW, 'unrelated-package');
    result = run({ installed, expected: TESTED_OPENCLAW });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /installed package metadata must name openclaw/);
    assert.ok(!result.output.includes(importMarker), result.output);

    writeManifest(wrongVersion);
    for (const expected of [undefined, TESTED_OPENCLAW]) {
      result = run({ installed, expected });
      assert.equal(result.status, 1, result.output);
      assert.match(result.output, /installed OpenClaw must match the expected exact version/);
      assert.ok(!result.output.includes(importMarker), result.output);
    }

    // A match must reach SDK evaluation. The fixture deliberately stops there.
    result = run({ installed, expected: wrongVersion });
    assert.equal(result.status, 1, result.output);
    assert.ok(result.output.includes(importMarker), result.output);
  });

  test(`${name} standalone allows optional runs without an SDK`, () => {
    const { status, output } = run();
    assert.equal(status, 0, output);
    assert.match(output, /# SKIP/);
  });
}

test('required SDK runner accepts passes and rejects both failures and skips', t => {
  const file = path.join(scratch(t), 'suite.cjs');
  const run = () => runNode([runner, file], { expected: TESTED_OPENCLAW });
  const header = "const { test } = require('node:test');\n";
  writeFileSync(file, header + "test('passes', () => {});\n");
  let result = run();
  assert.equal(result.status, 0, result.output);

  writeFileSync(file, header + "test('fails', () => { throw new Error('ordinary test failure'); });\n");
  result = run();
  assert.equal(result.status, 1, result.output);
  assert.match(result.output, /ordinary test failure/);

  writeFileSync(file, header + "test('parent passes', async t => { await t.test('skipped fixture', { skip: true }, () => {}); });\n");
  result = run();
  assert.equal(result.status, 1, result.output);
  assert.match(result.output, /Required OpenClaw SDK run skipped 1 test/);
});
