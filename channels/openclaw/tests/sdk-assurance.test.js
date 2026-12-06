import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { TESTED_OPENCLAW } from '../channel.js';

const wrongVersion = '1900.1.1';
const importMarker = 'SDK fixture evaluated';
const runner = fileURLToPath(new URL('../scripts/test-required-sdk.mjs', import.meta.url));

function scratch(t) {
  const dir = mkdtempSync(path.join(realpathSync(tmpdir()), 'enclos-sdk-assurance-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runNode(args, { installed, expected, input, nodeOptions } = {}) {
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  delete env.NODE_TEST_CONTEXT;
  delete env.ENCLOS_OPENCLAW_PACKAGE;
  delete env.ENCLOS_OPENCLAW_EXPECTED_VERSION;
  if (installed !== undefined) env.ENCLOS_OPENCLAW_PACKAGE = installed;
  if (expected !== undefined) env.ENCLOS_OPENCLAW_EXPECTED_VERSION = expected;
  if (nodeOptions !== undefined) env.NODE_OPTIONS = nodeOptions;
  const result = spawnSync(process.execPath, args, { env, input, encoding: 'utf8', timeout: 30_000 });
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

test('required SDK runner enforces test outcomes and individual probe coverage', async t => {
  const fixture = scratch(t);
  const sdk = path.join(fixture, 'native-sdk.test.cjs');
  const approvals = path.join(fixture, 'native-approvals.test.cjs');
  const files = [sdk, approvals];
  const probes = [[sdk, ['SDK one', 'SDK two']], [approvals, ['approval probe']]];
  const run = (selected = files, { required = probes, nodeOptions, nodeArgs = [] } = {}) =>
    runNode([...nodeArgs, '-', runner, ...selected], {
      expected: TESTED_OPENCLAW,
      nodeOptions,
      input: `
        import { pathToFileURL } from 'node:url';
        const { runRequiredSdk } = await import(pathToFileURL(process.argv[2]));
        process.exitCode = await runRequiredSdk(process.argv.slice(3), ${JSON.stringify(required)});
      `,
    });
  const writeTests = (file, names, extra = '') => writeFileSync(file,
    "const { describe, test } = require('node:test');\n" +
    names.map(name => `test(${JSON.stringify(name)}, () => {});\n`).join('') + extra);
  writeTests(sdk, probes[0][1]);
  writeTests(approvals, probes[1][1]);

  await t.test('all probes pass', () => {
    const result = run();
    assert.equal(result.status, 0, result.output);
  });

  await t.test('all probes pass through a symlinked test directory', () => {
    const alias = path.join(scratch(t), 'alias');
    symlinkSync(fixture, alias, 'dir');
    const aliasedProbes = probes.map(([file, names]) => [path.join(alias, path.basename(file)), names]);
    const result = run(aliasedProbes.map(([file]) => file), { required: aliasedProbes });
    assert.equal(result.status, 0, result.output);
  });

  for (const [label, source, diagnostic] of [
    ['ordinary failure', "test('fails', () => { throw new Error('ordinary test failure'); });",
      /ordinary test failure/],
    ['test skip with an empty reason', "test('skipped with empty reason', { skip: '' }, () => {});",
      /reported skip: .*: skipped with empty reason/],
    ['nested test skip', "test('parent', async t => { await t.test('skipped test', { skip: true }, () => {}); });",
      /reported skip: .*: skipped test/],
    ['top-level suite skip', "describe.skip('skipped suite', () => { test('child', () => {}); });",
      /reported skip: .*: skipped suite/],
    ['nested suite skip', "describe('parent', () => { describe.skip('nested suite', () => {}); });",
      /reported skip: .*: nested suite/],
    ['todo', "test('unfinished test', { todo: '' }, () => {});", /reported todo: .*: unfinished test/],
  ]) {
    await t.test(label, () => {
      writeTests(sdk, probes[0][1], source);
      const result = run();
      assert.equal(result.status, 1, result.output);
      assert.match(result.output, diagnostic);
      assert.doesNotMatch(result.output, /probe did not pass/);
    });
  }
  const failingTest = "test('other', () => { throw new Error('ordinary test failure'); });";
  await t.test('rejects Node options that could filter out an ordinary failure', () => {
    writeTests(sdk, probes[0][1], failingTest);
    const unfiltered = run();
    assert.equal(unfiltered.status, 1, unfiltered.output);
    assert.match(unfiltered.output, /ordinary test failure/);
    assert.doesNotMatch(unfiltered.output, /probe did not pass/);

    const filtered = run(files, { nodeOptions: '--test-skip-pattern=other' });
    assert.equal(filtered.status, 1, filtered.output);
    assert.match(filtered.output, /Required OpenClaw SDK run does not support NODE_OPTIONS/);
  });

  await t.test('rejects Node CLI flags that could filter out an ordinary failure', () => {
    writeTests(sdk, probes[0][1], failingTest);
    const result = run(files, { nodeArgs: ['--test-skip-pattern=other'] });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /Required OpenClaw SDK run does not support Node CLI options/);
  });

  writeTests(sdk, probes[0][1]);

  for (const [requiredFile, names] of probes) {
    const otherFile = files.find(file => file !== requiredFile);
    await t.test(`missing ${path.basename(requiredFile)}`, () => {
      const result = run([otherFile]);
      assert.equal(result.status, 1, result.output);
      for (const name of names) {
        assert.ok(result.output.includes(`probe did not pass: ${requiredFile}: ${name}`), result.output);
      }
    });

    for (const name of names) {
      await t.test(`missing individual probe ${name} despite passing tests in both files`, () => {
        writeTests(requiredFile, [...names.filter(probe => probe !== name), 'unrelated passing test']);
        writeTests(otherFile, [...probes.find(([file]) => file === otherFile)[1], name]);
        const result = run();
        assert.equal(result.status, 1, result.output);
        assert.ok(result.output.includes(`probe did not pass: ${requiredFile}: ${name}`), result.output);
      });
      for (const [file, probeNames] of probes) writeTests(file, probeNames);
    }
  }

  await t.test('empty probe file', () => {
    writeFileSync(sdk, '');
    const result = run();
    assert.equal(result.status, 1, result.output);
    for (const name of probes[0][1]) {
      assert.ok(result.output.includes(`probe did not pass: ${sdk}: ${name}`), result.output);
    }
  });

  await t.test('CLI requires the repository probes', () => {
    writeTests(sdk, probes[0][1]);
    const result = runNode([runner, ...files], { expected: TESTED_OPENCLAW });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /✔ SDK one/);
    assert.match(result.output, /probe did not pass: .*native-sdk\.test\.js:/);
    assert.match(result.output, /probe did not pass: .*native-approvals\.test\.js:/);
  });
});

test('required SDK runner CLI recognizes a symlinked entry point', t => {
  const alias = path.join(scratch(t), 'runner # alias.mjs');
  symlinkSync(runner, alias);
  const result = runNode([alias]);
  assert.equal(result.status, 1, result.output);
  assert.match(result.output, /Pass the channel test files to run/);
});

test('required SDK runner CLI rejects test filters before running files', t => {
  const fixture = path.join(scratch(t), 'filtered.test.cjs');
  writeFileSync(fixture, `throw new Error(${JSON.stringify(importMarker)});`);
  const filter = '--test-skip-pattern=other';
  for (const [nodeArgs, nodeOptions, source] of [
    [[], filter, /NODE_OPTIONS/],
    [[filter], undefined, /Node CLI options/],
  ]) {
    const result = runNode([...nodeArgs, runner, fixture], { expected: TESTED_OPENCLAW, nodeOptions });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /Required OpenClaw SDK run does not support/);
    assert.match(result.output, source);
    assert.ok(!result.output.includes(importMarker), result.output);
  }
});

test('importing the required SDK runner does not invoke its CLI', t => {
  const entry = path.join(scratch(t), 'import-runner.mjs');
  writeFileSync(entry, `
    import { runRequiredSdk } from ${JSON.stringify(new URL('../scripts/test-required-sdk.mjs', import.meta.url).href)};
    if (typeof runRequiredSdk !== 'function') throw new Error('Missing SDK runner export');
    console.log('SDK runner imported');
  `);
  const result = runNode([entry, runner]);
  assert.equal(result.status, 0, result.output);
  assert.equal(result.output.trim(), 'SDK runner imported');
});
