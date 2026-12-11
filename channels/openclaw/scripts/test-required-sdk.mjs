import assert from 'node:assert/strict';
import { realpathSync } from 'node:fs';
import { finished } from 'node:stream/promises';
import { run } from 'node:test';
import { spec } from 'node:test/reporters';
import { fileURLToPath } from 'node:url';
import { expectedOpenClawVersion } from '../tests/openclaw-version.js';

const requiredProbes = [
  ['native-sdk.test.js', [
    "the installed package exports what enclos usage's reader loads from it (#348)",
    'the installed public SDK registers a channel entry directly and builds isolated session keys',
    'the combined channel registers the native approval context with its actual persisted route',
    'the installed scoped media loader preserves HTML and rejects an unrelated local root',
    'the installed native fallback retains every question and respects existing fallback text',
    'installed native session workers read, rename and clear only the selected title',
    'installed native inbound dispatch retains each exact upstream run abort signal',
    'an installed native resolver failure reaches the app and settles answering',
    'the native message target resolver accepts owned bridge conversations without directory lookup',
    'the installed SDK has the speech a spoken turn is heard and answered with (ADR 0085)',
    'the installed SDK builds the model catalogue the app lists, per agent and per view',
    'with no login, the installed SDK lists model providers the agent cannot use',
  ]],
  ['native-approvals.test.js', [
    'installed public SDK delivers authoritative views and canonical resolver preserves exact reviewer',
  ]],
].map(([file, names]) => [fileURLToPath(new URL(`../tests/${file}`, import.meta.url)), names]);

function canonicalFile(file) {
  try {
    return realpathSync.native(file);
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error;
    return undefined;
  }
}

export async function runRequiredSdk(files, probes) {
  // Node can inherit test filters from startup options and omit tests without
  // emitting skip events. Option files can also supply filters indirectly.
  const optionSource = process.env.NODE_OPTIONS ? 'NODE_OPTIONS'
    : process.execArgv.length ? 'Node CLI options' : undefined;
  if (optionSource) {
    console.error(`Required OpenClaw SDK run does not support ${optionSource}. Run plain node with NODE_OPTIONS unset.`);
    return 1;
  }

  assert.ok(files.length, 'Pass the channel test files to run');
  assert.notEqual(process.env.ENCLOS_OPENCLAW_EXPECTED_VERSION, undefined,
    'ENCLOS_OPENCLAW_EXPECTED_VERSION is required for the SDK test run');
  expectedOpenClawVersion();

  const missing = probes.map(([file, names]) => ({
    file,
    canonical: canonicalFile(file),
    names: new Set(names),
  }));
  let success = false;
  const results = run({ files });
  results.on('test:summary', summary => {
    if (summary.file === undefined) success = summary.success;
  });

  // Skipped suites are reported as events but can be absent from summary counts.
  let invalidResult = false;
  function recordResult({ file, name, details, skip, todo, expectFailure }, passed) {
    const directive = skip !== undefined ? 'skip'
      : todo !== undefined ? 'todo'
      : expectFailure !== undefined ? 'expected failure'
      : undefined;
    if (directive) {
      console.error(`Required OpenClaw SDK run reported ${directive}: ${file}: ${name}`);
      invalidResult = true;
    } else if (!passed) {
      invalidResult = true;
    } else if (details.type === 'test' && file !== undefined) {
      const canonical = canonicalFile(file);
      if (canonical !== undefined) {
        for (const probe of missing) {
          if (probe.canonical === canonical) probe.names.delete(name);
        }
      }
    }
  }
  results.on('test:pass', result => recordResult(result, true));
  results.on('test:fail', result => recordResult(result, false));
  const report = results.compose(spec);
  report.pipe(process.stdout, { end: false });
  await finished(report, { cleanup: true });

  for (const { file, names } of missing) {
    for (const name of names) {
      console.error(`Required OpenClaw SDK probe did not pass: ${file}: ${name}`);
      invalidResult = true;
    }
  }
  return success && !invalidResult ? 0 : 1;
}

// Early Node 24 releases lack import.meta.main. Compare canonical paths so
// invoking the script through a symlink still reaches the runner.
const isMain = import.meta.main ?? (
  process.argv[1] !== undefined &&
  canonicalFile(process.argv[1]) === canonicalFile(fileURLToPath(import.meta.url))
);
if (isMain) {
  process.exitCode = await runRequiredSdk(process.argv.slice(2), requiredProbes);
}
