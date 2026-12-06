import assert from 'node:assert/strict';
import { run } from 'node:test';
import { spec } from 'node:test/reporters';
import { expectedOpenClawVersion } from '../tests/openclaw-version.js';

const files = process.argv.slice(2);
assert.ok(files.length, 'Pass the channel test files to run');
assert.notEqual(process.env.ENCLOS_OPENCLAW_EXPECTED_VERSION, undefined,
  'ENCLOS_OPENCLAW_EXPECTED_VERSION is required for the SDK test run');
expectedOpenClawVersion();

const results = run({ files });
results.on('test:summary', ({ file, success, counts }) => {
  if (file !== undefined) return;
  if (counts.skipped > 0) {
    console.error(`Required OpenClaw SDK run skipped ${counts.skipped} test(s)`);
    process.exitCode = 1;
  }
  if (!success) process.exitCode = 1;
});
results.compose(spec).pipe(process.stdout);
