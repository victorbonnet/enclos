import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { mediaFolder, stageMedia } from '../media.js';
import { accountFixture } from './helpers.js';

test('local HTML keeps its bytes and travels as a bounded ordinary attachment', async t => {
  const account = accountFixture(t), folder = path.dirname(account.socket);
  const source = path.join(folder, 'page.html'), bytes = Buffer.from('<!doctype html><style>p{color:red}</style><p>Private page</p>');
  fs.writeFileSync(source, bytes);
  const sdk = { mediaRoots: () => [folder], async loadMedia(url, options) {
    assert.equal(url, source); assert.deepEqual(options.localRoots, [folder]);
    assert.equal(options.optimizeImages, false);
    return { buffer: fs.readFileSync(url), fileName: 'page.html', contentType: 'text/html' };
  } };
  const [attachment] = await stageMedia(account, [source], { sdk, cfg: {} });
  assert.equal(attachment.mime, 'text/html'); assert.equal(attachment.name, 'page.html');
  assert.equal(attachment.size, bytes.length); assert.ok(attachment.file.endsWith('.html'));
  assert.deepEqual(fs.readFileSync(path.join(mediaFolder(account), attachment.file)), bytes);
});

test('remote output is not fetched and revoked media preparation writes nothing', async t => {
  const account = accountFixture(t); let calls = 0;
  const sdk = { mediaRoots: () => [], async loadMedia() { calls++; return { buffer: Buffer.from('data'), fileName: 'file.txt', contentType: 'text/plain' }; } };
  await assert.rejects(stageMedia(account, ['https://example.invalid/private'], { sdk, cfg: {} }), /local permitted file/);
  assert.equal(calls, 0);
  let live = true;
  sdk.loadMedia = async () => { live = false; return { buffer: Buffer.from('data'), fileName: 'file.txt', contentType: 'text/plain' }; };
  await assert.rejects(stageMedia(account, ['/permitted/file.txt'], { sdk, cfg: {}, assertCurrent() { if (!live) throw new Error('revoked'); } }), /revoked/);
  assert.deepEqual(fs.readdirSync(mediaFolder(account)), []);
});
