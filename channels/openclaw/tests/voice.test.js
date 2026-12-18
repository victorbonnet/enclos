import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createChannel, TESTED_OPENCLAW } from '../channel.js';
import { decode, encode, message } from '../protocol.js';
import { mediaFolder } from '../media.js';
import { audioMime, ClipReceiver, heardText, isVoiceClip, SPOKEN_INSTRUCTION } from '../voice.js';
import { accountFixture, bridge, waitFor } from './helpers.js';

const fixture = name => JSON.parse(readFileSync(new URL(`../../../crates/enclos-protocol/tests/fixtures/plugin/${name}.json`, import.meta.url), 'utf8'));

function configured(account) {
  return { channels: { enclos: { accounts: { [account.accountId]: account } } },
    bindings: [{ agentId: account.agentId, match: { channel: 'enclos', accountId: account.accountId } }] };
}

// A stand-in for the OpenClaw runtime: it hears `heard` in any clip and
// writes `speech` as the audio of any reply.
function voiceHarness(t, { heard = 'What is the weather in Paris?', replies = [[{ text: 'Sunny, around twenty degrees.' }, { kind: 'final' }]], speech = 'reply.mp3', hears = true, speaks = true } = {}) {
  const account = accountFixture(t), cfg = configured(account), folder = path.dirname(account.socket);
  const calls = { ingress: [], contexts: [], dispatch: [], transcribe: [], clips: [], tts: [], hooks: {} };
  const api = { version: TESTED_OPENCLAW, config: { current: () => cfg }, channel: {
    text: { hasControlCommand: text => text.startsWith('/') },
    routing: {
      resolveAgentRoute: () => ({ agentId: account.agentId, matchedBy: 'binding.account' }),
      buildAgentSessionKey: ({ agentId, accountId, peer }) => `agent:${agentId}:enclos:${accountId}:direct:${peer.id}`,
    },
    inbound: {
      ingress: { async resolve(params) {
        calls.ingress.push(params);
        return { ingress: { admission: 'dispatch' }, senderAccess: { allowed: true }, routeAccess: { allowed: true },
          activationAccess: { shouldSkip: false }, commandAccess: { authorized: true } };
      } },
      buildContext(params) { calls.contexts.push(params); return params; },
      async dispatch(params) {
        params.assertAuthority(); calls.dispatch.push(params);
        calls.context = await calls.hooks.before_prompt_build?.({}, { sessionKey: params.route.sessionKey, agentId: account.agentId, accountId: account.accountId, messageChannel: 'enclos' });
        for (const [payload, info] of replies) await params.delivery.deliver(payload, info);
      },
    },
  } };
  if (hears) api.mediaUnderstanding = { async transcribeAudioFile(params) {
    calls.transcribe.push(params);
    calls.clips.push({ bytes: readFileSync(params.filePath), mode: statSync(params.filePath).mode & 0o777 });
    if (heard instanceof Error) throw heard;
    return { text: heard };
  } };
  if (speaks) api.tts = { async textToSpeech(params) {
    calls.tts.push(params);
    if (!speech) return { success: false, error: 'no speech provider is configured' };
    const audioPath = path.join(folder, speech);
    writeFileSync(audioPath, 'synthesized audio');
    return { success: true, audioPath, outputFormat: 'mp3' };
  } };
  const sdk = { mediaRoots: () => [folder], loadMedia: async url => ({ buffer: readFileSync(url), fileName: path.basename(url), contentType: 'application/octet-stream' }) };
  const channel = createChannel(sdk);
  channel.setRuntime(api);
  channel.registerFull({ on(name, handler) { calls.hooks[name] = handler; } });
  return { account, cfg, folder, calls, api, channel, incoming: path.join(folder, 'incoming', account.accountId) };
}

async function start(t, { channel, cfg, account }, capabilities = ['voice']) {
  const controller = new AbortController();
  const lifetime = channel.plugin.gateway.startAccount({ cfg, accountId: account.accountId, abortSignal: controller.signal, setStatus() {} });
  t.after(async () => { controller.abort(); await lifetime; });
  await waitFor(() => existsSync(account.socket));
  const owner = await bridge(account.socket); t.after(() => owner.close());
  return { owner, hello: await owner.hello({ capabilities }) };
}

const wav = Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(100_000, 7)]);
function spokenClip(bytes = wav, fields = {}) {
  return message('message.in', { conversation: 'c', person: 'alice@example.com', text: '', files: [{ name: 'turn.wav', mime: 'audio/wav', size: bytes.length }], spoken: true, ...fields });
}
function parts(input, bytes = wav, size = 45_000) {
  const frames = [];
  for (let offset = 0; offset < bytes.length; offset += size) {
    frames.push(message('message.part', { message: input.id, file: 0, offset, data: bytes.subarray(offset, offset + size).toString('base64url') }));
  }
  return frames;
}
const leftovers = folder => existsSync(folder) ? readdirSync(folder) : [];

test('spoken-turn frames decode, and their fixtures keep their fields', () => {
  const clip = fixture('from_bridge_message_in_spoken'), words = fixture('from_bridge_message_in_spoken_text');
  assert.deepEqual(decode(encode(clip)), clip); assert.deepEqual(decode(encode(words)), words);
  assert.equal(isVoiceClip(clip.files), true);
  const heard = fixture('from_plugin_message_heard'), reply = fixture('from_plugin_message_out_spoken');
  assert.deepEqual(Object.keys(message('message.heard', { of: heard.of, text: heard.text })).sort(), Object.keys(heard).sort());
  assert.equal(reply.spoken, true); assert.equal(reply.attachments.length, 1); assert.equal(audioMime(reply.attachments[0].name), reply.attachments[0].mime);
  assert.equal(decode(encode(message('message.part', { message: 'm', file: 0, offset: 0, data: 'AA' }))).message, 'm');
  assert.throws(() => decode(encode(message('message.part', { file: 0, offset: 0, data: 'AA' }))), e => e.code === 'bad_message');
  assert.throws(() => decode(encode(message('message.in', { conversation: 'c', person: 'p', text: '', spoken: 'yes' }))), e => e.code === 'bad_message');
  assert.throws(() => decode(encode(message('message.in', { conversation: 'c', person: 'p', text: '', files: {} }))), e => e.code === 'bad_message');
});

test('a voice clip is one bounded .wav, and what was heard is plain bounded text', () => {
  const clip = { name: 'turn.wav', mime: 'audio/wav', size: 10 };
  assert.equal(isVoiceClip([clip]), true);
  assert.equal(isVoiceClip([{ ...clip, name: 'Turn.WAV' }]), true);
  for (const files of [[], [clip, clip], [{ ...clip, mime: 'audio/x-wav' }], [{ ...clip, name: 'turn.mp3' }], [{ ...clip, name: '.wav' }],
    [{ ...clip, name: '../turn.wav' }], [{ ...clip, size: 0 }], [{ ...clip, size: 10_000_001 }], [{ name: 'photo.png', mime: 'image/png', size: 10 }], undefined]) {
    assert.equal(isVoiceClip(files), false, JSON.stringify(files));
  }
  assert.equal(heardText('  Hello\r\nthere\x07 \x1b[0m '), 'Hello\nthere   [0m');
  assert.equal([...heardText('é'.repeat(5000))].length, 4000);
  assert.equal(heardText(' \n\t '), ''); assert.equal(heardText(undefined), '');
  assert.deepEqual(['a.mp3', 'a.OGG', 'a.opus', 'a.wav', 'a.m4a', 'a.bin', 'a'].map(audioMime),
    ['audio/mpeg', 'audio/ogg', 'audio/ogg', 'audio/wav', 'audio/mp4', undefined, undefined]);
});

test('voice is named only to a bridge that names it, by a runtime that can hear and speak', async t => {
  const named = async (options, capabilities) => (await start(t, voiceHarness(t, options), capabilities)).hello.capabilities.includes('voice');
  assert.equal(await named({}, ['voice']), true);
  assert.equal(await named({}, []), false);
  assert.equal(await named({ hears: false }, ['voice']), false);
  assert.equal(await named({ speaks: false }, ['voice']), false);
  // Nor where the runtime's configuration turns audio understanding off:
  // every voice clip would be refused.
  const deaf = voiceHarness(t); deaf.cfg.tools = { media: { audio: { enabled: false } } };
  assert.equal((await start(t, deaf)).hello.capabilities.includes('voice'), false);
  // Without the media folder a reply's audio leaves through, nothing is spoken.
  const bare = voiceHarness(t), channel = createChannel();
  channel.setRuntime(bare.api);
  assert.equal((await start(t, { ...bare, channel })).hello.capabilities.includes('voice'), false);
});

test('a spoken clip is received in parts, heard, given to the runtime as the person\'s words and answered aloud', async t => {
  const harness = voiceHarness(t), { calls, account } = harness;
  const { owner } = await start(t, harness);
  // A signature on a spoken turn grants nothing: it is ignored.
  const input = spokenClip(wav, { host: true, signed: { at: 1, sig: 'AAAA' } });
  owner.send(input); for (const part of parts(input)) owner.send(part);
  const heard = await owner.next('message.heard');
  assert.deepEqual([heard.of, heard.text], [input.id, 'What is the weather in Paris?']);
  const reply = await owner.next('message.out');
  await owner.next('ack', input.id);

  assert.equal(calls.transcribe.length, 1);
  assert.equal(calls.transcribe[0].mime, 'audio/wav'); assert.equal(calls.transcribe[0].cfg, harness.cfg);
  assert.equal(path.basename(calls.transcribe[0].filePath), 'turn.wav');
  assert.equal(path.dirname(path.dirname(calls.transcribe[0].filePath)), harness.incoming);
  assert.ok(calls.clips[0].bytes.equals(wav)); assert.equal(calls.clips[0].mode, 0o600);
  assert.deepEqual(leftovers(harness.incoming), [], 'the clip is removed once it was heard');

  const context = calls.contexts[0];
  assert.deepEqual(context.message, { body: heard.text, rawBody: heard.text, bodyForAgent: heard.text, commandBody: heard.text,
    inboundEventKind: 'user_request', sourceModality: 'voice' });
  assert.deepEqual(context.media, []);
  assert.equal(context.sender.id, 'alice@example.com', 'never the owner sender');
  assert.deepEqual(calls.ingress[0].allowFrom, ['alice@example.com']);
  assert.equal(calls.ingress[0].command.hasControlCommand, false);
  assert.deepEqual(calls.context, { prependContext: SPOKEN_INSTRUCTION });

  assert.deepEqual(calls.tts.map(call => [call.text, call.channel, call.agentId]), [['Sunny, around twenty degrees.', 'enclos', account.agentId]]);
  assert.equal(reply.text, 'Sunny, around twenty degrees.'); assert.equal(reply.spoken, true);
  assert.equal(reply.reply_to, input.id); assert.equal(reply.kind, 'reply');
  assert.equal(reply.attachments.length, 1);
  assert.equal(reply.attachments[0].mime, 'audio/mpeg'); assert.equal(reply.attachments[0].name, 'reply.mp3');
  assert.equal(readFileSync(path.join(mediaFolder(account), reply.attachments[0].file), 'utf8'), 'synthesized audio');
  assert.deepEqual(Object.keys(reply).sort(), Object.keys(fixture('from_plugin_message_out_spoken')).sort());
  assert.equal(owner.pending.some(frame => frame.type === 'message.heard'), false, 'heard once');
  assert.equal(harness.channel.running.get(account.accountId).transport.state.outbox.some(kept => kept.type === 'message.heard'), false, 'not kept for resend');

  // The bridge sends one it has no `ack` for again, whole: it is not heard twice.
  owner.send(input); for (const part of parts(input)) owner.send(part);
  await owner.next('ack', input.id);
  assert.equal(calls.transcribe.length, 1); assert.equal(calls.dispatch.length, 1);
  assert.deepEqual(leftovers(harness.incoming), []);

  // A typed message after it is not spoken, nor answered aloud.
  const typed = message('message.in', { conversation: 'c', person: 'alice@example.com', text: 'and tomorrow?' });
  owner.send(typed); await owner.next('ack', typed.id);
  assert.equal((await owner.next('message.out')).spoken, undefined);
  assert.equal(calls.contexts[1].message.sourceModality, undefined); assert.equal(calls.context, undefined);
  assert.equal(calls.tts.length, 1);
});

test('a part that is not the next one refuses the spoken turn, and no turn starts', async t => {
  const bad = [
    frames => { frames[1].offset += 1; },
    frames => { frames.reverse(); },
    frames => { frames[0].file = 1; },
    frames => { frames[2].data += 'AAAA'; },
    frames => { frames[1].data = 'not base64!'; },
    frames => { frames[1].data = ''; },
    frames => { delete frames[0].offset; },
  ];
  const harness = voiceHarness(t), { calls } = harness;
  const { owner } = await start(t, harness);
  for (const spoil of bad) {
    const input = spokenClip(), frames = parts(input);
    spoil(frames);
    owner.send(input); for (const part of frames) owner.send(part);
    const refused = await owner.next('error');
    assert.deepEqual([refused.of, refused.code], [input.id, 'bad_message']);
    // What follows of the refused message is passed over, not answered.
    const probe = message('turn.abort', { conversation: 'c', of: 'none' }); owner.send(probe); await owner.next('ack', probe.id);
    assert.deepEqual(owner.pending, []);
    assert.deepEqual(leftovers(harness.incoming), []);
  }
  // More bytes than a part may hold.
  const big = Buffer.alloc(50_000, 1), input = spokenClip(big);
  owner.send(input); owner.send(parts(input, big, 50_000)[0]);
  assert.equal((await owner.next('error', input.id)).code, 'bad_message');
  assert.equal(calls.transcribe.length, 0); assert.equal(calls.dispatch.length, 0);
  // The next whole one is taken.
  const good = spokenClip(); owner.send(good); for (const part of parts(good)) owner.send(part);
  await owner.next('ack', good.id);
  assert.equal(calls.dispatch.length, 1);
});

test('a clip the runtime cannot transcribe, or with no words in it, is refused and starts no turn', async t => {
  for (const heard of [new Error('SENSITIVE_PROVIDER_DIAGNOSTIC'), '', '  \n ', null]) {
    const harness = voiceHarness(t, { heard }), { calls } = harness;
    const { owner } = await start(t, harness);
    const input = spokenClip(); owner.send(input); for (const part of parts(input)) owner.send(part);
    const refused = await owner.next('error', input.id);
    assert.equal(refused.code, 'unsupported'); assert.equal(refused.message.includes('SENSITIVE'), false);
    assert.equal(calls.transcribe.length, 1); assert.equal(calls.dispatch.length, 0); assert.equal(calls.ingress.length, 0);
    assert.equal(owner.pending.some(frame => ['message.heard', 'message.out', 'ack'].includes(frame.type)), false);
    assert.deepEqual(leftovers(harness.incoming), []);
  }
});

test('no file but the voice clip of a spoken turn is taken, and none without voice', async t => {
  const harness = voiceHarness(t), { calls } = harness;
  const { owner } = await start(t, harness);
  const refusal = async (input, code) => { owner.send(input); assert.equal((await owner.next('error', input.id)).code, code, JSON.stringify(input)); };
  const base = { conversation: 'c', person: 'alice@example.com' }, clip = { name: 'turn.wav', mime: 'audio/wav', size: 4 };
  const photo = message('message.in', { ...base, text: 'look', files: [{ name: 'photo.png', mime: 'image/png', size: 4 }] });
  await refusal(photo, 'unsupported');
  owner.send(message('message.part', { message: photo.id, file: 0, offset: 0, data: 'AAAAAA' }));
  await refusal(message('message.in', { ...base, text: '', files: [clip] }), 'unsupported');
  await refusal(message('message.in', { ...base, text: '', files: [clip], spoken: false }), 'unsupported');
  await refusal(message('message.in', { ...base, text: '', files: [{ name: 'photo.png', mime: 'image/png', size: 4 }], spoken: true }), 'bad_message');
  await refusal(message('message.in', { ...base, text: '', files: [clip, clip], spoken: true }), 'bad_message');
  await refusal(message('message.in', { ...base, text: '', files: [], spoken: true }), 'bad_message');
  await refusal(message('message.in', { ...base, text: 'words too', files: [clip], spoken: true }), 'bad_message');
  await refusal(message('message.in', { ...base, text: '  ', spoken: true }), 'bad_message');
  await refusal(message('message.in', { ...base, text: 'hi', spoken: true, attachments: [{ file: 'a.txt', name: 'a.txt', mime: 'text/plain', size: 1 }] }), 'bad_message');
  // A part of no message being received names itself in its refusal.
  const stray = message('message.part', { message: 'no-such-message', file: 0, offset: 0, data: 'AAAAAA' });
  await refusal(stray, 'bad_message');
  assert.deepEqual(owner.pending, []);
  assert.equal(calls.dispatch.length, 0); assert.deepEqual(leftovers(harness.incoming), []);

  // To a bridge that named no voice, or on a runtime that cannot hear, nothing spoken is taken.
  for (const [options, capabilities] of [[{}, []], [{ hears: false }, ['voice']]]) {
    const other = voiceHarness(t, options), plain = (await start(t, other, capabilities)).owner;
    const input = spokenClip(); plain.send(input); for (const part of parts(input)) plain.send(part);
    assert.equal((await plain.next('error', input.id)).code, 'unsupported');
    const words = message('message.in', { ...base, text: 'Catch me up.', spoken: true }); plain.send(words);
    assert.equal((await plain.next('error', words.id)).code, 'unsupported');
    const part = message('message.part', { message: 'no-such-message', file: 0, offset: 0, data: 'AAAAAA' }); plain.send(part);
    assert.equal((await plain.next('error', part.id)).code, 'unsupported');
    assert.deepEqual(plain.pending, []);
    assert.equal(other.calls.dispatch.length, 0); assert.equal(existsSync(other.incoming), false);
  }
});

test('spoken words need no transcription, and a reply that cannot be synthesized is its text alone', async t => {
  const harness = voiceHarness(t, { speech: null }), { calls } = harness;
  const { owner } = await start(t, harness);
  const input = { ...fixture('from_bridge_message_in_spoken_text'), signed: { at: 1, sig: 'AAAA' } };
  owner.send(input); await owner.next('ack', input.id);
  assert.equal(calls.transcribe.length, 0);
  assert.equal(calls.contexts[0].message.body, 'Catch me up.'); assert.equal(calls.contexts[0].message.sourceModality, 'voice');
  assert.equal(calls.contexts[0].sender.id, 'alice@example.com');
  assert.deepEqual(calls.context, { prependContext: SPOKEN_INSTRUCTION });
  const reply = await owner.next('message.out');
  assert.equal(calls.tts.length, 1);
  assert.equal(reply.text, 'Sunny, around twenty degrees.'); assert.equal(reply.spoken, undefined); assert.equal(reply.attachments, undefined);
  assert.equal(owner.pending.some(frame => frame.type === 'message.heard'), false, 'typed words are not reported as heard');
  assert.deepEqual(readdirSync(mediaFolder(harness.account)), []);

  // Speech that throws, or audio of a type no device plays, is no different.
  for (const options of [{ speech: 'reply.bin' }, { speaks: true, speech: 'reply.mp3' }]) {
    const other = voiceHarness(t, options);
    if (options.speech === 'reply.mp3') other.api.tts.textToSpeech = async () => { throw new Error('speech runtime unavailable'); };
    const { owner: peer } = await start(t, other);
    const words = message('message.in', { conversation: 'c', person: 'alice@example.com', text: 'Catch me up.', spoken: true });
    peer.send(words); await peer.next('ack', words.id);
    const plain = await peer.next('message.out');
    assert.equal(plain.text, 'Sunny, around twenty degrees.'); assert.equal(plain.spoken, undefined); assert.equal(plain.attachments, undefined);
  }
});

test('without the prompt hook the instruction precedes the agent\'s copy of the words only', async t => {
  const harness = voiceHarness(t), channel = createChannel({ mediaRoots: () => [harness.folder], loadMedia: async url => ({ buffer: readFileSync(url), fileName: path.basename(url) }) });
  channel.setRuntime(harness.api);
  const { owner } = await start(t, { ...harness, channel });
  const input = message('message.in', { conversation: 'c', person: 'alice@example.com', text: 'Catch me up.', spoken: true });
  owner.send(input); await owner.next('ack', input.id);
  const said = harness.calls.contexts[0].message;
  assert.equal(said.body, 'Catch me up.'); assert.equal(said.rawBody, 'Catch me up.'); assert.equal(said.commandBody, 'Catch me up.');
  assert.equal(said.bodyForAgent, `${SPOKEN_INSTRUCTION}\n\nCatch me up.`);
});

test('only the final reply is spoken, and audio the runtime made itself is marked spoken, not synthesized again', async t => {
  const harness = voiceHarness(t, { replies: [] }), { calls, folder, account } = harness;
  const own = path.join(folder, 'own.opus'), page = path.join(folder, 'page.html');
  writeFileSync(own, 'runtime audio'); writeFileSync(page, '<p>page</p>');
  harness.api.channel.inbound.dispatch = async params => {
    calls.dispatch.push(params);
    const sent = [];
    for (const [payload, info] of [
      [{ text: 'Working on it.' }, { kind: 'block' }],
      [{ text: 'tool output' }, { kind: 'tool' }],
      [{ text: 'The agent failed.', isError: true }, { kind: 'final' }],
      [{ text: 'Here is the page.', mediaUrl: page }, { kind: 'final' }],
      [{ text: 'Sunny.', mediaUrl: own, spokenText: 'Sunny.', audioAsVoice: true }, { kind: 'final' }],
      [{ mediaUrl: own, ttsSupplement: { spokenText: 'Sunny.', visibleTextAlreadyDelivered: true } }, { kind: 'final' }],
    ]) sent.push(await params.delivery.deliver(payload, info));
    calls.sent = sent;
  };
  const { owner } = await start(t, harness);
  const input = message('message.in', { conversation: 'c', person: 'alice@example.com', text: 'Weather?', spoken: true });
  owner.send(input); await owner.next('ack', input.id);
  const out = [];
  while (owner.pending.some(frame => frame.type === 'message.out')) out.push(await owner.next('message.out'));
  assert.deepEqual(out.map(o => [o.text, o.spoken === true, o.attachments?.map(a => a.mime)]), [
    ['Working on it.', false, undefined],
    ['tool output', false, undefined],
    ['The agent failed.', false, undefined],
    ['Here is the page.', false, ['application/octet-stream']],
    ['Sunny.', true, ['audio/ogg']],
  ]);
  assert.equal(calls.sent[5], undefined, 'the runtime\'s second copy of speech already sent is dropped');
  assert.equal(calls.tts.length, 0);
  assert.equal(readFileSync(path.join(mediaFolder(account), out[4].attachments[0].file), 'utf8'), 'runtime audio');
});

test('the runtime\'s audio for text already shown is one spoken message with no text', async t => {
  const harness = voiceHarness(t, { replies: [] }), own = path.join(harness.folder, 'own.mp3');
  writeFileSync(own, 'runtime audio');
  harness.api.channel.inbound.dispatch = async params => {
    await params.delivery.deliver({ text: 'Sunny, around twenty degrees.' }, { kind: 'block' });
    await params.delivery.deliver({ mediaUrl: own, ttsSupplement: { spokenText: 'Sunny.', visibleTextAlreadyDelivered: true } }, { kind: 'final' });
  };
  const { owner } = await start(t, harness);
  const input = message('message.in', { conversation: 'c', person: 'alice@example.com', text: 'Weather?', spoken: true });
  owner.send(input); await owner.next('ack', input.id);
  assert.equal((await owner.next('message.out')).spoken, undefined);
  const spoken = await owner.next('message.out');
  assert.deepEqual([spoken.text, spoken.spoken, spoken.attachments.length, spoken.attachments[0].mime], ['', true, 1, 'audio/mpeg']);
  assert.equal(harness.calls.tts.length, 0);
});

test('a connection that ends before the last byte drops the partial clip, and the whole message is taken again', async t => {
  const harness = voiceHarness(t), { calls, account } = harness;
  const { owner } = await start(t, harness);
  const input = spokenClip(), frames = parts(input);
  owner.send(input); owner.send(frames[0]);
  await waitFor(() => leftovers(harness.incoming).length === 1);
  await owner.close();
  await waitFor(() => leftovers(harness.incoming).length === 0);
  assert.equal(harness.channel.running.get(account.accountId).transport.state.receipts[input.id], undefined, 'no receipt: it may come again');
  const again = await bridge(account.socket); t.after(() => again.close()); await again.hello({ capabilities: ['voice'] });
  // Its later parts alone, on the new connection, belong to nothing.
  again.send(frames[1]); assert.equal((await again.next('error', frames[1].id)).code, 'bad_message');
  again.send(input); for (const part of frames) again.send(part);
  await again.next('ack', input.id);
  assert.ok(calls.clips[0].bytes.equals(wav)); assert.equal(calls.dispatch.length, 1);
});

test('leftover clips are cleared on start, through no link and with nothing else removed', t => {
  const account = accountFixture(t), root = path.join(path.dirname(account.socket), 'incoming', account.accountId);
  const stale = path.join(root, 'a'.repeat(32)), other = path.join(root, 'b'.repeat(32)), outside = path.join(path.dirname(account.socket), 'outside');
  for (const folder of [stale, other, outside, path.join(root, 'notes')]) mkdirSync(folder, { recursive: true });
  writeFileSync(path.join(stale, 'turn.wav'), 'old'); writeFileSync(path.join(other, 'kept.txt'), 'not a clip');
  writeFileSync(path.join(outside, 'turn.wav'), 'elsewhere'); symlinkSync(outside, path.join(root, 'c'.repeat(32)));
  const clips = new ClipReceiver(account);
  clips.clear();
  assert.deepEqual(readdirSync(root).sort(), ['b'.repeat(32), 'c'.repeat(32), 'notes']);
  assert.equal(readFileSync(path.join(outside, 'turn.wav'), 'utf8'), 'elsewhere');
  // A second clip replaces one still being received; a link in the way refuses.
  const first = spokenClip(Buffer.from('abcd')), second = spokenClip(Buffer.from('efgh'));
  clips.begin(first); clips.begin(second);
  assert.equal(clips.part({ message: first.id, file: 0, offset: 0, data: 'YWJjZA' }), false);
  assert.equal(clips.part({ message: second.id, file: 0, offset: 0, data: 'ZWY' }), true);
  const done = clips.part({ message: second.id, file: 0, offset: 2, data: 'Z2g' });
  assert.equal(readFileSync(done.path, 'utf8'), 'efgh'); assert.equal(clips.clipOf(second), done.path);
  clips.release(second); assert.equal(existsSync(done.path), false); assert.equal(clips.clipOf(second), undefined);
  const linked = { ...accountFixture(t), accountId: 'linked' };
  mkdirSync(path.join(path.dirname(linked.socket), 'elsewhere'));
  symlinkSync(path.join(path.dirname(linked.socket), 'elsewhere'), path.join(path.dirname(linked.socket), 'incoming'));
  assert.throws(() => new ClipReceiver(linked).begin(spokenClip()), e => e.code === 'internal');
  assert.deepEqual(readdirSync(path.join(path.dirname(linked.socket), 'elsewhere')), []);
});

test('a spoken turn is stopped by its message\'s id, while it is heard or answered', async t => {
  const harness = voiceHarness(t, { replies: [] }), { calls } = harness;
  let hearing, release;
  const transcribe = harness.api.mediaUnderstanding.transcribeAudioFile;
  harness.api.mediaUnderstanding.transcribeAudioFile = async params => {
    if (hearing) { hearing(); await new Promise(resolve => { release = resolve; }); }
    return transcribe(params);
  };
  const signals = new Map();
  harness.api.channel.inbound.dispatch = async params => {
    signals.set(params.messageId, params.replyOptions.abortSignal);
    await new Promise(resolve => params.replyOptions.abortSignal.addEventListener('abort', resolve, { once: true }));
  };
  const { owner } = await start(t, harness);
  const abort = async of => { const control = message('turn.abort', { of, conversation: 'c' }); owner.send(control); await owner.next('ack', control.id); };
  const answered = spokenClip(); owner.send(answered); for (const part of parts(answered)) owner.send(part);
  await waitFor(() => signals.has(answered.id));
  await abort(answered.id); await owner.next('ack', answered.id);
  assert.equal(signals.get(answered.id).aborted, true);
  const heard = new Promise(resolve => { hearing = resolve; });
  const stopped = spokenClip(); owner.send(stopped); for (const part of parts(stopped)) owner.send(part);
  await heard; await abort(stopped.id); release();
  assert.equal((await owner.next('error', stopped.id)).code, 'agent_unavailable');
  assert.equal(signals.has(stopped.id), false); assert.equal(calls.contexts.length, 1);
  assert.equal(owner.pending.some(frame => frame.type === 'message.heard' && frame.of === stopped.id), false);
  assert.deepEqual(leftovers(harness.incoming), []);
});
