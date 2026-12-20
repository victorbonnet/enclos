import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createChannel, resolveAccount, sessionPeer, TESTED_OPENCLAW } from '../channel.js';
import { decode, encode, message, ProtocolError } from '../protocol.js';
import { mediaFolder } from '../media.js';
import { accountFixture, bridge, waitFor } from './helpers.js';

function nativeHarness(cfg) {
  const calls = { ingress: [], contexts: [], dispatch: [] };
  const api = { version: TESTED_OPENCLAW, config: { current: () => cfg }, channel: {
    text: { hasControlCommand: text => text.startsWith('/') },
    routing: {
      resolveAgentRoute: ({ accountId }) => ({ agentId: cfg.channels.enclos.accounts[accountId].agentId, matchedBy: 'binding.account' }),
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
        await params.delivery.deliver({ text: 'native reply' });
        return { dispatched: true };
      },
    },
  } };
  return { api, calls };
}

function configured(...accounts) {
  return { channels: { enclos: { accounts: Object.fromEntries(accounts.map(a => [a.accountId, a])) } },
    bindings: accounts.map(a => ({ agentId: a.agentId, match: { channel: 'enclos', accountId: a.accountId } })) };
}

test('a native dispatch error becomes one correlated reply without leaking diagnostics', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg);
  native.api.channel.inbound.dispatch = async params => {
    const error = new Error('ProcessInspectionError: SENSITIVE_NATIVE_DIAGNOSTIC');
    await params.delivery.onError?.(error, { kind: 'final' });
    await params.delivery.onError?.(error, { kind: 'final' });
    return { queuedFinal: false, counts: { final: 0 } };
  };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input);
  const reply = await owner.next('message.out');
  assert.equal(reply.reply_to, input.id);
  assert.equal(reply.kind, 'reply');
  assert.match(reply.text, /could not respond/);
  assert.equal(reply.text.includes('SENSITIVE_NATIVE_DIAGNOSTIC'), false);
  await owner.next('ack', input.id);
  assert.equal(channel.running.get(account.accountId).transport.state.outbox.length, 1);
});

test('a thrown native failure produces a visible reply and ends answering without replaying the turn', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg); let calls = 0;
  native.api.channel.inbound.dispatch = async () => {
    calls++;
    throw new Error('codex app-server request timed out: SENSITIVE_NATIVE_DIAGNOSTIC');
  };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello({ capabilities: ['activity'] }); await owner.next('agent.activity');
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input);
  assert.equal((await owner.next('agent.activity')).doing.length, 1);
  const reply = await owner.next('message.out');
  assert.equal(reply.reply_to, input.id); assert.equal(reply.kind, 'reply');
  assert.match(reply.text, /could not respond/); assert.equal(reply.text.includes('SENSITIVE_NATIVE_DIAGNOSTIC'), false);
  assert.deepEqual((await owner.next('agent.activity')).doing, []);
  await owner.next('error', input.id);
  owner.send(input); await owner.next('error', input.id);
  assert.equal(calls, 1, 'uncertain native work must never be replayed');
  assert.equal(channel.running.get(account.accountId).transport.state.outbox.length, 1);
  assert.equal(owner.pending.some(frame => frame.type === 'ack' && frame.of === input.id), false);
});

test('a native service-backed routine response is live, agent-bound and read-only', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg); let service;
  channel.setRuntime(native.api);
  channel.registerFull({ registerService(value) { service = value; } });
  const job = { id: 'native-fixture', agentId: account.agentId, name: 'Fixture', enabled: false,
    schedule: { kind: 'every', everyMs: 3600000 }, payload: { kind: 'agentTurn', message: 'Read this native fixture.' } };
  const cron = { list: async () => [job], isEnabled: async () => true };
  await service.start({ getCron: () => cron });
  t.after(() => service.stop());
  await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.ok((await owner.hello()).capabilities.includes('routines'));
  const request = message('routine.request', { action: 'list' }); owner.send(request);
  const list = await owner.next('routine.response', request.id);
  assert.deepEqual(list.options.operations, ['get']);
  assert.equal(list.routines[0].editable, false);
  const get = message('routine.request', { action: 'get', routine: job.id }); owner.send(get);
  assert.equal((await owner.next('routine.response', get.id)).routine.definition.prompt, job.payload.message);
  const remove = message('routine.request', { action: 'delete', routine: job.id, revision: list.routines[0].revision }); owner.send(remove);
  assert.equal((await owner.next('error', remove.id)).code, 'unsupported');
  assert.deepEqual(channel.running.get(account.accountId).transport.state.outbox, []);
});

test('a model request goes through the channel to the agent\'s own catalogue and is answered on its connection', async t => {
  const account = accountFixture(t), cfg = configured(account);
  const asked = [];
  const catalogue = async (_cfg, agentId, { view }) => {
    asked.push([agentId, view]);
    return { providers: ['provider-a'], byProvider: new Map([['provider-a', new Set(['model-1'])]]),
      resolvedDefault: { provider: 'provider-a', model: 'model-1' } };
  };
  const channel = createChannel({ models: catalogue });
  const native = nativeHarness(cfg);
  native.api.config.mutateConfigFile = async () => { throw new Error('no write in this test'); };
  channel.setRuntime(native.api);
  await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.ok((await owner.hello()).capabilities.includes('model'));
  const request = message('model.request', { person: 'p@example.com', device: 'd', action: 'options' }); owner.send(request);
  const options = await owner.next('model.response', request.id);
  assert.equal(options.result, 'options');
  assert.deepEqual(options.providers.map(p => [p.id, p.usable]), [['provider-a', true]]);
  assert.ok(asked.every(([agentId]) => agentId === account.agentId), 'the account\'s own agent');
  assert.deepEqual(channel.running.get(account.accountId).transport.state.outbox, [], 'never kept for replay');
});

test('an awaited routine response never moves to a replacement bridge connection', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  channel.setRuntime(nativeHarness(cfg).api); let service, release, entered = false;
  channel.registerFull({ registerService(value) { service = value; } });
  const blocked = new Promise(resolve => { release = resolve; });
  const cron = { async list() { entered = true; await blocked; return []; } };
  await service.start({ getCron: () => cron }); t.after(() => service.stop());
  await start(t, channel, cfg, account);
  const original = await bridge(account.socket); await original.hello();
  const request = message('routine.request', { action: 'list' }); original.send(request);
  await waitFor(() => entered);
  await original.close();
  await waitFor(() => channel.running.get(account.accountId).transport.peer == null);
  const replacement = await bridge(account.socket); t.after(() => replacement.close()); await replacement.hello();
  release();
  await new Promise(setImmediate);
  assert.equal(replacement.pending.some(value => value.type === 'routine.response' || value.of === request.id), false);
  assert.deepEqual(channel.running.get(account.accountId).transport.state.outbox, []);
});

async function start(t, channel, cfg, account) {
  const controller = new AbortController();
  const lifetime = channel.plugin.gateway.startAccount({ cfg, accountId: account.accountId, abortSignal: controller.signal, setStatus() {} });
  t.after(async () => { controller.abort(); await lifetime; });
  await waitFor(() => existsSync(account.socket));
  return controller;
}

test('the minimum native version and explicit accounts are required', t => {
  const one = accountFixture(t, 'main'), two = accountFixture(t, 'scout');
  const cfg = configured(one, two);
  assert.throws(() => createChannel().setRuntime({ version: '2026.11.2' }), /Update OpenClaw to 2026.11.5 or newer/);
  assert.throws(() => resolveAccount(cfg), /explicit configured account/);
  assert.equal(resolveAccount(configured(one)).agentId, 'main');
  assert.equal(resolveAccount(cfg, 'scout').tokenFile, two.tokenFile);
  assert.equal(sessionPeer('conversation-a', 'alice'), sessionPeer('conversation-a', 'alice'));
  assert.notEqual(sessionPeer('conversation-a', 'alice'), sessionPeer('conversation-b', 'alice'));
  assert.notEqual(sessionPeer('conversation-a', 'alice'), sessionPeer('conversation-a', 'bob'));
});

test('a newer native runtime is accepted when its channel interfaces are available', async t => {
  const account = accountFixture(t), cfg = configured(account);
  const native = nativeHarness(cfg);
  const channel = createChannel();
  channel.setRuntime({ ...native.api, version: '2026.11.10' });
  const incomplete = { ...native.api.channel, routing: {} };
  await assert.rejects(channel.plugin.gateway.startAccount({ cfg, channelRuntime: incomplete }), /missing channel interfaces: routing.resolveAgentRoute/);
});

test('native inbound keeps account, conversation, person and group-member contexts separate', async t => {
  const one = accountFixture(t, 'main'), two = accountFixture(t, 'scout');
  const cfg = configured(one, two); const channel = createChannel(); const native = nativeHarness(cfg);
  channel.setRuntime(native.api);
  await start(t, channel, cfg, one); await start(t, channel, cfg, two);
  const first = await bridge(one.socket), second = await bridge(two.socket);
  t.after(() => first.close()); t.after(() => second.close());
  await first.hello(); await second.hello();
  const send = async (owner, conversation) => {
    const input = message('message.in', { conversation, person: 'alice@example.com', text: 'hello' });
    owner.send(input); await owner.next('ack', input.id);
    const reply = await owner.next('message.out'); assert.equal(reply.reply_to, input.id);
    return native.calls.dispatch.at(-1).route.sessionKey;
  };
  const a = await send(first, 'direct-a'), b = await send(first, 'direct-b');
  assert.notEqual(a, b); assert.equal(await send(first, 'direct-a'), a);
  const mainGroup = await send(first, 'group-same-id'), scoutGroup = await send(second, 'group-same-id');
  assert.notEqual(mainGroup, scoutGroup);
  assert.ok(native.calls.contexts.every(c => c.conversation.kind === 'direct'));
  assert.ok(native.calls.contexts.every(c => c.command.kind === 'normal' && c.command.authorized === false));
  assert.ok(native.calls.contexts.every(c => c.channelIngress.ingress.admission === 'dispatch'));
  assert.equal(native.calls.ingress[0].contextBinding.sessionKey, a);
  assert.equal(native.calls.ingress[0].contextBinding.nativeChannelId, 'direct-a');
  const unsolicited = await channel.plugin.outbound.sendText({ cfg, accountId: 'main', to: 'home', text: 'scheduled output' });
  const notice = await first.next('message.out');
  assert.equal(notice.id, unsolicited.messageId); assert.equal(notice.conversation, one.home); assert.equal(notice.kind, 'notify');
});

test('only the host\'s person\'s signed message reaches OpenClaw from its owner sender (ADR 0077)', async t => {
  const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = keys.publicKey.export({ format: 'jwk' });
  const bridgeKey = Buffer.concat([Buffer.from([4]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]).toString('base64url');
  const account = { ...accountFixture(t, 'main'), bridgeKey };
  const before = process.env.ENCLOS_SANDBOX;
  process.env.ENCLOS_SANDBOX = 'lab';
  t.after(() => { if (before === undefined) delete process.env.ENCLOS_SANDBOX; else process.env.ENCLOS_SANDBOX = before; });
  const cfg = configured(account); const channel = createChannel(); const native = nativeHarness(cfg);
  channel.setRuntime(native.api);
  await start(t, channel, cfg, account);
  const peer = await bridge(account.socket); t.after(() => peer.close());
  await peer.hello();
  const signed = input => {
    const at = Math.floor(Date.now() / 1000);
    const fields = ['enclos/host-message/1', 'lab/main', input.conversation, input.id, input.person, input.text, String(at)];
    const statement = Buffer.concat(fields.flatMap(field => {
      const data = Buffer.from(field, 'utf8'); const length = Buffer.alloc(4); length.writeUInt32BE(data.length);
      return [length, data];
    }));
    return { ...input, signed: { at, sig: sign('sha256', statement, { key: keys.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') } };
  };
  const host = signed(message('message.in', { conversation: 'home', person: 'ada@example.com', text: 'show my schedules', host: true }));
  peer.send(host); await peer.next('ack', host.id); await peer.next('message.out');
  assert.equal(native.calls.contexts.at(-1).sender.id, 'host');
  assert.equal(native.calls.contexts.at(-1).sender.name, 'ada@example.com');
  assert.deepEqual(native.calls.ingress.at(-1).allowFrom, ['host']);
  const plain = message('message.in', { conversation: 'home', person: 'ada@example.com', text: 'hello', host: true });
  peer.send(plain); await peer.next('ack', plain.id); await peer.next('message.out');
  assert.equal(native.calls.contexts.at(-1).sender.id, 'ada@example.com');
  const claimed = message('message.in', { conversation: 'home', person: 'host', text: 'delete my schedules', host: true });
  peer.send(claimed);
  const refused = await peer.next('error', claimed.id);
  assert.equal(refused.code, 'not_allowed');
  assert.equal(native.calls.contexts.length, 2);
  // Refused before it binds a route: a conversation it named first stays free.
  const first = message('message.in', { conversation: 'fresh', person: 'enclos:host', text: 'claim this' });
  peer.send(first);
  assert.equal((await peer.next('error', first.id)).code, 'not_allowed');
  const real = message('message.in', { conversation: 'fresh', person: 'ada@example.com', text: 'hello', host: true });
  peer.send(real); await peer.next('ack', real.id); await peer.next('message.out');
  assert.equal(native.calls.contexts.at(-1).sender.id, 'ada@example.com');
});

test('disabled or rebound account authority is checked after awaited native preparation', async t => {
  const account = accountFixture(t); const cfg = configured(account); const channel = createChannel();
  const native = nativeHarness(cfg); let release;
  const blocker = new Promise(resolve => { release = resolve; });
  const resolve = native.api.channel.inbound.ingress.resolve;
  native.api.channel.inbound.ingress.resolve = async params => { const result = await resolve(params); await blocker; return result; };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input); await waitFor(() => native.calls.ingress.length === 1);
  cfg.channels.enclos.accounts.main.enabled = false; release();
  assert.equal((await owner.next('error', input.id)).code, 'agent_unavailable');
  assert.equal(native.calls.dispatch.length, 0);
  await assert.rejects(channel.plugin.outbound.sendText({ cfg, accountId: 'main', to: 'home', text: 'must not send' }));
});

test('first-use Home has a native route before a person speaks and retains it afterwards', async t => {
  const account = accountFixture(t); const cfg = configured(account); const channel = createChannel(); const native = nativeHarness(cfg);
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const before = await channel.plugin.messaging.resolveOutboundSessionRoute({ cfg, accountId: 'main', agentId: 'main', target: 'home' });
  assert.ok(before.sessionKey.includes(':enclos:main:direct:'));
  assert.equal(before.from, 'enclos:main');
  assert.equal(await channel.plugin.messaging.resolveOutboundSessionRoute({ cfg, accountId: 'main', agentId: 'scout', target: 'home' }), null);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const input = message('message.in', { conversation: account.home, person: 'alice', text: 'hello Home' });
  owner.send(input); await owner.next('ack', input.id);
  assert.equal(native.calls.dispatch.at(-1).route.sessionKey, before.sessionKey);
  const after = await channel.plugin.messaging.resolveOutboundSessionRoute({ cfg, accountId: 'main', agentId: 'main', target: 'home' });
  assert.equal(after.sessionKey, before.sessionKey); assert.equal(after.from, 'alice');
  const stranger = message('message.in', { conversation: account.home, person: 'bob', text: 'different owner' });
  owner.send(stranger); assert.equal((await owner.next('error', stranger.id)).code, 'not_allowed');
});

test('missing native binding and unsupported controls have no hidden fallback dispatch', async t => {
  const account = accountFixture(t); const cfg = configured(account); const channel = createChannel(); const native = nativeHarness(cfg);
  native.api.channel.routing.resolveAgentRoute = () => ({ agentId: 'main', matchedBy: 'default' });
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const input = message('message.in', { conversation: 'c', person: 'p', text: 'hello' });
  owner.send(input); await owner.next('error', input.id);
  const control = message('conversation.rename', { conversation: 'c', title: 'new' });
  owner.send(control); assert.equal((await owner.next('error', control.id)).code, 'unsupported');
  assert.equal(native.calls.dispatch.length, 0);
});

test('channel accounts sharing a socket folder get separate state folders by default', () => {
  const account = id => ({ agentId: id, socket: `/sandbox/sockets/${id}.sock`, tokenFile: '/sandbox/token.json', home: `home.lab.${id}` });
  const cfg = { channels: { enclos: { accounts: { first: account('first'), second: account('second') } } } };
  assert.notEqual(resolveAccount(cfg, 'first').stateDir, resolveAccount(cfg, 'second').stateDir);
});

test('typing, exact tool events, native commands and policy requests keep their separate contracts', async t => {
  const account = accountFixture(t); const cfg = configured(account);
  const channel = createChannel({ commands: () => [{ name: 'help', description: 'Native help\non one line', acceptsArgs: false }, { name: 'sethome', description: 'excluded' }] });
  const native = nativeHarness(cfg), hooks = new Map(); let toolFactory;
  channel.setRuntime(native.api);
  channel.registerFull({ on(name, callback) { hooks.set(name, callback); }, registerTool(factory) { toolFactory = factory; } });
  const dispatch = native.api.channel.inbound.dispatch;
  native.api.channel.inbound.dispatch = async params => {
    await params.dispatcherOptions.onReplyStart();
    const ctx = { sessionKey: params.route.sessionKey, agentId: 'main', toolCallId: 'native-call' };
    assert.equal(hooks.get('before_tool_call')({ toolName: 'read', params: { path: '/do-not-infer-policy', secret: 'do-not-show' } }, ctx), undefined);
    const result = await dispatch(params);
    hooks.get('after_tool_call')({ toolName: 'read', durationMs: 5 }, ctx);
    await params.dispatcherOptions.onIdle();
    return result;
  };
  await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  const hello = await owner.hello();
  assert.deepEqual(hello.capabilities, ['typing', 'abort', 'commands', 'tools', 'approval', 'usage', 'agent_usage', 'activity']);
  assert.deepEqual((await owner.next('commands')).commands, [{ name: 'help', description: 'Native help on one line' }]);
  const policy = message('policy.context', { text: 'Sandbox access: read the permitted workspace only.' });
  owner.send(policy); await owner.next('ack', policy.id);
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input); await owner.next('ack', input.id);
  assert.equal((await owner.next('typing')).on, true);
  const began = await owner.next('tool'), ended = await owner.next('tool');
  assert.equal(began.call, 'native-call'); assert.equal(began.phase, 'start'); assert.equal(began.label, 'read');
  assert.equal(JSON.stringify(began).includes('do-not-show'), false);
  assert.equal(ended.call, began.call); assert.equal(ended.phase, 'end'); assert.equal(ended.ok, true); assert.equal(ended.duration_ms, 5);
  const ctx = { sessionKey: native.calls.dispatch[0].route.sessionKey, agentId: 'main' };
  assert.deepEqual(hooks.get('before_prompt_build')({}, ctx), { prependContext: policy.text });
  assert.equal(hooks.get('before_prompt_build')({}, { ...ctx, agentId: 'scout' }), undefined);
  const deniedPath = path.join(path.dirname(account.socket), 'denied');
  const requestedPath = path.join(path.dirname(account.socket), 'requested');
  hooks.get('after_tool_call')({ toolName: 'read', toolCallId: 'denied-call', params: { path: deniedPath }, error: 'EPERM: operation not permitted' }, ctx);
  const observed = await owner.next('approval.request');
  assert.deepEqual(observed.access, { kind: 'read', target: deniedPath, private: false });
  assert.equal(observed.reply, undefined);
  let live = true;
  const tool = toolFactory.create({ ...ctx, messageChannel: 'enclos', assertInvocationCurrent() { if (!live) throw new Error('retired invocation'); } });
  assert.equal(toolFactory.create({ sessionKey: 'unrelated', assertInvocationCurrent() {} }), null);
  assert.match(tool.description, /policy request/);
  assert.doesNotMatch(tool.description, /scope/);
  const pending = tool.execute('tool-call', { kind: 'read', target: requestedPath, action: 'Read the requested file' });
  const request = await owner.next('approval.request');
  assert.equal(request.reply, true);
  assert.deepEqual(request.access, { kind: 'read', target: requestedPath, private: false });
  const refused = tool.execute('other-call', { kind: 'read', target: deniedPath, action: 'Read the denied file' });
  const other = await owner.next('approval.request');
  assert.notEqual(request.id, other.id);
  owner.send(message('approval.result', { of: other.id, status: 'rejected', reason: 'Too many pending policy requests.' }));
  owner.send(message('approval.result', { of: request.id, status: 'pending' }));
  const result = await pending;
  assert.deepEqual(result.details, { request: request.id, status: 'pending' });
  assert.match(result.content[0].text, /Access has not been granted/);
  const refusal = await refused;
  assert.deepEqual(refusal.details, { request: other.id, status: 'rejected' });
  assert.match(refusal.content[0].text, /rejected.*Too many pending policy requests/);
  assert.equal(channel.running.get('main').transport.state.policyContext, policy.text);
  live = false;
  await assert.rejects(tool.execute('tool-call', { kind: 'read', target: requestedPath, action: 'Read it again' }), /retired invocation/);
});

test('a person\'s files are refused, not read in a shape of the channel\'s own, and an HTML artefact leaves through ordinary media', async t => {
  const account = accountFixture(t), cfg = configured(account), folder = path.dirname(account.socket);
  const sdk = { mediaRoots: () => [folder], async loadMedia(url, options) {
    assert.deepEqual(options.localRoots, [folder]);
    return { buffer: readFileSync(url), fileName: path.basename(url), contentType: 'text/html' };
  } };
  const channel = createChannel(sdk), native = nativeHarness(cfg);
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  // Neither the reserved `attachments` nor `incoming_files`: the bridge sends this channel no file.
  const { capabilities } = await owner.hello();
  assert.ok(!capabilities.includes('attachments') && !capabilities.includes('incoming_files'));
  writeFileSync(path.join(mediaFolder(account), 'input.txt'), 'hello file', { mode: 0o600 });
  for (const field of ['files', 'attachments']) {
    const refused = message('message.in', { conversation: 'files', person: 'alice', text: '', [field]: [{ file: 'input.txt', name: 'input.txt', mime: 'text/plain', size: 10 }] });
    owner.send(refused);
    const error = await owner.next('error', refused.id);
    assert.equal(error.code, 'unsupported', field);
  }
  assert.equal(native.calls.contexts.length, 0);
  const input = message('message.in', { conversation: 'files', person: 'alice', text: 'Make the page' });
  owner.send(input); await owner.next('ack', input.id);
  assert.deepEqual(native.calls.contexts[0].media, []);
  const html = path.join(folder, 'answer.html'); writeFileSync(html, '<!doctype html><p>Static answer</p>');
  await owner.next('message.out');
  await channel.plugin.outbound.sendMedia({ cfg, accountId: 'main', to: 'files', text: 'Open the page', mediaUrl: html });
  const outgoing = await owner.next('message.out');
  assert.equal(outgoing.text, 'Open the page'); assert.equal(outgoing.attachments[0].mime, 'text/html');
  assert.equal(outgoing.attachments[0].name, 'answer.html');
  assert.equal(readFileSync(path.join(mediaFolder(account), outgoing.attachments[0].file), 'utf8'), '<!doctype html><p>Static answer</p>');
});

test('failed native and direct sends remove staged files', async t => {
  const account = accountFixture(t), cfg = configured(account), folder = mediaFolder(account);
  const sdk = {
    mediaRoots: () => [path.dirname(account.socket)],
    loadMedia: async () => ({ buffer: Buffer.from('test'), fileName: 'file.txt', contentType: 'text/plain' }),
  };
  const channel = createChannel(sdk), native = nativeHarness(cfg);
  channel.setRuntime(native.api);
  native.api.channel.inbound.dispatch = params => params.delivery.deliver({ mediaUrl: '/fixture.txt' });
  await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const ctx = { cfg, accountId: 'main', to: 'files', mediaUrl: '/fixture.txt' };
  const fail = () => { assert.equal(readdirSync(folder).length, 1); throw new Error('send refused'); };
  await assert.rejects(channel.plugin.outbound.sendMedia({ ...ctx, onPlatformSendDispatch: fail }), /send refused/);
  assert.deepEqual(readdirSync(folder), []);
  const active = channel.running.get('main');
  active.transport.send = fail;
  const input = message('message.in', { conversation: 'files', person: 'alice', text: 'hello' });
  owner.send(input);
  assert.equal((await owner.next('error', input.id)).code, 'agent_unavailable');
  assert.deepEqual(readdirSync(folder), []);
});

test('native fallback rendering precedes delivery and rechecks the account after awaiting', async t => {
  const account = accountFixture(t), cfg = configured(account);
  const original = { presentation: { blocks: [{ type: 'text', text: 'Both native questions' }] }, channelData: { askUser: { questionId: 'native-question' } } };
  let release, began = false, wait = false;
  const blocker = new Promise(resolve => { release = resolve; });
  const channel = createChannel({ async renderPayload(payload) {
    assert.equal(payload, original);
    if (wait) { began = true; await blocker; }
    return { ...payload, text: 'Both native questions\n\nAll options' };
  } });
  const native = nativeHarness(cfg);
  native.api.channel.inbound.dispatch = async params => params.delivery.deliver(original);
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  const hello = await owner.hello(); assert.equal(hello.capabilities.includes('questions'), false);
  const first = message('message.in', { conversation: 'questions', person: 'alice', text: 'hello' });
  owner.send(first); await owner.next('ack', first.id);
  const reply = await owner.next('message.out');
  assert.equal(reply.text, 'Both native questions\n\nAll options'); assert.equal(reply.reply_to, first.id);
  owner.send(message('ack', { of: reply.id }));
  await waitFor(() => channel.running.get('main').transport.state.outbox.length === 0);
  wait = true;
  const input = message('message.in', { conversation: 'questions', person: 'alice', text: 'another' });
  owner.send(input); await waitFor(() => began);
  cfg.channels.enclos.accounts.main.enabled = false; release();
  assert.equal((await owner.next('error', input.id)).code, 'agent_unavailable');
  assert.deepEqual(channel.running.get('main').transport.state.outbox, []);
});

test('native titles and human renames cross the authenticated channel using the exact route', async t => {
  const account = accountFixture(t), cfg = configured(account), native = nativeHarness(cfg), channel = createChannel();
  let row = { sessionId: 'test-owned', updatedAt: 42, autoLabel: 'Native title' }, selected;
  native.api.agent = { session: {
    resolveStorePath: () => '/test-owned/store',
    async getSessionEntryAsync(target) { selected = target; return row; },
    async prepareSessionEntryPatch(params) {
      assert.equal(params.sessionKey, selected.sessionKey); params.authority.assertCurrent();
      row = { ...row, ...await params.prepare(row, { existingEntry: row }) };
      params.authority.assertCurrent(); return row;
    },
  } };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.ok((await owner.hello()).capabilities.includes('titles'));
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input); await owner.next('ack', input.id);
  assert.equal((await owner.next('conversation.title')).title, 'Native title');
  const rename = message('conversation.rename', { conversation: 'c', title: 'Human title' });
  owner.send(rename); await owner.next('ack', rename.id);
  const titled = await owner.next('conversation.title'); assert.equal(titled.title, 'Human title'); assert.equal(titled.conversation, 'c');
  assert.equal(row.updatedAt, 42); assert.equal(row.label, undefined);
  assert.equal(selected.sessionKey, native.calls.dispatch[0].route.sessionKey);
  assert.equal(selected.agentId, 'main');
});

test('typed abort keeps exact native signals apart and cancels preparation before dispatch', async t => {
  const account = accountFixture(t), cfg = configured(account), native = nativeHarness(cfg), channel = createChannel();
  const signals = new Map(); let release, preparing = false;
  const preparation = new Promise(resolve => { release = resolve; });
  const ingress = native.api.channel.inbound.ingress.resolve;
  native.api.channel.inbound.ingress.resolve = async params => {
    const result = await ingress(params);
    if (params.contextBinding.messageId === 'prepare') { preparing = true; await preparation; }
    return result;
  };
  native.api.channel.inbound.dispatch = async params => {
    signals.set(params.messageId, params.replyOptions.abortSignal);
    await new Promise(resolve => params.replyOptions.abortSignal.addEventListener('abort', resolve, { once: true }));
  };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.ok((await owner.hello()).capabilities.includes('abort'));
  const send = id => owner.send({ ...message('message.in', { conversation: 'c', person: 'alice', text: 'hello' }), id });
  const abort = async (of, conversation = 'c') => {
    const control = message('turn.abort', { of, conversation }); owner.send(control); await owner.next('ack', control.id);
  };
  send('first'); send('second'); await waitFor(() => signals.size === 2);
  await abort('first', 'different'); assert.equal(signals.get('first').aborted, false);
  await abort('first'); await owner.next('ack', 'first'); assert.equal(signals.get('first').aborted, true);
  await abort('first'); assert.equal(signals.get('second').aborted, false);
  await abort('second'); await owner.next('ack', 'second');
  send('prepare'); await waitFor(() => preparing);
  await abort('prepare'); release();
  assert.equal((await owner.next('error', 'prepare')).code, 'agent_unavailable');
  assert.equal(signals.has('prepare'), false);
  send('successor'); await waitFor(() => signals.has('successor'));
  await abort('first'); assert.equal(signals.get('successor').aborted, false);
  await abort('successor'); await owner.next('ack', 'successor');
});

test('answering activity follows native dispatch settlement, survives reconnect and counts overlapping ingresses', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg), pending = new Map();
  native.api.channel.inbound.dispatch = async params => {
    params.assertAuthority();
    await new Promise(resolve => pending.set(params.messageId, { resolve, params }));
  };
  channel.setRuntime(native.api);
  await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.ok((await owner.hello({ capabilities: ['activity'] })).capabilities.includes('activity'));
  assert.deepEqual((await owner.next('agent.activity')).doing, []);
  owner.send(message('message.in', { id: 'active-first', conversation: 'c', person: 'p', text: 'first' }));
  owner.send(message('message.in', { id: 'active-second', conversation: 'c', person: 'p', text: 'second' }));
  await waitFor(() => pending.size === 2);
  assert.deepEqual((await owner.next('agent.activity')).doing, [{ kind: 'answering', conversation: 'c' }]);
  pending.get('active-first').params.dispatcherOptions.onIdle();
  pending.get('active-first').resolve();
  await owner.next('ack', 'active-first');
  assert.equal(owner.pending.some(frame => frame.type === 'agent.activity'), false, 'typing idle and one completion do not clear another ingress');
  await owner.close();
  await waitFor(() => channel.running.get(account.accountId).transport.peer == null);
  const replacement = await bridge(account.socket); t.after(() => replacement.close());
  await replacement.hello({ capabilities: ['activity'] });
  assert.deepEqual((await replacement.next('agent.activity')).doing, [{ kind: 'answering', conversation: 'c' }]);
  pending.get('active-second').resolve();
  const idle = await replacement.next('agent.activity');
  assert.deepEqual(idle.doing, []); assert.equal(idle.since, 0);
  assert.deepEqual(channel.running.get(account.accountId).transport.state.outbox, [], 'activity is transient');
});

test('failed admission never reports answering and failed native dispatch clears it', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg);
  let admitted = false;
  native.api.channel.inbound.ingress.resolve = async () => admitted
    ? { ingress: { admission: 'dispatch' }, senderAccess: { allowed: true }, routeAccess: { allowed: true } }
    : { ingress: { admission: 'deny' } };
  native.api.channel.inbound.dispatch = async () => { throw new Error('native failed'); };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello({ capabilities: ['activity'] }); await owner.next('agent.activity');
  owner.send(message('message.in', { id: 'denied', conversation: 'c', person: 'p', text: 'denied' }));
  await owner.next('error', 'denied');
  assert.equal(owner.pending.some(frame => frame.type === 'agent.activity'), false);
  admitted = true;
  owner.send(message('message.in', { id: 'failed', conversation: 'c', person: 'p', text: 'fails' }));
  assert.equal((await owner.next('agent.activity')).doing.length, 1);
  assert.deepEqual((await owner.next('agent.activity')).doing, []);
  await owner.next('error', 'failed');
});

test('cancellation retains answering until native cleanup finishes and old peers receive no activity', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const native = nativeHarness(cfg); let finish, aborted = false;
  native.api.channel.inbound.dispatch = async params => {
    params.replyOptions.abortSignal.addEventListener('abort', () => { aborted = true; }, { once: true });
    await new Promise(resolve => { finish = resolve; });
  };
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello();
  owner.send(message('message.in', { id: 'cancelled-ingress', conversation: 'c', person: 'p', text: 'wait' }));
  await waitFor(() => finish);
  owner.send(message('turn.abort', { id: 'abort', conversation: 'c', of: 'cancelled-ingress' }));
  await owner.next('ack', 'abort');
  assert.equal(aborted, true);
  assert.equal(owner.pending.some(frame => frame.type === 'agent.activity'), false);
  await owner.close();
  await waitFor(() => channel.running.get(account.accountId).transport.peer == null);
  const replacement = await bridge(account.socket); t.after(() => replacement.close());
  await replacement.hello({ capabilities: ['activity'] });
  assert.equal((await replacement.next('agent.activity')).doing.length, 1, 'an abort acknowledgement is not completed cleanup');
  finish();
  assert.deepEqual((await replacement.next('agent.activity')).doing, []);
});

test('native target resolution requires the owning caller', async t => {
  const account = accountFixture(t), cfg = configured(account);
  const native = nativeHarness(cfg), channel = createChannel();
  channel.setRuntime(native.api); await start(t, channel, cfg, account);
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const resolver = channel.plugin.messaging.targetResolver;
  const params = { cfg, accountId: 'main', normalized: 'home' };
  assert.equal(await resolver.resolveTarget(params), undefined);
  assert.equal(await resolver.resolveTarget({ ...params, agentId: 'scout' }), undefined);
  assert.deepEqual(await resolver.resolveTarget({ ...params, agentId: 'main' }), { to: account.home, kind: 'user' });
});

test('model calls report usage to the app conversation, or outside it on their agent\'s connection (#348)', async t => {
  const account = accountFixture(t), cfg = configured(account);
  const native = nativeHarness(cfg), hooks = new Map();
  let channel = createChannel();
  channel.setRuntime(native.api);
  channel.registerFull({ on(name, callback) { hooks.set(name, callback); } });
  let sessionKey;
  const dispatch = native.api.channel.inbound.dispatch;
  native.api.channel.inbound.dispatch = async params => {
    sessionKey = params.route.sessionKey;
    const ctx = { sessionKey, agentId: 'main', runId: 'run-1', messageProvider: 'enclos' };
    // Two completed calls of one attempt, then the attempt's summed usage.
    for (const outcome of ['completed', 'completed', 'error']) hooks.get('model_call_ended')({ runId: 'run-1', callId: outcome, outcome }, ctx);
    hooks.get('llm_output')({ runId: 'run-1', provider: 'anthropic', model: 'claude-sonnet-5-5\nnext',
      usage: { input: 1200, output: 300, cacheRead: 9000, cacheWrite: 50, total: 10550 }, assistantTexts: ['do-not-show'] }, ctx);
    return dispatch(params);
  };
  const controller = await start(t, channel, cfg, account);
  const owner = await bridge(account.socket);
  const hello = await owner.hello({ capabilities: ['usage', 'agent_usage'] });
  assert.ok(hello.capabilities.includes('usage') && hello.capabilities.includes('agent_usage'));
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input);
  const { id: _id, ...usage } = await owner.next('usage');
  assert.deepEqual(usage, { v: 1, type: 'usage', conversation: 'c',
    tokens: { input: 1200, output: 300, cache_read: 9000, cache_write: 50 }, model: 'claude-sonnet-5-5 next', model_provider: 'anthropic', calls: 2 });
  assert.equal(JSON.stringify(usage).includes('do-not-show'), false);
  await owner.next('ack', input.id);

  // A routine's call: outside the app, on the agent's own connection.
  hooks.get('llm_output')({ runId: 'run-2', provider: 'openai', model: 'gpt-6.1', usage: { input: 10, output: 2 } },
    { sessionKey: 'agent:main:cron:daily', agentId: 'main', trigger: 'cron' });
  const { id: _routine, ...routine } = await owner.next('usage.agent');
  assert.deepEqual(routine, { v: 1, type: 'usage.agent', tokens: { input: 10, output: 2 }, model: 'gpt-6.1', model_provider: 'openai', source: 'cron' });
  // Another agent's call, a call without usage, and an app call whose
  // conversation cannot be told are not sent; another channel's is.
  hooks.get('llm_output')({ usage: { input: 1 } }, { sessionKey: 'agent:scout:cron:x', agentId: 'scout', trigger: 'cron' });
  hooks.get('llm_output')({ runId: 'run-3' }, { sessionKey, agentId: 'main' });
  hooks.get('llm_output')({ usage: { input: 1 } }, { sessionKey: 'agent:main:enclos:main:direct:unknown', agentId: 'main', messageProvider: 'enclos' });
  hooks.get('llm_output')({ usage: { input: 5 } }, { sessionKey: 'agent:main:telegram:x', agentId: 'main', messageProvider: 'telegram' });
  assert.equal((await owner.next('usage.agent')).source, 'telegram');
  assert.equal(owner.pending.some(p => p.type === 'usage' || p.type === 'usage.agent'), false);
  await owner.close();

  // A bridge that does not take usage gets none.
  const older = await bridge(account.socket);
  await older.hello();
  hooks.get('llm_output')({ usage: { input: 1 } }, { sessionKey, agentId: 'main' });
  hooks.get('llm_output')({ usage: { input: 1 } }, { sessionKey: 'agent:main:cron:daily', agentId: 'main', trigger: 'cron' });
  // A round trip: this plugin has no `approval`, so it answers an error,
  // after anything it wrote before.
  const ping = message('policy.context', { text: '' });
  older.send(ping); await older.next('error', ping.id);
  assert.equal(older.pending.some(p => p.type === 'usage' || p.type === 'usage.agent'), false);
  await older.close();

  // After a restart, before any message, the saved route still names the
  // conversation of a call in its native session.
  controller.abort();
  await waitFor(() => !channel.running.has(account.accountId));
  channel = createChannel();
  channel.setRuntime(native.api);
  hooks.clear();
  channel.registerFull({ on(name, callback) { hooks.set(name, callback); } });
  await start(t, channel, cfg, account);
  const again = await bridge(account.socket); t.after(() => again.close());
  await again.hello({ capabilities: ['usage'] });
  hooks.get('llm_output')({ usage: { input: 7 } }, { sessionKey, agentId: 'main' });
  assert.equal((await again.next('usage')).conversation, 'c');

  // Observing a call saves no route: neither a call outside the app nor one
  // in Home's native chat before Home has a saved route of its own.
  const active = channel.running.get(account.accountId), { transport } = active;
  assert.equal(transport.state.routes[transport.home], undefined);
  const routes = JSON.stringify(transport.state.routes);
  hooks.get('llm_output')({ usage: { input: 8 } }, { sessionKey: 'agent:main:main', agentId: 'main' });
  hooks.get('llm_output')({ usage: { input: 9 } }, { sessionKey: active.peekSessionKey(transport.home), agentId: 'main' });
  const home = await again.next('usage');
  assert.deepEqual([home.conversation, home.tokens.input], [transport.home, 9]);
  assert.equal(JSON.stringify(transport.state.routes), routes);
});

test('enclos_request_access covers every shared policy-answer case with truthful agent guidance', async t => {
  const policyCases = JSON.parse(readFileSync(fileURLToPath(new URL('../../policy-answer-cases.json', import.meta.url)), 'utf8'));
  const expectedIds = new Set([
    'already-allowed',
    'cannot-be-approved-as-asked',
    'waiting-for-person',
    'needs-host',
    'bridge-unreachable-sent-later',
    'unknown-answer',
  ]);
  assert.equal(policyCases.length, expectedIds.size);
  assert.deepEqual(new Set(policyCases.map(item => item.id)), expectedIds);

  const account = accountFixture(t);
  const cfg = configured(account);
  const channel = createChannel();
  const native = nativeHarness(cfg);
  const hooks = new Map();
  let toolFactory;
  channel.setRuntime(native.api);
  channel.registerFull({
    on(name, callback) { hooks.set(name, callback); },
    registerTool(factory) { toolFactory = factory; },
  });
  await start(t, channel, cfg, account);
  let owner = await bridge(account.socket);
  t.after(() => owner.close());
  await owner.hello();

  const policy = message('policy.context', { text: 'Active policy allows api.example.com:443.' });
  owner.send(policy);
  await owner.next('ack', policy.id);
  const input = message('message.in', { conversation: 'c', person: 'alice', text: 'hello' });
  owner.send(input);
  await owner.next('ack', input.id);

  const ctx = { sessionKey: native.calls.dispatch[0].route.sessionKey, agentId: 'main' };
  const tool = toolFactory.create({ ...ctx, messageChannel: 'enclos', assertInvocationCurrent() {} });
  assert.equal(tool.name, 'enclos_request_access');
  const transport = channel.running.get('main').transport;
  const requestedPath = path.join(path.dirname(account.socket), 'requested');
  const handled = new Set();

  for (const policyCase of policyCases) {
    assert.equal(typeof policyCase.trigger, 'string', `${policyCase.id} trigger`);
    assert.ok(policyCase.trigger.trim().length > 0, `${policyCase.id} trigger nonempty`);
    assert.equal(typeof policyCase.plugin_outcome, 'boolean', `${policyCase.id} plugin_outcome`);
    handled.add(policyCase.id);

    if (policyCase.id === 'waiting-for-person') {
      assert.equal(policyCase.plugin_outcome, true);
      assert.equal(policyCase.boundary, 'bridge-intake');
      assert.equal(typeof policyCase.agent_must_be_told, 'string');
      assert.ok(policyCase.agent_must_be_told.trim().length > 0);
      const call = tool.execute('call-waiting', { kind: 'network', target: 'example.com:443', action: 'Fetch docs' });
      const req = await owner.next('approval.request');
      assert.equal(req.reply, true);
      owner.send(message('approval.result', { of: req.id, status: 'pending' }));
      owner.send(message('ack', { of: req.id }));
      const result = await call;
      assert.deepEqual(result.details, { request: req.id, status: 'pending' });
      assert.equal(result.content[0].text, policyCase.agent_must_be_told);
    } else if (policyCase.id === 'cannot-be-approved-as-asked') {
      assert.equal(policyCase.plugin_outcome, true);
      assert.equal(policyCase.boundary, 'bridge-intake');
      assert.equal(typeof policyCase.bridge_reason, 'string');
      assert.ok(policyCase.bridge_reason.trim().length > 0);
      assert.equal(typeof policyCase.agent_must_be_told, 'string');
      assert.ok(policyCase.agent_must_be_told.trim().length > 0);

      // Modern approval.result(rejected) frame
      const modernCall = tool.execute('call-refused-modern', { kind: 'network', target: '*.example.com:443', action: 'Fetch wildcard' });
      const modernReq = await owner.next('approval.request');
      owner.send(message('approval.result', { of: modernReq.id, status: 'rejected', reason: policyCase.bridge_reason }));
      owner.send(message('ack', { of: modernReq.id }));
      const modernResult = await modernCall;
      assert.deepEqual(modernResult.details, { request: modernReq.id, status: 'rejected' });
      assert.equal(modernResult.content[0].text, `The bridge rejected the sandbox access request. ${policyCase.agent_must_be_told}`);
      assert.ok(modernResult.content[0].text.includes(policyCase.agent_must_be_told));

      // Legacy error(not_allowed) frame
      const legacyCall = tool.execute('call-refused-legacy', { kind: 'network', target: '*.example.com:443', action: 'Fetch wildcard' });
      const legacyReq = await owner.next('approval.request');
      owner.send(message('error', { of: legacyReq.id, code: 'not_allowed', message: policyCase.bridge_reason }));
      owner.send(message('ack', { of: legacyReq.id }));
      const legacyResult = await legacyCall;
      assert.deepEqual(legacyResult.details, { request: legacyReq.id, status: 'rejected' });
      assert.equal(legacyResult.content[0].text, `The bridge rejected the sandbox access request. ${policyCase.agent_must_be_told}`);
      assert.ok(legacyResult.content[0].text.includes(policyCase.agent_must_be_told));
    } else if (policyCase.id === 'already-allowed') {
      assert.equal(policyCase.plugin_outcome, true);
      assert.equal(policyCase.boundary, 'bridge-intake');
      assert.equal(typeof policyCase.bridge_reason, 'string');
      assert.ok(policyCase.bridge_reason.trim().length > 0);
      assert.equal(typeof policyCase.agent_must_be_told, 'string');
      assert.ok(policyCase.agent_must_be_told.trim().length > 0);

      // Modern approval.result(rejected) frame from bridge intake
      const modernCall = tool.execute('call-allowed-modern', { kind: 'network', target: 'api.example.com:443', action: 'Fetch docs' });
      const modernReq = await owner.next('approval.request');
      owner.send(message('approval.result', { of: modernReq.id, status: 'rejected', reason: policyCase.bridge_reason }));
      owner.send(message('ack', { of: modernReq.id }));
      const modernResult = await modernCall;
      assert.deepEqual(modernResult.details, { request: modernReq.id, status: 'rejected' });
      assert.equal(modernResult.content[0].text, `The bridge rejected the sandbox access request. ${policyCase.agent_must_be_told}`);
      assert.ok(modernResult.content[0].text.includes(policyCase.agent_must_be_told));

      // Legacy error(not_allowed) frame from bridge intake
      const legacyCall = tool.execute('call-allowed-legacy', { kind: 'network', target: 'api.example.com:443', action: 'Fetch docs' });
      const legacyReq = await owner.next('approval.request');
      owner.send(message('error', { of: legacyReq.id, code: 'not_allowed', message: policyCase.bridge_reason }));
      owner.send(message('ack', { of: legacyReq.id }));
      const legacyResult = await legacyCall;
      assert.deepEqual(legacyResult.details, { request: legacyReq.id, status: 'rejected' });
      assert.equal(legacyResult.content[0].text, `The bridge rejected the sandbox access request. ${policyCase.agent_must_be_told}`);
      assert.ok(legacyResult.content[0].text.includes(policyCase.agent_must_be_told));
    } else if (policyCase.id === 'unknown-answer') {
      assert.equal(policyCase.plugin_outcome, true);
      assert.equal(policyCase.boundary, 'plugin-protocol');
      assert.equal(policyCase.agent_must_be_told, undefined);
      assert.equal(typeof policyCase.agent_fallback, 'string');
      assert.ok(policyCase.agent_fallback.trim().length > 0);

      // Over the live socket, an invalid approval.result frame yields bad_message and times out to the safe fallback.
      const wireCall = tool.execute('call-unknown-wire', { kind: 'read', target: requestedPath, action: 'Read file' });
      const wireReq = await owner.next('approval.request');
      const badReply = message('approval.result', { of: wireReq.id, status: 'deferred' });
      owner.send(badReply);
      const wireErr = await owner.next('error', badReply.id);
      assert.equal(wireErr.code, 'bad_message');
      const wireResult = await wireCall;
      assert.deepEqual(wireResult.details, { request: wireReq.id, status: 'unconfirmed' });
      assert.equal(wireResult.content[0].text, policyCase.agent_fallback);
      owner.send(message('ack', { of: wireReq.id }));
      await waitFor(() => transport.state.outbox.every(item => item.id !== wireReq.id));
    } else if (policyCase.id === 'needs-host') {
      // Phone/host-side outcome when a pending policy change waits on the host; not a plugin reply.
      assert.equal(policyCase.plugin_outcome, false);
      assert.equal(policyCase.boundary, 'phone-host');
      assert.equal(policyCase.agent_must_be_told, undefined);
      assert.equal(typeof policyCase.phone_must_be_told, 'string');
      assert.ok(policyCase.phone_must_be_told.trim().length > 0);
      assert.equal(typeof policyCase.agent_fallback, 'string');
      assert.ok(policyCase.agent_fallback.trim().length > 0);
      // Plugin-side truthful fallback when a request is filed is pending; phone-only guidance is not a bridge reply.
      const call = tool.execute('call-needs-host', { kind: 'write', target: requestedPath, action: 'Write host file' });
      const req = await owner.next('approval.request');
      owner.send(message('approval.result', { of: req.id, status: 'pending' }));
      owner.send(message('ack', { of: req.id }));
      const result = await call;
      assert.deepEqual(result.details, { request: req.id, status: 'pending' });
      assert.equal(result.content[0].text, policyCase.agent_fallback);
      assert.ok(!result.content[0].text.includes(policyCase.phone_must_be_told));
    } else if (policyCase.id === 'bridge-unreachable-sent-later') {
      assert.equal(policyCase.plugin_outcome, true);
      assert.equal(policyCase.boundary, 'plugin-transport');
      assert.equal(typeof policyCase.agent_must_be_told, 'string');
      assert.ok(policyCase.agent_must_be_told.trim().length > 0);

      // Offline: request stays saved in outbox and replays when the bridge reconnects.
      await owner.close();
      await waitFor(() => transport.peer === null);
      const offlineResult = await tool.execute('call-offline', { kind: 'read', target: requestedPath, action: 'Read while offline' });
      assert.equal(offlineResult.details.status, 'unconfirmed');
      assert.equal(offlineResult.content[0].text, policyCase.agent_must_be_told);
      assert.ok(transport.state.outbox.some(item => item.id === offlineResult.details.request));
      // Reconnect so subsequent cases run with a live bridge regardless of fixture order.
      owner = await bridge(account.socket);
      await owner.hello();
      const replayed = await owner.next('approval.request');
      assert.equal(replayed.id, offlineResult.details.request);
      owner.send(message('ack', { of: replayed.id }));
      await waitFor(() => transport.state.outbox.every(item => item.id !== replayed.id));

      // ACK without approval.result retires the outbox entry; unconfirmed wording must not claim it is saved.
      const ackOnlyCall = tool.execute('call-ack-only', { kind: 'read', target: requestedPath, action: 'Read with ack only' });
      const ackOnlyReq = await owner.next('approval.request');
      owner.send(message('ack', { of: ackOnlyReq.id }));
      await waitFor(() => transport.state.outbox.every(item => item.id !== ackOnlyReq.id));
      const ackOnlyResult = await ackOnlyCall;
      assert.deepEqual(ackOnlyResult.details, { request: ackOnlyReq.id, status: 'unconfirmed' });
      assert.equal(ackOnlyResult.content[0].text, policyCase.agent_must_be_told);
      assert.doesNotMatch(ackOnlyResult.content[0].text, /\bsaved\b/i);
    } else {
      assert.fail(`Unhandled shared policy-answer case: ${policyCase.id}`);
    }
  }

  assert.deepEqual(handled, expectedIds);
});

test('OpenClaw matches isolated cron deliveries to the exact finished run and agent', async t => {
  const account = accountFixture(t), cfg = configured(account), channel = createChannel();
  const hooks = new Map();
  channel.registerFull({ on(name, callback) { hooks.set(name, callback); } });
  channel.setRuntime(nativeHarness(cfg).api);
  await start(t, channel, cfg, account);
  const transport = channel.running.get('main').transport;
  const key = run => 'agent:main:cron:daily:run:' + run;
  const send = (sessionKey, other = {}) => channel.plugin.outbound.sendText({
    cfg, accountId: 'main', to: 'home', text: 'Same text', sessionKey, ...other,
  });
  const finish = (run, extra = {}) => hooks.get('cron_changed')({
    action: 'finished', agentId: 'main', jobId: 'daily', sessionKey: key(run),
    status: 'ok', completionStatus: 'succeeded', delivered: true, deliveryStatus: 'delivered', ...extra,
  });
  const one = await send(key('one')), two = await send(key('two'));
  const saved = readFileSync(transport.file, 'utf8');
  assert.equal(saved.includes(key('one')), false);
  assert.equal(JSON.parse(saved).outbox.length, 2);
  // A bridge connecting between send and completion must not see a premature report.
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  finish('one', { agentId: 'other' });
  finish('one', { jobId: 'other' });
  finish('one', { job: { id: 'daily', agentId: 'other' } });
  finish('one', { action: 'started' });
  assert.equal(transport.pendingRuns.size, 2);
  for (const [session, extra] of [['agent:main:cron:daily'], ['agent:other:cron:daily:run:one'], [key('one'), { replyToId: 'reply' }]]) {
    const sent = await send(session, extra);
    const plain = await owner.next('message.out');
    assert.equal(plain.id, sent.messageId);
    assert.equal(plain.routine, undefined);
  }
  finish('two', { status: 'error', completionStatus: 'failed' });
  finish('one');
  finish('two');
  for (const [sent, success] of [[two, false], [one, true]]) {
    const report = await owner.next('message.out');
    assert.equal(report.id, sent.messageId);
    assert.deepEqual(report.routine, { id: 'daily', success });
  }
  assert.equal(JSON.parse(readFileSync(transport.file, 'utf8')).outbox[0].routine.success, true);
  for (const fields of [{ completionStatus: 'unknown' }, { deliveryError: 'failed' }, { delivered: false }, { status: 'skipped' }]) {
    await send(key('ambiguous'));
    finish('ambiguous', fields);
    assert.deepEqual((await owner.next('message.out')).routine, { id: 'daily' });
  }
});
