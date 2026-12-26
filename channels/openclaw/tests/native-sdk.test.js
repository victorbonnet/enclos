import { bridgeApprovalFixtureKey } from './helpers.js';
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { createChannel, sessionPeer } from '../channel.js';
import { commandCatalog } from '../features.js';
import { stageMedia } from '../media.js';
import { createNativeTitles } from '../native-titles.js';
import { createNativeApprovals } from '../native-approvals.js';
import { encode, message } from '../protocol.js';
import { accountFixture, bridge, waitFor } from './helpers.js';
import { openClawTestPackage } from './openclaw-version.js';

const { installed, installedVersion } = openClawTestPackage();

// Native database helpers also own a shared schema/lease registry. Select a
// disposable native state root before importing any SDK runtime, not just a
// temporary session-store filename.
if (installed) {
  const state = mkdtempSync(path.join(tmpdir(), 'enclos-native-sdk-'));
  process.env.OPENCLAW_STATE_DIR = state;
  process.env.OPENCLAW_CONFIG_PATH = path.join(state, 'openclaw.json');
  after(() => rmSync(state, { recursive: true, force: true }));
}
test('the installed package exports what enclos usage\'s reader loads from it (#348)', { skip: !installed }, async () => {
  // As `src/runtime/openclaw/usage.mjs` resolves them: through the package's
  // own exports, from its package.json.
  const { createRequire } = await import('node:module');
  const require = createRequire(path.join(installed, 'package.json'));
  for (const [subpath, name] of [['config-mutation', 'readConfigFileSnapshotForWrite'],
    ['secret-input-runtime', 'resolveConfiguredSecretInputString'], ['gateway-runtime', 'callGatewayFromCli']]) {
    const sdk = await import(pathToFileURL(require.resolve(`openclaw/plugin-sdk/${subpath}`)));
    assert.equal(typeof sdk[name], 'function', `${subpath} ${name}`);
  }
});

test('the installed public SDK registers a channel entry directly and builds isolated session keys', { skip: !installed }, async () => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/channel-core.js')));
  const routing = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/routing.js')));
  const channel = createChannel();
  const entry = sdk.defineChannelPluginEntry({ id: 'enclos', name: 'enclos app', description: 'enclos',
    plugin: channel.plugin, setRuntime: channel.setRuntime });
  let registered;
  entry.register({ registrationMode: 'full', runtime: { version: installedVersion }, registerChannel(value) { registered = value.plugin; } });
  assert.equal(registered.id, 'enclos');
  const route = conversation => routing.buildAgentSessionKey({ agentId: 'main', channel: 'enclos', accountId: 'main',
    peer: { kind: 'direct', id: sessionPeer(conversation, 'alice') }, dmScope: 'per-account-channel-peer' });
  assert.notEqual(route('one'), route('two')); assert.equal(route('one'), route('one'));
  assert.ok(route('one').startsWith('agent:main:enclos:main:direct:'));
  const bound = routing.resolveAgentRoute({ cfg: { agents: { ownership: 'explicit', entries: { main: {} } },
    bindings: [{ agentId: 'main', match: { channel: 'enclos', accountId: 'main' } }] },
    channel: 'enclos', accountId: 'main', peer: { kind: 'direct', id: 'one' }, dmScope: 'per-account-channel-peer' });
  assert.equal(bound.agentId, 'main'); assert.equal(bound.matchedBy, 'binding.account');
  const commands = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/native-command-registry.js')));
  const listed = commandCatalog(commands.listNativeCommandSpecsForConfig, {});
  assert.ok(listed.some(c => c.name === 'help'));
  assert.ok(listed.every(c => c.description.length <= 120 && /^[a-z0-9_-]{1,32}$/.test(c.name)));
});

test('the combined channel registers the native approval context with its actual persisted route', { skip: !installed }, async t => {
  const load = name => import(pathToFileURL(path.join(installed, `dist/plugin-sdk/${name}.js`)));
  const [delivery, handler, contexts, routing] = await Promise.all(['approval-delivery-runtime', 'approval-handler-runtime', 'channel-runtime-context', 'routing'].map(load));
  const sandbox = process.env.ENCLOS_SANDBOX;
  process.env.ENCLOS_SANDBOX = 'lab';
  t.after(() => {
    if (sandbox === undefined) delete process.env.ENCLOS_SANDBOX;
    else process.env.ENCLOS_SANDBOX = sandbox;
  });
  const account = { ...accountFixture(t), bridgeKey: bridgeApprovalFixtureKey }, cfg = { channels: { enclos: { accounts: { main: account } } },
    agents: { ownership: 'explicit', entries: { main: {} } }, bindings: [{ agentId: 'main', match: { channel: 'enclos', accountId: 'main' } }] };
  let registration, disposed = false;
  const nativeApprovals = createNativeApprovals({ ...delivery, ...handler, ...contexts,
    resolveApprovalOverGateway() { throw new Error('No decision or Gateway client is needed by this registration fixture'); } });
  const channelRuntime = { routing,
    inbound: { ingress: { resolve: async () => ({ ingress: { admission: 'dispatch' }, senderAccess: { allowed: true }, routeAccess: { allowed: true }, activationAccess: {}, commandAccess: {} }) },
      buildContext: value => value, dispatch: async () => {} },
    runtimeContexts: { register(params) { registration = params; return { dispose() { disposed = true; } }; } } };
  const channel = createChannel({ nativeApprovals });
  assert.equal(channel.plugin.approvalCapability, nativeApprovals.approvalCapability);
  channel.setRuntime({ version: installedVersion, channel: channelRuntime, config: { current: () => cfg } });
  const abort = new AbortController();
  const lifetime = channel.plugin.gateway.startAccount({ cfg, accountId: 'main', abortSignal: abort.signal, setStatus() {} });
  t.after(async () => { abort.abort(); await lifetime; });
  await waitFor(() => existsSync(account.socket));
  assert.equal(registration.channelId, 'enclos'); assert.equal(registration.accountId, 'main');
  assert.equal(registration.capability, 'approval.native');
  const owner = await bridge(account.socket); t.after(() => owner.close());
  const hello = await owner.hello({ capabilities: ['runtime_approvals', 'runtime_approval_scopes'] });
  assert.ok(hello.capabilities.includes('runtime_approvals')); assert.ok(hello.capabilities.includes('runtime_approval_scopes'));
  assert.equal('token' in channel.running.get('main').transport.bridgeHello, false);
  const input = message('message.in', { conversation: 'exact-conversation', person: 'alice', text: 'Fixture attribution only' });
  owner.send(input); await owner.next('ack', input.id);
  const active = channel.running.get('main');
  const sessionKey = active.sessionKeyFor(input.conversation, input.person);
  const expected = routing.buildAgentSessionKey({ agentId: 'main', channel: 'enclos', accountId: 'main',
    peer: { kind: 'direct', id: active.transport.state.routes[input.conversation].peer }, dmScope: 'per-account-channel-peer' });
  assert.equal(sessionKey, expected);
  const request = { id: 'native-registration-fixture', createdAtMs: Date.now(), expiresAtMs: Date.now() + 60000,
    request: { command: 'fixture only', host: 'gateway', agentId: 'main', turnSourceChannel: 'enclos', turnSourceAccountId: 'main', turnSourceTo: input.conversation, sessionKey } };
  assert.equal(registration.context.target(request)?.person, 'alice');
  assert.equal(registration.context.target({ ...request, request: { ...request.request, sessionKey: `${sessionKey}-other` } }), null);
  const sync = message('question.sync', { questions: ['ordinary-unowned-card', 'oc-exec-unowned-card'] });
  owner.send(sync);
  const expired = await owner.next('question.update');
  assert.equal(expired.question, 'oc-exec-unowned-card'); assert.equal(expired.state, 'expired');
  await owner.next('ack', sync.id);
  // Deliberately retain that structured outbox entry. A downgraded bridge
  // must not receive it during replay or from onHello reconciliation.
  await owner.close(); await waitFor(() => active.transport.peer == null);
  const legacy = await bridge(account.socket); t.after(() => legacy.close());
  const legacyHello = await legacy.hello();
  assert.equal(legacyHello.capabilities.includes('runtime_approvals'), false);
  await new Promise(setImmediate);
  assert.equal(legacy.pending.some(frame => ['question.ask', 'question.update'].includes(frame.type)), false);
  active.transport.assertControlPeer(active.transport.peer);
  writeFileSync(account.tokenFile, JSON.stringify({ MOBILE_APP_TOKEN: 'rotated-fixture-token' }), { mode: 0o600 });
  assert.throws(() => active.transport.assertControlPeer(active.transport.peer), { code: 'agent_unavailable' });
  abort.abort(); await lifetime;
  assert.equal(disposed, true); assert.equal(registration.context.isCurrent(), false);
});

test('the installed scoped media loader preserves HTML and rejects an unrelated local root', { skip: !installed }, async t => {
  const loader = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/web-media.js')));
  const roots = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/media-local-roots.js')));
  const account = accountFixture(t), workspace = path.dirname(account.socket), source = path.join(workspace, 'page.html');
  const html = '<!doctype html><p>Native SDK HTML fixture</p>';
  writeFileSync(source, html);
  const cfg = { agents: { ownership: 'explicit', entries: { main: { workspace } } } };
  const [attachment] = await stageMedia(account, [source], { cfg,
    sdk: { loadMedia: loader.loadWebMediaRaw, mediaRoots: roots.getAgentScopedMediaLocalRoots } });
  assert.equal(attachment.mime, 'text/html'); assert.equal(attachment.name, 'page.html');
  assert.equal(readFileSync(path.join(workspace, 'media', attachment.file), 'utf8'), html);
  const outside = mkdtempSync(path.join(tmpdir(), 'enclos-sdk-outside-')); t.after(() => rmSync(outside, { recursive: true, force: true }));
  const excluded = path.join(outside, 'outside.txt'); writeFileSync(excluded, 'fixture');
  await assert.rejects(loader.loadWebMediaRaw(excluded, { localRoots: [workspace] }));
});

test('the installed native fallback retains every question and respects existing fallback text', { skip: !installed }, async () => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/interactive-runtime.js')));
  const id = `ask_${'a'.repeat(32)}`;
  const payload = { channelData: { askUser: { questionId: id } }, presentation: { title: 'Questions for you', blocks: [
    { type: 'text', text: 'First question?' },
    { type: 'buttons', buttons: [
      { label: 'First option', action: { type: 'question', questionId: id, optionValue: 'first' } },
      { label: 'Second option', action: { type: 'question', questionId: id, optionValue: 'second' } },
    ] },
    { type: 'context', text: 'Keep this complete explanation.' },
    { type: 'text', text: 'Second question?' },
    { type: 'select', placeholder: 'Choose several', options: [
      { label: 'Third option', value: 'third' }, { label: 'Fourth option', value: 'fourth' },
    ] },
  ] } };
  const rendered = await sdk.renderPresentationForDelivery({}, payload);
  assert.equal(rendered.presentation, undefined);
  assert.equal(rendered.text, 'Questions for you\n\nFirst question?\n\n- First option\n- Second option\n\nKeep this complete explanation.\n\nSecond question?\n\nChoose several:\n- Third option\n- Fourth option');
  assert.deepEqual(rendered.channelData, payload.channelData);
  assert.equal(rendered.text.includes(id), false);
  const fallback = 'Complete native text, including the native answer instructions.';
  assert.equal((await sdk.renderPresentationForDelivery({}, { ...payload, text: fallback, presentationTextMode: 'fallback' })).text, fallback);
  const credential = { text: 'Never send credentials in chat; open the trusted Control UI.', channelData: payload.channelData };
  assert.equal(await sdk.renderPresentationForDelivery({}, credential), credential);
});

test('installed native session workers read, rename and clear only the selected title', { skip: !installed }, async t => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/session-store-runtime.js')));
  const folder = mkdtempSync(path.join(tmpdir(), 'enclos-native-title-')); t.after(() => rmSync(folder, { recursive: true, force: true }));
  const storePath = path.join(folder, 'sessions.json'), sessionKey = 'agent:main:enclos:main:direct:test-owned';
  const entry = { sessionId: '32b35e61-28fb-4b21-bdb5-e8fbb521a18c', updatedAt: 42, autoLabel: 'Native generated title' };
  await sdk.upsertSessionEntry({ agentId: 'main', sessionKey, storePath, entry });
  const outbox = [], transport = { state: { routes: { c: {} } }, enqueue: frame => outbox.push(frame) };
  const titles = createNativeTitles({ agent: { session: { ...sdk, resolveStorePath: () => storePath } } }, { agentId: 'main' }, transport,
    { currentConfig: () => ({}), assertCurrent() {}, sessionKeyFor: c => c === 'c' ? sessionKey : undefined });
  t.after(() => titles.close());
  await titles.refresh('c'); assert.equal(outbox.at(-1).title, 'Native generated title');
  await titles.handleControl({ type: 'conversation.rename', conversation: 'c', title: 'Human title' });
  const named = await sdk.getSessionEntryAsync({ agentId: 'main', sessionKey, storePath, readConsistency: 'latest' });
  assert.equal(named.displayName, 'Human title'); assert.equal(named.label, undefined); assert.equal(named.sessionId, entry.sessionId); assert.equal(named.updatedAt, 42);
  await titles.handleControl({ type: 'conversation.rename', conversation: 'c', title: '' });
  const cleared = await sdk.getSessionEntryAsync({ agentId: 'main', sessionKey, storePath, readConsistency: 'latest' });
  assert.equal(cleared.displayName, undefined); assert.equal(cleared.autoLabel, 'Native generated title'); assert.equal(cleared.updatedAt, 42);
  await sdk.upsertSessionEntry({ agentId: 'main', sessionKey: `${sessionKey}-other`, storePath,
    entry: { sessionId: 'fe9ede27-c8b0-4c1e-bcfc-a79bb6e8d95f', updatedAt: 50, label: 'Addressable native label', displayName: 'Duplicate display title' } });
  await titles.handleControl({ type: 'conversation.rename', conversation: 'c', title: 'Duplicate display title' });
  const duplicate = await sdk.getSessionEntryAsync({ agentId: 'main', sessionKey, storePath, readConsistency: 'latest' });
  assert.equal(duplicate.displayName, 'Duplicate display title'); assert.equal(duplicate.label, undefined);
  assert.equal((await sdk.getSessionEntryAsync({ agentId: 'main', sessionKey: `${sessionKey}-other`, storePath, readConsistency: 'latest' })).label, 'Addressable native label');
});

test('installed native inbound dispatch retains each exact upstream run abort signal', { skip: !installed }, async t => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/channel-inbound.js')));
  const folder = mkdtempSync(path.join(tmpdir(), 'enclos-native-abort-'));
  const cfg = { agents: { ownership: 'explicit', entries: { main: { workspace: folder } } }, session: { store: path.join(folder, 'sessions.json') } };
  const seen = new Map(), ended = [], running = [], failures = [];
  const one = new AbortController(), two = new AbortController(), three = new AbortController();
  t.after(async () => { one.abort(); two.abort(); three.abort(); await Promise.allSettled(running); rmSync(folder, { recursive: true, force: true }); });
  const waitSeen = async id => {
    const deadline = Date.now() + 15000;
    while (!seen.has(id)) {
      if (failures.length) throw failures[0];
      if (Date.now() > deadline) throw new Error(`native resolver did not begin: ${id}`);
      await new Promise(resolve => setTimeout(resolve, 10));
    }
  };
  const run = (id, controller) => sdk.dispatchChannelInboundTurn({ cfg, channel: 'enclos', accountId: 'main', messageId: id,
    route: { agentId: 'main', sessionKey: 'agent:main:enclos:main:direct:abort-test', dmScope: 'per-account-channel-peer' },
    ctxPayload: { Body: 'test-owned native dispatcher fixture', RawBody: 'test-owned native dispatcher fixture',
      From: 'enclos:alice', To: 'enclos:test', Provider: 'enclos', Surface: 'enclos', ChatType: 'direct',
      AccountId: 'main', MessageSid: id, SenderId: 'alice', SessionKey: 'agent:main:enclos:main:direct:abort-test' },
    replyOptions: { abortSignal: controller.signal },
    replyResolver: async (_ctx, options) => {
      assert.ok(options.abortSignal); seen.set(id, options.abortSignal);
      await new Promise(resolve => {
        if (options.abortSignal.aborted) resolve();
        else options.abortSignal.addEventListener('abort', resolve, { once: true });
      });
      ended.push(id); return undefined;
    },
    delivery: { async deliver() { throw new Error('cancelled native fixture must not deliver output'); } },
  }).catch(error => {
    if (!controller.signal.aborted) failures.push(error);
  });
  const first = run('owned-first', one); running.push(first);
  await waitSeen('owned-first');
  const second = run('owned-second', two); running.push(second);
  // The same native session serializes replies. Cancelling its queued ingress
  // must not select the running ingress by a global session-id lookup.
  two.abort(); await second;
  assert.equal(seen.has('owned-second'), false);
  assert.equal(seen.get('owned-first').aborted, false); assert.equal(ended.includes('owned-first'), false);
  one.abort(); await first;
  assert.equal(seen.get('owned-first').aborted, true); assert.ok(ended.includes('owned-first'));
  const replacement = run('owned-third', three); running.push(replacement);
  await waitSeen('owned-third');
  assert.equal(seen.get('owned-third').aborted, false);
  three.abort(); await replacement;
  assert.ok(ended.includes('owned-third'));
  assert.deepEqual(failures, []);
});

async function waitForReply(owner, inputId, timeoutMs = 15_000) {
  let onData, timer;
  try {
    return await new Promise((resolve, reject) => {
      onData = () => {
        const index = owner.pending.findIndex(event => event.type === 'message.out' && event.reply_to === inputId);
        if (index !== -1) resolve(owner.pending.splice(index, 1)[0]);
      };
      timer = setTimeout(() => reject(new Error(`Timed out after ${timeoutMs} ms waiting for message.out replying to ${inputId}`)), timeoutMs);
      // The bridge's data listener fills pending before this listener runs.
      owner.peer.on('data', onData);
      onData();
    });
  } finally {
    clearTimeout(timer);
    owner.peer.off('data', onData);
  }
}

test('waiting for an absent correlated reply times out and releases the timer and socket', async t => {
  const { socket } = accountFixture(t);
  const unrelated = message('message.out', { reply_to: 'unrelated' });
  const server = createServer(peer => peer.write(encode(unrelated)));
  server.listen(socket);
  await once(server, 'listening');
  t.after(() => server[Symbol.asyncDispose]());
  const owner = await bridge(socket);
  try {
    await waitFor(() => owner.pending.some(event => event.id === unrelated.id));
    const listeners = owner.peer.listenerCount('data');
    const startTimer = t.mock.method(globalThis, 'setTimeout');
    const cancelTimer = t.mock.method(globalThis, 'clearTimeout');
    const reply = waitForReply(owner, 'missing', 20);
    const timer = startTimer.mock.calls[0].result;
    await assert.rejects(reply, { message: 'Timed out after 20 ms waiting for message.out replying to missing' });
    assert.ok(cancelTimer.mock.calls.some(call => call.arguments[0] === timer));
    assert.equal(owner.peer.listenerCount('data'), listeners);
    assert.deepEqual(owner.pending, [unrelated]);
  } finally {
    await owner.close();
  }
  assert.equal(owner.peer.closed, true);
});

test('a delayed correlated reply cancels its deadline and releases the data listener', async t => {
  const { socket } = accountFixture(t);
  const input = message('message.in');
  const unrelated = message('message.out', { reply_to: 'unrelated' });
  const expected = message('message.out', { reply_to: input.id });
  const server = createServer(peer => {
    peer.write(encode(unrelated));
    peer.once('data', () => peer.write(encode(expected)));
  });
  server.listen(socket);
  await once(server, 'listening');
  t.after(() => server[Symbol.asyncDispose]());
  const owner = await bridge(socket);
  try {
    await waitFor(() => owner.pending.some(event => event.id === unrelated.id));
    const listeners = owner.peer.listenerCount('data');
    const startTimer = t.mock.method(globalThis, 'setTimeout');
    const cancelTimer = t.mock.method(globalThis, 'clearTimeout');
    const reply = waitForReply(owner, input.id);
    assert.equal(owner.peer.listenerCount('data'), listeners + 1);
    assert.equal(startTimer.mock.callCount(), 1);
    const timer = startTimer.mock.calls[0].result;
    assert.equal(cancelTimer.mock.callCount(), 0);
    owner.send(input);
    assert.deepEqual(await reply, expected);
    assert.equal(cancelTimer.mock.callCount(), 1);
    assert.equal(cancelTimer.mock.calls[0].arguments[0], timer);
    assert.equal(owner.peer.listenerCount('data'), listeners);
    assert.deepEqual(owner.pending, [unrelated]);
  } finally {
    await owner.close();
  }
});

test('an installed native resolver failure reaches the app and settles answering', { skip: !installed }, async t => {
  const load = name => import(pathToFileURL(path.join(installed, `dist/plugin-sdk/${name}.js`)));
  const [sdk, routing] = await Promise.all(['channel-inbound', 'routing'].map(load));
  const account = accountFixture(t), folder = path.dirname(account.socket);
  const cfg = { channels: { enclos: { accounts: { main: account } } },
    agents: { ownership: 'explicit', entries: { main: { workspace: folder } } },
    bindings: [{ agentId: 'main', match: { channel: 'enclos', accountId: 'main' } }],
    session: { store: path.join(folder, 'sessions.json') } };
  let resolverCalls = 0;
  const channel = createChannel();
  channel.setRuntime({ version: installedVersion, config: { current: () => cfg }, channel: { routing,
    inbound: {
      ingress: { resolve: async () => ({ ingress: { admission: 'dispatch' }, senderAccess: { allowed: true }, routeAccess: { allowed: true }, activationAccess: {}, commandAccess: {} }) },
      buildContext: sdk.buildChannelInboundEventContext,
      dispatch: params => sdk.dispatchChannelInboundTurn({ ...params, replyResolver: async () => {
        resolverCalls++; throw new Error('codex app-server request timed out: PRIVATE_DIAGNOSTIC');
      } }),
    },
  } });
  const abort = new AbortController();
  const lifetime = channel.plugin.gateway.startAccount({ cfg, accountId: 'main', abortSignal: abort.signal, setStatus() {} });
  t.after(async () => { abort.abort(); await lifetime; });
  await waitFor(() => existsSync(account.socket));
  const owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello({ capabilities: ['activity'] }); await owner.next('agent.activity');
  const input = message('message.in', { conversation: 'native-failure', person: 'alice', text: 'test-owned failing resolver fixture' });
  owner.send(input);
  assert.equal((await owner.next('agent.activity')).doing.length, 1);
  const reply = await waitForReply(owner, input.id);
  assert.equal(resolverCalls, 1); assert.equal(reply.reply_to, input.id);
  assert.match(reply.text, /could not respond/); assert.equal(reply.text.includes('PRIVATE_DIAGNOSTIC'), false);
  assert.deepEqual((await owner.next('agent.activity')).doing, []);
  await owner.next('error', input.id);
  owner.send(input); await owner.next('error', input.id);
  assert.equal(resolverCalls, 1, 'a failed native turn is never replayed');
  assert.equal(channel.running.get('main').transport.state.outbox.length, 1);
});


test('the native message target resolver accepts owned bridge conversations without directory lookup', { skip: !installed }, async t => {
  // The native message tool's resolver is not a public SDK export. Probe the
  // installed implementation only in this compatibility test; the plugin uses
  // the public messaging.targetResolver contract.
  const file = readdirSync(path.join(installed, 'dist')).find(name => /^target-resolver-[^.]+\.mjs$/.test(name));
  assert.ok(file, 'installed native target resolver exists');
  const native = await import(pathToFileURL(path.join(installed, 'dist', file)));
  const resolveTarget = Object.values(native).find(value => typeof value === 'function' && value.name === 'resolveChannelTarget');
  assert.equal(typeof resolveTarget, 'function');
  const routing = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/routing.js')));
  const account = accountFixture(t), cfg = { channels: { enclos: { accounts: { main: account } } },
    agents: { ownership: 'explicit', entries: { main: {} } }, bindings: [{ agentId: 'main', match: { channel: 'enclos', accountId: 'main' } }] };
  const channel = createChannel();
  const targets = [];
  let resolve;
  channel.setRuntime({ version: installedVersion, config: { current: () => cfg }, channel: { routing,
    inbound: { ingress: { resolve: async () => ({ ingress: { admission: 'dispatch' }, senderAccess: { allowed: true }, routeAccess: { allowed: true } }) },
      buildContext: value => value, dispatch: async () => {
        for (const input of [account.home, `enclos:${account.home}`, 'home', conversation, 'home.other.scout', 'alice@example.com']) {
          targets.push(await resolve(input));
        }
      } } } });
  const abort = new AbortController(), lifetime = channel.plugin.gateway.startAccount({ cfg, accountId: 'main', abortSignal: abort.signal, setStatus() {} });
  t.after(async () => { abort.abort(); await lifetime; });
  await waitFor(() => existsSync(account.socket));
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  resolve = input => resolveTarget({ cfg, channel: 'enclos', accountId: 'main', plugin: channel.plugin, input });
  const conversation = '433e2a62-bbcb-46e6-ae80-ff16bc3ad239';
  const input = message('message.in', { conversation, person: 'alice', text: 'fixture only' });
  owner.send(input); await owner.next('ack', input.id);
  assert.deepEqual(targets.slice(0, 3).map(result => result.target?.to), [account.home, account.home, account.home]);
  const resolved = targets[3];
  assert.equal(targets[4].ok, false);
  assert.equal(targets[5].ok, false);
  assert.equal(resolved.target.to, conversation);
  const sent = await channel.plugin.outbound.sendText({ cfg, accountId: 'main', to: resolved.target.to,
    text: 'native message-tool delivery fixture', replyToId: input.id });
  const delivered = await owner.next('message.out');
  assert.equal(delivered.id, sent.messageId);
  assert.equal(delivered.conversation, conversation);
  assert.equal(delivered.reply_to, input.id);
  assert.equal(delivered.kind, 'reply');
  const target = channel.plugin.messaging.targetResolver;
  const params = { cfg, accountId: 'main', normalized: account.home };
  assert.equal(await target.resolveTarget(params), undefined);
  assert.equal(await target.resolveTarget({ ...params, agentId: 'scout' }), undefined);
  cfg.channels.enclos.accounts.main = { ...account, agentId: 'scout',
    socket: `${account.socket}.new`, tokenFile: `${account.tokenFile}.new`, stateDir: `${account.stateDir}.new` };
  await assert.rejects(target.resolveTarget({ ...params, agentId: 'scout' }), /stopped or reconfigured/);
  await assert.rejects(channel.plugin.outbound.sendText({ cfg, accountId: 'main', to: account.home, text: 'must not send' }), /stopped or reconfigured/);
  abort.abort(); await lifetime;
  assert.equal((await resolve(account.home)).ok, false, 'a stopped account cannot resolve a target');
});

test('the installed SDK has the speech a spoken turn is heard and answered with (ADR 0085)', { skip: !installed }, async t => {
  // What `api.runtime.mediaUnderstanding.transcribeAudioFile` and
  // `api.runtime.tts.textToSpeech` are in the installed package.
  const load = name => import(pathToFileURL(path.join(installed, `dist/plugin-sdk/${name}.js`)));
  const [hearing, speaking] = await Promise.all(['media-understanding-runtime', 'tts-runtime'].map(load));
  assert.equal(typeof hearing.transcribeAudioFile, 'function');
  assert.equal(typeof speaking.textToSpeech, 'function');
  // A clip nothing transcribes is answered with no text, not an exception:
  // the channel refuses that spoken turn.
  const folder = mkdtempSync(path.join(tmpdir(), 'enclos-native-voice-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const clip = path.join(folder, 'turn.wav'); writeFileSync(clip, Buffer.alloc(64));
  const heard = await hearing.transcribeAudioFile({ filePath: clip, mime: 'audio/wav',
    cfg: { tools: { media: { audio: { enabled: false } } } } });
  assert.equal(heard.text, undefined);
});

test('the installed SDK builds the model catalogue the app lists, per agent and per view', { skip: !installed }, async () => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/models-provider-runtime.js')));
  assert.equal(typeof sdk.buildModelsProviderData, 'function');
  const cfg = { agents: { defaults: { model: { primary: 'openai/gpt-5.1' } }, entries: { main: {} } } };
  for (const view of ['all', 'default']) {
    const data = await sdk.buildModelsProviderData(cfg, 'main', { view });
    assert.ok(Array.isArray(data.providers), view);
    assert.ok(data.byProvider instanceof Map, view);
    assert.equal(typeof data.resolvedDefault?.provider, 'string', view);
    for (const [provider, models] of data.byProvider) assert.ok(typeof provider === 'string' && models instanceof Set, view);
  }
});

test('with no login, the installed SDK lists model providers the agent cannot use', { skip: !installed }, async () => {
  const sdk = await import(pathToFileURL(path.join(installed, 'dist/plugin-sdk/models-provider-runtime.js')));
  const { ModelSettings } = await import('../model.js');
  const cfg = { agents: { defaults: { model: { primary: 'openai/gpt-5.1' } }, entries: { main: {} } } };
  const settings = new ModelSettings({ catalogue: sdk.buildModelsProviderData,
    runtime: () => ({ config: { current: () => cfg, mutateConfigFile: async () => { throw new Error('no write'); } } }) });
  const replies = [];
  await settings.handle(message('model.request', { person: 'p@example.com', device: 'd', action: 'options' }),
    { account: { agentId: 'main' }, assertCurrent() {}, write(reply) { replies.push(reply); } });
  const providers = replies[0].providers;
  assert.ok(providers.length > 0, 'the catalogue lists model providers');
  assert.ok(providers.some(p => !p.usable && p.setup), 'one not signed in is shown with how to set it up');
});
