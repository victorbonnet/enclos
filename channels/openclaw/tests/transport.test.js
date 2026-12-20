import { createHash } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ChannelTransport } from '../transport.js';
import { message } from '../protocol.js';
import { accountFixture, bridge, waitFor } from './helpers.js';

test('approval receipt alone leaves the result unconfirmed and late results are ignored', async t => {
  const account = accountFixture(t);
  const channel = new ChannelTransport(account, {});
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const request = message('approval.request', { conversation: account.home, reply: true });
  const silent = message('approval.request', { conversation: account.home, reply: true });
  const result = channel.requestApproval(request, 250);
  const silentResult = channel.requestApproval(silent, 250);
  assert.equal((await owner.next('approval.request')).id, request.id);
  assert.equal((await owner.next('approval.request')).id, silent.id);
  owner.send(message('ack', { of: request.id }));
  assert.deepEqual(await result, { status: 'unconfirmed' });
  assert.deepEqual(await silentResult, { status: 'unconfirmed' });
  assert.equal(channel.approvalWaiters.size, 0);
  assert.deepEqual(channel.state.outbox, [silent]);
  owner.send(message('approval.result', { of: request.id, status: 'pending' }));
  owner.send(message('ack', { of: silent.id }));
  await waitFor(() => channel.state.outbox.length === 0);
  assert.equal(channel.approvalWaiters.size, 0);
});

test('disconnect settles all approval waiters without dropping durable requests', async t => {
  const account = accountFixture(t);
  const channel = new ChannelTransport(account, {});
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); await owner.hello();
  const requests = Array.from({ length: 2 }, () => message('approval.request', { conversation: account.home, reply: true }));
  const results = requests.map(request => channel.requestApproval(request));
  for (const request of requests) assert.equal((await owner.next('approval.request')).id, request.id);
  await owner.close();
  await waitFor(() => channel.approvalWaiters.size === 0);
  for (const result of results) assert.deepEqual(await result, { status: 'unconfirmed' });
  assert.deepEqual(channel.state.outbox, requests);
  const offline = message('approval.request', { conversation: account.home, reply: true });
  assert.deepEqual(await channel.requestApproval(offline), { status: 'unconfirmed' });
  assert.deepEqual(channel.state.outbox, [...requests, offline]);
});

test('a legacy bridge can explicitly refuse an approval request', async t => {
  const account = accountFixture(t);
  const channel = new ChannelTransport(account, {});
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const request = message('approval.request', { conversation: account.home, reply: true });
  const result = channel.requestApproval(request);
  assert.equal((await owner.next('approval.request')).id, request.id);
  owner.send(message('error', { of: request.id, code: 'not_allowed', message: 'Invalid access target' }));
  owner.send(message('ack', { of: request.id }));
  assert.deepEqual(await result, { status: 'rejected', reason: 'Invalid access target' });
});

test('approval results and errors ignore unknown ids and settle only a matched waiter', async t => {
  const account = accountFixture(t);
  const channel = new ChannelTransport(account, {});
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const request = message('approval.request', { conversation: account.home, reply: true });
  const result = channel.requestApproval(request);
  assert.equal((await owner.next('approval.request')).id, request.id);
  owner.send(message('approval.result', { of: 'unknown-id', status: 'pending' }));
  owner.send(message('approval.result', { of: '__proto__', status: 'pending' }));
  owner.send(message('error', { of: 'unknown-id', code: 'not_allowed', message: 'Ignored' }));
  owner.send(message('error', { code: 'not_allowed', message: 'Missing id' }));
  const matched = message('approval.result', { of: request.id, status: 'pending' });
  owner.send(matched);
  assert.deepEqual(await result, matched);
  assert.equal(channel.approvalWaiters.size, 0);
});

test('ignored approval results and refusals send no error frame while matched replies settle', async t => {
  const account = accountFixture(t);
  // No onControl: an unsupported control is answered synchronously, in order, by
  // one error frame naming it. The bridge socket is one ordered stream, so that
  // answer arriving proves every earlier frame was processed and any reply to
  // them was already written before it.
  const channel = new ChannelTransport(account, {});
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const barrier = async () => {
    const probe = message('turn.abort', { conversation: account.home, of: 'barrier' });
    owner.send(probe);
    assert.equal((await owner.next('error', probe.id)).code, 'unsupported');
    assert.deepEqual(owner.pending.filter(frame => frame.type === 'error'), [], 'ignored replies sent no error frame');
    assert.deepEqual(owner.pending, [], 'ignored replies sent no frame at all');
  };
  const approved = message('approval.request', { conversation: account.home, reply: true });
  const refused = message('approval.request', { conversation: account.home, reply: true });
  const approvedResult = channel.requestApproval(approved, 60_000);
  const refusedResult = channel.requestApproval(refused, 60_000);
  assert.equal((await owner.next('approval.request')).id, approved.id);
  assert.equal((await owner.next('approval.request')).id, refused.id);
  assert.deepEqual(owner.pending, []);

  owner.send(message('approval.result', { of: 'unknown-id', status: 'pending' }));
  owner.send(message('approval.result', { of: '__proto__', status: 'rejected', reason: 'Ignored' }));
  owner.send(message('error', { of: 'unknown-id', code: 'not_allowed', message: 'Ignored' }));
  owner.send(message('error', { of: '__proto__', code: 'not_allowed', message: 'Ignored' }));
  owner.send(message('error', { code: 'not_allowed', message: 'Missing id' }));
  await barrier();
  assert.equal(channel.approvalWaiters.size, 2, 'unknown ids settled no waiter');

  const matched = message('approval.result', { of: approved.id, status: 'pending' });
  owner.send(matched);
  owner.send(message('error', { of: refused.id, code: 'not_allowed', message: 'Invalid access target' }));
  await barrier();
  assert.deepEqual(await approvedResult, matched);
  assert.deepEqual(await refusedResult, { status: 'rejected', reason: 'Invalid access target' });
  assert.equal(channel.approvalWaiters.size, 0);
});

for (const [name, reply, outcome] of [
  ['an approval result', message('approval.result', { of: 'request-id', status: 'pending' }), reply => reply],
  ['a not_allowed error', message('error', { of: 'request-id', code: 'not_allowed', message: 'Refused' }), () => ({ status: 'rejected', reason: 'Refused' })],
]) {
  test(`${name} ignores a matching waiter that is not callable and settles a callable one`, t => {
    const account = accountFixture(t);
    const channel = new ChannelTransport(account, {});
    // No bridge is connected, so the current peer is null and receive(…, null) comes from it.
    for (const entry of [{}, 'finish', 1, true]) {
      channel.approvalWaiters.set('request-id', entry);
      assert.doesNotThrow(() => channel.receive(reply, null));
      assert.equal(channel.approvalWaiters.get('request-id'), entry);
    }
    const settled = [];
    channel.approvalWaiters.set('request-id', value => settled.push(value));
    channel.receive(reply, null);
    assert.deepEqual(settled, [outcome(reply)]);
  });
}

test('only one authenticated bridge connects and failed authentication is silent', async t => {
  const account = accountFixture(t);
  const channel = new ChannelTransport(account, { onMessage: async () => {} });
  await channel.start(); t.after(() => channel.close());
  const bad = await bridge(account.socket);
  bad.send(message('hello', { token: 'wrong' }));
  await once(bad.peer, 'close');
  assert.deepEqual(bad.pending, []);
  const owner = await bridge(account.socket); t.after(() => owner.close());
  assert.deepEqual((await owner.hello()).capabilities, []);
  const other = await bridge(account.socket);
  await once(other.peer, 'close');
  assert.deepEqual(other.pending, []);
  writeFileSync(account.tokenFile, JSON.stringify({ MOBILE_APP_TOKEN: 'rotated-only-for-tests' }), { mode: 0o600 });
  owner.send(message('ack', { of: 'none' }));
  await once(owner.peer, 'close');
});

test('an offline approval request survives a plugin transport restart until acknowledgement', async t => {
  const account = accountFixture(t);
  const first = new ChannelTransport(account, {});
  await first.start(); t.after(() => first.close());
  const firstOwner = await bridge(account.socket); t.after(() => firstOwner.close());
  await firstOwner.hello();
  await firstOwner.close();
  await waitFor(() => first.peer === null);

  const request = message('approval.request', { conversation: account.home, reply: true,
    access: { kind: 'read', target: '/workspace/notes.txt', private: false }, action: 'read workspace notes' });
  assert.deepEqual(await first.requestApproval(request), { status: 'unconfirmed' });
  assert.equal(first.approvalWaiters.size, 0);
  assert.deepEqual(first.state.outbox, [request], 'offline approval was queued in memory');
  assert.deepEqual(JSON.parse(readFileSync(first.file, 'utf8')).outbox, [request], 'offline approval was durably queued');
  await first.close();

  const restarted = new ChannelTransport(account, {});
  assert.deepEqual(restarted.state.outbox, [request], 'restarted transport loaded queued approval from disk');
  await restarted.start(); t.after(() => restarted.close());
  const owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello();
  const replayed = await owner.next('approval.request');
  assert.equal(replayed.id, request.id);
  assert.deepEqual(replayed, request);
  await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(owner.pending.filter(frame => frame.type === 'approval.request').length, 0,
    'the saved request is replayed exactly once');
  owner.send(message('ack', { of: request.id }));
  await waitFor(() => restarted.state.outbox.length === 0 && JSON.parse(readFileSync(restarted.file, 'utf8')).outbox.length === 0);
  assert.deepEqual(restarted.state.outbox, []);
  assert.deepEqual(JSON.parse(readFileSync(restarted.file, 'utf8')).outbox, []);
});

test('outbound ids and order survive disconnection and restart until acknowledgement', async t => {
  const account = accountFixture(t);
  let channel = new ChannelTransport(account, { onMessage: async () => {} });
  const first = channel.send('c1', 'a scheduled answer');
  const second = channel.send('c2', 'a reply', { replyTo: 'incoming-id' });
  await channel.start();
  let owner = await bridge(account.socket);
  await owner.hello({ home: 'home.lab.main' });
  assert.equal((await owner.next('message.out')).id, first);
  assert.equal((await owner.next('message.out')).id, second);
  owner.send(message('ack', { of: first }));
  await waitFor(() => JSON.parse(readFileSync(channel.file)).outbox.length === 1);
  await owner.close(); await channel.close();
  channel = new ChannelTransport(account, { onMessage: async () => {} });
  await channel.start(); t.after(() => channel.close());
  owner = await bridge(account.socket); t.after(() => owner.close());
  await owner.hello();
  const replay = await owner.next('message.out');
  assert.equal(replay.id, second); assert.equal(replay.reply_to, 'incoming-id');
  assert.equal(replay.kind, 'reply');
});

test('ingress deduplication, content fencing and person ownership persist across restart', async t => {
  const account = accountFixture(t); let calls = 0;
  let channel = new ChannelTransport(account, { onMessage: async incoming => { calls++; channel.send(incoming.conversation, 'done', { replyTo: incoming.id }); } });
  await channel.start();
  let owner = await bridge(account.socket); await owner.hello();
  const incoming = message('message.in', { conversation: '__proto__', person: 'alice@example.com', text: 'hello' });
  owner.send(incoming); await owner.next('ack', incoming.id);
  owner.send(incoming); await owner.next('ack', incoming.id);
  assert.equal(calls, 1);
  const different = { ...incoming, text: 'different' }; owner.send(different);
  assert.equal((await owner.next('error', incoming.id)).code, 'conflict');
  const intruder = { ...incoming, id: 'new-id', person: 'bob@example.com' }; owner.send(intruder);
  assert.equal((await owner.next('error', intruder.id)).code, 'not_allowed');
  assert.equal(calls, 1);
  await owner.close(); await channel.close();
  channel = new ChannelTransport(account, { onMessage: async () => { calls++; } });
  await channel.start(); t.after(() => channel.close());
  owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  owner.send(incoming); await owner.next('ack', incoming.id);
  assert.equal(calls, 1);
});

test('an interrupted native delivery is never automatically executed again', async t => {
  const account = accountFixture(t); let calls = 0;
  let channel = new ChannelTransport(account, { onMessage: async () => { calls++; throw new Error('native completion unknown'); } });
  await channel.start();
  let owner = await bridge(account.socket); await owner.hello();
  const incoming = message('message.in', { conversation: 'c', person: 'alice', text: 'perform work' });
  owner.send(incoming); assert.equal((await owner.next('error', incoming.id)).code, 'agent_unavailable');
  await owner.close(); await channel.close();
  channel = new ChannelTransport(account, { onMessage: async () => { calls++; } });
  await channel.start(); t.after(() => channel.close());
  owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  owner.send(incoming); assert.equal((await owner.next('error', incoming.id)).code, 'agent_unavailable');
  assert.equal(calls, 1);
});

test('a concurrent replay shares its existing dispatch instead of starting another', async t => {
  const account = accountFixture(t); let release; let calls = 0;
  const blocked = new Promise(resolve => { release = resolve; });
  const channel = new ChannelTransport(account, { onMessage: async () => { calls++; await blocked; } });
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const incoming = message('message.in', { conversation: 'c', person: 'p', text: 'hello' });
  owner.send(incoming); owner.send(incoming);
  await waitFor(() => calls === 1); release();
  await owner.next('ack', incoming.id); await owner.next('ack', incoming.id);
  assert.equal(calls, 1);
});

test('a damaged route cannot collapse a conversation into a native default session', t => {
  const account = accountFixture(t);
  mkdirSync(account.stateDir, { mode: 0o700 });
  writeFileSync(path.join(account.stateDir, 'state.json'), JSON.stringify({ v: 1, outbox: [], receipts: {}, routes: {
    conversation: { person: 'alice', peer: 'not-a-valid-route' },
  } }));
  assert.throws(() => new ChannelTransport(account, { onMessage: async () => {} }), /invalid enclos channel conversation route/);
});

test('a full persisted registry accepts new input and retains recent deduplication across restart', async t => {
  const account = accountFixture(t);
  const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
  const input = i => message('message.in', { id: `ingress-${i}`, conversation: `chat-${i}`, person: 'alice', text: 'hello' });
  const receipts = Object.fromEntries(Array.from({ length: 10_000 }, (_, i) => {
    const incoming = input(i);
    return [incoming.id, { hash: hash([incoming.conversation, incoming.person, incoming.text]), status: 'received' }];
  }));
  const routes = Object.fromEntries(Array.from({ length: 4096 }, (_, i) => {
    const conversation = `chat-${i}`;
    return [conversation, { person: 'alice', peer: hash([conversation, 'alice']) }];
  }));
  mkdirSync(account.stateDir, { mode: 0o700 });
  writeFileSync(path.join(account.stateDir, 'state.json'), JSON.stringify({ v: 1, outbox: [], receipts, routes }));
  const seen = [];
  const onMessage = async incoming => seen.push(incoming.id);
  let channel = new ChannelTransport(account, { onMessage });
  await channel.accept(input(9999));
  for (const i of [10000, 10001, 10002]) await channel.accept(input(i));
  assert.equal(Object.keys(channel.state.receipts).length, 10000);
  assert.equal(Object.keys(channel.state.routes).length, 4096);
  assert.equal(channel.state.receipts['ingress-0'], undefined);
  assert.equal(channel.state.routes['chat-0'], undefined);
  channel = new ChannelTransport(account, { onMessage });
  await channel.accept(input(9999));
  await channel.accept(input(10002));
  assert.deepEqual(seen, ['ingress-10000', 'ingress-10001', 'ingress-10002']);
  const original = routes['chat-0'];
  assert.deepEqual(channel.route('chat-0', 'alice').peer, original.peer);
});

test('only new ingress gets the busy error while eight native deliveries are in flight', async t => {
  const account = accountFixture(t);
  let release;
  const blocked = new Promise(resolve => { release = resolve; });
  const channel = new ChannelTransport(account, { onMessage: () => blocked });
  const input = () => message('message.in', { conversation: 'chat', person: 'alice', text: 'hello' });
  const pending = Array.from({ length: 8 }, () => channel.accept(input()));
  try {
    await assert.rejects(channel.accept(input()), { code: 'agent_unavailable', message: /agent is busy/ });
  } finally {
    release();
    await Promise.all(pending);
  }
});

test('asynchronous controls retain their exact peer and protected token authority', async t => {
  const account = accountFixture(t); let release, began = false, settled = false, effects = 0;
  const blocked = new Promise(resolve => { release = resolve; });
  const channel = new ChannelTransport(account, { onMessage: async () => {}, async onControl(_control, owner, requestPeer) {
    owner.assertControlPeer(requestPeer); began = true;
    try { await blocked; owner.assertControlPeer(requestPeer); effects++; }
    finally { settled = true; }
  } });
  await channel.start(); t.after(() => channel.close());
  const owner = await bridge(account.socket); t.after(() => owner.close()); await owner.hello();
  const oldPeer = channel.peer;
  assert.throws(() => channel.assertControlPeer({ ...oldPeer }), error => error.code === 'agent_unavailable');
  owner.send(message('turn.abort', { conversation: 'c', of: 'exact-ingress' })); await waitFor(() => began);
  writeFileSync(account.tokenFile, JSON.stringify({ MOBILE_APP_TOKEN: 'rotated-test-token' }), { mode: 0o600 });
  release(); await waitFor(() => settled);
  assert.equal(effects, 0);
  assert.throws(() => channel.assertControlPeer(oldPeer), error => error.code === 'agent_unavailable');
});


test('imported routes preserve native peers while binding remapped conversations to the destination person', async t => {
  const account = accountFixture(t);
  const original = new ChannelTransport(account, { onMessage: async () => {} });
  const direct = original.route('source-conversation', 'source-person');
  const home = original.homeRoute();
  original.state.routes = {
    'destination-conversation': { ...direct, person: 'destination-person', origin: { v: 1, conversation: 'source-conversation', person: 'source-person' } },
    [account.home]: { ...home, person: 'destination-person', origin: { v: 1, conversation: account.home, person: null } },
  };
  original.save();
  const imported = new ChannelTransport(account, { onMessage: async () => {} });
  assert.equal(imported.route('destination-conversation', 'destination-person').peer, direct.peer);
  assert.equal(imported.route(account.home, 'destination-person').peer, home.peer);
  assert.throws(() => imported.route('destination-conversation', 'source-person'), { code: 'not_allowed' });
  imported.state.routes['destination-conversation'].origin.conversation = 'forged-source'; imported.save();
  assert.throws(() => new ChannelTransport(account, { onMessage: async () => {} }), /invalid enclos channel conversation route/);
});

test('a missing cron event, restart or failed outcome write preserves normal delivery', async t => {
  const account = accountFixture(t), channel = new ChannelTransport(account, {});
  const run = { sessionKey: 'agent:main:cron:daily:run:one', id: 'daily' };
  const writes = [];
  channel.write = value => writes.push(value);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const id = channel.send(account.home, 'report', { run });
  assert.equal(writes.length, 0);
  t.mock.timers.tick(3001);
  channel.finishRun(run.sessionKey, true);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].id, id);
  assert.deepEqual(writes[0].routine, { id: 'daily' });
  channel.send(account.home, 'second', { run });
  channel.save = () => { throw new Error('full'); };
  channel.finishRun(run.sessionKey, true);
  assert.deepEqual(writes[1].routine, { id: 'daily' });
  const restarted = new ChannelTransport(account, {});
  restarted.send(account.home, 'third', { run });
  await restarted.close();
  t.mock.timers.tick(3001);
  const replay = new ChannelTransport(account, {});
  assert.equal(replay.pendingRuns.size, 0);
  assert.deepEqual(replay.state.outbox.map(item => item.routine), Array(3).fill({ id: 'daily' }));
});

test('directory sync failure after rename keeps live and replayed cron outcomes identical', async t => {
  for (const success of [true, false]) {
    const account = accountFixture(t);
    const channel = new ChannelTransport(account, {});
    const run = { sessionKey: 'agent:main:cron:daily:run:one', id: 'daily' };
    const id = channel.send(account.home, 'report', { run });
    const writes = [];
    channel.write = value => writes.push(structuredClone(value));
    let syncAttempted = false;
    channel.syncStateDirectory = () => {
      syncAttempted = true;
      throw new Error('directory sync failed after rename');
    };
    channel.finishRun(run.sessionKey, success);
    assert.ok(syncAttempted);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].id, id);
    assert.deepEqual(writes[0].routine, { id: 'daily', success });
    await channel.close();
    const restarted = new ChannelTransport(account, {});
    assert.deepEqual(restarted.state.outbox, writes);
    await restarted.close();
  }
});
