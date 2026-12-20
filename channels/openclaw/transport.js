// Authenticated Unix socket plus durable outbound messages. No OpenClaw imports.
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { checkedId, decode, encode, message, MAX_MESSAGE_BYTES, ProtocolError, tokenMatches } from './protocol.js';
import { isVoiceClip } from './voice.js';

const MAX_STATE_BYTES = 16 * 1024 * 1024;
const MAX_OUTBOX = 1000;
const MAX_RECEIPTS = 10000;
const MAX_ROUTES = 4096;
const MAX_INFLIGHT = 8;
const APPROVAL_RESULT_TIMEOUT_MS = 2000;

function privateFolder(folder) {
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(folder);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('channel state folder must be a directory, not a link');
  fs.chmodSync(folder, 0o700);
}

function readJson(file, maximum, privateOnly = false) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > maximum ||
        (privateOnly && ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid()))) {
      throw new Error('channel file must be a bounded private regular file with one link');
    }
    const bytes = Buffer.alloc(maximum + 1);
    let size = 0;
    while (size <= maximum) {
      const got = fs.readSync(fd, bytes, size, maximum + 1 - size, null);
      if (got === 0) break;
      size += got;
    }
    if (size > maximum) throw new Error('channel file is too large');
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size)));
  } finally { fs.closeSync(fd); }
}

export function readToken(file) {
  const value = readJson(file, 256 * 1024, true)?.MOBILE_APP_TOKEN;
  if (typeof value !== 'string' || !value || Buffer.byteLength(value) > 4096) throw new Error('protected JSON secret file has no MOBILE_APP_TOKEN');
  return value;
}

function digest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }

export class ChannelTransport {
  constructor(account, { onMessage, onControl, onHello, onStop = () => {}, capabilities = [], canDeliver = () => true, admit = () => {}, voice }) {
    this.account = account;
    this.onMessage = onMessage;
    // Refuses a message (by throwing) before it binds a route or leaves a receipt.
    this.admit = admit;
    this.onControl = onControl;
    this.onHello = onHello;
    this.onStop = onStop;
    this.capabilities = capabilities;
    this.bridgeCapabilities = new Set();
    this.bridgeHello = undefined;
    this.canDeliver = canDeliver;
    // Spoken turns: { takes(hello), clips } when the runtime can hear and
    // speak. The voice clip of one is the only file this channel receives.
    this.voice = voice;
    this.passedParts = undefined;
    this.inflight = new Map();
    this.pendingRuns = new Map();
    this.approvalWaiters = new Map();
    this.peer = null;
    this.server = null;
    this.closed = false;
    privateFolder(account.stateDir);
    this.file = path.join(account.stateDir, 'state.json');
    try { this.state = readJson(this.file, MAX_STATE_BYTES); }
    catch (error) {
      if (error.code !== 'ENOENT') throw new Error('cannot read enclos channel state; restore a valid state file before restarting', { cause: error });
      this.state = { v: 1, outbox: [], receipts: {}, routes: {} };
    }
    if (this.state.v !== 1 || !Array.isArray(this.state.outbox) || !this.state.receipts || !this.state.routes ||
        typeof this.state.receipts !== 'object' || Array.isArray(this.state.receipts) ||
        typeof this.state.routes !== 'object' || Array.isArray(this.state.routes) ||
        this.state.outbox.length > MAX_OUTBOX || Object.keys(this.state.receipts).length > MAX_RECEIPTS ||
        Object.keys(this.state.routes).length > MAX_ROUTES) throw new Error('unsupported or oversized enclos channel state');
    // Protocol identifiers such as __proto__ are data, never object setters.
    this.state.receipts = Object.assign(Object.create(null), this.state.receipts);
    this.state.routes = Object.assign(Object.create(null), this.state.routes);
    for (const [id, receipt] of Object.entries(this.state.receipts)) {
      checkedId(id);
      if (!receipt || !/^[0-9a-f]{64}$/.test(receipt.hash ?? '') || !['dispatching', 'received'].includes(receipt.status)) throw new Error('invalid enclos channel receipt');
    }
    for (const [conversation, route] of Object.entries(this.state.routes)) {
      checkedId(conversation, 'conversation');
      // A complete import rebinds bridge identifiers/persons, while native
      // histories retain their original peer. Validate that peer's provenance;
      // only the destination person below authorizes new inbound messages.
      const origin = route?.origin;
      if (origin != null) {
        if (origin.v !== 1 || Object.keys(origin).some(key => !['v', 'conversation', 'person'].includes(key))) throw new Error('invalid enclos imported route origin');
        checkedId(origin.conversation, 'source conversation');
        if (origin.person != null) checkedId(origin.person, 'source person');
      }
      const sourceConversation = origin?.conversation ?? conversation;
      if (route?.kind === 'home') {
        if (route.person != null) checkedId(route.person, 'person');
        if (route.peer !== this.homePeer(sourceConversation)) throw new Error('invalid enclos channel Home route');
      } else {
        checkedId(route?.person, 'person');
        const sourcePerson = origin ? checkedId(origin.person, 'source person') : route.person;
        if (route.peer !== digest([sourceConversation, sourcePerson])) throw new Error('invalid enclos channel conversation route');
      }
    }
    for (const pending of this.state.outbox) {
      checkedId(pending?.id);
      if (pending?.type === 'question.update') checkedId(pending.question, 'question');
      else checkedId(pending?.conversation, 'conversation');
      if (pending.v !== 1 || !['message.out', 'approval.request', 'conversation.title', 'question.ask', 'question.update'].includes(pending.type)) throw new Error('invalid enclos channel outbox entry');
      if (pending.type === 'message.out') {
        if (typeof pending.text !== 'string' || !['reply', 'notify', 'status'].includes(pending.kind)) throw new Error('invalid enclos channel message');
        if (pending.reply_to != null) checkedId(pending.reply_to, 'reply_to');
      }
      encode(pending);
    }
    if (this.state.policyContext != null && (typeof this.state.policyContext !== 'string' || Buffer.byteLength(this.state.policyContext) > 48 * 1024)) throw new Error('invalid saved sandbox policy context');
    this.home = account.home;
    this.sequence = 0;
    for (const registry of [this.state.receipts, this.state.routes]) {
      for (const entry of Object.values(registry)) {
        if (Number.isSafeInteger(entry.order)) this.sequence = Math.max(this.sequence, entry.order);
      }
    }
  }

  save(onReplaced) {
    const bytes = Buffer.from(JSON.stringify(this.state));
    if (bytes.length > MAX_STATE_BYTES) throw new Error('channel state is full; no delivery was accepted');
    const temporary = path.join(this.account.stateDir, `.${randomUUID()}.tmp`);
    const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(temporary, this.file);
    onReplaced?.();
    this.syncStateDirectory();
  }

  syncStateDirectory() {
    const folder = fs.openSync(this.account.stateDir, fs.constants.O_RDONLY);
    try { fs.fsyncSync(folder); } finally { fs.closeSync(folder); }
  }

  // Older state records have no order. They precede all newly recorded entries.
  oldest(registry, eligible) {
    let oldest;
    for (const [key, entry] of Object.entries(registry)) {
      if (eligible(key) && (!oldest || (entry.order ?? 0) < (oldest[1].order ?? 0))) {
        oldest = [key, entry];
      }
    }
    return oldest;
  }

  saveRoute(conversation, route) {
    const routes = this.state.routes;
    let evicted;
    if (Object.keys(routes).length >= MAX_ROUTES) {
      const busy = new Set(this.state.outbox.map(outgoing => outgoing.conversation));
      for (const id of this.inflight.keys()) busy.add(this.state.receipts[id].conversation);
      evicted = this.oldest(routes, key => key !== this.home && !busy.has(key));
      if (!evicted) throw new ProtocolError('agent_unavailable', 'the agent has too many conversations with pending delivery');
      delete routes[evicted[0]];
    }
    routes[conversation] = { ...route, order: ++this.sequence };
    try { this.save(); } catch (error) {
      delete routes[conversation];
      if (evicted) routes[evicted[0]] = evicted[1];
      throw error;
    }
    return routes[conversation];
  }

  route(conversation, person) {
    checkedId(conversation, 'conversation'); checkedId(person, 'person');
    const current = this.state.routes[conversation] ?? (conversation === this.home ? this.homeRoute() : undefined);
    if (current?.kind === 'home' && current.person == null) {
      // Home can receive native output before its person first speaks there.
      // Bind the first authenticated inbound owner without replacing context.
      current.person = person;
      try { this.save(); } catch (error) { current.person = null; throw error; }
      return current;
    }
    if (current && current.person !== person) throw new ProtocolError('not_allowed', 'conversation belongs to another person');
    if (current) return current;
    return this.saveRoute(conversation, { person, peer: digest([conversation, person]) });
  }

  homePeer(conversation) {
    return digest(['enclos-home', this.account.accountId, this.account.agentId, conversation]);
  }

  homeRoute() {
    const conversation = checkedId(this.home, 'home');
    if (this.state.routes[conversation]) return this.state.routes[conversation];
    return this.saveRoute(conversation, { kind: 'home', person: null, peer: this.homePeer(conversation) });
  }

  send(conversation, text, { replyTo, kind, attachments, spoken, run } = {}) {
    if (this.closed) throw new Error('channel account is stopped');
    checkedId(conversation, 'conversation');
    if (typeof text !== 'string') throw new Error('outbound text must be text');
    if (replyTo != null) checkedId(replyTo, 'reply_to');
    const outgoing = message('message.out', { conversation, text,
      kind: kind ?? (replyTo ? 'reply' : 'notify'), ...(replyTo ? { reply_to: replyTo } : {}), ...(attachments?.length ? { attachments } : {}), ...(spoken ? { spoken: true } : {}) });
    if (run && outgoing.kind === 'notify' && !attachments?.length && !spoken && !replyTo) {
      outgoing.routine = { id: run.id };
      return this.enqueue(outgoing, run.sessionKey);
    }
    return this.enqueue(outgoing);
  }

  enqueue(outgoing, runKey) {
    if (this.closed) throw new Error('channel account is stopped');
    if (this.state.outbox.length >= MAX_OUTBOX) throw new Error('too many messages waiting for the bridge');
    encode(outgoing); // Reject before persistence.
    this.state.outbox.push(outgoing);
    try { this.save(); } catch (error) { this.state.outbox.pop(); throw error; }
    // OpenClaw waits for sendText to return before publishing the outcome.
    // Persist first, then defer only the socket write. Restart replays the
    // unclassified report immediately. Never persist the native session key.
    if (runKey) {
      const timer = setTimeout(() => this.releaseReport(outgoing), 3000);
      timer.unref();
      this.pendingRuns.set(outgoing.id, { runKey, timer, outgoing });
    } else this.write(outgoing);
    return outgoing.id;
  }

  finishRun(runKey, success) {
    for (const pending of this.pendingRuns.values()) {
      if (pending.runKey === runKey) this.releaseReport(pending.outgoing, success);
    }
  }

  releaseReport(outgoing, success) {
    const pending = this.pendingRuns.get(outgoing.id);
    if (!pending) return;
    clearTimeout(pending.timer);
    this.pendingRuns.delete(outgoing.id);
    if (typeof success === 'boolean') {
      outgoing.routine.success = success;
      let replaced = false;
      try {
        encode(outgoing);
        this.save(() => { replaced = true; });
      } catch {
        // Before rename the original report is still on disk. After rename
        // readers already see the confirmed outcome, even if directory sync
        // failed. Keep the live message consistent with a process restart.
        if (!replaced) delete outgoing.routine.success;
      }
    }
    this.write(outgoing);
  }

  async requestApproval(request, timeoutMs = APPROVAL_RESULT_TIMEOUT_MS) {
    const peer = this.peer;
    if (this.approvalWaiters.size >= MAX_OUTBOX) throw new Error('too many pending approval results');
    this.enqueue(request);
    if (!peer?.authenticated || peer.destroyed) return { status: 'unconfirmed' };
    // Socket data callbacks run after this synchronous enqueue and registration.
    return new Promise(resolve => {
      const finish = (outcome = { status: 'unconfirmed' }) => {
        clearTimeout(timer);
        this.approvalWaiters.delete(request.id);
        resolve(outcome);
      };
      const timer = setTimeout(finish, timeoutMs);
      this.approvalWaiters.set(request.id, finish);
    });
  }

  write(value, peer = this.peer) {
    if (!peer || peer.destroyed || !peer.authenticated) return false;
    try {
      if (peer.tokenDigest !== digest(readToken(this.account.tokenFile))) { peer.destroy(); return false; }
      if (!this.canDeliver(value, this.bridgeHello)) return false;
    } catch { peer.destroy(); return false; }
    const bytes = encode(value);
    if (peer.writableLength + bytes.length > MAX_STATE_BYTES) { peer.destroy(); return false; }
    peer.write(bytes);
    return true;
  }

  async start() {
    if (this.server) throw new Error('channel already started');
    readToken(this.account.tokenFile); // Missing/unreadable secrets never open a listener.
    privateFolder(path.dirname(this.account.socket));
    try {
      const stat = fs.lstatSync(this.account.socket);
      if (!stat.isSocket()) throw new Error('channel socket path is occupied by a non-socket');
      await new Promise((resolve, reject) => {
        const probe = net.createConnection(this.account.socket);
        probe.once('connect', () => { probe.destroy(); reject(new Error('channel socket is already in use')); });
        probe.once('error', error => error.code === 'ECONNREFUSED' ? resolve() : reject(error));
      });
      fs.unlinkSync(this.account.socket);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    this.server = net.createServer(peer => this.connect(peer));
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.account.socket, resolve);
    });
    fs.chmodSync(this.account.socket, 0o600);
    this.socketIdentity = fs.lstatSync(this.account.socket);
  }

  connect(peer) {
    // Reserve the connection before authentication too; no two hellos race.
    if (this.peer || this.closed) { peer.destroy(); return; }
    this.peer = peer;
    let buffered = Buffer.alloc(0);
    const timer = setTimeout(() => peer.destroy(), 10000);
    timer.unref();
    peer.on('error', () => {});
    peer.on('close', () => {
      clearTimeout(timer);
      if (this.peer !== peer) return;
      this.peer = null;
      // A clip whose bytes had not all come is dropped: the bridge sends the
      // whole message again.
      this.voice?.clips.drop();
      for (const finish of this.approvalWaiters.values()) finish();
    });
    peer.on('data', bytes => {
      buffered = Buffer.concat([buffered, bytes]);
      while (!peer.destroyed) {
        const newline = buffered.indexOf(10);
        if (newline < 0) { if (buffered.length >= MAX_MESSAGE_BYTES) peer.destroy(); return; }
        const line = buffered.subarray(0, newline + 1);
        buffered = buffered.subarray(newline + 1);
        if (line.length > MAX_MESSAGE_BYTES) { peer.destroy(); return; }
        try {
          const incoming = decode(line);
          if (!peer.authenticated) {
            const token = readToken(this.account.tokenFile);
            if (incoming.type !== 'hello' || !tokenMatches(incoming.token, token)) { peer.destroy(); return; }
            peer.tokenDigest = digest(token);
            peer.authenticated = true; clearTimeout(timer);
            if (incoming.home) this.home = incoming.home;
            this.bridgeCapabilities = new Set(incoming.capabilities ?? []);
            const { token: _token, ...bridgeHello } = incoming;
            this.bridgeHello = bridgeHello;
            const capabilities = typeof this.capabilities === 'function' ? this.capabilities(bridgeHello) : this.capabilities;
            this.write(message('hello', { runtime: 'openclaw', agent: this.account.agentId, capabilities }), peer);
            for (const pending of this.state.outbox) {
              if (!this.pendingRuns.has(pending.id)) this.write(pending, peer);
            }
            Promise.resolve(this.onHello?.(bridgeHello, this)).catch(() => {});
          } else {
            if (peer.tokenDigest !== digest(readToken(this.account.tokenFile))) { peer.destroy(); return; }
            this.receive(incoming, peer);
          }
        } catch (error) {
          if (!peer.authenticated) { peer.destroy(); return; }
          this.write(message('error', { code: error instanceof ProtocolError ? error.code : 'bad_message', message: 'invalid bridge message', ...(error.of ? { of: error.of } : {}) }), peer);
        }
      }
    });
  }

  assertControlPeer(peer) {
    let tokenCurrent = false;
    try { tokenCurrent = peer?.tokenDigest === digest(readToken(this.account.tokenFile)); } catch { /* A missing/changed credential revokes controls. */ }
    if (this.closed || this.peer !== peer || !peer?.authenticated || peer.destroyed || !tokenCurrent) {
      throw new ProtocolError('agent_unavailable', 'the authenticated bridge control is no longer current');
    }
  }

  settleApprovalWaiter(id, outcome) {
    if (typeof id !== 'string' || !this.approvalWaiters.has(id)) return;
    const finish = this.approvalWaiters.get(id);
    if (typeof finish === 'function') finish(outcome);
  }

  receive(incoming, peer) {
    if (incoming.type === 'approval.result') {
      if (peer === this.peer) this.settleApprovalWaiter(incoming.of, incoming);
      return;
    }
    if (incoming.type === 'ack') {
      if (this.pendingRuns.has(incoming.of)) return;
      const index = this.state.outbox.findIndex(p => p.id === incoming.of);
      if (index >= 0) {
        const [removed] = this.state.outbox.splice(index, 1);
        try { this.save(); } catch (error) { this.state.outbox.splice(index, 0, removed); throw error; }
      }
      return;
    }
    if (incoming.type === 'error') {
      if (peer === this.peer && incoming.code === 'not_allowed') {
        this.settleApprovalWaiter(incoming.of, { status: 'rejected', reason: incoming.message });
      }
      return;
    }
    if (incoming.type === 'message.part') return this.receivePart(incoming, peer);
    if (incoming.type === 'message.in' && (incoming.files != null || incoming.spoken === true)) return this.receiveSpoken(incoming, peer);
    if (incoming.type !== 'message.in') {
      if (this.onControl) {
        Promise.resolve().then(() => this.onControl(incoming, this, peer)).then(() => this.write(message('ack', { of: incoming.id }), peer)).catch(error => {
          this.write(message('error', { of: incoming.id, code: error instanceof ProtocolError ? error.code : 'agent_unavailable', message: error instanceof ProtocolError ? error.message : 'native control could not be confirmed' }), peer);
        });
        return;
      }
      this.write(message('error', { of: incoming.id, code: 'unsupported', message: 'this OpenClaw channel does not implement this control' }), peer);
      return;
    }
    this.settle(incoming, peer);
  }

  settle(incoming, peer) {
    return this.accept(incoming).then(() => this.write(message('ack', { of: incoming.id }), peer)).catch(error => {
      this.write(message('error', { of: incoming.id, code: error instanceof ProtocolError ? error.code : 'agent_unavailable',
        message: error instanceof ProtocolError ? error.message : 'native delivery could not be confirmed; refresh before intentionally sending again' }), peer);
    });
  }

  // A `message.in` with `files` or `spoken`. This channel takes no file a
  // person sends but the one voice clip of a spoken turn, and that only once
  // it named `voice` to a bridge that did.
  receiveSpoken(incoming, peer) {
    const refuse = (code, text) => { this.write(message('error', { of: incoming.id, code, message: text }), peer); };
    this.passedParts = incoming.files != null ? incoming.id : this.passedParts;
    if (incoming.spoken !== true) return refuse('unsupported', 'this channel does not take files');
    if (!this.voice?.takes(this.bridgeHello)) return refuse('unsupported', 'this channel does not take spoken turns');
    if (incoming.attachments?.length) return refuse('bad_message', 'a spoken turn carries no other file');
    if (incoming.files == null) {
      if (!incoming.text.trim()) return refuse('bad_message', 'a spoken turn needs a voice clip or words');
      return this.settle(incoming, peer);
    }
    if (incoming.text !== '' || !isVoiceClip(incoming.files)) return refuse('bad_message', 'a spoken turn carries one voice clip and no text');
    const { clips } = this.voice;
    // One the runtime already has is answered from its receipt; its bytes,
    // sent again, are passed over.
    if (this.state.receipts[incoming.id]) { clips.drop(); return this.settle(incoming, peer); }
    try { clips.begin(incoming); this.passedParts = undefined; }
    catch (error) { refuse(error instanceof ProtocolError ? error.code : 'internal', 'the voice clip cannot be written'); }
  }

  receivePart(part, peer) {
    const clips = this.voice?.clips;
    let received = false;
    try { received = clips ? clips.part(part) : false; }
    catch (error) {
      this.passedParts = part.message;
      this.write(message('error', { of: error.of ?? part.message, code: error instanceof ProtocolError ? error.code : 'internal', message: error.message }), peer);
      return;
    }
    if (received === true) return;
    if (received) {
      this.passedParts = part.message;
      this.settle(received.incoming, peer).finally(() => clips.release(received.incoming));
      return;
    }
    // The rest of a message already refused or already with the runtime.
    if (part.message === this.passedParts) return;
    this.write(message('error', { of: part.id, code: this.voice?.takes(this.bridgeHello) ? 'bad_message' : 'unsupported',
      message: 'this part belongs to no message being received' }), peer);
  }

  async accept(incoming) {
    // The bridge sends a person's files (`files`, then `message.part`) only to a plugin that names
    // `incoming_files`, which this one does not: the one file it takes is the voice clip of a spoken
    // turn (ADR 0085, proposed). `attachments` is an agent's field, never a person's.
    if ((incoming.files?.length && incoming.spoken !== true) || incoming.attachments?.length) throw new ProtocolError('unsupported', 'this channel does not take files yet');
    const hash = digest([incoming.conversation, incoming.person, incoming.text,
      ...(incoming.spoken === true ? [{ spoken: true, files: incoming.files ?? [] }] : [])]);
    const old = this.state.receipts[incoming.id];
    if (old) {
      if (old.hash !== hash) throw new ProtocolError('conflict', 'message id was reused for different input');
      if (this.inflight.has(incoming.id)) return this.inflight.get(incoming.id);
      if (old.status === 'received') return;
      throw new ProtocolError('agent_unavailable', 'earlier native delivery is uncertain and will not be replayed');
    }
    if (this.inflight.size >= MAX_INFLIGHT) throw new ProtocolError('agent_unavailable', 'the agent is busy; try again after a message finishes');
    this.admit(incoming);
    const route = this.route(incoming.conversation, incoming.person);
    const receipts = this.state.receipts;
    const previousOrder = route.order;
    let evicted;
    if (Object.keys(receipts).length >= MAX_RECEIPTS) {
      evicted = this.oldest(receipts, id => !this.inflight.has(id));
      delete receipts[evicted[0]];
    }
    route.order = ++this.sequence;
    receipts[incoming.id] = { hash, status: 'dispatching', order: this.sequence, conversation: incoming.conversation };
    try { this.save(); } catch (error) {
      delete receipts[incoming.id];
      route.order = previousOrder;
      if (evicted) receipts[evicted[0]] = evicted[1];
      throw error;
    }
    const pending = Promise.resolve().then(() => this.onMessage(incoming, route, this)).then(() => {
      this.state.receipts[incoming.id].status = 'received';
      this.save();
    }).finally(() => this.inflight.delete(incoming.id));
    this.inflight.set(incoming.id, pending);
    return pending;
  }

  async close() {
    this.closed = true;
    for (const { timer } of this.pendingRuns.values()) clearTimeout(timer);
    this.pendingRuns.clear();
    this.peer?.destroy();
    this.voice?.clips.drop();
    this.onStop();
    if (this.server) await new Promise(resolve => this.server.close(resolve));
    try {
      const stat = fs.lstatSync(this.account.socket);
      if (stat.ino === this.socketIdentity?.ino && stat.dev === this.socketIdentity?.dev) fs.unlinkSync(this.account.socket);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}
