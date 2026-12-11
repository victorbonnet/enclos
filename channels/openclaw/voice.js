// Spoken turns (ADR 0085, proposed). The one file this channel takes from a
// person is the voice clip of a spoken `message.in`: its bytes follow in
// `message.part`s and are written in the channel's own folder beside its
// socket, `incoming/<account>/<random>/turn.wav`, until the runtime has
// transcribed them. No OpenClaw imports.
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { ProtocolError } from './protocol.js';

export const MAX_CLIP_BYTES = 10_000_000;
export const MAX_PART_BYTES = 45_000;
export const MAX_HEARD_CHARS = 4000;
const CLIP = 'turn.wav';
const leaf = /^[0-9a-f]{32}$/u;
const NEW_FILE = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;

// Prepended to the agent's context for a spoken turn only; the person's
// message stays the words they said.
export const SPOKEN_INSTRUCTION = 'This conversation is spoken: the person said this message aloud and will hear your answer read out. ' +
  'Answer in a few short, plain sentences. Use no markdown, lists, code or links, and offer details on request.';

// The declared files of a spoken turn: exactly one voice clip (the protocol
// crate's VOICE_TYPES and file bounds).
export function isVoiceClip(files) {
  if (!Array.isArray(files) || files.length !== 1) return false;
  const file = files[0];
  return !!file && typeof file === 'object' && typeof file.name === 'string' && /^[^/\\\x00-\x1f\x7f-\x9f]{1,116}\.wav$/iu.test(file.name) &&
    Buffer.byteLength(file.name) <= 255 && file.mime === 'audio/wav' && Number.isSafeInteger(file.size) && file.size >= 1 && file.size <= MAX_CLIP_BYTES;
}

// What the runtime heard, as `message.heard` and the person's message carry
// it: no control character but a line break, trimmed, at most 4,000 characters.
export function heardText(value) {
  if (typeof value !== 'string') return '';
  const clean = value.replace(/\r\n?/gu, '\n').replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/gu, ' ').trim();
  return [...clean].slice(0, MAX_HEARD_CHARS).join('').trim();
}

// A synthesized reply's media type, from its file's extension.
const AUDIO = { '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg', '.opus': 'audio/ogg', '.wav': 'audio/wav', '.m4a': 'audio/mp4' };
export function audioMime(file) {
  return typeof file === 'string' ? AUDIO[path.extname(file).toLowerCase()] : undefined;
}

function plainFolder(folder, create) {
  if (create) { try { fs.mkdirSync(folder, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; } }
  const stat = fs.lstatSync(folder);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('channel incoming folder must be a directory, not a link');
  if (create) fs.chmodSync(folder, 0o700);
}

export class ClipReceiver {
  constructor(account) {
    this.top = path.join(path.dirname(account.socket), 'incoming');
    this.root = path.join(this.top, account.accountId);
    this.current = null;
    this.taken = new WeakMap();
  }

  // Leftovers of an earlier process: only a clip this receiver would have
  // made, in a folder it would have made. Links and other entries stay.
  clear() {
    let names;
    try { plainFolder(this.top); plainFolder(this.root); names = fs.readdirSync(this.root); } catch { return; }
    for (const name of names) {
      if (leaf.test(name) && name !== this.current?.name) this.remove(path.join(this.root, name));
    }
  }

  remove(folder) {
    try {
      if (!fs.lstatSync(folder).isDirectory()) return;
      const clip = path.join(folder, CLIP);
      try { if (fs.lstatSync(clip).isFile()) fs.unlinkSync(clip); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      fs.rmdirSync(folder);
    } catch { /* An entry that is not ours, or already gone, is left as it is. */ }
  }

  // A spoken `message.in` with its clip declared: its folder and file are
  // made, its bytes awaited. One is received at a time, as the bridge sends.
  begin(incoming) {
    this.drop();
    const name = randomBytes(16).toString('hex'), folder = path.join(this.root, name);
    try {
      plainFolder(this.top, true); plainFolder(this.root, true);
      fs.mkdirSync(folder, { mode: 0o700 });
      let fd;
      try { fd = fs.openSync(path.join(folder, CLIP), NEW_FILE, 0o600); }
      catch (error) { this.remove(folder); throw error; }
      this.current = { incoming, name, folder, fd, offset: 0, size: incoming.files[0].size };
    } catch {
      throw new ProtocolError('internal', 'the voice clip cannot be written', incoming.id);
    }
  }

  // A `message.part`: false when it belongs to no clip being received, true
  // when its bytes were written and more follow, and the message with its
  // clip's path once every declared byte came. A part that is not the next
  // one drops the clip and throws, naming the `message.in`.
  part(frame) {
    const current = this.current;
    if (!current || current.incoming.id !== frame.message) return false;
    const of = current.incoming.id;
    const data = typeof frame.data === 'string' && /^[A-Za-z0-9_-]+$/u.test(frame.data) && frame.data.length % 4 !== 1 &&
      frame.data.length <= Math.ceil(MAX_PART_BYTES / 3) * 4 ? Buffer.from(frame.data, 'base64url') : Buffer.alloc(0);
    if (frame.file !== 0 || frame.offset !== current.offset || !data.length || data.length > MAX_PART_BYTES ||
        current.offset + data.length > current.size) {
      this.drop();
      throw new ProtocolError('bad_message', `expected file 0 from byte ${current.offset}`, of);
    }
    try {
      let written = 0;
      while (written < data.length) written += fs.writeSync(current.fd, data, written, data.length - written, null);
      current.offset += data.length;
      if (current.offset < current.size) return true;
      fs.fsyncSync(current.fd); fs.closeSync(current.fd); current.fd = undefined;
    } catch {
      this.drop();
      throw new ProtocolError('internal', 'the voice clip cannot be written', of);
    }
    this.current = null;
    this.taken.set(current.incoming, current.folder);
    return { incoming: current.incoming, path: path.join(current.folder, CLIP) };
  }

  // The path of a received clip, for the one who transcribes it.
  clipOf(incoming) {
    const folder = this.taken.get(incoming);
    return folder && path.join(folder, CLIP);
  }

  // The clip is no longer needed: transcribed, refused or never dispatched.
  release(incoming) {
    const folder = this.taken.get(incoming);
    if (!folder) return;
    this.taken.delete(incoming);
    this.remove(folder);
  }

  // Removes the clip being received, whose connection ended or which was
  // refused; its message's id, if there was one.
  drop() {
    const current = this.current;
    this.current = null;
    if (!current) return undefined;
    if (current.fd !== undefined) { try { fs.closeSync(current.fd); } catch { /* Already closed. */ } }
    this.remove(current.folder);
    return current.incoming.id;
  }
}
