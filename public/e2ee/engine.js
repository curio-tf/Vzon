// V.ZON E2EE engine: multi-device Olm (vodozemac) with persistent encrypted state, persistent outbox, trust pinning,
// replay rejection and safety numbers. No cipher is implemented here; every primitive is vodozemac or WebCrypto.
import { VzonError, b64, unb64, te, td, uuid, identityMsg, otkMsg, fallbackMsg } from './util.js';
import { userFingerprint, safetyNumber, qrPayload, qrMatches } from './safety.js';
import { encryptAttachment, decryptAttachment } from './attachments.js';
import { exportRecoveryStoreSnapshot } from './recovery-store.js';
import { exportRecoveryAttachmentInventory } from './recovery-attachments.js';

export const DEFAULTS = {
  otkBatch: 50,            // one-time keys per upload
  otkLowWater: 20,         // top up (and rotate the fallback key) when the server holds fewer than this
  newDevicePolicy: 'block',// 'block' = refuse to send until a user accepts a new device of a known account; 'allow' = pin silently (NOT recommended)
  maxOutboxAgeMs: 7 * 24 * 3600 * 1000, // after this an unsent message is marked failed and its plaintext is dropped
  seenKept: 5000,          // processed envelope ids remembered (relay-side duplicate suppression)
  maxSessionsPerDevice: 5,
};

const str = (v, max) => typeof v === 'string' && v.length <= max;
export function validateContent(c) {
  if (!c || typeof c !== 'object') throw new VzonError('BAD_CONTENT', 'content must be an object');
  const ok = (cond) => { if (!cond) throw new VzonError('BAD_CONTENT', `invalid ${c.type} content`); return c; };
  switch (c.type) {
    case 'text': return ok(str(c.text, 65536));
    case 'reply': return ok(str(c.replyTo, 128) && str(c.text, 65536));
    case 'reaction': return ok(str(c.target, 128) && (c.emoji === null || str(c.emoji, 32)));
    case 'sticker': return ok(str(c.emoji, 64));
    case 'receipt': return ok(str(c.target, 128) && ['delivered', 'read'].includes(c.status));
    case 'edit': return ok(str(c.target, 128) && str(c.text, 65536));
    case 'delete': return ok(str(c.target, 128));
    case 'attachment': return ok(c.descriptor && c.descriptor.v === 1 && str(c.descriptor.key, 64) && str(c.descriptor.iv, 32) && Number.isInteger(c.descriptor.size) && c.blob && str(c.blob.id, 256) && (c.caption === undefined || str(c.caption, 65536)));
    default: throw new VzonError('BAD_CONTENT', `unknown content type "${c.type}"`);
  }
}
const transient = (e) => e.code === 'NETWORK' || e.code === 'LOCAL_STORAGE' || e.name === 'QuotaExceededError' || e.name === 'AbortError' || (e.status && e.status >= 500);
// A malformed signature makes the WASM verifier throw; any failure to verify MUST count as "invalid", never as an unhandled error.
const verifySig = (wasm, pub, msg, sig) => { try { return wasm.verify_ed25519(pub, msg, sig) === true; } catch { return false; } };
const SECURITY = new Set(['NEW_DEVICE', 'KEY_CHANGED', 'BAD_SIGNATURE']);

export class E2EEEngine {
  static async create(args) { const e = new E2EEEngine(args); await e._init(); return e; }

  constructor({ wasm, store, transport, userId, deviceId, conversationId, options = {}, onEvent = () => {} }) {
    Object.assign(this, { wasm, store, transport, userId, deviceId, conversationId, emit: onEvent });
    this.opt = { ...DEFAULTS, ...options };
    this._q = Promise.resolve();
  }
  _lock(fn) { const p = this._q.then(fn); this._q = p.catch(() => {}); return p; }
  get _self() { return `${this.userId}:${this.deviceId}`; }

  // ---------------- init / key lifecycle ----------------
  async _init() {
    if (typeof this.userId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(this.userId) ||
        typeof this.deviceId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(this.deviceId) ||
        typeof this.conversationId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(this.conversationId)) {
      throw new VzonError('BAD_DEVICE_ID', 'authenticated userId and deviceId are required');
    }
    this.pickleKey = await this.store.pickleKeyHex();
    let ap = await this.store.get('account', 'self');
    if (!ap) {
      const candidate = new this.wasm.Account();
      const created = await this.store.putIfAbsent('account', 'self', candidate.pickle(this.pickleKey));
      ap = await this.store.get('account', 'self');
      if (!ap) throw new VzonError('IDENTITY_STORAGE_FAILED', 'could not persist device identity');
      this.account = created ? candidate : this.wasm.Account.from_pickle(ap, this.pickleKey);
    } else this.account = this.wasm.Account.from_pickle(ap, this.pickleKey);
    this.identity = JSON.parse(this.account.identity_keys());

    // Reconcile local identity with the authenticated server-side device registry on every
    // initialization. A missing server record may be repaired using the same persisted keys;
    // a different key under the same device ID is always a hard security failure.
    // A brand-new device is not registered yet, so the server answers DEVICE_NOT_REGISTERED to the very first listing.
    // That means "publish this identity now" (the bundle treated it as a fatal error, so a fresh device could never start).
    let devices;
    try { devices = await this.transport.listDevices(this.conversationId, this.userId); }
    catch (e) { if (e.code === 'DEVICE_NOT_REGISTERED') devices = []; else throw e; }
    const own = devices.find((d) => d.deviceId === this.deviceId);
    if (own) {
      if (own.ed25519 !== this.identity.ed25519 || own.curve25519 !== this.identity.curve25519 ||
          !verifySig(this.wasm, own.ed25519, identityMsg(this.userId, this.deviceId, own.curve25519, own.ed25519), own.identitySig)) {
        throw new VzonError('IDENTITY_MISMATCH', 'server device identity does not match this device; refusing to replace keys');
      }
    } else await this._publishFresh();
  }
  _accountOp() { return { store: 'account', key: 'self', value: this.account.pickle(this.pickleKey) }; }
  async _historyOp(conversationId, message) {
    const key = `history:${conversationId}`;
    const sealed = await this.store.get('meta', key);
    const history = sealed ? await this.store.unseal(sealed) : [];
    if (!history.some((item) => item.id === message.id)) history.push(message);
    return { store: 'meta', key, value: await this.store.seal(history.slice(-500)) };
  }
  async history(conversationId) {
    const sealed = await this.store.get('meta', `history:${conversationId}`);
    return sealed ? await this.store.unseal(sealed) : [];
  }
  async clearConversation(conversationId) {
    return this._lock(async () => {
      const ops = [{ store: 'meta', key: `history:${conversationId}`, delete: true }];
      for (const key of await this.store.keys('outbox')) {
        const entry = await this.store.get('outbox', key);
        if (entry?.conversationId === conversationId) ops.push({ store: 'outbox', key, delete: true });
      }
      await this.store.batch(ops);
      return true;
    });
  }

  _signed(json, kind) {
    const ik = JSON.parse(this.account.identity_keys()); const out = {};
    for (const [id, key] of Object.entries(JSON.parse(json))) {
      const msg = kind === 'fallback' ? fallbackMsg(this.userId, this.deviceId, ik.curve25519, id, key) : otkMsg(this.userId, this.deviceId, ik.curve25519, id, key);
      out[id] = { key, sig: this.account.sign(msg) };
    }
    return out;
  }
  async _publishFresh() {
    const a = this.account;
    a.generate_one_time_keys(this.opt.otkBatch); a.generate_fallback_key();
    // Persist the private identity and unpublished prekeys BEFORE network publication.
    // If the request or tab fails, the same identity and prekeys can safely be retried.
    await this.store.batch([this._accountOp()]);
    const ik = JSON.parse(a.identity_keys());
    await this.transport.publishDevice({
      ed25519: ik.ed25519, curve25519: ik.curve25519, identitySig: a.sign(identityMsg(this.userId, this.deviceId, ik.curve25519, ik.ed25519)),
      otks: this._signed(a.unpublished_one_time_keys(), 'otk'), fallback: this._signed(a.unpublished_fallback_key(), 'fallback'),
    });
    a.mark_keys_as_published();
    await this.store.batch([this._accountOp()]);
  }
  /** Upload more one-time keys and ROTATE the fallback key (the previous fallback is retained locally so in-flight pre-key messages still work). */
  async _topUp() {
    const a = this.account; a.generate_one_time_keys(this.opt.otkBatch); a.generate_fallback_key();
    await this.transport.uploadKeys({ otks: this._signed(a.unpublished_one_time_keys(), 'otk'), fallback: this._signed(a.unpublished_fallback_key(), 'fallback') });
    a.mark_keys_as_published();
    await this.store.batch([this._accountOp()]);
    this.emit({ type: 'keys-topped-up' });
  }

  // ---------------- trust / devices ----------------
  async _syncDevices(userId, conversationId = this.conversationId) {
    const list = await this.transport.listDevices(conversationId, userId);
    const t = (await this.store.get('trust', userId)) || { devices: {}, verifiedNumber: null };
    const trusted = [], blocked = []; let changed = false; const ops = [];
    // Only this exact local device may bootstrap its own trust pin automatically.
    // A peer's first-seen devices must always be explicitly approved by the user.
    for (const d of list) {
      const sigOk = verifySig(this.wasm, d.ed25519, identityMsg(userId, d.deviceId, d.curve25519, d.ed25519), d.identitySig);
      if (!sigOk) { blocked.push({ userId, deviceId: d.deviceId, reason: 'BAD_SIGNATURE' }); continue; }
      if (userId === this.userId && d.deviceId === this.deviceId && (d.ed25519 !== this.identity.ed25519 || d.curve25519 !== this.identity.curve25519)) { blocked.push({ userId, deviceId: d.deviceId, reason: 'KEY_CHANGED' }); continue; }
      const pinned = t.devices[d.deviceId];
      if (pinned) {
        if (pinned.ed25519 === d.ed25519 && pinned.curve25519 === d.curve25519) trusted.push(d); else blocked.push({ userId, deviceId: d.deviceId, reason: 'KEY_CHANGED' });
      } else if (userId === this.userId && d.deviceId === this.deviceId) {
        t.devices[d.deviceId] = { ed25519: d.ed25519, curve25519: d.curve25519, firstSeen: Date.now() };
        t.verifiedNumber = null; changed = true; trusted.push(d);
        this.emit({ type: 'pinned', userId, deviceId: d.deviceId, localBootstrap: true });
      } else blocked.push({ userId, deviceId: d.deviceId, reason: 'NEW_DEVICE' });
    }
    const present = new Set(list.map((d) => d.deviceId));
    // An absent device may be temporarily hidden by a stale/partial server response.
    // Retain its identity pin; it simply receives no messages until it reappears.
    for (const id of Object.keys(t.devices)) if (!present.has(id)) {
      this.emit({ type: 'device-unavailable', userId, deviceId: id });
    }
    if (changed) ops.push({ store: 'trust', key: userId, value: t });
    if (ops.length) await this.store.batch(ops);
    return { list, trusted, blocked };
  }
  _failIfBlocked(blocked) {
    if (!blocked.length) return;
    const code = blocked.some((b) => b.reason === 'KEY_CHANGED') ? 'KEY_CHANGED' : blocked.some((b) => b.reason === 'BAD_SIGNATURE') ? 'BAD_SIGNATURE' : 'NEW_DEVICE';
    this.emit({ type: 'security', code, blocked });
    throw new VzonError(code, `Sending blocked: ${blocked.map((b) => `${b.userId}/${b.deviceId} ${b.reason}`).join(', ')}`, { blocked });
  }
  /** Explicitly trust devices that are currently blocked. KEY_CHANGED needs allowKeyChange:true (drops the old sessions for that device). */
  acceptDevices(userId, deviceIds, { allowKeyChange = false, conversationId = this.conversationId } = {}) {
    return this._lock(async () => {
      const list = await this.transport.listDevices(conversationId, userId);
      const t = (await this.store.get('trust', userId)) || { devices: {}, verifiedNumber: null };
      const ops = [];
      for (const id of deviceIds) {
        const d = list.find((x) => x.deviceId === id);
        if (!d) throw new VzonError('NO_SUCH_DEVICE', `${id} is not in ${userId}'s device list`);
        if (!verifySig(this.wasm, d.ed25519, identityMsg(userId, d.deviceId, d.curve25519, d.ed25519), d.identitySig)) throw new VzonError('BAD_SIGNATURE', 'device identity signature invalid');
        const pinned = t.devices[id];
        if (pinned && (pinned.ed25519 !== d.ed25519 || pinned.curve25519 !== d.curve25519)) {
          if (!allowKeyChange) throw new VzonError('KEY_CHANGED', 'device keys changed; pass allowKeyChange:true after verifying out-of-band');
          ops.push({ store: 'sessions', key: `${userId}:${id}`, delete: true });
        }
        const changedIdentity = !!pinned && (pinned.ed25519 !== d.ed25519 || pinned.curve25519 !== d.curve25519);
        t.devices[id] = { ed25519: d.ed25519, curve25519: d.curve25519, firstSeen: Date.now() };
        if (changedIdentity || !pinned) t.verifiedNumber = null;
      }
      ops.push({ store: 'trust', key: userId, value: t });
      await this.store.batch(ops);
    });
  }

  // ---------------- sessions ----------------
  async _loadSessions(key) {
    const list = (await this.store.get('sessions', key)) || [];
    return list.map((e) => ({ lastUsed: e.lastUsed, s: this.wasm.Session.from_pickle(e.pickle, this.pickleKey) }));
  }
  _sessionOp(key, sessions) {
    sessions.sort((a, b) => b.lastUsed - a.lastUsed);
    return { store: 'sessions', key, value: sessions.slice(0, this.opt.maxSessionsPerDevice).map((e) => ({ lastUsed: e.lastUsed, id: e.s.session_id(), pickle: e.s.pickle(this.pickleKey) })) };
  }
  _free(sessions) { for (const e of sessions) { try { e.s.free(); } catch { /* ignore */ } } }

  async _encryptFor(dev, plaintext, conversationId) {
    const key = `${dev.userId}:${dev.deviceId}`;
    const sessions = await this._loadSessions(key);
    try {
      if (!sessions.length) {
        const c = await this.transport.claimKey(conversationId, dev.userId, dev.deviceId);
        if (c.ed25519 !== dev.ed25519 || c.curve25519 !== dev.curve25519) throw new VzonError('KEY_CHANGED', 'claimed key bundle does not match the pinned device identity');
        const msg = c.kind === 'fallback' ? fallbackMsg(dev.userId, dev.deviceId, dev.curve25519, c.key.id, c.key.key) : otkMsg(dev.userId, dev.deviceId, dev.curve25519, c.key.id, c.key.key);
        if (!verifySig(this.wasm, dev.ed25519, msg, c.key.sig)) throw new VzonError('BAD_SIGNATURE', `prekey signature for ${key} is invalid`);
        sessions.push({ lastUsed: Date.now(), s: this.account.create_outbound_session(dev.curve25519, c.key.key) });
      }
      sessions.sort((a, b) => b.lastUsed - a.lastUsed);
      const enc = JSON.parse(sessions[0].s.encrypt(plaintext));
      sessions[0].lastUsed = Date.now();
      return { env: { toUserId: dev.userId, toDeviceId: dev.deviceId, type: enc.type, body: enc.body }, op: this._sessionOp(key, sessions) };
    } finally { this._free(sessions); }
  }

  // ---------------- sending ----------------
  /** Queue + send to every trusted device of every conversation member and our own other devices. Never sends plaintext. */
  sendMessage(conversationId, memberUserIds, content) {
    return this._lock(async () => {
      if (typeof conversationId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(conversationId) || !Array.isArray(memberUserIds) || !memberUserIds.includes(this.userId) || !memberUserIds.every(id => typeof id === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(id))) throw new VzonError('BAD_CONVERSATION', 'conversation ID and complete member list are required');
      validateContent(content);
      const entry = { clientMsgId: uuid(), conversationId, memberUserIds: [...new Set(memberUserIds)], sealed: await this.store.seal(content), envelopes: [], createdAt: Date.now(), attempts: 0, status: 'pending', lastError: null };
      await this.store.batch([{ store: 'outbox', key: entry.clientMsgId, value: entry }]);
      try { await this._sendEntry(entry); return { clientMsgId: entry.clientMsgId, status: 'sent' }; }
      catch (e) {
        if (transient(e)) return { clientMsgId: entry.clientMsgId, status: 'queued' };
        await this.store.batch([{ store: 'outbox', key: entry.clientMsgId, delete: true }]);
        e.clientMsgId = entry.clientMsgId; throw e;
      }
    });
  }
  sendAttachment(conversationId, memberUserIds, bytes, meta, { upload, caption, maxBytes } = {}) {
    if (typeof upload !== 'function') throw new VzonError('BAD_INPUT', 'upload(ciphertext) callback required');
    return (async () => {
      const { ciphertext, descriptor } = await encryptAttachment(bytes, meta, { maxBytes });
      const id = await upload(ciphertext);
      if (typeof id !== 'string' || !id) throw new VzonError('UPLOAD_FAILED', 'upload did not return a blob id; message not sent');
      const sent = await this.sendMessage(conversationId, memberUserIds, { type: 'attachment', descriptor, blob: { id }, ...(caption ? { caption } : {}) });
      return { ...sent, descriptor, blob: { id } };
    })();
  }
  async downloadAttachment(content, download) { return decryptAttachment(await download(content.blob.id), content.descriptor); }

  async _prepare(entry) {
    const targets = new Map(), blocked = [], missingMembers = [];
    for (const userId of entry.memberUserIds) {
      const devices = await this._syncDevices(userId, entry.conversationId);
      if (userId !== this.userId && !devices.trusted.length) missingMembers.push(userId);
      blocked.push(...devices.blocked);
      for (const d of devices.trusted) {
        if (userId === this.userId && d.deviceId === this.deviceId) continue;
        targets.set(`${userId}:${d.deviceId}`, { ...d, userId });
      }
    }
    this._failIfBlocked(blocked);
    if (missingMembers.length) throw new VzonError('NO_DEVICES', `Conversation members have no approved encrypted device: ${missingMembers.join(', ')}`);
    if (!targets.size) throw new VzonError('NO_DEVICES', 'No trusted recipient or secondary device is available');
    const before = entry.envelopes.length;
    entry.envelopes = entry.envelopes.filter((e) => targets.has(`${e.toUserId}:${e.toDeviceId}`)); // dropped: revoked/removed devices
    const need = [...targets.entries()].filter(([k]) => !entry.envelopes.some((e) => `${e.toUserId}:${e.toDeviceId}` === k)).map(([, d]) => d);
    if (!need.length && entry.envelopes.length === before) return entry;
    const content = await this.store.unseal(entry.sealed);
    const plaintext = te.encode(JSON.stringify({ v: 2, conv: entry.conversationId, ts: entry.createdAt, ...content }));
    const ops = [];
    for (const d of need) { const r = await this._encryptFor(d, plaintext, entry.conversationId); entry.envelopes.push(r.env); ops.push(r.op); }
    // Ratchet advance and the ciphertext that used it are committed together, so a crash can neither lose a ciphertext nor reuse a key.
    ops.push({ store: 'outbox', key: entry.clientMsgId, value: entry });
    await this.store.batch(ops);
    return entry;
  }

  async _sendEntry(entry) {
    if (Date.now() - entry.createdAt > this.opt.maxOutboxAgeMs) {
      await this.store.batch([{ store: 'outbox', key: entry.clientMsgId, value: { ...entry, sealed: null, envelopes: [], status: 'failed', lastError: 'expired' } }]);
      this.emit({ type: 'send-failed', clientMsgId: entry.clientMsgId, reason: 'expired' }); return;
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      try { await this._prepare(entry); }
      catch (e) { entry.status = transient(e) ? 'retrying' : 'blocked'; entry.lastError = e.code || e.message; await this.store.batch([{ store: 'outbox', key: entry.clientMsgId, value: entry }]); throw e; }
      try {
        await this.transport.send({ conversationId: entry.conversationId, clientMsgId: entry.clientMsgId, envelopes: entry.envelopes });
        const content = await this.store.unseal(entry.sealed);
        const historyOp = await this._historyOp(entry.conversationId, { id: entry.clientMsgId, dir: 'out', content, ts: entry.createdAt });
        try { await this.store.batch([historyOp, { store: 'outbox', key: entry.clientMsgId, delete: true }]); }
        catch (storageError) { throw new VzonError('LOCAL_STORAGE', 'The server accepted the encrypted message, but local encrypted history could not be saved. It remains queued for a safe retry.', { cause: storageError }); }
        this.emit({ type: 'sent', clientMsgId: entry.clientMsgId, conversationId: entry.conversationId });
        return;
      } catch (e) {
        if (['STALE_DEVICES', 'DEVICE_SET_INCOMPLETE', 'STALE_DEVICE'].includes(e.code) && attempt === 0) continue; // device list changed: reconcile and retry once
        if (e.code === 'DEVICE_REVOKED') this.emit({ type: 'device-revoked' });
        entry.attempts++; entry.status = 'retrying'; entry.lastError = e.code || e.message;
        await this.store.batch([{ store: 'outbox', key: entry.clientMsgId, value: entry }]);
        throw e;
      }
    }
  }

  /** Retry everything still in the outbox, oldest first. Resends the SAME ciphertexts (server de-duplicates by clientMsgId). */
  flushOutbox() {
    return this._lock(async () => {
      const entries = [];
      for (const k of await this.store.keys('outbox')) { const e = await this.store.get('outbox', k); if (e && e.status !== 'failed') entries.push(e); }
      entries.sort((a, b) => a.createdAt - b.createdAt);
      const results = [];
      for (const e of entries) {
        try { await this._sendEntry(e); results.push({ clientMsgId: e.clientMsgId, ok: true }); }
        catch (err) { results.push({ clientMsgId: e.clientMsgId, ok: false, code: err.code }); if (transient(err)) break; }
      }
      return results;
    });
  }
  async outboxState() {
    const out = [];
    for (const k of await this.store.keys('outbox')) { const e = await this.store.get('outbox', k); out.push({ clientMsgId: e.clientMsgId, conversationId: e.conversationId, status: e.status, lastError: e.lastError, attempts: e.attempts, devices: e.envelopes.length }); }
    return out;
  }

  // ---------------- receiving ----------------
  pull() {
    return this._lock(async () => {
      const { messages, otkCount } = await this.transport.fetchPending();
      const acks = [];
      for (const m of messages) { const r = await this._handle(m); if (r.ack) acks.push(m.id); }
      if (acks.length) await this.transport.ack(acks).catch(() => {}); // failure is harmless: `seen` suppresses redelivery
      if (otkCount < this.opt.otkLowWater) await this._topUp();
      return { received: messages.length, acked: acks.length };
    });
  }

  async _permanent(m, reason, seen) {
    seen.push(m.id);
    await this.store.batch([{ store: 'meta', key: 'seen', value: seen.slice(-this.opt.seenKept) }]);
    this.emit({ type: 'undecryptable', from: { userId: m.fromUserId, deviceId: m.fromDeviceId }, id: m.id, reason });
    return { ack: true };
  }

  async _handle(m) {
    const seen = (await this.store.get('meta', 'seen')) || [];
    if (seen.includes(m.id)) return { ack: true };
    const key = `${m.fromUserId}:${m.fromDeviceId}`;
    // Authenticate the sender's CURRENT registered identity before touching an
    // existing ratchet session. Checking trust only for pre-key messages lets a
    // previously established session bypass a later device revocation or key change.
    const sync = await this._syncDevices(m.fromUserId, m.conversationId);
    const dev = sync.list.find((d) => d.deviceId === m.fromDeviceId);
    if (!dev) return await this._permanent(m, 'sender device is not (or no longer) registered', seen);
    const blockedSender = sync.blocked.find((b) => b.deviceId === m.fromDeviceId);
    if (blockedSender) {
      this.emit({ type: 'security', code: blockedSender.reason, blocked: [blockedSender], id: m.id });
      return { ack: false }; // hold ciphertext; do not decrypt from an untrusted/re-keyed device
    }
    const sessions = await this._loadSessions(key);
    try {
      let pt = null, used = null, newSid = null, accountChanged = false;
      for (const e of sessions) { try { pt = e.s.decrypt(m.type, m.body); used = e; break; } catch { /* not this session */ } }
      if (pt === null) {
        if (m.type !== 0) return await this._permanent(m, 'no session can decrypt this message', seen);
        let sid; try { sid = this.wasm.prekey_session_id(m.body); } catch { return await this._permanent(m, 'malformed pre-key message', seen); }
        const sids = (await this.store.get('meta', 'sids')) || [];
        if (sids.includes(sid)) { this.emit({ type: 'replay-rejected', from: { userId: m.fromUserId, deviceId: m.fromDeviceId }, id: m.id }); return await this._permanent(m, 'replayed pre-key message', seen); }
        let res; try { res = this.account.create_inbound_session(dev.curve25519, m.body); } catch (e) { return await this._permanent(m, `cannot create session: ${e.message || e}`, seen); }
        pt = res.take_plaintext(); used = { lastUsed: Date.now(), s: res.take_session() }; sessions.push(used); newSid = sid; accountChanged = true;
      }
      used.lastUsed = Date.now();
      let p, content;
      try { p = JSON.parse(td.decode(pt)); if (p.v !== 2) throw new Error('version'); const { v, conv, ts, ...rest } = p; content = validateContent(rest); p = { conv, ts }; }
      catch { return await this._permanent(m, 'invalid message payload', seen); }
      const sync = m.fromUserId === this.userId;
      if (p.conv !== m.conversationId) return await this._permanent(m, 'conversation context mismatch', seen);
      seen.push(m.id);
      const messageId = m.clientMsgId || m.id;
      const historyOp = await this._historyOp(m.conversationId, { id: messageId, dir: sync ? 'sync' : 'in', peer: sync ? p.conv : m.fromUserId, from: { userId: m.fromUserId, deviceId: m.fromDeviceId }, content, ts: p.ts });
      const ops = [this._sessionOp(key, sessions), { store: 'meta', key: 'seen', value: seen.slice(-this.opt.seenKept) }, historyOp];
      if (accountChanged) ops.push(this._accountOp());
      if (newSid) ops.push({ store: 'meta', key: 'sids', value: [...((await this.store.get('meta', 'sids')) || []), newSid] }); // kept forever: this is the replay registry
      await this.store.batch(ops);
      this.emit({ type: 'message', id: messageId, envelopeId: m.id, clientMsgId: messageId, conversationId: m.conversationId, dir: sync ? 'sync' : 'in', peer: sync ? p.conv : m.fromUserId, from: { userId: m.fromUserId, deviceId: m.fromDeviceId }, content, ts: p.ts });
      return { ack: true };
    } catch (e) {
      if (SECURITY.has(e.code)) { this.emit({ type: 'security', code: e.code, id: m.id }); return { ack: false }; }
      this.emit({ type: 'warn', text: `could not process ${m.id}: ${e.message}` }); return { ack: false }; // transient: stays queued
    } finally { this._free(sessions); }
  }

  /** Export a consistent recovery snapshot while all engine mutations are paused. */
  snapshotRecoveryState() {
    return this._lock(async () => {
      // Capture ciphertext bytes from the authenticated relay while all local
      // send/receive mutations are paused; never export decrypted media blobs.
      const attachments = await exportRecoveryAttachmentInventory(this.store, this.transport);
      return exportRecoveryStoreSnapshot(this.store, { attachments });
    });
  }

  // ---------------- verification ----------------
  async _fingerprint(userId) {
    const t = (await this.store.get('trust', userId)) || { devices: {} };
    return userFingerprint(Object.entries(t.devices).map(([deviceId, d]) => ({ deviceId, ...d })));
  }
  /** 60-digit safety number + QR payload for the pair (you, peer), from currently pinned devices. */
  safetyInfo(conversationId, peerUserId) {
    return this._lock(async () => {
      const peer = await this._syncDevices(peerUserId, conversationId);
      const own = await this._syncDevices(this.userId, conversationId);
      if (peer.blocked.length || own.blocked.length) {
        throw new VzonError('UNTRUSTED_DEVICES', 'Cannot verify a safety number while either account has unapproved or changed devices');
      }
      const number = await safetyNumber(this.userId, await this._fingerprint(this.userId), peerUserId, await this._fingerprint(peerUserId));
      const t = (await this.store.get('trust', peerUserId)) || { devices: {} };
      return { number, qr: qrPayload(number), verified: t.verifiedNumber === number };
    });
  }
  /** Call after the user compared the number (or scanned the QR). Automatically stops being "verified" if any device changes. */
  async markVerified(conversationId, peerUserId, { scanned } = {}) {
    const info = await this.safetyInfo(conversationId, peerUserId);
    if (scanned !== undefined && !qrMatches(scanned, info.number)) throw new VzonError('VERIFY_MISMATCH', 'scanned code does not match: do NOT trust this conversation');
    return this._lock(async () => {
      const t = (await this.store.get('trust', peerUserId)) || { devices: {}, verifiedNumber: null };
      t.verifiedNumber = info.number; await this.store.batch([{ store: 'trust', key: peerUserId, value: t }]); return true;
    });
  }

  // ---------------- devices ----------------
  async listOwnDevices(conversationId = this.conversationId) { return this.transport.listDevices(conversationId, this.userId); }
  /** Revoke one of OUR devices on the server (its keys and queued messages are deleted) and forget it locally. */
  revokeDevice(deviceId) {
    return this._lock(async () => {
      await this.transport.revokeDevice(deviceId);
      const t = (await this.store.get('trust', this.userId)) || { devices: {} };
      delete t.devices[deviceId];
      await this.store.batch([{ store: 'trust', key: this.userId, value: t }, { store: 'sessions', key: `${this.userId}:${deviceId}`, delete: true }]);
      this.emit({ type: 'device-revoked-by-me', deviceId });
    });
  }
  /** Delete all local E2EE state (use after this device was revoked, or on logout-and-forget). */
  wipeLocal() {
    return this._lock(async () => {
      const ops = [];
      for (const s of ['meta', 'account', 'sessions', 'outbox', 'trust']) {
        for (const k of await this.store.keys(s)) ops.push({ store: s, key: k, delete: true });
      }
      await this.store.batch(ops);
    });
  }
}
