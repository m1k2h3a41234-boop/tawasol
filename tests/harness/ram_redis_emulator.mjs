import crypto from 'node:crypto';
import EventEmitter from 'node:events';

// ============================================================================
// RAM-Only Redis Emulator with Atomic Lua Script Semantics (SRS Sec 5.4, 7.2)
// Enforces:
//   - CONFIG GET save === "" and CONFIG GET appendonly === "no"
//   - Zero disk writes (read-only FS invariant)
//   - Per-device quotas (2,000 msgs / 10 MB -> 503 QUEUE_FULL; V-07)
//   - Atomic ownership-checked MSG_ACK deletion (V-03)
//   - msg_id deduplication window (V-12)
//   - Blinded per-device idempotent MEDIA_ACK set (V-02)
//   - Ephemeral Pub/Sub for presence/typing (FR-11)
// ============================================================================
export class RamOnlyRedis extends EventEmitter {
  constructor({ maxMsgsPerDevice = 2000, maxBytesPerDevice = 10 * 1024 * 1024, maxMemoryBytes = 128 * 1024 * 1024 } = {}) {
    super();
    this.config = {
      save: '',
      appendonly: 'no',
      'stop-writes-on-bgsave-error': 'no',
      'maxmemory-policy': 'noeviction',
      logfile: '',
      loglevel: 'warning',
    };
    this.readOnlyFs = true;
    this.diskFilesWritten = 0;
    this.maxMsgsPerDevice = maxMsgsPerDevice;
    this.maxBytesPerDevice = maxBytesPerDevice;
    this.maxMemoryBytes = maxMemoryBytes;

    this.kv = new Map();       // key -> { value, expiresAt }
    this.hashes = new Map();   // key -> { map: Map, expiresAt }
    this.zsets = new Map();    // key -> { entries: Map(member -> score), expiresAt }
    this.sets = new Map();     // key -> { members: Set, expiresAt }
  }

  configGet(param) {
    return this.config[param];
  }

  verifyZeroPersistence() {
    if (this.config.save !== '' || this.config.appendonly !== 'no') {
      throw new Error('SECURITY_FAIL_CLOSED: Redis disk persistence must be disabled');
    }
    return true;
  }

  _isExpired(entry) {
    return entry && entry.expiresAt !== null && Date.now() > entry.expiresAt;
  }

  _gcKey(store, key) {
    const e = store.get(key);
    if (this._isExpired(e)) {
      store.delete(key);
      return null;
    }
    return e || null;
  }

  setEx(key, value, ttlSec) {
    this.kv.set(key, { value, expiresAt: ttlSec > 0 ? Date.now() + ttlSec * 1000 : null });
  }

  get(key) {
    const e = this._gcKey(this.kv, key);
    return e ? e.value : null;
  }

  getDel(key) {
    const val = this.get(key);
    this.kv.delete(key);
    return val;
  }

  exists(key) {
    return Boolean(this._gcKey(this.kv, key) || this._gcKey(this.hashes, key) || this._gcKey(this.zsets, key) || this._gcKey(this.sets, key));
  }

  del(...keys) {
    let n = 0;
    for (const k of keys) {
      if (this.kv.delete(k)) n++;
      if (this.hashes.delete(k)) n++;
      if (this.zsets.delete(k)) n++;
      if (this.sets.delete(k)) n++;
    }
    return n;
  }

  // Atomic Lua Enqueue (V-07 & V-12)
  enqueueOffline({ userId, deviceId, msgId, payloadB64, tsMs, ttlSec = 14 * 86400 }) {
    const dedupKey = `dedup:${msgId}`;
    if (this.exists(dedupKey)) {
      return { ok: false, error: 'DUPLICATE' };
    }
    const queueKey = `queue:${userId}:${deviceId}`;
    const msgKey = `msg:${msgId}`;
    const bytesKey = `qbytes:${userId}:${deviceId}`;
    const target = `${userId}:${deviceId}`;
    const size = Buffer.byteLength(payloadB64, 'utf8');

    const zset = this._gcKey(this.zsets, queueKey) || { entries: new Map(), expiresAt: null };
    const curBytes = Number(this.get(bytesKey) || 0);
    if (zset.entries.size >= this.maxMsgsPerDevice || curBytes + size > this.maxBytesPerDevice) {
      return { ok: false, error: 'QUEUE_FULL' };
    }

    const exp = Date.now() + ttlSec * 1000;
    this.hashes.set(msgKey, {
      map: new Map([
        ['payload', payloadB64],
        ['ts', String(tsMs)],
        ['target', target],
        ['size', String(size)],
      ]),
      expiresAt: exp,
    });
    zset.entries.set(msgId, tsMs);
    zset.expiresAt = exp;
    this.zsets.set(queueKey, zset);
    this.setEx(bytesKey, curBytes + size, ttlSec);
    this.setEx(dedupKey, '1', 86400);
    return { ok: true, count: zset.entries.size };
  }

  pullOfflineBatch(userId, deviceId, limit = 2000) {
    const queueKey = `queue:${userId}:${deviceId}`;
    const zset = this._gcKey(this.zsets, queueKey);
    if (!zset) return [];
    const sorted = Array.from(zset.entries.entries()).sort((a, b) => a[1] - b[1]).slice(0, limit);
    const out = [];
    for (const [msgId] of sorted) {
      const h = this._gcKey(this.hashes, `msg:${msgId}`);
      if (!h) {
        zset.entries.delete(msgId); // Auto-prune dangling ref (V-07)
        continue;
      }
      out.push({
        msg_id: msgId,
        sealed_envelope_b64: h.map.get('payload'),
        server_ts_ms: Number(h.map.get('ts')),
      });
    }
    return out;
  }

  // Atomic Lua ACK + Target Ownership Check + Immediate DEL (SRS Sec 5.2 + Audit Fix V-03)
  ackAndPurge(userId, deviceId, msgId) {
    const queueKey = `queue:${userId}:${deviceId}`;
    const msgKey = `msg:${msgId}`;
    const bytesKey = `qbytes:${userId}:${deviceId}`;
    const expectedTarget = `${userId}:${deviceId}`;

    const h = this._gcKey(this.hashes, msgKey);
    if (!h) {
      const z = this._gcKey(this.zsets, queueKey);
      if (z) z.entries.delete(msgId);
      return { status: 'GONE' };
    }
    if (h.map.get('target') !== expectedTarget) {
      return { status: 'FORBIDDEN' };
    }

    const size = Number(h.map.get('size') || 0);
    this.hashes.delete(msgKey);
    const z = this._gcKey(this.zsets, queueKey);
    if (z) {
      z.entries.delete(msgId);
      if (z.entries.size === 0) this.zsets.delete(queueKey);
    }
    const nextBytes = Number(this.get(bytesKey) || 0) - size;
    if (nextBytes <= 0) {
      this.kv.delete(bytesKey);
    } else {
      this.kv.get(bytesKey).value = nextBytes;
    }
    return { status: 'DELETED' };
  }

  queueLength(userId, deviceId) {
    const z = this._gcKey(this.zsets, `queue:${userId}:${deviceId}`);
    return z ? z.entries.size : 0;
  }

  countActiveMessages() {
    let n = 0;
    for (const k of this.hashes.keys()) {
      if (k.startsWith('msg:') && this._gcKey(this.hashes, k)) n++;
    }
    return n;
  }

  purgeAllForDevice(userId, deviceId) {
    const queueKey = `queue:${userId}:${deviceId}`;
    const z = this._gcKey(this.zsets, queueKey);
    if (z) {
      for (const msgId of z.entries.keys()) {
        this.hashes.delete(`msg:${msgId}`);
      }
      this.zsets.delete(queueKey);
    }
    this.kv.delete(`qbytes:${userId}:${deviceId}`);
  }

  checkRateLimit(scope, bucket, limit, windowSec = 60) {
    const key = `rl:${scope}:${bucket}`;
    const e = this._gcKey(this.kv, key);
    if (!e) {
      this.setEx(key, 1, windowSec);
      return true;
    }
    e.value += 1;
    return e.value <= limit;
  }

  // Blinded Media Metadata & Per-Device Idempotent ACK Set (V-02)
  setMediaMeta(mediaId, { expectedAcks, dlHashHex, ackSecretHex, expMs }) {
    this.hashes.set(`media_meta:${mediaId}`, {
      map: new Map([
        ['expected_acks', String(expectedAcks)],
        ['dl_hash', dlHashHex],
        ['ack_secret', ackSecretHex],
        ['exp', String(expMs)],
      ]),
      expiresAt: expMs,
    });
  }

  getMediaMeta(mediaId) {
    const h = this._gcKey(this.hashes, `media_meta:${mediaId}`);
    if (!h) return null;
    return Object.fromEntries(h.map.entries());
  }

  recordMediaAck(mediaId, userId, deviceId, ackProofHex) {
    const meta = this.getMediaMeta(mediaId);
    if (!meta) return { status: 'GONE' };

    const expectedProof = crypto.createHmac('sha256', meta.ack_secret).update(`${userId}:${deviceId}`).digest();
    let givenProof;
    try {
      givenProof = Buffer.from(ackProofHex || '', 'hex');
    } catch {
      return { status: 'FORBIDDEN' };
    }
    if (givenProof.length !== expectedProof.length || !crypto.timingSafeEqual(givenProof, expectedProof)) {
      return { status: 'FORBIDDEN' };
    }

    const ackedKey = `media_acked:${mediaId}`;
    let setEntry = this._gcKey(this.sets, ackedKey);
    if (!setEntry) {
      setEntry = { members: new Set(), expiresAt: Number(meta.exp) };
      this.sets.set(ackedKey, setEntry);
    }
    const devHash = crypto.createHash('sha256').update(`${mediaId}:${userId}:${deviceId}`).digest('hex');
    setEntry.members.add(devHash);

    if (setEntry.members.size >= Number(meta.expected_acks)) {
      this.hashes.delete(`media_meta:${mediaId}`);
      this.sets.delete(ackedKey);
      return { status: 'PURGED' };
    }
    return { status: 'ACKED', remaining: Number(meta.expected_acks) - setEntry.members.size };
  }

  // Ephemeral Pub/Sub (zero persistence; FR-11)
  publishPresence(targetUserId, payload) {
    this.emit(`ephem:presence:${targetUserId}`, payload);
  }
}
