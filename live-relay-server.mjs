import crypto from 'node:crypto';
import http from 'node:http';
import os from 'node:os';
import {
  generateEd25519KeyPair,
  hashPhoneArgon2id,
  issueSealedSenderCert,
  MAX_MEDIA_BYTES,
  MAX_WS_PAYLOAD_BYTES,
} from './tests/harness/crypto_pqxdh.mjs';
import { MinimalPostgresStore } from './tests/harness/minimal_pg_store.mjs';
import { RamOnlyRedis } from './tests/harness/ram_redis_emulator.mjs';
import { encodeWsTextFrame, WsFrameDecoder } from './tests/harness/relay_server.mjs';

// ============================================================================
// Live Zero-Knowledge & Zero-Storage Relay Server (Real Multi-User Messaging)
// - Runs locally on LAN / localhost (port 8089) for immediate Web + Android APK testing
// - Enforces ALL SRS invariants & Audit Fixes V-01..V-15:
//   * Zero message/chat storage (RAM pass-through + 10s ACK lease + RAM offline queue)
//   * Unauthenticated POST /api/v1/messages/sealed (forbids Authorization header; V-01)
//   * Atomic ownership-checked MSG_ACK purge (V-03)
//   * Blinded per-device idempotent MEDIA_ACK hard-delete -> 410 GONE (V-02)
//   * Ephemeral RAM-only CALL_SIGNAL (TTL <= 60s) & PRESENCE Pub/Sub
//   * Strict Zero-Logging: prints ONLY anonymous aggregate counters
// ============================================================================

const PORT = Number(process.env.PORT || process.env.RELAY_PORT || 8089);

export class ProductionDevRelay {
  constructor() {
    this.redis = new RamOnlyRedis({ maxMsgsPerDevice: 2000, maxBytesPerDevice: 10 * 1024 * 1024 });
    this.pg = new MinimalPostgresStore();
    this.sealedCa = generateEd25519KeyPair();
    this.jwtSecret = crypto.randomBytes(32);
    this.phonePepper = crypto.randomBytes(16);
    this.turnSecret = crypto.randomBytes(24).toString('base64');

    // Public directory index: username_lower -> user_id (strictly public handle + public key ONLY!)
    this.usernameIndex = new Map();
    // Delivery token lookup map for verified contacts/lookups (opaque public access key)
    this._latestReleaseCache = { ts: 0, data: null };
    this.userPublicDirectory = new Map(); // user_id -> { user_id, username, identity_pub_b64, delivery_token_b64 }

    this.mediaBlobs = new Map();
    this.mediaTotalBytes = 0;
    this.maxTotalMediaRamBytes = 250 * 1024 * 1024; // 250 MB global RAM DoS ceiling
    this.wsClients = new Map(); // `${userId}:${deviceId}` -> { socket, userId, deviceId, sendJson, watchedIds }
    this.inFlight = new Map();
    this._rateBuckets = new Map(); // `${bucket}:${ip}` -> { count, resetAt }
    this.metrics = { relayed: 0, queued: 0, purged: 0, mediaPurged: 0 };
    this.server = null;
  }

  _clientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
    return req.socket?.remoteAddress || 'unknown';
  }

  _checkRateLimit(req, bucket, limitPerMinute) {
    const key = `${bucket}:${this._clientIp(req)}`;
    const now = Date.now();
    let entry = this._rateBuckets.get(key);
    if (!entry || now > entry.resetAt) {
      entry = { count: 1, resetAt: now + 60_000 };
      this._rateBuckets.set(key, entry);
      if (this._rateBuckets.size > 5000) {
        for (const [k, v] of this._rateBuckets.entries()) {
          if (now > v.resetAt) this._rateBuckets.delete(k);
        }
      }
      return { ok: true };
    }
    entry.count += 1;
    if (entry.count > limitPerMinute) {
      return { ok: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
    }
    return { ok: true };
  }

  _verifyEd25519Raw(rawPub32, messageStr, sig64) {
    try {
      if (!Buffer.isBuffer(rawPub32) || rawPub32.length !== 32) return false;
      if (!Buffer.isBuffer(sig64) || sig64.length !== 64) return false;
      const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
      const keyObj = crypto.createPublicKey({
        key: Buffer.concat([spkiPrefix, rawPub32]),
        format: 'der',
        type: 'spki',
      });
      return crypto.verify(null, Buffer.from(messageStr, 'utf8'), keyObj, sig64);
    } catch {
      return false;
    }
  }

  _corsHeaders(extra = {}) {
    return {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Expected-Acks, X-Media-Download-Token',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      ...extra,
    };
  }

  _sendJson(res, code, obj) {
    res.writeHead(code, this._corsHeaders({ 'Content-Type': 'application/json; charset=utf-8' }));
    res.end(JSON.stringify(obj));
  }

  _signJwt(userId, deviceId) {
    const hdr = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const body = Buffer.from(JSON.stringify({
      uid: userId,
      did: deviceId,
      jti: crypto.randomUUID(),
      exp: Math.floor(Date.now() / 1000) + 86400,
    })).toString('base64url');
    const sig = crypto.createHmac('sha256', this.jwtSecret).update(`${hdr}.${body}`).digest('base64url');
    return `${hdr}.${body}.${sig}`;
  }

  _verifyJwt(token) {
    const parts = (token || '').split('.');
    if (parts.length !== 3) return null;
    const expected = crypto.createHmac('sha256', this.jwtSecret).update(`${parts[0]}.${parts[1]}`).digest('base64url');
    if (expected.length !== parts[2].length || !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts[2]))) {
      return null;
    }
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (Date.now() / 1000 > payload.exp) return null;
    if (this.redis.exists(`revoked:user:${payload.uid}`)) return null;
    return payload;
  }

  _authReq(req) {
    const h = req.headers.authorization || '';
    if (h.startsWith('Bearer ')) return this._verifyJwt(h.slice(7));
    return null;
  }

  async _readBody(req, limitBytes) {
    const chunks = [];
    let total = 0;
    for await (const c of req) {
      total += c.length;
      if (total > limitBytes) {
        const err = new Error('413 PAYLOAD_TOO_LARGE');
        err.statusCode = 413;
        throw err;
      }
      chunks.push(c);
    }
    return Buffer.concat(chunks);
  }

  async start(port = PORT) {
    this.redis.verifyZeroPersistence();
    this.server = http.createServer(async (req, res) => {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, this._corsHeaders());
        res.end();
        return;
      }
      try {
        await this._handleHttp(req, res);
      } catch (err) {
        if (!res.headersSent) {
          this._sendJson(res, err.statusCode || 500, { error: err.message });
        }
      }
    });

    this.server.on('upgrade', (req, socket) => this._handleWsUpgrade(req, socket));

    await new Promise((resolve) => this.server.listen(port, resolve));
    const addr = this.server.address();
    return addr.port;
  }

  async stop() {
    for (const e of this.inFlight.values()) clearTimeout(e.timer);
    this.inFlight.clear();
    for (const c of this.wsClients.values()) c.socket.destroy();
    this.wsClients.clear();
    if (this.server) await new Promise((resolve) => this.server.close(resolve));
  }

  async _handleHttp(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const p = url.pathname;

    if (req.method === 'GET' && p === '/health') {
      this._sendJson(res, 200, {
        status: 'ok',
        mode: 'zero-storage-ram-only',
        active_ws: this.wsClients.size,
        ram_queued_msgs: this.redis.countActiveMessages(),
        relayed_total: this.metrics.relayed,
        purged_total: this.metrics.purged,
      });
      return;
    }

    // Direct 1-tap APK Download Link: https://tawasol-tbcm.onrender.com/download
    if (req.method === 'GET' && (p === '/download' || p === '/apk' || p === '/tawasol.apk')) {
      const rel = await this._getLatestApkRelease();
      const targetUrl = rel?.apkUrl || 'https://github.com/m1k2h3a41234-boop/tawasol/releases/latest';
      res.writeHead(302, {
        Location: targetUrl,
        'Cache-Control': 'no-cache, no-store, must-revalidate',
      });
      res.end();
      return;
    }

    // Arabic Mobile Download Landing Page: https://tawasol-tbcm.onrender.com/
    if (req.method === 'GET' && p === '/') {
      const rel = await this._getLatestApkRelease();
      const ver = rel?.version || 'الأحدث';
      const sizeMb = rel?.sizeMb ? `${rel.sizeMb} MB` : 'APK';
      const html = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>تواصل الآمن — تحميل التطبيق</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif; }
    body { margin: 0; min-height: 100vh; background: #0B141A; color: #fff; display: flex; align-items: center; justify-content: center; padding: 20px; }
    .card { max-width: 420px; width: 100%; background: #111B21; border: 1px solid #233138; border-radius: 26px; padding: 30px 24px; text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }
    .badge { display: inline-block; background: #0A332C; color: #00A884; padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 700; margin-bottom: 14px; }
    .icon { width: 78px; height: 78px; border-radius: 22px; background: linear-gradient(135deg, #00A884, #0A332C); margin: 0 auto 16px; display: flex; align-items: center; justify-content: center; font-size: 38px; }
    h1 { margin: 0 0 8px; font-size: 26px; }
    p { margin: 0 0 22px; color: #94A3B8; font-size: 14.5px; line-height: 1.6; }
    .btn { display: block; width: 100%; background: #00A884; color: #05130E; text-decoration: none; font-weight: 800; font-size: 16px; padding: 15px 18px; border-radius: 16px; transition: opacity .15s; }
    .btn:active { opacity: .85; }
    .meta { margin-top: 16px; font-size: 12.5px; color: #64748B; }
    .features { margin-top: 22px; text-align: right; background: #0B141A; border-radius: 16px; padding: 14px 16px; font-size: 13px; color: #CBD5E1; line-height: 1.9; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">🛡️</div>
    <div class="badge">الإصدار ${ver} • ${sizeMb}</div>
    <h1>تطبيق تواصل الآمن</h1>
    <p>مراسلات ومكالمات صوتية وفيديو مشفّرة من طرف إلى طرف بصفر تخزين سحابي.</p>
    <a class="btn" href="/download">⬇️ تنزيل تطبيق تواصل للأندرويد (APK)</a>
    <div class="features">
      ✅ تشفير كامل من طرف إلى طرف (PQXDH + Sealed Sender)<br/>
      ✅ صفر تخزين للرسائل أو الصور على السيرفر<br/>
      ✅ مكالمات صوتية وفيديو مشفّرة + تحديثات تلقائية
    </div>
    <div class="meta">يدعم أندرويد 7.0 فأحدث • يتم التحميل مباشرة بأحدث إصدار</div>
  </div>
</body>
</html>`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(html);
      return;
    }

    if (req.method === 'POST' && p === '/api/v1/auth/otp/request') {
      const rl = this._checkRateLimit(req, 'auth', 20);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      const body = JSON.parse((await this._readBody(req, 4096)).toString('utf8'));
      const ph = hashPhoneArgon2id(body.phone || '', this.phonePepper);
      const isProd = process.env.NODE_ENV === 'production';
      const otp = isProd ? String(crypto.randomInt(100000, 999999)) : '123456';
      const salt = crypto.randomBytes(16);
      const digest = crypto.argon2Sync('argon2id', { message: Buffer.from(otp), nonce: salt, parallelism: 1, tagLength: 32, memory: 16384, passes: 2 });
      this.redis.setEx(`otp:${ph.toString('hex')}`, Buffer.concat([salt, digest]), 180);
      this._sendJson(res, 200, isProd ? { status: 'otp_dispatched', ttl_sec: 180 } : { status: 'otp_dispatched', ttl_sec: 180, dev_hint: '123456' });
      return;
    }

    // Single-use Ed25519 Proof-of-Possession challenge to prevent account takeover on re-registration
    if (req.method === 'POST' && p === '/api/v1/auth/challenge') {
      const rl = this._checkRateLimit(req, 'auth', 30);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      const body = JSON.parse((await this._readBody(req, 4096)).toString('utf8'));
      const cleanU = body.username ? String(body.username).trim().toLowerCase() : null;
      const targetUid = (cleanU ? this.usernameIndex.get(cleanU) : null) || body.user_id || '';
      if (!targetUid) {
        this._sendJson(res, 400, { error: 'user_id or username required' });
        return;
      }
      const nonceB64 = crypto.randomBytes(32).toString('base64');
      this.redis.setEx(`auth_chal:${targetUid}`, nonceB64, 60);
      this._sendJson(res, 200, { user_id: targetUid, nonce_b64: nonceB64, ttl_sec: 60 });
      return;
    }

    if (req.method === 'POST' && p === '/api/v1/auth/register') {
      const rl = this._checkRateLimit(req, 'auth', 25);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      const body = JSON.parse((await this._readBody(req, 2 * 1024 * 1024)).toString('utf8'));
      let phoneHash = null;
      if (body.phone) {
        phoneHash = hashPhoneArgon2id(body.phone, this.phonePepper);
        const stored = this.redis.getDel(`otp:${phoneHash.toString('hex')}`);
        if (stored && body.otp) {
          const salt = stored.subarray(0, 16);
          const expected = stored.subarray(16);
          const actual = crypto.argon2Sync('argon2id', { message: Buffer.from(body.otp), nonce: salt, parallelism: 1, tagLength: 32, memory: 16384, passes: 2 });
          if (!crypto.timingSafeEqual(actual, expected)) {
            this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
            return;
          }
        }
      } else if (!body.username) {
        this._sendJson(res, 400, { error: 'phone or username required' });
        return;
      }

      const cleanUsername = body.username ? String(body.username).trim() : null;
      const userKey = cleanUsername ? cleanUsername.toLowerCase() : null;
      const existingUid = userKey ? this.usernameIndex.get(userKey) : null;
      const userId = existingUid || body.user_id || crypto.randomUUID();
      const deviceId = body.device_id || 1;

      // ANTI-TAKEOVER CHECK: If this account already exists with an Ed25519 owner key,
      // require a valid Ed25519 signature over the single-use server challenge nonce!
      const existingUserRow = this.pg.tables.users.get(userId);
      if (existingUserRow && existingUserRow.owner_sign_pub_b64) {
        const ownerPubBuf = Buffer.from(existingUserRow.owner_sign_pub_b64, 'base64');
        if (ownerPubBuf.length === 32) {
          const expectedNonce = this.redis.getDel(`auth_chal:${userId}`);
          const givenNonce = body.auth_nonce_b64 || '';
          const givenSigB64 = body.auth_signature_b64 || '';
          const verified =
            expectedNonce &&
            expectedNonce === givenNonce &&
            this._verifyEd25519Raw(ownerPubBuf, `ZSM_AUTH_V1|${userId}|${expectedNonce}`, Buffer.from(givenSigB64, 'base64'));
          if (!verified) {
            this._sendJson(res, 403, { error: '403 ACCOUNT_OWNERSHIP_REQUIRED' });
            return;
          }
        }
      }

      const refreshToken = crypto.randomBytes(32).toString('base64url');
      const refreshHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

      const uakHashB64 = body.unidentified_access_key_hash_b64 ||
        crypto.createHash('sha256').update(Buffer.from(body.delivery_token_b64 || 'default', 'base64')).digest('base64');

      const devVer = this.pg.registerOrAddDevice({
        ...body,
        user_id: userId,
        device_id: deviceId,
        username: cleanUsername,
        phone_hash: phoneHash,
        unidentified_access_key_hash_b64: uakHashB64,
        refresh_token_hash: refreshHash,
      });

      if (userKey) this.usernameIndex.set(userKey, userId);
      const rawShortCode = body.short_code ? String(body.short_code).trim().toUpperCase() : null;
      if (rawShortCode) {
        const normalizedCode = rawShortCode.replace(/[^A-Z0-9]/g, '').toLowerCase();
        if (normalizedCode.length >= 6) {
          this.usernameIndex.set(normalizedCode, userId);
          this.usernameIndex.set(rawShortCode.toLowerCase(), userId);
        }
      }
      this.userPublicDirectory.set(userId, {
        user_id: userId,
        username: cleanUsername || userId.slice(0, 8),
        short_code: rawShortCode || '',
        identity_public_key_b64: body.identity_public_key_b64 || body.identity_dh_pub_b64 || '',
        delivery_token_b64: body.delivery_token_b64 || '',
      });

      const accessToken = this._signJwt(userId, deviceId);
      this._sendJson(res, 201, {
        user_id: userId,
        device_id: deviceId,
        username: cleanUsername,
        device_list_version: devVer,
        access_token: accessToken,
        refresh_token: refreshToken,
        sealed_ca_pub_key_b64: this.sealedCa.publicKeyDer.toString('base64'),
      });
      return;
    }

    // UNAUTHENTICATED Sealed Sender channel (Audit Fix V-01: forbids Authorization header!)
    if (req.method === 'POST' && p === '/api/v1/messages/sealed') {
      const rl = this._checkRateLimit(req, 'sealed', 180);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      if (req.headers.authorization) {
        this._sendJson(res, 400, { error: 'Authorization header forbidden on Sealed Sender channel' });
        return;
      }
      const body = JSON.parse((await this._readBody(req, MAX_WS_PAYLOAD_BYTES + 4096)).toString('utf8'));
      if (Buffer.byteLength(body.sealed_envelope_b64 || '', 'utf8') > MAX_WS_PAYLOAD_BYTES) {
        this._sendJson(res, 413, { error: '413 PAYLOAD_TOO_LARGE' });
        return;
      }
      const tokCheck = this.pg.verifyDeliveryToken(
        body.to_user_id,
        body.expected_device_version || 0,
        Buffer.from(body.delivery_token_b64 || '', 'base64')
      );
      if (!tokCheck.ok) {
        this._sendJson(res, tokCheck.code || 403, { error: tokCheck.code === 409 ? '409 KEY_VERSION_MISMATCH' : '403 FORBIDDEN' });
        return;
      }

      const msgId = body.msg_id || crypto.randomUUID();
      const targetDevices = body.to_device_id ? [body.to_device_id] : this.pg.listDeviceIds(body.to_user_id);
      let anyQueued = false;
      for (const did of targetDevices.length ? targetDevices : [1]) {
        const resRelay = this._relaySealedMessage(body.to_user_id, did, msgId, body.sealed_envelope_b64);
        if (resRelay.error === 'QUEUE_FULL') {
          this._sendJson(res, 503, { error: '503 QUEUE_FULL' });
          return;
        }
        if (resRelay.queuedOffline) anyQueued = true;
      }
      this._sendJson(res, 202, { msg_id: msgId, queued_offline: anyQueued, server_ts_ms: Date.now() });
      return;
    }

    // Authenticated endpoints below
    const claims = this._authReq(req);
    if (!claims) {
      this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
      return;
    }

    // Public handle OR 12-char short pairing code lookup (strictly rate-limited against enumeration!)
    if (req.method === 'GET' && p === '/api/v1/users/lookup') {
      const rl = this._checkRateLimit(req, 'lookup', 25);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      const qRaw = (url.searchParams.get('username') || '').trim().replace(/^@/, '');
      const q = qRaw.toLowerCase();
      const qCompact = qRaw.replace(/[^A-Za-z0-9]/g, '').toLowerCase();
      const uid =
        this.usernameIndex.get(q) ||
        this.usernameIndex.get(qCompact) ||
        (this.userPublicDirectory.has(qRaw) ? qRaw : null) ||
        (this.userPublicDirectory.has(q) ? q : null);
      if (!uid || !this.userPublicDirectory.has(uid)) {
        this._sendJson(res, 404, { error: 'user not found' });
        return;
      }
      const entry = this.userPublicDirectory.get(uid);
      this._sendJson(res, 200, { ...entry, is_online: this._isUserOnline(uid) });
      return;
    }

    // Real-time RAM-only online presence query (ZERO storage, ZERO last-seen!)
    if (req.method === 'GET' && p === '/api/v1/presence') {
      const idsParam = url.searchParams.get('ids') || '';
      const ids = idsParam.split(',').map((s) => s.trim()).filter(Boolean).slice(0, 200);
      const online = {};
      for (const id of ids) {
        online[id] = this._isUserOnline(id);
      }
      this._sendJson(res, 200, { online });
      return;
    }

    // Anti-Enumeration Hardening: Disable global user directory dumping in production!
    if (req.method === 'GET' && p === '/api/v1/users/directory') {
      if (process.env.NODE_ENV === 'production') {
        this._sendJson(res, 200, { users: [] });
        return;
      }
      const peers = Array.from(this.userPublicDirectory.values())
        .filter((u) => u.user_id !== claims.uid)
        .map((u) => ({ ...u, is_online: this._isUserOnline(u.user_id) }));
      this._sendJson(res, 200, { users: peers });
      return;
    }

    if (req.method === 'GET' && p.startsWith('/api/v1/keys/')) {
      const targetUserId = p.slice('/api/v1/keys/'.length);
      const bundles = this.pg.fetchAndConsumeBundles(targetUserId);
      if (!bundles) {
        this._sendJson(res, 404, { error: 'user not found' });
        return;
      }
      this._sendJson(res, 200, bundles);
      return;
    }

    if (req.method === 'PUT' && p === '/api/v1/keys/replenish') {
      const body = JSON.parse((await this._readBody(req, 2 * 1024 * 1024)).toString('utf8'));
      this.pg.replenishPreKeys(claims.uid, claims.did, body);
      this._sendJson(res, 200, { status: 'replenished' });
      return;
    }

    if (req.method === 'GET' && p === '/api/v1/sealed-sender/cert') {
      const dev = this.pg.getDevice(claims.uid, claims.did);
      const pubB64 = dev?.identity_sign_pub_b64 || dev?.identity_dh_pub_b64 || Buffer.alloc(32).toString('base64');
      const cert = issueSealedSenderCert(this.sealedCa, {
        userId: claims.uid,
        deviceId: claims.did,
        identitySignPubDer: Buffer.from(pubB64, 'base64'),
      });
      this._sendJson(res, 200, cert);
      return;
    }

    if (req.method === 'POST' && p === '/api/v1/media/upload') {
      const rl = this._checkRateLimit(req, 'media', 25);
      if (!rl.ok) {
        res.writeHead(429, this._corsHeaders({ 'Retry-After': String(rl.retryAfterSec), 'Content-Type': 'application/json' }));
        res.end(JSON.stringify({ error: '429 TOO_MANY_REQUESTS' }));
        return;
      }
      const expectedAcks = Number(req.headers['x-expected-acks'] || 1);
      const blob = await this._readBody(req, MAX_MEDIA_BYTES);
      // Enforce 250 MB global RAM media ceiling (evict & zero-fill oldest blobs on pressure)
      while (this.mediaTotalBytes + blob.length > this.maxTotalMediaRamBytes && this.mediaBlobs.size > 0) {
        const oldestKey = this.mediaBlobs.keys().next().value;
        const oldBuf = this.mediaBlobs.get(oldestKey);
        if (oldBuf) {
          this.mediaTotalBytes -= oldBuf.length;
          oldBuf.fill(0);
        }
        this.mediaBlobs.delete(oldestKey);
      }
      const mediaId = 'm_' + crypto.randomBytes(24).toString('hex');
      const dlToken = crypto.randomBytes(24).toString('hex');
      const ackSecret = crypto.randomBytes(24).toString('hex');
      const dlHashHex = crypto.createHash('sha256').update(dlToken).digest('hex');
      const expMs = Date.now() + 14 * 86400 * 1000;

      const copy = Buffer.from(blob);
      this.mediaBlobs.set(mediaId, copy);
      this.mediaTotalBytes += copy.length;
      this.redis.setMediaMeta(mediaId, { expectedAcks, dlHashHex, ackSecretHex: ackSecret, expMs });
      this._sendJson(res, 201, { media_id: mediaId, download_token: dlToken, ack_secret: ackSecret, expires_at_ms: expMs });
      return;
    }

    if (req.method === 'GET' && p.startsWith('/api/v1/media/')) {
      const mediaId = p.slice('/api/v1/media/'.length);
      const meta = this.redis.getMediaMeta(mediaId);
      if (!meta || !this.mediaBlobs.has(mediaId)) {
        this._sendJson(res, 410, { error: '410 GONE' });
        return;
      }
      const givenHash = crypto.createHash('sha256').update(req.headers['x-media-download-token'] || '').digest('hex');
      if (givenHash !== meta.dl_hash) {
        this._sendJson(res, 403, { error: '403 FORBIDDEN' });
        return;
      }
      res.writeHead(200, this._corsHeaders({ 'Content-Type': 'application/octet-stream' }));
      res.end(this.mediaBlobs.get(mediaId));
      return;
    }

    if (req.method === 'GET' && p === '/api/v1/calls/turn-credentials') {
      const ttl = 600;
      const rawTurnUrls = (process.env.TURN_URLS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const staticUser = (process.env.TURN_USERNAME || '').trim();
      const staticCred = (process.env.TURN_CREDENTIAL || '').trim();
      const username = staticUser || `${Math.floor(Date.now() / 1000) + ttl}:${crypto.randomBytes(6).toString('hex')}`;
      const credential = staticCred || crypto.createHmac('sha1', this.turnSecret).update(username).digest('base64');
      this._sendJson(res, 200, {
        urls: [...rawTurnUrls, 'stun:stun.l.google.com:19302'],
        turn_urls: rawTurnUrls,
        username,
        credential,
        ttl_sec: ttl,
        has_turn: rawTurnUrls.length > 0,
      });
      return;
    }

    if (req.method === 'DELETE' && p === '/api/v1/account') {
      this.redis.setEx(`revoked:user:${claims.uid}`, '1', 86400);
      const devIds = this.pg.deleteAccount(claims.uid);
      this.userPublicDirectory.delete(claims.uid);
      for (const did of devIds) {
        this.redis.purgeAllForDevice(claims.uid, did);
        const c = this.wsClients.get(`${claims.uid}:${did}`);
        if (c) {
          c.socket.destroy();
          this.wsClients.delete(`${claims.uid}:${did}`);
        }
      }
      this._sendJson(res, 200, { status: 'account_purged' });
      return;
    }

    this._sendJson(res, 404, { error: 'not found' });
  }

  _relaySealedMessage(toUserId, toDeviceId, msgId, sealedEnvelopeB64) {
    const key = `${toUserId}:${toDeviceId}`;
    const target = this.wsClients.get(key);
    const nowMs = Date.now();
    if (target) {
      const timer = setTimeout(() => this._spillInFlight(msgId), 10000);
      this.inFlight.set(msgId, { msgId, toUserId, toDeviceId, sealedEnvelopeB64, tsMs: nowMs, timer });
      try {
        target.sendJson({
          event: 'MSG_DELIVER',
          msg_id: msgId,
          sealed_envelope_b64: sealedEnvelopeB64,
          server_ts_ms: nowMs,
        });
        this.metrics.relayed++;
        return { queuedOffline: false };
      } catch {
        clearTimeout(timer);
        this.inFlight.delete(msgId);
      }
    }

    const res = this.redis.enqueueOffline({
      userId: toUserId,
      deviceId: toDeviceId,
      msgId,
      payloadB64: sealedEnvelopeB64,
      tsMs: nowMs,
    });
    if (!res.ok) return { error: res.error };
    this.metrics.queued++;
    return { queuedOffline: true };
  }

  async _getLatestApkRelease() {
    const now = Date.now();
    if (this._latestReleaseCache.data && now - this._latestReleaseCache.ts < 5 * 60 * 1000) {
      return this._latestReleaseCache.data;
    }
    const repo = process.env.GITHUB_RELEASE_REPO || 'm1k2h3a41234-boop/tawasol';
    try {
      const resp = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
        headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Tawasol-Relay/1.0' },
        signal: AbortSignal.timeout(8000),
      });
      if (!resp.ok) return this._latestReleaseCache.data;
      const json = await resp.json();
      const assets = Array.isArray(json.assets) ? json.assets : [];
      const apk = assets.find((a) => String(a.name || '').toLowerCase().endsWith('.apk'));
      if (!apk || !apk.browser_download_url) return this._latestReleaseCache.data;
      const info = {
        version: String(json.tag_name || '').replace(/^v/i, ''),
        apkUrl: apk.browser_download_url,
        sizeMb: apk.size ? (apk.size / (1024 * 1024)).toFixed(1) : null,
      };
      this._latestReleaseCache = { ts: now, data: info };
      return info;
    } catch {
      return this._latestReleaseCache.data;
    }
  }

  _isUserOnline(userId) {
    const prefix = `${userId}:`;
    for (const [k, c] of this.wsClients.entries()) {
      if (k.startsWith(prefix) && c && !c.socket.destroyed) return true;
    }
    return false;
  }

  _broadcastOnlineStatus(userId, isOnline) {
    const msg = { event: 'PRESENCE_STATUS', user_id: userId, is_online: Boolean(isOnline) };
    const isProd = process.env.NODE_ENV === 'production';
    for (const c of this.wsClients.values()) {
      if (!c || c.userId === userId || c.socket.destroyed) continue;
      // In production, ONLY notify clients who explicitly subscribed to this contact's userId!
      if (isProd && (!c.watchedIds || !c.watchedIds.has(userId))) continue;
      if (!isProd && c.watchedIds && !c.watchedIds.has(userId)) continue;
      try {
        c.sendJson(msg);
      } catch {}
    }
  }

  _spillInFlight(msgId) {
    const e = this.inFlight.get(msgId);
    if (!e) return;
    clearTimeout(e.timer);
    this.inFlight.delete(msgId);
    this.redis.enqueueOffline({
      userId: e.toUserId,
      deviceId: e.toDeviceId,
      msgId: e.msgId,
      payloadB64: e.sealedEnvelopeB64,
      tsMs: e.tsMs,
    });
  }

  _handleWsUpgrade(req, socket) {
    const url = new URL(req.url, 'http://localhost');
    const hdr = req.headers.authorization || '';
    const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : (url.searchParams.get('token') || '');
    const claims = this._verifyJwt(token);
    if (!claims) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    const wsKey = req.headers['sec-websocket-key'];
    const accept = crypto.createHash('sha1').update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    const devKey = `${claims.uid}:${claims.did}`;
    // Immediately retire any stale half-open socket & spill its un-ACKed in-flight messages BEFORE pulling offline queue!
    const prevClient = this.wsClients.get(devKey);
    if (prevClient && prevClient.socket && !prevClient.socket.destroyed) {
      try { prevClient.socket.destroy(); } catch {}
    }
    for (const [mid, e] of Array.from(this.inFlight.entries())) {
      if (e.toUserId === claims.uid && e.toDeviceId === claims.did) {
        this._spillInFlight(mid);
      }
    }

    const sendJson = (obj) => {
      if (!socket.destroyed) socket.write(encodeWsTextFrame(JSON.stringify(obj), false));
    };
    const client = { socket, userId: claims.uid, deviceId: claims.did, sendJson, watchedIds: null };
    this.wsClients.set(devKey, client);
    this._broadcastOnlineStatus(claims.uid, true);

    const onPresence = (payload) => sendJson(payload);
    this.redis.on(`ephem:presence:${claims.uid}`, onPresence);

    // Pull offline RAM queue upon reconnect
    const queued = this.redis.pullOfflineBatch(claims.uid, claims.did, 2000);
    for (const m of queued) {
      sendJson({ event: 'MSG_DELIVER', ...m });
    }

    const decoder = new WsFrameDecoder(
      (msgStr) => {
        let ev;
        try {
          ev = JSON.parse(msgStr);
        } catch {
          return;
        }
        if (ev.event === 'PING') {
          sendJson({ event: 'PONG', ts: ev.ts || Date.now() });
          return;
        }
        if (ev.event === 'MSG_ACK') {
          const infl = this.inFlight.get(ev.msg_id);
          if (infl && infl.toUserId === claims.uid && infl.toDeviceId === claims.did) {
            clearTimeout(infl.timer);
            this.inFlight.delete(ev.msg_id);
            this.metrics.purged++;
          }
          const res = this.redis.ackAndPurge(claims.uid, claims.did, ev.msg_id);
          if (res.status === 'DELETED') this.metrics.purged++;
        } else if (ev.event === 'MEDIA_ACK') {
          const res = this.redis.recordMediaAck(ev.media_id, claims.uid, claims.did, ev.ack_token_proof);
          if (res.status === 'PURGED') {
            const blob = this.mediaBlobs.get(ev.media_id);
            if (blob) {
              this.mediaTotalBytes = Math.max(0, this.mediaTotalBytes - blob.length);
              blob.fill(0);
            }
            this.mediaBlobs.delete(ev.media_id);
            this.metrics.mediaPurged++;
          }
        } else if (ev.event === 'SUBSCRIBE_PRESENCE') {
          const ids = Array.isArray(ev.contact_ids) ? ev.contact_ids.map((x) => String(x)).slice(0, 200) : [];
          client.watchedIds = new Set(ids);
        } else if (ev.event === 'CALL_SIGNAL') {
          const target = this.wsClients.get(`${ev.to_user_id}:${ev.to_device_id || 1}`);
          if (target) {
            target.sendJson({
              event: 'CALL_SIGNAL',
              call_id: ev.call_id,
              from_user_id: claims.uid,
              from_name: ev.from_name || '',
              encrypted_sdp_or_ice_b64: ev.encrypted_sdp_or_ice_b64,
              ttl_sec: Math.min(ev.ttl_sec || 60, 60),
              server_ts_ms: Date.now(),
            });
          }
        } else if (ev.event === 'PRESENCE') {
          this.redis.publishPresence(ev.to_user_id, {
            event: 'PRESENCE',
            from_user_id: claims.uid,
            is_typing: Boolean(ev.is_typing),
            is_online: Boolean(ev.is_online),
          });
        }
      },
      () => cleanup()
    );

    const cleanup = () => {
      if (this.wsClients.get(devKey) === client) {
        this.wsClients.delete(devKey);
        if (!this._isUserOnline(claims.uid)) {
          this._broadcastOnlineStatus(claims.uid, false);
        }
      }
      this.redis.off(`ephem:presence:${claims.uid}`, onPresence);
      for (const [mid, e] of Array.from(this.inFlight.entries())) {
        if (e.toUserId === claims.uid && e.toDeviceId === claims.did) {
          this._spillInFlight(mid);
        }
      }
    };

    socket.on('data', (chunk) => decoder.push(chunk));
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  }
}

function getLanIPs() {
  const ips = [];
  for (const nets of Object.values(os.networkInterfaces())) {
    for (const n of nets || []) {
      if (n.family === 'IPv4' && !n.internal) ips.push(n.address);
    }
  }
  return ips;
}

if (process.argv[1] && process.argv[1].endsWith('live-relay-server.mjs')) {
  const relay = new ProductionDevRelay();
  const actualPort = await relay.start(PORT);
  const lans = getLanIPs();
  console.log('======================================================================');
  console.log(`  ZERO-STORAGE LIVE RELAY SERVER RUNNING ON PORT ${actualPort}`);
  console.log(`  Local Web URL : http://localhost:${actualPort}`);
  for (const ip of lans) {
    console.log(`  Phone Wi-Fi   : http://${ip}:${actualPort}`);
  }
  console.log('  Policy        : RAM-Only | Zero Message Storage | Zero Payload Logs');
  console.log('======================================================================');
}
