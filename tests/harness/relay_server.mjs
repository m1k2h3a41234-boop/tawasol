import crypto from 'node:crypto';
import https from 'node:https';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  generateEd25519KeyPair,
  hashPhoneArgon2id,
  issueSealedSenderCert,
  MAX_MEDIA_BYTES,
  MAX_WS_PAYLOAD_BYTES,
} from './crypto_pqxdh.mjs';
import { MinimalPostgresStore } from './minimal_pg_store.mjs';
import { RamOnlyRedis } from './ram_redis_emulator.mjs';

// ============================================================================
// Minimal RFC 6455 WebSocket Frame Codec (Zero external deps, runs over TLS 1.3)
// ============================================================================
export function encodeWsTextFrame(str, masked = false) {
  const payload = Buffer.from(str, 'utf8');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = (masked ? 0x80 : 0x00) | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = (masked ? 0x80 : 0x00) | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = (masked ? 0x80 : 0x00) | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  if (!masked) return Buffer.concat([header, payload]);
  const maskKey = crypto.randomBytes(4);
  const maskedPayload = Buffer.alloc(len);
  for (let i = 0; i < len; i++) maskedPayload[i] = payload[i] ^ maskKey[i & 3];
  return Buffer.concat([header, maskKey, maskedPayload]);
}

export class WsFrameDecoder {
  constructor(onMessage, onClose) {
    this.buf = Buffer.alloc(0);
    this._fragChunks = [];
    this._fragOpcode = 0;
    this.onMessage = onMessage;
    this.onClose = onClose;
  }

  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const fin = (this.buf[0] & 0x80) !== 0;
      const opcode = this.buf[0] & 0x0F;
      const masked = (this.buf[1] & 0x80) !== 0;
      let len = this.buf[1] & 0x7F;
      let offset = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = Number(this.buf.readBigUInt64BE(2));
        offset = 10;
      }
      const total = offset + (masked ? 4 : 0) + len;
      if (this.buf.length < total) return;

      let payload = this.buf.subarray(offset + (masked ? 4 : 0), total);
      if (masked) {
        const mask = this.buf.subarray(offset, offset + 4);
        const unmasked = Buffer.alloc(len);
        for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i & 3];
        payload = unmasked;
      }
      this.buf = this.buf.subarray(total);
      if (opcode === 0x08) {
        if (this.onClose) this.onClose();
        return;
      }
      // Control frames (ping 0x09 / pong 0x0A) do not interrupt fragmented data frames
      if (opcode === 0x09 || opcode === 0x0A) {
        continue;
      }
      if (opcode === 0x01 || opcode === 0x02) {
        if (fin) {
          this._fragChunks = [];
          this._fragOpcode = 0;
          if (opcode === 0x01) this.onMessage(payload.toString('utf8'));
        } else {
          this._fragOpcode = opcode;
          this._fragChunks = [Buffer.from(payload)];
        }
      } else if (opcode === 0x00 && this._fragOpcode !== 0) {
        this._fragChunks.push(Buffer.from(payload));
        if (fin) {
          const full = Buffer.concat(this._fragChunks);
          const origOp = this._fragOpcode;
          this._fragChunks = [];
          this._fragOpcode = 0;
          if (origOp === 0x01) this.onMessage(full.toString('utf8'));
        }
      }
    }
  }
}

// ============================================================================
// Pure-JS Self-Signed X.509 Certificate Generator (for real TLS 1.3 + Pinning)
// Generates a valid ASN.1 DER X.509 v3 certificate with ECDSA P-256!
// ============================================================================
function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xFF);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(...items) { return derTag(0x30, Buffer.concat(items)); }
function derSet(...items) { return derTag(0x31, Buffer.concat(items)); }
function derInt(buf) {
  const b = buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return derTag(0x02, b);
}
function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const tmp = [v & 0x7F];
    v >>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7F) | 0x80);
      v >>= 7;
    }
    out.push(...tmp);
  }
  return derTag(0x06, Buffer.from(out));
}
function derUtf8(s) { return derTag(0x0C, Buffer.from(s, 'utf8')); }
function derBitString(buf) { return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf])); }
function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const s = `${String(date.getUTCFullYear()).slice(-2)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(s, 'ascii'));
}

export function generateSelfSignedCert(cn = 'localhost') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const spkiPinSha256 = crypto.createHash('sha256').update(spkiDer).digest('base64');

  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
  const name = derSeq(derSet(derSeq(derOid('2.5.4.3'), derUtf8(cn))));
  const now = new Date(Date.now() - 60000);
  const future = new Date(Date.now() + 365 * 86400 * 1000);
  const validity = derSeq(derUtcTime(now), derUtcTime(future));
  const serial = derInt(crypto.randomBytes(8));

  const tbs = derSeq(
    derTag(0xA0, derInt(Buffer.from([0x02]))), // v3
    serial,
    sigAlg,
    name,
    validity,
    name,
    spkiDer
  );
  const sig = crypto.sign('sha256', tbs, privateKey);
  const certDer = derSeq(tbs, sigAlg, derBitString(sig));
  const certPem = `-----BEGIN CERTIFICATE-----\n${certDer.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  return { certPem, keyPem, spkiPinSha256 };
}

// ============================================================================
// Live TLS 1.3 Relay Server (1-to-1 mirror of Go Relay Server for live audits!)
// ============================================================================
export class LiveRelayServer {
  constructor({ ackLeaseMs = 10000, maxMsgsPerDevice = 2000, maxBytesPerDevice = 10 * 1024 * 1024 } = {}) {
    this.cert = generateSelfSignedCert('localhost');
    this.redis = new RamOnlyRedis({ maxMsgsPerDevice, maxBytesPerDevice });
    this.pg = new MinimalPostgresStore();
    this.sealedCa = generateEd25519KeyPair();
    this.jwtSecret = crypto.randomBytes(32);
    this.phonePepper = crypto.randomBytes(16);
    this.turnSecret = crypto.randomBytes(24).toString('base64');
    this.ackLeaseMs = ackLeaseMs;

    this.mediaBlobs = new Map();       // RAM-only encrypted blobs (tmpfs equivalent)
    this.wsClients = new Map();        // `${userId}:${deviceId}` -> { socket, userId, deviceId, sendJson }
    this.inFlight = new Map();         // msgId -> { msgId, toUserId, toDeviceId, sealedEnvelopeB64, tsMs, timer }
    this.dispatchedPushes = [];        // Captured Silent Push payloads for audit verification
    this.serverLogs = [];              // Captured Zero-Logging output for Section 11 Audit #8
    this.server = null;
    this.port = 0;
  }

  _logMetric(event, status, latencyMs) {
    this.serverLogs.push(JSON.stringify({
      ts: new Date().toISOString(),
      event,
      status,
      latency_ms: latencyMs,
      active_ws: this.wsClients.size,
    }));
  }

  _signJwt(userId, deviceId) {
    const hdr = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const body = Buffer.from(JSON.stringify({
      uid: userId,
      did: deviceId,
      jti: crypto.randomUUID(),
      exp: Math.floor(Date.now() / 1000) + 900,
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
    if (!h.startsWith('Bearer ')) return null;
    return this._verifyJwt(h.slice(7));
  }

  async _readBody(req, limitBytes) {
    const chunks = [];
    let total = 0;
    for await (const c of req) {
      total += c.length;
      if (total > limitBytes) {
        const e = new Error('413 PAYLOAD_TOO_LARGE');
        e.statusCode = 413;
        throw e;
      }
      chunks.push(c);
    }
    return Buffer.concat(chunks);
  }

  _sendJson(res, code, obj) {
    res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(obj));
  }

  async start() {
    this.redis.verifyZeroPersistence();
    this.server = https.createServer(
      {
        cert: this.cert.certPem,
        key: this.cert.keyPem,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
      },
      async (req, res) => {
        const start = Date.now();
        let status = 200;
        try {
          status = await this._handleHttp(req, res);
        } catch (err) {
          status = err.statusCode || 500;
          if (!res.headersSent) this._sendJson(res, status, { error: err.message });
        } finally {
          this._logMetric(req.method, status, Date.now() - start);
        }
      }
    );

    this.server.on('upgrade', (req, socket) => this._handleWsUpgrade(req, socket));

    await new Promise((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.port = this.server.address().port;
    return this.port;
  }

  async stop() {
    for (const e of this.inFlight.values()) clearTimeout(e.timer);
    this.inFlight.clear();
    for (const c of this.wsClients.values()) c.socket.destroy();
    this.wsClients.clear();
    if (this.server) {
      await new Promise((resolve) => this.server.close(resolve));
    }
  }

  async _handleHttp(req, res) {
    const url = new URL(req.url, `https://localhost:${this.port}`);
    const p = url.pathname;

    if (req.method === 'GET' && p === '/health') {
      this._sendJson(res, 200, { status: 'ok' });
      return 200;
    }

    if (req.method === 'POST' && p === '/api/v1/auth/otp/request') {
      const body = JSON.parse((await this._readBody(req, 4096)).toString('utf8'));
      const ph = hashPhoneArgon2id(body.phone, this.phonePepper);
      if (!this.redis.checkRateLimit('otp', ph.toString('hex').slice(0, 16), 5, 60)) {
        this._sendJson(res, 429, { error: '429 RATE_LIMITED' });
        return 429;
      }
      const otp = String(crypto.randomInt(100000, 999999));
      const salt = crypto.randomBytes(16);
      const digest = crypto.argon2Sync('argon2id', { message: Buffer.from(otp), nonce: salt, parallelism: 1, tagLength: 32, memory: 16384, passes: 2 });
      this.redis.setEx(`otp:${ph.toString('hex')}`, Buffer.concat([salt, digest]), 180);
      this._lastDevOtp = otp; // Test hook only (never logged!)
      this._sendJson(res, 200, { status: 'otp_dispatched', ttl_sec: 180 });
      return 200;
    }

    if (req.method === 'POST' && p === '/api/v1/auth/register') {
      const body = JSON.parse((await this._readBody(req, 2 * 1024 * 1024)).toString('utf8'));
      let phoneHash = null;
      if (body.phone) {
        phoneHash = hashPhoneArgon2id(body.phone, this.phonePepper);
        const stored = this.redis.getDel(`otp:${phoneHash.toString('hex')}`);
        if (!stored) {
          this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
          return 401;
        }
        const salt = stored.subarray(0, 16);
        const expected = stored.subarray(16);
        const actual = crypto.argon2Sync('argon2id', { message: Buffer.from(body.otp || ''), nonce: salt, parallelism: 1, tagLength: 32, memory: 16384, passes: 2 });
        if (!crypto.timingSafeEqual(actual, expected)) {
          this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
          return 401;
        }
      } else if (!body.username) {
        this._sendJson(res, 400, { error: 'phone+otp or username required' });
        return 400;
      }

      const userId = body.user_id || crypto.randomUUID();
      const deviceId = body.device_id || 1;
      const refreshToken = crypto.randomBytes(32).toString('base64url');
      const refreshHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

      const devVer = this.pg.registerOrAddDevice({
        ...body,
        user_id: userId,
        device_id: deviceId,
        phone_hash: phoneHash,
        refresh_token_hash: refreshHash,
      });

      const accessToken = this._signJwt(userId, deviceId);
      this._sendJson(res, 201, {
        user_id: userId,
        device_id: deviceId,
        device_list_version: devVer,
        access_token: accessToken,
        refresh_token: refreshToken,
        sealed_ca_pub_key_b64: this.sealedCa.publicKeyDer.toString('base64'),
      });
      return 201;
    }

    if (req.method === 'POST' && p === '/api/v1/auth/refresh') {
      const body = JSON.parse((await this._readBody(req, 4096)).toString('utf8'));
      const oldH = crypto.createHash('sha256').update(body.refresh_token || '').digest('hex');
      const newRefresh = crypto.randomBytes(32).toString('base64url');
      const newH = crypto.createHash('sha256').update(newRefresh).digest('hex');
      if (!this.pg.rotateRefreshToken(body.user_id, body.device_id, oldH, newH)) {
        this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
        return 401;
      }
      this._sendJson(res, 200, {
        access_token: this._signJwt(body.user_id, body.device_id),
        refresh_token: newRefresh,
      });
      return 200;
    }

    // UNAUTHENTICATED Sealed Sender channel (Audit Fix V-01 & V-12)
    if (req.method === 'POST' && p === '/api/v1/messages/sealed') {
      if (req.headers.authorization) {
        this._sendJson(res, 400, { error: 'Authorization header forbidden on Sealed Sender channel' });
        return 400;
      }
      const body = JSON.parse((await this._readBody(req, MAX_WS_PAYLOAD_BYTES + 4096)).toString('utf8'));
      if (Buffer.byteLength(body.sealed_envelope_b64 || '', 'utf8') > MAX_WS_PAYLOAD_BYTES) {
        this._sendJson(res, 413, { error: '413 PAYLOAD_TOO_LARGE' });
        return 413;
      }
      if (!this.redis.checkRateLimit('sealed', body.to_user_id, 500, 60)) {
        this._sendJson(res, 429, { error: '429 RATE_LIMITED' });
        return 429;
      }
      const tokCheck = this.pg.verifyDeliveryToken(
        body.to_user_id,
        body.expected_device_version,
        Buffer.from(body.delivery_token_b64 || '', 'base64')
      );
      if (!tokCheck.ok) {
        if (tokCheck.code === 409) {
          this._sendJson(res, 409, { error: '409 KEY_VERSION_MISMATCH', current_device_version: tokCheck.current_device_version });
          return 409;
        }
        this._sendJson(res, 403, { error: '403 FORBIDDEN' });
        return 403;
      }

      const msgId = body.msg_id || crypto.randomUUID();
      const relayRes = this._relaySealedMessage(body.to_user_id, body.to_device_id || 1, msgId, body.sealed_envelope_b64);
      if (relayRes.error === 'QUEUE_FULL') {
        this._sendJson(res, 503, { error: '503 QUEUE_FULL' });
        return 503;
      }
      this._sendJson(res, 202, { msg_id: msgId, queued_offline: relayRes.queuedOffline, server_ts_ms: Date.now() });
      return 202;
    }

    // All endpoints below require valid, non-revoked JWT
    const claims = this._authReq(req);
    if (!claims) {
      this._sendJson(res, 401, { error: '401 UNAUTHORIZED' });
      return 401;
    }

    if (req.method === 'GET' && p.startsWith('/api/v1/keys/')) {
      const targetUserId = p.slice('/api/v1/keys/'.length);
      if (!this.redis.checkRateLimit('keys', `${claims.uid}:${targetUserId}`, 5, 60)) {
        this._sendJson(res, 429, { error: '429 RATE_LIMITED' });
        return 429;
      }
      const bundles = this.pg.fetchAndConsumeBundles(targetUserId);
      if (!bundles) {
        this._sendJson(res, 404, { error: 'not found' });
        return 404;
      }
      // FR-04 + V-14: Trigger LOW_PREKEYS WS alert if remaining < 20
      for (const dev of bundles.devices) {
        if (dev._remaining_otpk < 20 || dev._remaining_kyber < 20) {
          const c = this.wsClients.get(`${targetUserId}:${dev.device_id}`);
          if (c) {
            c.sendJson({
              event: 'LOW_PREKEYS',
              remaining_one_time_prekeys: dev._remaining_otpk,
              remaining_kyber_prekeys: dev._remaining_kyber,
            });
          }
        }
        delete dev._remaining_otpk;
        delete dev._remaining_kyber;
      }
      this._sendJson(res, 200, bundles);
      return 200;
    }

    if (req.method === 'PUT' && p === '/api/v1/keys/replenish') {
      const body = JSON.parse((await this._readBody(req, 2 * 1024 * 1024)).toString('utf8'));
      this.pg.replenishPreKeys(claims.uid, claims.did, body);
      this._sendJson(res, 200, { status: 'replenished' });
      return 200;
    }

    if (req.method === 'GET' && p === '/api/v1/sealed-sender/cert') {
      const dev = this.pg.getDevice(claims.uid, claims.did);
      const cert = issueSealedSenderCert(this.sealedCa, {
        userId: claims.uid,
        deviceId: claims.did,
        identitySignPubDer: Buffer.from(dev.identity_sign_pub_b64, 'base64'),
      });
      this._sendJson(res, 200, cert);
      return 200;
    }

    if (req.method === 'POST' && p === '/api/v1/media/upload') {
      const expectedAcks = Number(req.headers['x-expected-acks'] || 1);
      const blob = await this._readBody(req, MAX_MEDIA_BYTES);
      const mediaId = 'm_' + crypto.randomBytes(32).toString('hex');
      const dlToken = crypto.randomBytes(32).toString('hex');
      const ackSecret = crypto.randomBytes(32).toString('hex');
      const dlHashHex = crypto.createHash('sha256').update(dlToken).digest('hex');
      const expMs = Date.now() + 14 * 86400 * 1000;

      this.mediaBlobs.set(mediaId, Buffer.from(blob));
      this.redis.setMediaMeta(mediaId, { expectedAcks, dlHashHex, ackSecretHex: ackSecret, expMs });
      this._sendJson(res, 201, { media_id: mediaId, download_token: dlToken, ack_secret: ackSecret, expires_at_ms: expMs });
      return 201;
    }

    if (req.method === 'GET' && p.startsWith('/api/v1/media/')) {
      const mediaId = p.slice('/api/v1/media/'.length);
      const meta = this.redis.getMediaMeta(mediaId);
      if (!meta || !this.mediaBlobs.has(mediaId)) {
        this._sendJson(res, 410, { error: '410 GONE' });
        return 410;
      }
      const givenHash = crypto.createHash('sha256').update(req.headers['x-media-download-token'] || '').digest('hex');
      if (givenHash !== meta.dl_hash) {
        this._sendJson(res, 403, { error: '403 FORBIDDEN' });
        return 403;
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' });
      res.end(this.mediaBlobs.get(mediaId));
      return 200;
    }

    if (req.method === 'PUT' && p === '/api/v1/devices/push-token') {
      const body = JSON.parse((await this._readBody(req, 4096)).toString('utf8'));
      this.pg.updatePushToken(claims.uid, claims.did, Buffer.from(body.token || ''), body.platform || 'fcm');
      this._sendJson(res, 200, { status: 'updated' });
      return 200;
    }

    if (req.method === 'GET' && p === '/api/v1/calls/turn-credentials') {
      const ttl = 600;
      const username = `${Math.floor(Date.now() / 1000) + ttl}:${crypto.randomBytes(6).toString('hex')}`;
      const credential = crypto.createHmac('sha1', this.turnSecret).update(username).digest('base64');
      this._sendJson(res, 200, {
        urls: ['turns:turn.localhost:5349?transport=tcp'],
        username,
        credential,
        ttl_sec: ttl,
      });
      return 200;
    }

    if (req.method === 'DELETE' && p === '/api/v1/account') {
      this.redis.setEx(`revoked:user:${claims.uid}`, '1', 1200);
      const devIds = this.pg.deleteAccount(claims.uid);
      for (const did of devIds) {
        this.redis.purgeAllForDevice(claims.uid, did);
        const c = this.wsClients.get(`${claims.uid}:${did}`);
        if (c) {
          c.socket.destroy();
          this.wsClients.delete(`${claims.uid}:${did}`);
        }
      }
      this._sendJson(res, 200, { status: 'account_purged' });
      return 200;
    }

    this._sendJson(res, 404, { error: 'not found' });
    return 404;
  }

  _relaySealedMessage(toUserId, toDeviceId, msgId, sealedEnvelopeB64) {
    const key = `${toUserId}:${toDeviceId}`;
    const target = this.wsClients.get(key);
    const nowMs = Date.now();
    if (target) {
      // Audit Fix V-05: In-flight RAM lease spills to Redis if client disconnects without ACK!
      const timer = setTimeout(() => this._spillInFlight(msgId), this.ackLeaseMs);
      this.inFlight.set(msgId, { msgId, toUserId, toDeviceId, sealedEnvelopeB64, tsMs: nowMs, timer });
      try {
        target.sendJson({
          event: 'MSG_DELIVER',
          msg_id: msgId,
          sealed_envelope_b64: sealedEnvelopeB64,
          server_ts_ms: nowMs,
        });
        return { queuedOffline: false };
      } catch {
        clearTimeout(timer);
        this.inFlight.delete(msgId);
      }
    }

    const res = this.redis.enqueueOffline({ userId: toUserId, deviceId: toDeviceId, msgId, payloadB64: sealedEnvelopeB64, tsMs: nowMs });
    if (!res.ok) return { error: res.error };

    // Strictly metadata-free Silent Wake-Up Push (SRS Sec 2, 5.2, 11 #9)
    this.dispatchedPushes.push({ silent_sync: true });
    return { queuedOffline: true };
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
    const claims = this._authReq(req);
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
    const sendJson = (obj) => {
      if (!socket.destroyed) socket.write(encodeWsTextFrame(JSON.stringify(obj), false));
    };
    const client = { socket, userId: claims.uid, deviceId: claims.did, sendJson };
    this.wsClients.set(devKey, client);

    const onPresence = (payload) => sendJson(payload);
    this.redis.on(`ephem:presence:${claims.uid}`, onPresence);

    // Pull offline queue on connect (stays in Redis until MSG_ACK!)
    const queued = this.redis.pullOfflineBatch(claims.uid, claims.did, 2000);
    for (const m of queued) {
      sendJson({ event: 'MSG_DELIVER', ...m });
    }

    const decoder = new WsFrameDecoder(
      (msgStr) => {
        const ev = JSON.parse(msgStr);
        if (ev.event === 'MSG_ACK') {
          const infl = this.inFlight.get(ev.msg_id);
          if (infl && infl.toUserId === claims.uid && infl.toDeviceId === claims.did) {
            clearTimeout(infl.timer);
            this.inFlight.delete(ev.msg_id);
          }
          const res = this.redis.ackAndPurge(claims.uid, claims.did, ev.msg_id);
          if (res.status === 'FORBIDDEN') {
            sendJson({ event: 'ERROR', error_code: 403, error_message: '403 FORBIDDEN' });
          }
        } else if (ev.event === 'MEDIA_ACK') {
          const res = this.redis.recordMediaAck(ev.media_id, claims.uid, claims.did, ev.ack_token_proof);
          if (res.status === 'PURGED') {
            const blob = this.mediaBlobs.get(ev.media_id);
            if (blob) blob.fill(0); // Zero RAM buffer before delete
            this.mediaBlobs.delete(ev.media_id);
          } else if (res.status === 'FORBIDDEN') {
            sendJson({ event: 'ERROR', error_code: 403, error_message: '403 FORBIDDEN' });
          } else if (res.status === 'GONE') {
            sendJson({ event: 'ERROR', error_code: 410, error_message: '410 GONE' });
          }
        } else if (ev.event === 'CALL_SIGNAL') {
          const target = this.wsClients.get(`${ev.to_user_id}:${ev.to_device_id || 1}`);
          if (target) {
            target.sendJson({
              event: 'CALL_SIGNAL',
              call_id: ev.call_id,
              encrypted_sdp_or_ice_b64: ev.encrypted_sdp_or_ice_b64,
              ttl_sec: Math.min(ev.ttl_sec || 60, 60),
              server_ts_ms: Date.now(),
            });
          }
        } else if (ev.event === 'PRESENCE') {
          this.redis.publishPresence(ev.to_user_id, {
            event: 'PRESENCE',
            is_typing: Boolean(ev.is_typing),
            is_online: Boolean(ev.is_online),
            conversation_hint_hash: ev.conversation_hint_hash || '',
          });
        }
      },
      () => cleanup()
    );

    const cleanup = () => {
      if (this.wsClients.get(devKey) === client) this.wsClients.delete(devKey);
      this.redis.off(`ephem:presence:${claims.uid}`, onPresence);
      // Spill any un-ACKed in-flight messages for this device to Redis RAM queue (V-05)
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

// ============================================================================
// TLS 1.3 + SPKI Certificate Pinning Client (Fail-Closed MITM Protection!)
// ============================================================================
export function pinnedHttpsRequest({ port, method, path: reqPath, headers = {}, body = null, pinnedSpkiSha256List }) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: reqPath,
        headers,
        agent: false, // Fresh TLS 1.3 handshake per request ensures deterministic SPKI pinning check
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        rejectUnauthorized: false, // Self-signed cert verified strictly via SPKI Pinning below!
        checkServerIdentity: () => undefined,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      }
    );
    // Strict SPKI Certificate Pinning check on TLS handshake completion (Fail-Closed!)
    req.on('socket', (sock) => {
      sock.once('secureConnect', () => {
        const peer = sock.getPeerCertificate(false);
        if (!peer || !peer.raw) {
          sock.destroy(new Error('SECURITY_FAIL_CLOSED: Missing peer certificate'));
          return;
        }
        const x509 = new crypto.X509Certificate(peer.raw);
        const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
        const actualPin = crypto.createHash('sha256').update(spkiDer).digest('base64');
        if (!pinnedSpkiSha256List.includes(actualPin)) {
          sock.destroy(new Error('SECURITY_FAIL_CLOSED: Certificate Pinning (SPKI) mismatch — possible MITM!'));
        }
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

export function connectPinnedWebSocket({ port, token, pinnedSpkiSha256List }) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      rejectUnauthorized: false,
    });
    const received = [];
    const waiters = [];
    let upgraded = false;
    let buf = Buffer.alloc(0);

    const decoder = new WsFrameDecoder((str) => {
      const obj = JSON.parse(str);
      if (waiters.length > 0) {
        waiters.shift()(obj);
      } else {
        received.push(obj);
      }
    });

    socket.on('secureConnect', () => {
      const peer = socket.getPeerCertificate(false);
      const x509 = new crypto.X509Certificate(peer.raw);
      const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
      const actualPin = crypto.createHash('sha256').update(spkiDer).digest('base64');
      if (!pinnedSpkiSha256List.includes(actualPin)) {
        const err = new Error('SECURITY_FAIL_CLOSED: Certificate Pinning (SPKI) mismatch — possible MITM!');
        socket.destroy(err);
        reject(err);
        return;
      }
      const wsKey = crypto.randomBytes(16).toString('base64');
      socket.write(
        'GET /ws HTTP/1.1\r\n' +
        `Host: localhost:${port}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        'Sec-WebSocket-Version: 13\r\n' +
        `Authorization: Bearer ${token}\r\n\r\n`
      );
    });

    socket.on('data', (chunk) => {
      if (!upgraded) {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = buf.subarray(0, idx).toString('utf8');
        if (!head.startsWith('HTTP/1.1 101')) {
          socket.destroy();
          reject(new Error(`WebSocket upgrade failed: ${head.split('\r\n')[0]}`));
          return;
        }
        upgraded = true;
        const rest = buf.subarray(idx + 4);
        if (rest.length > 0) decoder.push(rest);
        resolve({
          socket,
          sendJson: (obj) => socket.write(encodeWsTextFrame(JSON.stringify(obj), true)),
          nextMessage: (timeoutMs = 3000) => {
            if (received.length > 0) return Promise.resolve(received.shift());
            return new Promise((res, rej) => {
              const t = setTimeout(() => rej(new Error('WS message timeout')), timeoutMs);
              waiters.push((m) => { clearTimeout(t); res(m); });
            });
          },
          close: () => socket.destroy(),
        });
      } else {
        decoder.push(chunk);
      }
    });

    socket.on('error', (err) => {
      if (!upgraded) reject(err);
    });
  });
}
