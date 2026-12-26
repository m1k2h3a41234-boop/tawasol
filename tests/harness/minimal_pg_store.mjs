import crypto from 'node:crypto';

// ============================================================================
// Minimal PostgreSQL Schema Emulator (STRICTLY 4 tables — ZERO messages/chats!)
// Mirrors server/migrations/001_init.sql & server/internal/keys/store.go
// ============================================================================
export class MinimalPostgresStore {
  constructor() {
    // ONLY these 4 tables are permitted (SRS Section 7.1 & Section 11 Audit #3)
    this.tables = {
      users: new Map(),                 // user_id -> { user_id, phone_hash, username, unidentified_access_key_hash, device_list_version, created_at, last_active_day }
      devices: new Map(),               // `${user_id}:${device_id}` -> device row
      one_time_pre_keys: new Map(),     // `${user_id}:${device_id}` -> Map(key_id -> public_key_b64)
      one_time_kyber_pre_keys: new Map(), // `${user_id}:${device_id}` -> Map(key_id -> { public_key_b64, signature_b64 })
    };
    this.writeCount = 0;
  }

  getTableNames() {
    return Object.keys(this.tables).sort();
  }

  registerOrAddDevice(input) {
    if (!input.phone_hash && !input.username) {
      throw new Error('chk_user_identifier violated');
    }
    let user = this.tables.users.get(input.user_id);
    if (!user) {
      user = {
        user_id: input.user_id,
        phone_hash: input.phone_hash || null,
        username: input.username || null,
        owner_sign_pub_b64: input.identity_sign_pub_b64 || null,
        unidentified_access_key_hash: Buffer.from(input.unidentified_access_key_hash_b64, 'base64'),
        device_list_version: 1,
        created_at: new Date().toISOString(),
        last_active_day: new Date().toISOString().slice(0, 10),
      };
      this.tables.users.set(input.user_id, user);
    } else {
      if (!user.owner_sign_pub_b64 && input.identity_sign_pub_b64) {
        user.owner_sign_pub_b64 = input.identity_sign_pub_b64;
      }
      if ((input.device_id || 1) === 1 && input.unidentified_access_key_hash_b64) {
        user.unidentified_access_key_hash = Buffer.from(input.unidentified_access_key_hash_b64, 'base64');
      }
      user.device_list_version += 1;
      user.last_active_day = new Date().toISOString().slice(0, 10);
    }

    const devKey = `${input.user_id}:${input.device_id}`;
    this.tables.devices.set(devKey, {
      device_id: input.device_id,
      user_id: input.user_id,
      registration_id: input.registration_id,
      identity_sign_pub_b64: input.identity_sign_pub_b64,
      identity_dh_pub_b64: input.identity_dh_pub_b64,
      signed_pre_key_id: input.signed_pre_key_id,
      signed_pre_key_pub_b64: input.signed_pre_key_pub_b64,
      signed_pre_key_sig_b64: input.signed_pre_key_sig_b64,
      kyber_last_resort_id: input.kyber_last_resort_id,
      kyber_last_resort_pub_b64: input.kyber_last_resort_pub_b64,
      kyber_last_resort_sig_b64: input.kyber_last_resort_sig_b64,
      push_token_encrypted: null,
      push_platform: null,
      refresh_token_hash: input.refresh_token_hash,
      token_version: 1,
      updated_at: new Date().toISOString(),
    });

    const otpkMap = this.tables.one_time_pre_keys.get(devKey) || new Map();
    for (const k of input.one_time_pre_keys || []) {
      otpkMap.set(k.key_id, k.public_key_b64);
    }
    this.tables.one_time_pre_keys.set(devKey, otpkMap);

    const kyberMap = this.tables.one_time_kyber_pre_keys.get(devKey) || new Map();
    for (const k of input.one_time_kyber_pre_keys || []) {
      kyberMap.set(k.key_id, { public_key_b64: k.public_key_b64, signature_b64: k.signature_b64 });
    }
    this.tables.one_time_kyber_pre_keys.set(devKey, kyberMap);
    this.writeCount++;
    return user.device_list_version;
  }

  // Atomic consumption: two concurrent callers NEVER get the same OTPK or Kyber Pre-Key!
  fetchAndConsumeBundles(targetUserId) {
    const user = this.tables.users.get(targetUserId);
    if (!user) return null;

    const devices = [];
    for (const dev of this.tables.devices.values()) {
      if (dev.user_id !== targetUserId) continue;
      const devKey = `${targetUserId}:${dev.device_id}`;
      const otpkMap = this.tables.one_time_pre_keys.get(devKey) || new Map();
      const kyberMap = this.tables.one_time_kyber_pre_keys.get(devKey) || new Map();

      let poppedOtpk = null;
      const firstOtpkKey = otpkMap.keys().next().value;
      if (firstOtpkKey !== undefined) {
        poppedOtpk = { key_id: firstOtpkKey, public_key_b64: otpkMap.get(firstOtpkKey) };
        otpkMap.delete(firstOtpkKey);
      }

      let poppedKyber = null;
      const firstKyberKey = kyberMap.keys().next().value;
      if (firstKyberKey !== undefined) {
        const entry = kyberMap.get(firstKyberKey);
        poppedKyber = { key_id: firstKyberKey, ...entry };
        kyberMap.delete(firstKyberKey);
      }

      devices.push({
        device_id: dev.device_id,
        registration_id: dev.registration_id,
        identity_sign_pub_b64: dev.identity_sign_pub_b64,
        identity_dh_pub_b64: dev.identity_dh_pub_b64,
        signed_pre_key_id: dev.signed_pre_key_id,
        signed_pre_key_pub_b64: dev.signed_pre_key_pub_b64,
        signed_pre_key_sig_b64: dev.signed_pre_key_sig_b64,
        kyber_last_resort_id: dev.kyber_last_resort_id,
        kyber_last_resort_pub_b64: dev.kyber_last_resort_pub_b64,
        kyber_last_resort_sig_b64: dev.kyber_last_resort_sig_b64,
        one_time_pre_key: poppedOtpk,
        one_time_kyber_pre_key: poppedKyber,
        _remaining_otpk: otpkMap.size,
        _remaining_kyber: kyberMap.size,
      });
    }
    this.writeCount++;
    return {
      user_id: targetUserId,
      device_list_version: user.device_list_version,
      devices,
    };
  }

  replenishPreKeys(userId, deviceId, { one_time_pre_keys = [], one_time_kyber_pre_keys = [], signed_pre_key }) {
    const devKey = `${userId}:${deviceId}`;
    const dev = this.tables.devices.get(devKey);
    if (!dev) throw new Error('device not found');
    if (signed_pre_key) {
      dev.signed_pre_key_id = signed_pre_key.id;
      dev.signed_pre_key_pub_b64 = signed_pre_key.pub_b64;
      dev.signed_pre_key_sig_b64 = signed_pre_key.sig_b64;
    }
    const otpkMap = this.tables.one_time_pre_keys.get(devKey) || new Map();
    for (const k of one_time_pre_keys) otpkMap.set(k.key_id, k.public_key_b64);
    this.tables.one_time_pre_keys.set(devKey, otpkMap);

    const kyberMap = this.tables.one_time_kyber_pre_keys.get(devKey) || new Map();
    for (const k of one_time_kyber_pre_keys) kyberMap.set(k.key_id, { public_key_b64: k.public_key_b64, signature_b64: k.signature_b64 });
    this.tables.one_time_kyber_pre_keys.set(devKey, kyberMap);
    this.writeCount++;
  }

  verifyDeliveryToken(targetUserId, expectedDevVersion, deliveryTokenBuf) {
    const user = this.tables.users.get(targetUserId);
    if (!user) return { ok: false, code: 403 };
    const h = crypto.createHash('sha256').update(deliveryTokenBuf).digest();
    if (h.length !== user.unidentified_access_key_hash.length || !crypto.timingSafeEqual(h, user.unidentified_access_key_hash)) {
      return { ok: false, code: 403 };
    }
    if (expectedDevVersion && expectedDevVersion !== user.device_list_version) {
      return { ok: false, code: 409, current_device_version: user.device_list_version };
    }
    return { ok: true, current_device_version: user.device_list_version };
  }

  rotateRefreshToken(userId, deviceId, oldHashHex, newHashHex) {
    const dev = this.tables.devices.get(`${userId}:${deviceId}`);
    if (!dev || dev.refresh_token_hash !== oldHashHex) return false;
    dev.refresh_token_hash = newHashHex;
    return true;
  }

  updatePushToken(userId, deviceId, encToken, platform) {
    const dev = this.tables.devices.get(`${userId}:${deviceId}`);
    if (!dev) return false;
    dev.push_token_encrypted = encToken;
    dev.push_platform = platform;
    return true;
  }

  listDeviceIds(userId) {
    const ids = [];
    for (const dev of this.tables.devices.values()) {
      if (dev.user_id === userId) ids.push(dev.device_id);
    }
    return ids;
  }

  getDevice(userId, deviceId) {
    return this.tables.devices.get(`${userId}:${deviceId}`) || null;
  }

  deleteAccount(userId) {
    const devIds = this.listDeviceIds(userId);
    for (const id of devIds) {
      const k = `${userId}:${id}`;
      this.tables.devices.delete(k);
      this.tables.one_time_pre_keys.delete(k);
      this.tables.one_time_kyber_pre_keys.delete(k);
    }
    this.tables.users.delete(userId);
    this.writeCount++;
    return devIds;
  }
}
