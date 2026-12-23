import crypto from 'node:crypto';

// ============================================================================
// REAL Post-Quantum Cryptographic Engine (Node.js v24 + OpenSSL 3.5.7)
// Implements SRS Section 4.1 & 4.2 + Audit Fixes V-01..V-15:
//   - PQXDH (4x X25519 ECDH + FIPS-203 ML-KEM-1024)
//   - Triple Ratchet (Double Ratchet + SPQR ML-KEM-1024)
//   - AES-256-CBC + HMAC-SHA256 + HKDF-SHA256 (Signal wire standard)
//   - Sealed Sender (Unidentified Delivery + Ed25519 Server Cert verification)
//   - Sender Keys + Signed Group State Epochs (V-08)
//   - Chunked AEAD AES-256-GCM (64KB chunks, XOR nonce, AAD anti-reorder/truncation, SHA-256; V-10)
//   - Safety Numbers (60-digit + QR, 5200-iter SHA-512)
//   - Local Encrypted Backup (Argon2id + AES-256-GCM with AAD-bound KDF params; V-13)
//   - Per-Address Mutex (Sec 4.2 Rule #2)
// ============================================================================

export const MAX_SKIPPED_MESSAGE_KEYS = 1000; // SRS Section 9 DoS limit
export const CHUNK_SIZE_BYTES = 64 * 1024;    // 64 KB Chunked AEAD (V-10)
export const MAX_MEDIA_BYTES = 100 * 1024 * 1024; // 100 MB (Sec 8.3 & 9)
export const MAX_WS_PAYLOAD_BYTES = 64 * 1024;    // 64 KB (Sec 8.3 & 9)

// ============================================================================
// Per-Address Mutex (SRS Section 4.2 Rule #2: Serialize per (user_id, device_id))
// ============================================================================
export class AddressMutex {
  constructor() {
    this._chains = new Map();
    this._active = new Map();
    this.maxObservedConcurrency = 0;
  }

  async runExclusive(addressKey, fn) {
    const prev = this._chains.get(addressKey) || Promise.resolve();
    let release;
    const next = new Promise((res) => { release = res; });
    const queued = prev.then(() => next);
    this._chains.set(addressKey, queued);

    await prev;
    const cur = (this._active.get(addressKey) || 0) + 1;
    this._active.set(addressKey, cur);
    if (cur > this.maxObservedConcurrency) {
      this.maxObservedConcurrency = cur;
    }
    try {
      return await fn();
    } finally {
      this._active.set(addressKey, (this._active.get(addressKey) || 1) - 1);
      release();
      if (this._chains.get(addressKey) === queued) {
        this._chains.delete(addressKey);
      }
    }
  }
}

// ============================================================================
// Low-level Crypto Helpers (OpenSSL 3.5.7 native)
// ============================================================================
export function hkdfSha256(ikm, salt, info, length = 32) {
  return Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt || Buffer.alloc(32, 0), Buffer.from(info, 'utf8'), length)
  );
}

export function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

export function constantTimeEqual(a, b) {
  const ba = Buffer.isBuffer(a) ? a : Buffer.from(a);
  const bb = Buffer.isBuffer(b) ? b : Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function generateX25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    publicKey,
    privateKey,
    publicKeyDer: publicKey.export({ type: 'spki', format: 'der' }),
    privateKeyDer: privateKey.export({ type: 'pkcs8', format: 'der' }),
  };
}

export function importX25519Public(der) {
  return crypto.createPublicKey({ key: Buffer.from(der), type: 'spki', format: 'der' });
}

export function importX25519Private(der) {
  return crypto.createPrivateKey({ key: Buffer.from(der), type: 'pkcs8', format: 'der' });
}

export function x25519DH(privateKey, publicKey) {
  const priv = privateKey instanceof crypto.KeyObject ? privateKey : importX25519Private(privateKey);
  const pub = publicKey instanceof crypto.KeyObject ? publicKey : importX25519Public(publicKey);
  return crypto.diffieHellman({ privateKey: priv, publicKey: pub });
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey,
    privateKey,
    publicKeyDer: publicKey.export({ type: 'spki', format: 'der' }),
    privateKeyDer: privateKey.export({ type: 'pkcs8', format: 'der' }),
  };
}

export function ed25519Sign(privateKey, data) {
  const priv = privateKey instanceof crypto.KeyObject
    ? privateKey
    : crypto.createPrivateKey({ key: Buffer.from(privateKey), type: 'pkcs8', format: 'der' });
  return crypto.sign(null, Buffer.from(data), priv);
}

export function ed25519Verify(publicKey, data, signature) {
  const pub = publicKey instanceof crypto.KeyObject
    ? publicKey
    : crypto.createPublicKey({ key: Buffer.from(publicKey), type: 'spki', format: 'der' });
  return crypto.verify(null, Buffer.from(data), pub, Buffer.from(signature));
}

export function generateMlKem1024KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-1024');
  return {
    publicKey,
    privateKey,
    publicKeyDer: publicKey.export({ type: 'spki', format: 'der' }),
    privateKeyDer: privateKey.export({ type: 'pkcs8', format: 'der' }),
  };
}

export function mlKemEncapsulate(publicKeyDer) {
  const pub = publicKeyDer instanceof crypto.KeyObject
    ? publicKeyDer
    : crypto.createPublicKey({ key: Buffer.from(publicKeyDer), type: 'spki', format: 'der' });
  return crypto.encapsulate(pub); // { ciphertext, sharedKey }
}

export function mlKemDecapsulate(privateKeyDer, ciphertext) {
  const priv = privateKeyDer instanceof crypto.KeyObject
    ? privateKeyDer
    : crypto.createPrivateKey({ key: Buffer.from(privateKeyDer), type: 'pkcs8', format: 'der' });
  return crypto.decapsulate(priv, Buffer.from(ciphertext));
}

// ============================================================================
// Device Identity & Pre-Key Bundle Generation (FR-01, FR-04)
// ============================================================================
export function generateDeviceIdentity(userId, deviceId = 1, otpkCount = 100, kyberCount = 25) {
  const registrationId = crypto.randomInt(1, 0x3FFF);
  const identitySign = generateEd25519KeyPair();
  const identityDh = generateX25519KeyPair();

  const signedPreKeyId = 1;
  const signedPreKey = generateX25519KeyPair();
  const signedPreKeySig = ed25519Sign(identitySign.privateKey, signedPreKey.publicKeyDer);

  const kyberLastResortId = 1;
  const kyberLastResort = generateMlKem1024KeyPair();
  const kyberLastResortSig = ed25519Sign(identitySign.privateKey, kyberLastResort.publicKeyDer);

  const oneTimePreKeys = new Map();
  for (let i = 1; i <= otpkCount; i++) {
    oneTimePreKeys.set(i, generateX25519KeyPair());
  }

  const oneTimeKyberPreKeys = new Map();
  for (let i = 2; i < 2 + kyberCount; i++) {
    const kp = generateMlKem1024KeyPair();
    const sig = ed25519Sign(identitySign.privateKey, kp.publicKeyDer);
    oneTimeKyberPreKeys.set(i, { ...kp, signature: sig });
  }

  const unidentifiedAccessKey = crypto.randomBytes(32);

  return {
    userId,
    deviceId,
    registrationId,
    identitySign,
    identityDh,
    signedPreKeyId,
    signedPreKey,
    signedPreKeySig,
    kyberLastResortId,
    kyberLastResort,
    kyberLastResortSig,
    oneTimePreKeys,
    oneTimeKyberPreKeys,
    usedKyberPreKeys: new Set(),
    unidentifiedAccessKey,
    unidentifiedAccessKeyHash: sha256(unidentifiedAccessKey),
    publicIdentityBlob: Buffer.concat([identitySign.publicKeyDer, identityDh.publicKeyDer]),
  };
}

export function exportPublicRegistrationBundle(identity) {
  return {
    device_id: identity.deviceId,
    registration_id: identity.registrationId,
    identity_sign_pub_b64: identity.identitySign.publicKeyDer.toString('base64'),
    identity_dh_pub_b64: identity.identityDh.publicKeyDer.toString('base64'),
    signed_pre_key_id: identity.signedPreKeyId,
    signed_pre_key_pub_b64: identity.signedPreKey.publicKeyDer.toString('base64'),
    signed_pre_key_sig_b64: identity.signedPreKeySig.toString('base64'),
    kyber_last_resort_id: identity.kyberLastResortId,
    kyber_last_resort_pub_b64: identity.kyberLastResort.publicKeyDer.toString('base64'),
    kyber_last_resort_sig_b64: identity.kyberLastResortSig.toString('base64'),
    unidentified_access_key_hash_b64: identity.unidentifiedAccessKeyHash.toString('base64'),
    one_time_pre_keys: Array.from(identity.oneTimePreKeys.entries()).map(([key_id, kp]) => ({
      key_id,
      public_key_b64: kp.publicKeyDer.toString('base64'),
    })),
    one_time_kyber_pre_keys: Array.from(identity.oneTimeKyberPreKeys.entries()).map(([key_id, kp]) => ({
      key_id,
      public_key_b64: kp.publicKeyDer.toString('base64'),
      signature_b64: kp.signature.toString('base64'),
    })),
  };
}

// ============================================================================
// PQXDH Handshake (4x X25519 + ML-KEM-1024, Fail-Closed Signature Check)
// ============================================================================
export function pqxdhInitiate(aliceIdentity, bobBundle) {
  const bobSignPub = Buffer.from(bobBundle.identity_sign_pub_b64, 'base64');
  const bobDhPub = Buffer.from(bobBundle.identity_dh_pub_b64, 'base64');
  const bobSpkPub = Buffer.from(bobBundle.signed_pre_key_pub_b64, 'base64');
  const bobSpkSig = Buffer.from(bobBundle.signed_pre_key_sig_b64, 'base64');

  // Fail-Closed verification of Signed Pre-Key signature
  if (!ed25519Verify(bobSignPub, bobSpkPub, bobSpkSig)) {
    throw new Error('SECURITY_FAIL_CLOSED: Invalid Signed Pre-Key signature');
  }

  // Choose One-Time Kyber Pre-Key if available, else fall back to Kyber Last-Resort (Sec 9)
  const useOneTimeKyber = Boolean(bobBundle.one_time_kyber_pre_key);
  const kyberTarget = useOneTimeKyber
    ? bobBundle.one_time_kyber_pre_key
    : {
        key_id: bobBundle.kyber_last_resort_id,
        public_key_b64: bobBundle.kyber_last_resort_pub_b64,
        signature_b64: bobBundle.kyber_last_resort_sig_b64,
      };
  const kyberPub = Buffer.from(kyberTarget.public_key_b64, 'base64');
  const kyberSig = Buffer.from(kyberTarget.signature_b64, 'base64');

  // Fail-Closed verification of ML-KEM Pre-Key signature
  if (!ed25519Verify(bobSignPub, kyberPub, kyberSig)) {
    throw new Error('SECURITY_FAIL_CLOSED: Invalid ML-KEM Kyber Pre-Key signature');
  }

  const ephemeral = generateX25519KeyPair();
  const dh1 = x25519DH(aliceIdentity.identityDh.privateKey, bobSpkPub);
  const dh2 = x25519DH(ephemeral.privateKey, bobDhPub);
  const dh3 = x25519DH(ephemeral.privateKey, bobSpkPub);

  const dhParts = [Buffer.alloc(32, 0xFF), dh1, dh2, dh3];
  let usedOtpkId = null;
  if (bobBundle.one_time_pre_key) {
    usedOtpkId = bobBundle.one_time_pre_key.key_id;
    const bobOtpkPub = Buffer.from(bobBundle.one_time_pre_key.public_key_b64, 'base64');
    dhParts.push(x25519DH(ephemeral.privateKey, bobOtpkPub));
  }

  // Real FIPS-203 ML-KEM-1024 Encapsulation
  const { ciphertext: kemCiphertext, sharedKey: kemSharedSecret } = mlKemEncapsulate(kyberPub);
  dhParts.push(kemSharedSecret);

  const sharedSecret = hkdfSha256(
    Buffer.concat(dhParts),
    Buffer.alloc(32, 0x00),
    'PQXDH_CURVE25519_MLKEM1024_SHA256_V1',
    32
  );

  // Associated Data binds both identities
  const ad = Buffer.concat([
    aliceIdentity.identitySign.publicKeyDer,
    aliceIdentity.identityDh.publicKeyDer,
    bobSignPub,
    bobDhPub,
  ]);

  const bobKyberLastResortPub = Buffer.from(bobBundle.kyber_last_resort_pub_b64, 'base64');

  // Create Alice's initial Triple Ratchet session
  // Note: SPQR initial target uses kyber_last_resort_pub because One-Time Kyber Pre-Key is deleted upon PQXDH
  const session = TripleRatchetSession.initInitiator({
    rootKey: sharedSecret,
    remoteDhPubDer: bobSpkPub,
    remoteSpqrKemPubDer: bobKyberLastResortPub,
    associatedData: ad,
    remoteIdentityPub: Buffer.concat([bobSignPub, bobDhPub]),
  });

  return {
    session,
    preKeyHeader: {
      alice_identity_sign_pub_b64: aliceIdentity.identitySign.publicKeyDer.toString('base64'),
      alice_identity_dh_pub_b64: aliceIdentity.identityDh.publicKeyDer.toString('base64'),
      alice_ephemeral_pub_b64: ephemeral.publicKeyDer.toString('base64'),
      used_signed_pre_key_id: bobBundle.signed_pre_key_id,
      used_one_time_pre_key_id: usedOtpkId,
      used_kyber_pre_key_id: kyberTarget.key_id,
      used_kyber_is_last_resort: !useOneTimeKyber,
      kem_ciphertext_b64: kemCiphertext.toString('base64'),
    },
  };
}

export function pqxdhRespond(bobIdentity, preKeyHeader, durableCommitHook = null) {
  const aliceSignPub = Buffer.from(preKeyHeader.alice_identity_sign_pub_b64, 'base64');
  const aliceDhPub = Buffer.from(preKeyHeader.alice_identity_dh_pub_b64, 'base64');
  const aliceEphPub = Buffer.from(preKeyHeader.alice_ephemeral_pub_b64, 'base64');
  const kemCiphertext = Buffer.from(preKeyHeader.kem_ciphertext_b64, 'base64');

  const dh1 = x25519DH(bobIdentity.signedPreKey.privateKey, aliceDhPub);
  const dh2 = x25519DH(bobIdentity.identityDh.privateKey, aliceEphPub);
  const dh3 = x25519DH(bobIdentity.signedPreKey.privateKey, aliceEphPub);

  const dhParts = [Buffer.alloc(32, 0xFF), dh1, dh2, dh3];
  const consumed = { otpkId: null, kyberId: null };

  if (preKeyHeader.used_one_time_pre_key_id !== null && preKeyHeader.used_one_time_pre_key_id !== undefined) {
    const otpk = bobIdentity.oneTimePreKeys.get(preKeyHeader.used_one_time_pre_key_id);
    if (!otpk) {
      throw new Error('SECURITY_FAIL_CLOSED: Referenced One-Time Pre-Key already consumed or missing');
    }
    dhParts.push(x25519DH(otpk.privateKey, aliceEphPub));
    consumed.otpkId = preKeyHeader.used_one_time_pre_key_id;
  }

  let kyberPriv;
  if (preKeyHeader.used_kyber_is_last_resort) {
    kyberPriv = bobIdentity.kyberLastResort.privateKey;
  } else {
    const kyberId = preKeyHeader.used_kyber_pre_key_id;
    if (bobIdentity.usedKyberPreKeys.has(kyberId)) {
      throw new Error('SECURITY_FAIL_CLOSED: One-Time Kyber Pre-Key replay detected');
    }
    const kyberKp = bobIdentity.oneTimeKyberPreKeys.get(kyberId);
    if (!kyberKp) {
      throw new Error('SECURITY_FAIL_CLOSED: Referenced One-Time Kyber Pre-Key missing');
    }
    kyberPriv = kyberKp.privateKey;
    consumed.kyberId = kyberId;
  }

  // Real FIPS-203 ML-KEM-1024 Decapsulation
  const kemSharedSecret = mlKemDecapsulate(kyberPriv, kemCiphertext);
  dhParts.push(kemSharedSecret);

  const sharedSecret = hkdfSha256(
    Buffer.concat(dhParts),
    Buffer.alloc(32, 0x00),
    'PQXDH_CURVE25519_MLKEM1024_SHA256_V1',
    32
  );

  const ad = Buffer.concat([
    aliceSignPub,
    aliceDhPub,
    bobIdentity.identitySign.publicKeyDer,
    bobIdentity.identityDh.publicKeyDer,
  ]);

  // SRS Sec 4.2 Rule #1: Durable before release -> removePreKey & markKyberPreKeyUsed!
  if (consumed.otpkId !== null) {
    bobIdentity.oneTimePreKeys.delete(consumed.otpkId);
  }
  if (consumed.kyberId !== null) {
    bobIdentity.usedKyberPreKeys.add(consumed.kyberId);
    bobIdentity.oneTimeKyberPreKeys.delete(consumed.kyberId);
  }
  if (durableCommitHook) {
    durableCommitHook(consumed);
  }

  return TripleRatchetSession.initResponder({
    rootKey: sharedSecret,
    localDhKeyPair: bobIdentity.signedPreKey,
    localSpqrKemKeyPair: bobIdentity.kyberLastResort,
    associatedData: ad,
    remoteIdentityPub: Buffer.concat([aliceSignPub, aliceDhPub]),
  });
}

// ============================================================================
// Triple Ratchet (Double Ratchet + SPQR ML-KEM-1024)
// Signal Cipher: AES-256-CBC + HMAC-SHA256 + HKDF-SHA256 (SRS Section 4.1)
// ============================================================================
function kdfRoot(rootKey, dhOut, pqSecret = null) {
  const ikm = pqSecret ? Buffer.concat([dhOut, pqSecret]) : dhOut;
  const derived = hkdfSha256(ikm, rootKey, 'TRIPLE_RATCHET_ROOT_KDF_V1', 64);
  return {
    rootKey: derived.subarray(0, 32),
    chainKey: derived.subarray(32, 64),
  };
}

function kdfChain(chainKey) {
  const messageKey = hmacSha256(chainKey, Buffer.from([0x01]));
  const nextChainKey = hmacSha256(chainKey, Buffer.from([0x02]));
  return { messageKey, nextChainKey };
}

function signalEncryptWithMessageKey(messageKey, plaintext, ad) {
  const material = hkdfSha256(messageKey, Buffer.alloc(32, 0), 'SIGNAL_MSG_KEYS_AES256CBC_HMAC', 80);
  const encKey = material.subarray(0, 32);
  const macKey = material.subarray(32, 64);
  const iv = material.subarray(64, 80);

  const cipher = crypto.createCipheriv('aes-256-cbc', encKey, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  const mac = hmacSha256(macKey, Buffer.concat([ad, iv, ct]));
  return { ciphertext: ct, mac };
}

function signalDecryptWithMessageKey(messageKey, ciphertext, mac, ad) {
  const material = hkdfSha256(messageKey, Buffer.alloc(32, 0), 'SIGNAL_MSG_KEYS_AES256CBC_HMAC', 80);
  const encKey = material.subarray(0, 32);
  const macKey = material.subarray(32, 64);
  const iv = material.subarray(64, 80);

  const expectedMac = hmacSha256(macKey, Buffer.concat([ad, iv, ciphertext]));
  if (!constantTimeEqual(expectedMac, mac)) {
    throw new Error('SECURITY_FAIL_CLOSED: Signal HMAC-SHA256 authentication failed');
  }

  const decipher = crypto.createDecipheriv('aes-256-cbc', encKey, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export class TripleRatchetSession {
  constructor(state) {
    Object.assign(this, state);
  }

  static initInitiator({ rootKey, remoteDhPubDer, remoteSpqrKemPubDer, associatedData, remoteIdentityPub }) {
    const dhs = generateX25519KeyPair();
    const localSpqrKem = generateMlKem1024KeyPair();
    const dhOut = x25519DH(dhs.privateKey, remoteDhPubDer);
    const { ciphertext: spqrCt, sharedKey: spqrSs } = mlKemEncapsulate(remoteSpqrKemPubDer);
    const { rootKey: rk, chainKey: cks } = kdfRoot(rootKey, dhOut, spqrSs);

    return new TripleRatchetSession({
      rk,
      dhs,
      dhrPubDer: Buffer.from(remoteDhPubDer),
      cks,
      ckr: null,
      ns: 0,
      nr: 0,
      pn: 0,
      spqrEpoch: 1,
      localSpqrKem,
      remoteSpqrKemPubDer: Buffer.from(remoteSpqrKemPubDer),
      pendingSpqrCt: spqrCt, // Sent with first batch until remote ratchets
      skippedKeys: new Map(), // key: `${dhPubHex}:${n}` -> Buffer(32)
      associatedData: Buffer.from(associatedData),
      remoteIdentityPub: Buffer.from(remoteIdentityPub),
    });
  }

  static initResponder({ rootKey, localDhKeyPair, localSpqrKemKeyPair, associatedData, remoteIdentityPub }) {
    return new TripleRatchetSession({
      rk: Buffer.from(rootKey),
      dhs: localDhKeyPair,
      dhrPubDer: null,
      cks: null,
      ckr: null,
      ns: 0,
      nr: 0,
      pn: 0,
      spqrEpoch: 0,
      localSpqrKem: localSpqrKemKeyPair,
      remoteSpqrKemPubDer: null,
      pendingSpqrCt: null,
      skippedKeys: new Map(),
      associatedData: Buffer.from(associatedData),
      remoteIdentityPub: Buffer.from(remoteIdentityPub),
    });
  }

  encrypt(plaintextBuf, preKeyHeader = null) {
    if (!this.cks) {
      throw new Error('Session sending chain not initialized');
    }
    const { messageKey, nextChainKey } = kdfChain(this.cks);
    this.cks = nextChainKey;

    const header = {
      dh_pub_b64: this.dhs.publicKeyDer.toString('base64'),
      pn: this.pn,
      n: this.ns,
      spqr_epoch: this.spqrEpoch,
      spqr_kem_pub_b64: this.localSpqrKem.publicKeyDer.toString('base64'),
      spqr_kem_ct_b64: this.pendingSpqrCt ? this.pendingSpqrCt.toString('base64') : null,
      pre_key_header: preKeyHeader,
    };
    this.ns += 1;

    const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');
    const ad = Buffer.concat([this.associatedData, headerBytes]);
    const { ciphertext, mac } = signalEncryptWithMessageKey(messageKey, plaintextBuf, ad);

    return {
      header,
      ciphertext_b64: ciphertext.toString('base64'),
      mac_b64: mac.toString('base64'),
    };
  }

  _skipMessageKeys(until) {
    if (this.nr + MAX_SKIPPED_MESSAGE_KEYS < until) {
      throw new Error(`SECURITY_FAIL_CLOSED: Exceeded max skipped message keys (${MAX_SKIPPED_MESSAGE_KEYS})`);
    }
    if (this.ckr) {
      const dhHex = this.dhrPubDer.toString('hex');
      while (this.nr < until) {
        if (this.skippedKeys.size >= MAX_SKIPPED_MESSAGE_KEYS) {
          throw new Error(`SECURITY_FAIL_CLOSED: Skipped message key store full (${MAX_SKIPPED_MESSAGE_KEYS})`);
        }
        const { messageKey, nextChainKey } = kdfChain(this.ckr);
        this.ckr = nextChainKey;
        this.skippedKeys.set(`${dhHex}:${this.nr}`, messageKey);
        this.nr += 1;
      }
    }
  }

  _dhAndSpqrRatchet(header) {
    this.pn = this.ns;
    this.ns = 0;
    this.nr = 0;
    this.dhrPubDer = Buffer.from(header.dh_pub_b64, 'base64');

    let incomingPqSecret = null;
    if (header.spqr_kem_ct_b64) {
      incomingPqSecret = mlKemDecapsulate(
        this.localSpqrKem.privateKey,
        Buffer.from(header.spqr_kem_ct_b64, 'base64')
      );
    }

    const dhRecv = x25519DH(this.dhs.privateKey, this.dhrPubDer);
    const recvStep = kdfRoot(this.rk, dhRecv, incomingPqSecret);
    this.rk = recvStep.rootKey;
    this.ckr = recvStep.chainKey;

    // Rotate own DH + SPQR ML-KEM-1024 keypair for Post-Compromise Security (PCS)
    this.dhs = generateX25519KeyPair();
    this.remoteSpqrKemPubDer = header.spqr_kem_pub_b64
      ? Buffer.from(header.spqr_kem_pub_b64, 'base64')
      : this.remoteSpqrKemPubDer;
    this.localSpqrKem = generateMlKem1024KeyPair();
    this.spqrEpoch += 1;

    let outgoingPqSecret = null;
    if (this.remoteSpqrKemPubDer) {
      const { ciphertext, sharedKey } = mlKemEncapsulate(this.remoteSpqrKemPubDer);
      this.pendingSpqrCt = ciphertext;
      outgoingPqSecret = sharedKey;
    }

    const dhSend = x25519DH(this.dhs.privateKey, this.dhrPubDer);
    const sendStep = kdfRoot(this.rk, dhSend, outgoingPqSecret);
    this.rk = sendStep.rootKey;
    this.cks = sendStep.chainKey;
  }

  decrypt(packet) {
    const header = packet.header;
    const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');
    const ad = Buffer.concat([this.associatedData, headerBytes]);
    const ct = Buffer.from(packet.ciphertext_b64, 'base64');
    const mac = Buffer.from(packet.mac_b64, 'base64');

    const incomingDhDer = Buffer.from(header.dh_pub_b64, 'base64');
    const skippedKeyId = `${incomingDhDer.toString('hex')}:${header.n}`;

    // 1. Check skipped message keys (out-of-order delivery)
    if (this.skippedKeys.has(skippedKeyId)) {
      const mk = this.skippedKeys.get(skippedKeyId);
      const pt = signalDecryptWithMessageKey(mk, ct, mac, ad);
      this.skippedKeys.delete(skippedKeyId);
      return pt;
    }

    // Snapshot state so Fail-Closed MAC failure never corrupts session state!
    const snap = this.serialize();
    try {
      // 2. Perform DH + SPQR Ratchet if sender rotated DH public key
      if (!this.dhrPubDer || !constantTimeEqual(incomingDhDer, this.dhrPubDer)) {
        this._skipMessageKeys(header.pn);
        this._dhAndSpqrRatchet(header);
      }
      this._skipMessageKeys(header.n);

      const { messageKey, nextChainKey } = kdfChain(this.ckr);
      this.ckr = nextChainKey;
      this.nr += 1;

      return signalDecryptWithMessageKey(messageKey, ct, mac, ad);
    } catch (err) {
      // Roll back session state on decryption/HMAC failure (Fail-Closed!)
      Object.assign(this, TripleRatchetSession.deserialize(snap));
      throw err;
    }
  }

  serialize() {
    return JSON.stringify({
      rk: this.rk.toString('base64'),
      dhsPub: this.dhs.publicKeyDer.toString('base64'),
      dhsPriv: this.dhs.privateKeyDer.toString('base64'),
      dhrPub: this.dhrPubDer ? this.dhrPubDer.toString('base64') : null,
      cks: this.cks ? this.cks.toString('base64') : null,
      ckr: this.ckr ? this.ckr.toString('base64') : null,
      ns: this.ns,
      nr: this.nr,
      pn: this.pn,
      spqrEpoch: this.spqrEpoch,
      localSpqrPub: this.localSpqrKem.publicKeyDer.toString('base64'),
      localSpqrPriv: this.localSpqrKem.privateKeyDer.toString('base64'),
      remoteSpqrPub: this.remoteSpqrKemPubDer ? this.remoteSpqrKemPubDer.toString('base64') : null,
      pendingSpqrCt: this.pendingSpqrCt ? this.pendingSpqrCt.toString('base64') : null,
      skippedKeys: Array.from(this.skippedKeys.entries()).map(([k, v]) => [k, v.toString('base64')]),
      ad: this.associatedData.toString('base64'),
      remoteId: this.remoteIdentityPub.toString('base64'),
    });
  }

  static deserialize(jsonStr) {
    const o = JSON.parse(jsonStr);
    const dhsPubDer = Buffer.from(o.dhsPub, 'base64');
    const dhsPrivDer = Buffer.from(o.dhsPriv, 'base64');
    const localSpqrPubDer = Buffer.from(o.localSpqrPub, 'base64');
    const localSpqrPrivDer = Buffer.from(o.localSpqrPriv, 'base64');

    return new TripleRatchetSession({
      rk: Buffer.from(o.rk, 'base64'),
      dhs: {
        publicKey: importX25519Public(dhsPubDer),
        privateKey: importX25519Private(dhsPrivDer),
        publicKeyDer: dhsPubDer,
        privateKeyDer: dhsPrivDer,
      },
      dhrPubDer: o.dhrPub ? Buffer.from(o.dhrPub, 'base64') : null,
      cks: o.cks ? Buffer.from(o.cks, 'base64') : null,
      ckr: o.ckr ? Buffer.from(o.ckr, 'base64') : null,
      ns: o.ns,
      nr: o.nr,
      pn: o.pn,
      spqrEpoch: o.spqrEpoch,
      localSpqrKem: {
        publicKey: crypto.createPublicKey({ key: localSpqrPubDer, type: 'spki', format: 'der' }),
        privateKey: crypto.createPrivateKey({ key: localSpqrPrivDer, type: 'pkcs8', format: 'der' }),
        publicKeyDer: localSpqrPubDer,
        privateKeyDer: localSpqrPrivDer,
      },
      remoteSpqrKemPubDer: o.remoteSpqrPub ? Buffer.from(o.remoteSpqrPub, 'base64') : null,
      pendingSpqrCt: o.pendingSpqrCt ? Buffer.from(o.pendingSpqrCt, 'base64') : null,
      skippedKeys: new Map(o.skippedKeys.map(([k, v]) => [k, Buffer.from(v, 'base64')])),
      associatedData: Buffer.from(o.ad, 'base64'),
      remoteIdentityPub: Buffer.from(o.remoteId, 'base64'),
    });
  }
}

// ============================================================================
// Sealed Sender (Unidentified Delivery) — SRS Sec 4.1 + Audit Fix V-01
// ============================================================================
export function issueSealedSenderCert(serverCaKeyPair, { userId, deviceId, identitySignPubDer, ttlMs = 86400000 }) {
  const payload = {
    sender_user_id: userId,
    sender_device_id: deviceId,
    sender_identity_sign_pub_b64: Buffer.from(identitySignPubDer).toString('base64'),
    expires_at_ms: Date.now() + ttlMs,
    cert_version: 1,
  };
  const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const signature = ed25519Sign(serverCaKeyPair.privateKey, payloadBytes);
  return {
    payload,
    signature_b64: signature.toString('base64'),
  };
}

export function sealEnvelope(recipientIdentityDhPubDer, senderCert, signalPacket) {
  const eph = generateX25519KeyPair();
  const shared = x25519DH(eph.privateKey, recipientIdentityDhPubDer);
  const key = hkdfSha256(shared, Buffer.alloc(32, 0), 'SEALED_SENDER_V1', 32);
  const nonce = crypto.randomBytes(12);

  const inner = Buffer.from(JSON.stringify({ cert: senderCert, packet: signalPacket }), 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(eph.publicKeyDer);
  const ct = Buffer.concat([cipher.update(inner), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.from(JSON.stringify({
    v: 1,
    eph_b64: eph.publicKeyDer.toString('base64'),
    nonce_b64: nonce.toString('base64'),
    tag_b64: tag.toString('base64'),
    ct_b64: ct.toString('base64'),
  }), 'utf8').toString('base64');
}

export function unsealEnvelope(recipientIdentityDhPriv, serverCaPubDer, sealedEnvelopeB64) {
  const env = JSON.parse(Buffer.from(sealedEnvelopeB64, 'base64').toString('utf8'));
  const ephPubDer = Buffer.from(env.eph_b64, 'base64');
  const nonce = Buffer.from(env.nonce_b64, 'base64');
  const tag = Buffer.from(env.tag_b64, 'base64');
  const ct = Buffer.from(env.ct_b64, 'base64');

  const shared = x25519DH(recipientIdentityDhPriv, ephPubDer);
  const key = hkdfSha256(shared, Buffer.alloc(32, 0), 'SEALED_SENDER_V1', 32);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(ephPubDer);
  decipher.setAuthTag(tag);
  const inner = JSON.parse(Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8'));

  // Verify Server CA Ed25519 signature + expiry (Fail-Closed!)
  const certPayloadBytes = Buffer.from(JSON.stringify(inner.cert.payload), 'utf8');
  const certSig = Buffer.from(inner.cert.signature_b64, 'base64');
  if (!ed25519Verify(serverCaPubDer, certPayloadBytes, certSig)) {
    throw new Error('SECURITY_FAIL_CLOSED: Forged Sealed Sender certificate');
  }
  if (Date.now() > inner.cert.payload.expires_at_ms) {
    throw new Error('SECURITY_FAIL_CLOSED: Expired Sealed Sender certificate');
  }
  return {
    senderUserId: inner.cert.payload.sender_user_id,
    senderDeviceId: inner.cert.payload.sender_device_id,
    senderIdentitySignPubDer: Buffer.from(inner.cert.payload.sender_identity_sign_pub_b64, 'base64'),
    packet: inner.packet,
  };
}

// ============================================================================
// Group Sender Keys + Signed Group Epochs (FR-07 + Audit Fix V-08)
// ============================================================================
export class GroupStateManager {
  constructor(groupId) {
    this.groupId = groupId;
    this.epoch = 0;
    this.stateHash = Buffer.alloc(32, 0);
    this.members = new Map(); // userId -> { identitySignPubDer, isAdmin }
    this.title = '';
  }

  createSignedUpdate(actorIdentity, { title, membersList, action, affectedUserId = null }) {
    const nextEpoch = this.epoch + 1;
    const body = {
      group_id: this.groupId,
      epoch: nextEpoch,
      title: title ?? this.title,
      members: membersList.map((m) => ({
        user_id: m.userId,
        identity_sign_pub_b64: Buffer.from(m.identitySignPubDer).toString('base64'),
        is_admin: Boolean(m.isAdmin),
      })),
      actor_user_id: actorIdentity.userId,
      action,
      affected_user_id: affectedUserId,
      prev_state_hash_b64: this.stateHash.toString('base64'),
    };
    const canonical = Buffer.from(JSON.stringify(body), 'utf8');
    const sig = ed25519Sign(actorIdentity.identitySign.privateKey, canonical);
    return { body, signature_b64: sig.toString('base64') };
  }

  applySignedUpdate(update) {
    const { body, signature_b64 } = update;
    if (body.group_id !== this.groupId) {
      throw new Error('SECURITY_FAIL_CLOSED: Group ID mismatch');
    }
    if (body.epoch !== this.epoch + 1) {
      throw new Error(`SECURITY_FAIL_CLOSED: Non-monotonic group epoch (got ${body.epoch}, expected ${this.epoch + 1})`);
    }
    if (!constantTimeEqual(Buffer.from(body.prev_state_hash_b64, 'base64'), this.stateHash)) {
      throw new Error('SECURITY_FAIL_CLOSED: Broken group state hash chain');
    }

    let actorPub;
    if (this.epoch === 0) {
      if (body.action !== 'CREATE') {
        throw new Error('SECURITY_FAIL_CLOSED: Epoch 1 must be CREATE');
      }
      const creator = body.members.find((m) => m.user_id === body.actor_user_id && m.is_admin);
      if (!creator) {
        throw new Error('SECURITY_FAIL_CLOSED: Creator must be admin');
      }
      actorPub = Buffer.from(creator.identity_sign_pub_b64, 'base64');
    } else {
      const existingActor = this.members.get(body.actor_user_id);
      if (!existingActor) {
        throw new Error('SECURITY_FAIL_CLOSED: Actor is not a group member');
      }
      if (body.action !== 'LEAVE' && !existingActor.isAdmin) {
        throw new Error('SECURITY_FAIL_CLOSED: Non-admin attempted privileged group mutation');
      }
      actorPub = existingActor.identitySignPubDer;
    }

    const canonical = Buffer.from(JSON.stringify(body), 'utf8');
    if (!ed25519Verify(actorPub, canonical, Buffer.from(signature_b64, 'base64'))) {
      throw new Error('SECURITY_FAIL_CLOSED: Invalid admin signature on group state update');
    }

    this.epoch = body.epoch;
    this.title = body.title;
    this.stateHash = sha256(canonical);
    this.members = new Map(
      body.members.map((m) => [
        m.user_id,
        {
          identitySignPubDer: Buffer.from(m.identity_sign_pub_b64, 'base64'),
          isAdmin: m.is_admin,
        },
      ])
    );
  }

  isMember(userId) {
    return this.members.has(userId);
  }
}

export class SenderKeyState {
  constructor({ groupId, groupEpoch, senderId, keyId, chainKey, signingKeyPair, iteration = 0 }) {
    this.groupId = groupId;
    this.groupEpoch = groupEpoch;
    this.senderId = senderId;
    this.keyId = keyId;
    this.chainKey = Buffer.from(chainKey);
    this.signingKeyPair = signingKeyPair; // { publicKeyDer, privateKey? }
    this.iteration = iteration;
  }

  static create(groupId, groupEpoch, senderId) {
    return new SenderKeyState({
      groupId,
      groupEpoch,
      senderId,
      keyId: crypto.randomInt(1, 0x7FFFFFFF),
      chainKey: crypto.randomBytes(32),
      signingKeyPair: generateEd25519KeyPair(),
      iteration: 0,
    });
  }

  exportDistribution() {
    return {
      group_id: this.groupId,
      group_epoch: this.groupEpoch,
      sender_id: this.senderId,
      key_id: this.keyId,
      iteration: this.iteration,
      chain_key_b64: this.chainKey.toString('base64'),
      signing_pub_b64: this.signingKeyPair.publicKeyDer.toString('base64'),
    };
  }

  static fromDistribution(dist) {
    return new SenderKeyState({
      groupId: dist.group_id,
      groupEpoch: dist.group_epoch,
      senderId: dist.sender_id,
      keyId: dist.key_id,
      iteration: dist.iteration,
      chainKey: Buffer.from(dist.chain_key_b64, 'base64'),
      signingKeyPair: { publicKeyDer: Buffer.from(dist.signing_pub_b64, 'base64') },
    });
  }

  encrypt(plaintextBuf) {
    const { messageKey, nextChainKey } = kdfChain(this.chainKey);
    const iter = this.iteration;
    this.chainKey = nextChainKey;
    this.iteration += 1;

    const header = {
      group_id: this.groupId,
      group_epoch: this.groupEpoch,
      sender_id: this.senderId,
      key_id: this.keyId,
      iteration: iter,
    };
    const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');
    const { ciphertext, mac } = signalEncryptWithMessageKey(messageKey, plaintextBuf, headerBytes);
    const sig = ed25519Sign(this.signingKeyPair.privateKey, Buffer.concat([headerBytes, ciphertext, mac]));
    return {
      header,
      ciphertext_b64: ciphertext.toString('base64'),
      mac_b64: mac.toString('base64'),
      sig_b64: sig.toString('base64'),
    };
  }

  decrypt(packet, groupStateManager) {
    const h = packet.header;
    if (groupStateManager) {
      if (h.group_epoch !== groupStateManager.epoch) {
        throw new Error('SECURITY_FAIL_CLOSED: Group epoch mismatch for Sender Key message');
      }
      if (!groupStateManager.isMember(h.sender_id)) {
        throw new Error('SECURITY_FAIL_CLOSED: Sender is not a member of current group epoch');
      }
    }
    if (h.key_id !== this.keyId || h.group_epoch !== this.groupEpoch) {
      throw new Error('SECURITY_FAIL_CLOSED: Sender Key ID/Epoch mismatch (key rotated)');
    }
    if (h.iteration < this.iteration) {
      throw new Error('SECURITY_FAIL_CLOSED: Sender Key replay detected');
    }

    const headerBytes = Buffer.from(JSON.stringify(h), 'utf8');
    const ct = Buffer.from(packet.ciphertext_b64, 'base64');
    const mac = Buffer.from(packet.mac_b64, 'base64');
    const sig = Buffer.from(packet.sig_b64, 'base64');

    if (!ed25519Verify(this.signingKeyPair.publicKeyDer, Buffer.concat([headerBytes, ct, mac]), sig)) {
      throw new Error('SECURITY_FAIL_CLOSED: Invalid Sender Key Ed25519 signature');
    }

    let ck = this.chainKey;
    let it = this.iteration;
    let mk;
    while (it <= h.iteration) {
      const step = kdfChain(ck);
      mk = step.messageKey;
      ck = step.nextChainKey;
      it += 1;
    }
    const pt = signalDecryptWithMessageKey(mk, ct, mac, headerBytes);
    this.chainKey = ck;
    this.iteration = it;
    return pt;
  }
}

// ============================================================================
// Chunked AEAD Media Encryption (64KB chunks, XOR Nonce, AAD, SHA-256; V-10)
// ============================================================================
function deriveChunkNonce(baseNonce12, chunkIndex) {
  const nonce = Buffer.from(baseNonce12);
  const idxBuf = Buffer.alloc(12, 0);
  idxBuf.writeUInt32BE(Math.floor(chunkIndex / 0x100000000), 4);
  idxBuf.writeUInt32BE(chunkIndex >>> 0, 8);
  for (let i = 0; i < 12; i++) nonce[i] ^= idxBuf[i];
  return nonce;
}

function buildChunkAad(mediaId, chunkIndex, isFinal) {
  const idx = Buffer.alloc(4);
  idx.writeUInt32BE(chunkIndex, 0);
  return Buffer.concat([
    Buffer.from('MEDIA_AEAD_V1|', 'utf8'),
    Buffer.from(mediaId, 'utf8'),
    idx,
    Buffer.from([isFinal ? 1 : 0]),
  ]);
}

export function encryptMediaChunked(mediaId, plaintextBuf, chunkSize = CHUNK_SIZE_BYTES) {
  const pt = Buffer.from(plaintextBuf);
  if (pt.length > MAX_MEDIA_BYTES) {
    throw new Error('PAYLOAD_TOO_LARGE: Media exceeds 100 MB limit');
  }
  const key = crypto.randomBytes(32);
  const baseNonce = crypto.randomBytes(12);
  const totalChunks = Math.max(1, Math.ceil(pt.length / chunkSize));
  const outChunks = [];

  for (let i = 0; i < totalChunks; i++) {
    const slice = pt.subarray(i * chunkSize, Math.min(pt.length, (i + 1) * chunkSize));
    const isFinal = i === totalChunks - 1;
    const nonce = deriveChunkNonce(baseNonce, i);
    const aad = buildChunkAad(mediaId, i, isFinal);

    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(slice), cipher.final()]);
    const tag = cipher.getAuthTag();

    // Frame: uint32_be(ct.length) || ct || tag(16)
    const lenPrefix = Buffer.alloc(4);
    lenPrefix.writeUInt32BE(ct.length, 0);
    outChunks.push(lenPrefix, ct, tag);
  }

  const ciphertextBlob = Buffer.concat(outChunks);
  const ciphertextSha256 = sha256(ciphertextBlob);
  return {
    key,
    baseNonce,
    ciphertextBlob,
    ciphertextSha256,
    chunkSize,
    totalChunks,
  };
}

export function decryptMediaChunked(mediaId, ciphertextBlob, { key, baseNonce, expectedSha256 }) {
  const blob = Buffer.from(ciphertextBlob);
  const actualSha = sha256(blob);
  if (!constantTimeEqual(actualSha, expectedSha256)) {
    throw new Error('SECURITY_FAIL_CLOSED: Media ciphertext SHA-256 mismatch');
  }

  const plainChunks = [];
  let offset = 0;
  let chunkIndex = 0;

  while (offset < blob.length) {
    if (offset + 4 > blob.length) {
      throw new Error('SECURITY_FAIL_CLOSED: Truncated media chunk header');
    }
    const ctLen = blob.readUInt32BE(offset);
    offset += 4;
    if (offset + ctLen + 16 > blob.length) {
      throw new Error('SECURITY_FAIL_CLOSED: Truncated media chunk body');
    }
    const ct = blob.subarray(offset, offset + ctLen);
    offset += ctLen;
    const tag = blob.subarray(offset, offset + 16);
    offset += 16;

    const isFinal = offset === blob.length;
    const nonce = deriveChunkNonce(baseNonce, chunkIndex);
    const aad = buildChunkAad(mediaId, chunkIndex, isFinal);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plainChunks.push(Buffer.concat([decipher.update(ct), decipher.final()]));
    chunkIndex += 1;
  }

  if (chunkIndex === 0) {
    throw new Error('SECURITY_FAIL_CLOSED: Empty media ciphertext blob');
  }
  return Buffer.concat(plainChunks);
}

// ============================================================================
// Safety Numbers (60 digits + QR — FR-06, Sec 4.2 Rule #4)
// ============================================================================
function fingerprintPart(userId, identityPubBlob) {
  let hash = Buffer.concat([Buffer.from([0x00, 0x00]), Buffer.from(identityPubBlob), Buffer.from(userId, 'utf8')]);
  for (let i = 0; i < 5200; i++) {
    hash = crypto.createHash('sha512').update(hash).update(identityPubBlob).digest();
  }
  let digits = '';
  for (let chunk = 0; chunk < 6; chunk++) {
    const o = chunk * 5;
    const val = (BigInt(hash[o]) << 32n) |
      (BigInt(hash[o + 1]) << 24n) |
      (BigInt(hash[o + 2]) << 16n) |
      (BigInt(hash[o + 3]) << 8n) |
      BigInt(hash[o + 4]);
    digits += (val % 100000n).toString().padStart(5, '0');
  }
  return digits; // 30 digits per party
}

export function computeSafetyNumber(userAId, pubA, userBId, pubB) {
  const partA = fingerprintPart(userAId, pubA);
  const partB = fingerprintPart(userBId, pubB);
  const combined = partA <= partB ? partA + partB : partB + partA; // 60 digits deterministic
  const formatted = combined.match(/.{1,5}/g).join(' ');
  const qrPayload = JSON.stringify({
    v: 1,
    fp: combined,
    a: sha256(pubA).toString('hex').slice(0, 16),
    b: sha256(pubB).toString('hex').slice(0, 16),
  });
  return { digits60: combined, formatted, qrPayload };
}

// ============================================================================
// Local Encrypted Backup (Argon2id + AES-256-GCM + AAD-bound params; FR-12/V-13)
// ============================================================================
export function encryptLocalBackup(archiveObject, password, kdfParams = { memory: 65536, passes: 3, parallelism: 1 }) {
  const salt = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const key = crypto.argon2Sync('argon2id', {
    message: Buffer.from(password, 'utf8'),
    nonce: salt,
    parallelism: kdfParams.parallelism,
    tagLength: 32,
    memory: kdfParams.memory,
    passes: kdfParams.passes,
  });

  const header = {
    format: 'ZERO_STORAGE_BACKUP_V1',
    kdf: 'argon2id',
    memory: kdfParams.memory,
    passes: kdfParams.passes,
    parallelism: kdfParams.parallelism,
    salt_b64: salt.toString('base64'),
    nonce_b64: nonce.toString('base64'),
    created_at_ms: Date.now(),
  };
  const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');

  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(headerBytes); // Audit Fix V-13: binds KDF params against downgrade tampering!
  const plaintext = Buffer.from(JSON.stringify(archiveObject), 'utf8');
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  // Zero sensitive key buffer in RAM
  key.fill(0);

  return Buffer.from(JSON.stringify({
    header,
    tag_b64: tag.toString('base64'),
    ct_b64: ct.toString('base64'),
  }), 'utf8');
}

export function decryptLocalBackup(backupBuffer, password) {
  const parsed = JSON.parse(Buffer.from(backupBuffer).toString('utf8'));
  const { header, tag_b64, ct_b64 } = parsed;
  if (header.format !== 'ZERO_STORAGE_BACKUP_V1' || header.kdf !== 'argon2id') {
    throw new Error('SECURITY_FAIL_CLOSED: Unsupported or tampered backup format');
  }
  // Enforce minimum Argon2id floor against downgrade
  if (header.memory < 16384 || header.passes < 2) {
    throw new Error('SECURITY_FAIL_CLOSED: Weak Argon2id parameters rejected');
  }

  const salt = Buffer.from(header.salt_b64, 'base64');
  const nonce = Buffer.from(header.nonce_b64, 'base64');
  const key = crypto.argon2Sync('argon2id', {
    message: Buffer.from(password, 'utf8'),
    nonce: salt,
    parallelism: header.parallelism,
    tagLength: 32,
    memory: header.memory,
    passes: header.passes,
  });

  try {
    const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(headerBytes);
    decipher.setAuthTag(Buffer.from(tag_b64, 'base64'));
    const pt = Buffer.concat([decipher.update(Buffer.from(ct_b64, 'base64')), decipher.final()]);
    return JSON.parse(pt.toString('utf8'));
  } catch {
    throw new Error('SECURITY_FAIL_CLOSED: Invalid backup password or corrupted archive');
  } finally {
    key.fill(0);
  }
}

// ============================================================================
// Argon2id Phone Hash (Audit Fix V-04: replaces brute-forceable HMAC-SHA256)
// ============================================================================
export function hashPhoneArgon2id(phoneE164, serverPepperBuf) {
  return crypto.argon2Sync('argon2id', {
    message: Buffer.from(phoneE164.trim(), 'utf8'),
    nonce: serverPepperBuf,
    parallelism: 1,
    tagLength: 32,
    memory: 16384,
    passes: 2,
  });
}
