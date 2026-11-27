// packages/specforge-core/src/attestation.mjs
// RFC 8032 Ed25519 + SHA-256 Canonical Spec-Lock Attestation Signer & Pinned Trust-Root Verifier

import crypto from 'node:crypto';

// RFC 8410 / PKCS#8 ASN.1 DER prefix for a 32-byte Ed25519 private seed
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

const keyPairCache = new Map();
let ephemeralProdKeyPair = null;

export function deriveDeterministicEd25519KeyPair(seedPhrase = 'specforge-kiroween-2026-local-authority') {
  const seed32 = crypto.createHash('sha256').update(String(seedPhrase), 'utf8').digest();
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed32]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey(privateKey);
  return { publicKey, privateKey };
}

export function getOrCreateSigningKeyPair() {
  const explicitSeed = process.env.SPECFORGE_SIGNING_SEED;
  if (explicitSeed) {
    if (!keyPairCache.has(explicitSeed)) {
      keyPairCache.set(explicitSeed, deriveDeterministicEd25519KeyPair(explicitSeed));
    }
    return keyPairCache.get(explicitSeed);
  }
  // In production containers without an explicit seed, generate a fresh ephemeral random Ed25519 authority keypair
  if (process.env.NODE_ENV === 'production') {
    if (!ephemeralProdKeyPair) {
      ephemeralProdKeyPair = crypto.generateKeyPairSync('ed25519');
    }
    return ephemeralProdKeyPair;
  }
  const localSeed = 'specforge-kiroween-2026-local-authority';
  if (!keyPairCache.has(localSeed)) {
    keyPairCache.set(localSeed, deriveDeterministicEd25519KeyPair(localSeed));
  }
  return keyPairCache.get(localSeed);
}

export function getTrustedPublicKeySpkiHex() {
  const { publicKey } = getOrCreateSigningKeyPair();
  return publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
}

export function canonicalizeJson(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item))).join(',') + ']';
  }
  const sortedKeys = Object.keys(value).sort();
  const pairs = sortedKeys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`);
  return '{' + pairs.join(',') + '}';
}

export function signAttestationReceipt(payloadInput, customKeyPair = null) {
  const { publicKey, privateKey } = customKeyPair || getOrCreateSigningKeyPair();
  const payload = {
    schema: 'specforge.attestation.v1',
    issuedAt: payloadInput.issuedAt || new Date().toISOString(),
    appId: payloadInput.appId,
    specName: payloadInput.specName,
    specSha256: payloadInput.specSha256,
    codeSha256: payloadInput.codeSha256,
    evaluationMode: payloadInput.evaluationMode || 'SEEDED_PBT_FUZZ',
    seed: payloadInput.seed,
    totalPbtRuns: payloadInput.totalPbtRuns,
    propertiesPassed: payloadInput.propertiesPassed,
    propertiesTotal: payloadInput.propertiesTotal,
    specBindingValid: payloadInput.specBindingValid ?? true,
    canaryLeaksInGuarded: payloadInput.canaryLeaksInGuarded,
    mutantDriftCaught: payloadInput.mutantDriftCaught,
    verdict: payloadInput.verdict
  };

  const canonical = canonicalizeJson(payload);
  const payloadSha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  const signatureHex = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('hex');
  const publicKeySpkiDerHex = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');

  return {
    algorithm: 'Ed25519-RFC8032+SHA256',
    payload,
    payloadSha256,
    signatureHex,
    publicKeySpkiDerHex
  };
}

export function verifyAttestationReceipt(receipt, options = {}) {
  if (!receipt || typeof receipt !== 'object' || !receipt.payload || typeof receipt.payload !== 'object') {
    return { valid: false, verdictLocked: false, reason: 'MISSING_RECEIPT_PAYLOAD' };
  }
  if (receipt.algorithm !== 'Ed25519-RFC8032+SHA256' || receipt.payload.schema !== 'specforge.attestation.v1') {
    return { valid: false, verdictLocked: false, reason: 'UNSUPPORTED_RECEIPT_SCHEMA' };
  }
  if (typeof receipt.payloadSha256 !== 'string' || receipt.payloadSha256.length !== 64) {
    return { valid: false, verdictLocked: false, reason: 'MISSING_PAYLOAD_SHA256' };
  }

  const enforceTrustedKey = options.enforceTrustedKey !== false;
  const requireSpecLock = options.requireSpecLock === true;
  const trustedPubHex = options.trustedPublicKeySpkiDerHex || getTrustedPublicKeySpkiHex();

  try {
    if (enforceTrustedKey && String(receipt.publicKeySpkiDerHex || '') !== trustedPubHex) {
      return {
        valid: false,
        verdictLocked: false,
        reason: 'UNTRUSTED_SIGNING_KEY',
        expectedPublicKeyPrefix: trustedPubHex.slice(0, 24)
      };
    }

    const canonical = canonicalizeJson(receipt.payload);
    const computedSha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
    if (receipt.payloadSha256 !== computedSha256) {
      return {
        valid: false,
        verdictLocked: false,
        reason: 'PAYLOAD_SHA256_MISMATCH',
        expectedSha256: receipt.payloadSha256,
        computedSha256
      };
    }

    const pubKey = crypto.createPublicKey({
      key: Buffer.from(String(receipt.publicKeySpkiDerHex || ''), 'hex'),
      format: 'der',
      type: 'spki'
    });
    const sigBuf = Buffer.from(String(receipt.signatureHex || ''), 'hex');
    const isSigOk = crypto.verify(null, Buffer.from(canonical, 'utf8'), pubKey, sigBuf);
    const verdictLocked = isSigOk && receipt.payload.verdict === 'SPEC_LOCK_VERIFIED';

    if (requireSpecLock && !verdictLocked) {
      return {
        valid: false,
        verdictLocked: false,
        reason: isSigOk ? 'RECEIPT_VERDICT_NOT_LOCKED' : 'ED25519_SIGNATURE_INVALID',
        computedSha256
      };
    }

    return {
      valid: isSigOk,
      verdictLocked,
      reason: isSigOk ? 'ED25519_SIGNATURE_VALID' : 'ED25519_SIGNATURE_INVALID',
      computedSha256
    };
  } catch (err) {
    return {
      valid: false,
      verdictLocked: false,
      reason: `VERIFICATION_DECODE_ERROR: ${err.message}`
    };
  }
}
