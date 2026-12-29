/**
 * VaultGuard — Sync Security & Defensive Hardening Service (sync-security.js)
 *
 * Implements:
 * 1. Sliding-Window Rate Limiting (pairing attempts, sync operations, cloud re-auth).
 * 2. Total Metadata Privacy & Zero-Plaintext Cloud Payload Validator.
 * 3. Server-Verified Device Session Claims Verification.
 * 4. Anti-Tampering Integrity Guards.
 */

// Rate Limiter Storage (in-memory per session)
const rateLimitBuckets = new Map();

// Cloud Firestore White-listed Schema Fields for Entries (Strict Zero-Knowledge)
export const PERMITTED_CLOUD_ENTRY_FIELDS = new Set([
  'id',
  'ownerId',
  'ciphertext',
  'iv',
  'vekVersion',
  'revision',
  'lastModifiedAt',
  'lastModifiedDeviceId',
  'lastOperationId',
  'isDeleted',
  'deletedAt',
  'createdAt'
]);

// Plaintext credential & metadata fields that MUST NEVER appear in Cloud Firestore
export const FORBIDDEN_PLAINTEXT_FIELDS = new Set([
  'title',
  'username',
  'password',
  'notes',
  'url',
  'type',
  'category',
  'androidPackage',
  'isFavorite',
  'cardNumber',
  'cardholderName',
  'cvv',
  'expiryDate',
  'pin',
  'totpSecret',
  'customFields'
]);

// Rate Limit Configurations
export const RATE_LIMITS = {
  PAIRING_REQUESTS: { maxAttempts: 5, windowMs: 10 * 60 * 1000 }, // Max 5 pairing requests per 10 min
  PAIRING_APPROVALS: { maxAttempts: 10, windowMs: 10 * 60 * 1000 }, // Max 10 approvals per 10 min
  SYNC_DRAIN: { maxAttempts: 120, windowMs: 60 * 1000 }, // Max 120 queue drains per min
  RECOVERY_ATTEMPTS: { maxAttempts: 5, windowMs: 15 * 60 * 1000 } // Max 5 recovery attempts per 15 min
};

/**
 * Check if an operation exceeds the sliding-window rate limit
 * @param {string} actionName
 * @param {string} identifier (e.g. deviceId, userId, or IP)
 * @param {number} [maxAttempts]
 * @param {number} [windowMs]
 * @param {number} [nowMs]
 * @returns {{ allowed: boolean, remaining: number, resetInMs: number }}
 */
export function checkRateLimit(actionName, identifier, maxAttempts = null, windowMs = null, nowMs = Date.now()) {
  const config = RATE_LIMITS[actionName] || { maxAttempts: 30, windowMs: 60000 };
  const max = maxAttempts != null ? maxAttempts : config.maxAttempts;
  const window = windowMs != null ? windowMs : config.windowMs;

  const bucketKey = `${actionName}:${identifier}`;
  let timestamps = rateLimitBuckets.get(bucketKey) || [];

  // Evict timestamps older than current window
  const windowStart = nowMs - window;
  timestamps = timestamps.filter(t => t > windowStart);
  rateLimitBuckets.set(bucketKey, timestamps);

  if (timestamps.length >= max) {
    const oldest = timestamps[0];
    const resetInMs = Math.max(0, oldest + window - nowMs);
    return {
      allowed: false,
      remaining: 0,
      resetInMs
    };
  }

  return {
    allowed: true,
    remaining: max - timestamps.length,
    resetInMs: window
  };
}

/**
 * Record an attempt into the rate limiter
 * @param {string} actionName
 * @param {string} identifier
 * @param {number} [nowMs]
 */
export function recordRateLimitAttempt(actionName, identifier, nowMs = Date.now()) {
  const bucketKey = `${actionName}:${identifier}`;
  const timestamps = rateLimitBuckets.get(bucketKey) || [];
  timestamps.push(nowMs);
  rateLimitBuckets.set(bucketKey, timestamps);
}

/**
 * Reset rate limit bucket (e.g. on successful authentication or in tests)
 * @param {string} actionName
 * @param {string} identifier
 */
export function resetRateLimit(actionName, identifier) {
  const bucketKey = `${actionName}:${identifier}`;
  rateLimitBuckets.delete(bucketKey);
}

/**
 * Validates a Firestore entry document payload before network transmission.
 * Throws a SecurityError if any forbidden plaintext field or non-whitelisted field is present.
 * 
 * @param {object} firestoreDoc
 * @throws {Error} If security privacy violation detected
 * @returns {boolean} True if clean
 */
export function assertZeroPlaintextLeakage(firestoreDoc) {
  if (!firestoreDoc || typeof firestoreDoc !== 'object') {
    throw new Error('Invalid document payload: must be a non-null object');
  }

  // 1. Check for any forbidden plaintext credential fields
  for (const field of Object.keys(firestoreDoc)) {
    if (FORBIDDEN_PLAINTEXT_FIELDS.has(field)) {
      throw new Error(
        `CRITICAL PRIVACY VIOLATION: Plaintext credential field "${field}" detected in cloud payload! ` +
        `All credential fields must be encrypted inside AES-256-GCM ciphertext.`
      );
    }
  }

  // 2. Enforce strict whitelist of permitted sync metadata
  for (const field of Object.keys(firestoreDoc)) {
    if (!PERMITTED_CLOUD_ENTRY_FIELDS.has(field)) {
      throw new Error(
        `SCHEMA VIOLATION: Unexpected field "${field}" in Firestore entry document. ` +
        `Only permitted sync metadata is allowed.`
      );
    }
  }

  // 3. Ensure ciphertext and IV are present and non-empty (unless tombstone)
  if (!firestoreDoc.isDeleted) {
    if (!firestoreDoc.ciphertext || typeof firestoreDoc.ciphertext !== 'string') {
      throw new Error('SECURITY VIOLATION: Entry missing AES-256-GCM ciphertext payload');
    }
    if (!firestoreDoc.iv || typeof firestoreDoc.iv !== 'string') {
      throw new Error('SECURITY VIOLATION: Entry missing initialization vector (iv)');
    }
  }

  return true;
}

/**
 * Validates whether an incoming remote update satisfies the monotonic revision invariant
 * @param {object} localDoc
 * @param {object} incomingDoc
 * @returns {{ valid: boolean, reason?: string }}
 */
export function validateRevisionMonotonicity(localDoc, incomingDoc) {
  if (!incomingDoc) {
    return { valid: false, reason: 'Missing incoming document' };
  }

  const incomingRevision = incomingDoc.revision;
  if (typeof incomingRevision !== 'number' || incomingRevision < 1 || !Number.isInteger(incomingRevision)) {
    return { valid: false, reason: 'Revision must be a positive integer' };
  }

  if (!localDoc) {
    // New entry creation requires revision >= 1
    return { valid: incomingRevision >= 1 };
  }

  const localRevision = localDoc.revision || 1;

  // Incoming revision must be strictly greater than or equal to local revision
  if (incomingRevision < localRevision) {
    return {
      valid: false,
      reason: `Stale or regressive revision rejected: incoming ${incomingRevision} < local ${localRevision}`
    };
  }

  return { valid: true };
}

/**
 * Verifies that the client token contains a server-minted deviceId custom claim
 * matching the persistent local device identifier.
 * 
 * @param {object} idTokenResult (Firebase decoded token)
 * @param {string} localDeviceId (Hardware-backed device UUID)
 * @returns {boolean}
 */
export function verifyDeviceCustomClaim(idTokenResult, localDeviceId) {
  if (!idTokenResult || !idTokenResult.claims) {
    return false;
  }

  const tokenDeviceId = idTokenResult.claims.deviceId;
  if (!tokenDeviceId || typeof tokenDeviceId !== 'string') {
    return false;
  }

  if (!localDeviceId || typeof localDeviceId !== 'string') {
    return false;
  }

  return tokenDeviceId.trim() === localDeviceId.trim();
}
