/**
 * VaultGuard — Firebase Cloud Functions (index.js)
 *
 * Implements:
 * 1. `revenuecatWebhook`: Idempotent RevenueCat lifecycle event webhook.
 * 2. `setDeviceCustomClaim`: Server-verified device authorization custom claims.
 * 3. `purgeTombstonesCron`: Daily scheduled purge of soft-deleted entry tombstones (>30 days old).
 * 4. `purgeExpiredPairingRequests`: Scheduled purge of expired pending device pairing requests (>10 minutes).
 */

let functions;
let admin;
let db = null;

try {
  functions = require('firebase-functions');
  admin = require('firebase-admin');
  if (admin.apps && admin.apps.length === 0) {
    admin.initializeApp();
  }
  db = admin.firestore ? admin.firestore() : null;
} catch (err) {
  // Mock stubs for test environments where server packages are not in root node_modules
  functions = {
    https: {
      onRequest: (fn) => fn,
      onCall: (fn) => fn,
      HttpsError: class HttpsError extends Error {
        constructor(code, message) {
          super(message);
          this.code = code;
        }
      }
    },
    pubsub: {
      schedule: () => ({ onRun: (fn) => fn })
    }
  };
  admin = {
    apps: [],
    initializeApp: () => {},
    firestore: () => null
  };
}

// Constants — fail closed in deployed Cloud Functions if RC_WEBHOOK_AUTH_TOKEN is unset
const IS_DEPLOYED_FUNCTION = Boolean(process.env.K_SERVICE || process.env.FUNCTION_TARGET || process.env.FIREBASE_CONFIG);
const WEBHOOK_AUTH_TOKEN = process.env.RC_WEBHOOK_AUTH_TOKEN || (IS_DEPLOYED_FUNCTION ? '' : 'test_webhook_secret_key_123');
const TOMBSTONE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const PAIRING_REQUEST_TTL_MS = 10 * 60 * 1000; // 10 minutes

// Plans
const PLANS = {
  FREE: 'free',
  PRO: 'premium'
};

const MAX_DEVICES = {
  [PLANS.FREE]: 1,
  [PLANS.PRO]: 10
};

/**
 * Pure helper: Validate Webhook Authorization Header
 * @param {string|undefined} authHeader
 * @param {string} [expectedToken]
 * @returns {boolean}
 */
function validateWebhookToken(authHeader, expectedToken = WEBHOOK_AUTH_TOKEN) {
  if (!authHeader || !expectedToken) return false;
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
  return token.length > 0 && token === expectedToken;
}

/**
 * Pure helper: Process RevenueCat Event Payload into User Updates
 * @param {object} event
 * @param {number} [nowMs]
 * @returns {{ plan: string, maxDevices: number, planExpiresAt: string|null, isLifetime: boolean, inGracePeriod: boolean, gracePeriodEndsAt: string|null, subscriptionCancelledAt: string|null }}
 */
function processRevenueCatEvent(event, nowMs = Date.now()) {
  const eventType = event.type;
  const productId = event.product_id || '';
  const isLifetimeProduct = productId.includes('lifetime') || event.period_type === 'lifetime';

  switch (eventType) {
    case 'INITIAL_PURCHASE':
    case 'RENEWAL': {
      if (isLifetimeProduct) {
        return {
          plan: PLANS.PRO,
          maxDevices: MAX_DEVICES[PLANS.PRO],
          planExpiresAt: null,
          isLifetime: true,
          inGracePeriod: false,
          gracePeriodEndsAt: null,
          subscriptionCancelledAt: null
        };
      }

      const expiresAt = event.expiration_at_ms ? new Date(event.expiration_at_ms).toISOString() : null;
      return {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: expiresAt,
        isLifetime: false,
        inGracePeriod: false,
        gracePeriodEndsAt: null,
        subscriptionCancelledAt: null
      };
    }

    case 'NON_RENEWING_PURCHASE': {
      return {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: null,
        isLifetime: true,
        inGracePeriod: false,
        gracePeriodEndsAt: null,
        subscriptionCancelledAt: null
      };
    }

    case 'PRODUCT_CHANGE': {
      const expiresAt = event.expiration_at_ms ? new Date(event.expiration_at_ms).toISOString() : null;
      return {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: expiresAt,
        isLifetime: isLifetimeProduct,
        inGracePeriod: false,
        gracePeriodEndsAt: null,
        subscriptionCancelledAt: null
      };
    }

    case 'CANCELLATION': {
      // User cancelled auto-renew; retain Pro until expiration date
      const expiresAt = event.expiration_at_ms ? new Date(event.expiration_at_ms).toISOString() : null;
      return {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: expiresAt,
        isLifetime: false,
        inGracePeriod: false,
        gracePeriodEndsAt: null,
        subscriptionCancelledAt: new Date(nowMs).toISOString()
      };
    }

    case 'EXPIRATION': {
      // Subscription ended -> Downgrade to Free
      // Note: Vault entries and paired devices remain untouched in storage;
      // sync is gated on device #1 only.
      return {
        plan: PLANS.FREE,
        maxDevices: MAX_DEVICES[PLANS.FREE],
        planExpiresAt: null,
        isLifetime: false,
        inGracePeriod: false,
        gracePeriodEndsAt: null,
        subscriptionCancelledAt: null
      };
    }

    case 'BILLING_ISSUE': {
      // 7-day grace period
      const graceEndMs = nowMs + 7 * 24 * 60 * 60 * 1000;
      return {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: new Date(graceEndMs).toISOString(),
        isLifetime: false,
        inGracePeriod: true,
        gracePeriodEndsAt: new Date(graceEndMs).toISOString(),
        subscriptionCancelledAt: null
      };
    }

    case 'TRANSFER': {
      // Handled separately for multi-user update
      return null;
    }

    default:
      return null;
  }
}

/**
 * Pure helper: Calculate tombstone purge cutoff
 * @param {number} [nowMs]
 * @returns {number}
 */
function getTombstonePurgeCutoff(nowMs = Date.now()) {
  return nowMs - TOMBSTONE_RETENTION_MS;
}

/**
 * Pure helper: Calculate pairing request expiration cutoff
 * @param {number} [nowMs]
 * @returns {number}
 */
function getPairingPurgeCutoff(nowMs = Date.now()) {
  return nowMs - PAIRING_REQUEST_TTL_MS;
}

/**
 * Execute RevenueCat Webhook Logic (can be called by Cloud Function or unit test)
 * @param {object} req { headers: {}, body: { event: {} } }
 * @param {object} [mockDb] Optional Firestore mock instance
 * @returns {Promise<{ status: number, body: object }>}
 */
async function processRevenueCatWebhookPayload(req, mockDb = db) {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  if (!validateWebhookToken(authHeader)) {
    return { status: 401, body: { error: 'Unauthorized webhook request' } };
  }

  const payload = req.body;
  if (!payload || !payload.event || !payload.event.id) {
    return { status: 400, body: { error: 'Missing event payload or event ID' } };
  }

  const event = payload.event;
  const eventId = event.id;
  const appUserId = event.app_user_id;

  // 1. Idempotency Check: verify if event was already processed
  const webhookRef = mockDb.collection('processed_webhooks').doc(eventId);
  const webhookSnap = await webhookRef.get();

  if (webhookSnap.exists) {
    return {
      status: 200,
      body: { status: 'already_processed', eventId }
    };
  }

  // 2. Handle Transfer Event
  if (event.type === 'TRANSFER') {
    const originalUid = event.original_app_user_id;
    const newUid = event.new_app_user_id;

    const batch = mockDb.batch();

    // Mark webhook as processed
    batch.set(webhookRef, {
      eventId,
      type: event.type,
      originalUid,
      newUid,
      processedAt: new Date().toISOString()
    });

    // Downgrade original user
    if (originalUid) {
      const origRef = mockDb.collection('users').doc(originalUid);
      batch.set(origRef, {
        plan: PLANS.FREE,
        maxDevices: MAX_DEVICES[PLANS.FREE],
        planExpiresAt: null,
        isLifetime: false,
        updatedAt: new Date().toISOString()
      }, { merge: true });
    }

    // Upgrade recipient user
    if (newUid) {
      const newRef = mockDb.collection('users').doc(newUid);
      batch.set(newRef, {
        plan: PLANS.PRO,
        maxDevices: MAX_DEVICES[PLANS.PRO],
        planExpiresAt: event.expiration_at_ms ? new Date(event.expiration_at_ms).toISOString() : null,
        isLifetime: !!event.product_id?.includes('lifetime'),
        updatedAt: new Date().toISOString()
      }, { merge: true });
    }

    await batch.commit();

    return {
      status: 200,
      body: { status: 'success', eventType: event.type, originalUid, newUid }
    };
  }

  // 3. Handle Standard Events
  const updates = processRevenueCatEvent(event);
  if (!updates) {
    // Unhandled or no-op event (e.g. TEST)
    await webhookRef.set({
      eventId,
      type: event.type,
      appUserId,
      processedAt: new Date().toISOString(),
      note: 'No user updates required'
    });

    return {
      status: 200,
      body: { status: 'ignored', eventType: event.type }
    };
  }

  if (!appUserId) {
    return { status: 400, body: { error: 'Missing app_user_id on billable event' } };
  }

  const batch = mockDb.batch();

  // Record processed webhook
  batch.set(webhookRef, {
    eventId,
    type: event.type,
    appUserId,
    processedAt: new Date().toISOString()
  });

  // Update user document
  const userRef = mockDb.collection('users').doc(appUserId);
  batch.set(userRef, {
    ...updates,
    updatedAt: new Date().toISOString()
  }, { merge: true });

  await batch.commit();

  return {
    status: 200,
    body: { status: 'success', eventType: event.type, appUserId, plan: updates.plan }
  };
}

/**
 * Callable Function: setDeviceCustomClaim
 * Issues custom claims for server-verified trusted devices
 */
const setDeviceCustomClaim = functions.https.onCall(async (data, context) => {
  if (!context.auth) {
    throw new functions.https.HttpsError('unauthenticated', 'User must be authenticated');
  }

  const userId = context.auth.uid;
  const { vaultId, targetDeviceId } = data;

  if (!vaultId || !targetDeviceId) {
    throw new functions.https.HttpsError('invalid-argument', 'Missing vaultId or targetDeviceId');
  }

  // 1. Verify vault ownership
  const vaultSnap = await db.collection('vaults').doc(vaultId).get();
  if (!vaultSnap.exists || vaultSnap.data().ownerId !== userId) {
    throw new functions.https.HttpsError('permission-denied', 'Unauthorized vault access');
  }

  // 2. Verify target device exists and is active
  const targetDocKey = `${userId}_${targetDeviceId}`;
  const deviceSnap = await db.collection('vaults').doc(vaultId).collection('devices').doc(targetDocKey).get();

  if (!deviceSnap.exists || deviceSnap.data().isRevoked === true) {
    throw new functions.https.HttpsError('failed-precondition', 'Target device is not registered or is revoked');
  }

  // 3. Mint custom claim
  const currentClaims = (await admin.auth().getUser(userId)).customClaims || {};
  await admin.auth().setCustomUserClaims(userId, {
    ...currentClaims,
    deviceId: targetDeviceId
  });

  return { success: true, deviceId: targetDeviceId };
});

/**
 * Scheduled Cron Function: purgeTombstonesCron
 * Runs daily to permanently delete soft-deleted entry tombstones older than 30 days
 */
const purgeTombstonesCron = functions.pubsub.schedule('0 3 * * *').onRun(async () => {
  const cutoffTime = getTombstonePurgeCutoff();
  console.log(`[Maintenance] Purging tombstones soft-deleted before ${new Date(cutoffTime).toISOString()}`);

  // Query entry tombstones older than 30 days
  const querySnap = await db.collectionGroup('entries')
    .where('isDeleted', '==', true)
    .where('deletedAt', '<=', new Date(cutoffTime).toISOString())
    .limit(500)
    .get();

  if (querySnap.empty) {
    console.log('[Maintenance] No expired tombstones found.');
    return null;
  }

  const batch = db.batch();
  querySnap.forEach((doc) => {
    batch.delete(doc.ref);
  });

  await batch.commit();
  console.log(`[Maintenance] Purged ${querySnap.size} expired entry tombstones.`);
  return null;
});

/**
 * Scheduled Cron Function: purgeExpiredPairingRequests
 * Runs every 10 minutes to remove expired pending device pairing requests
 */
const purgeExpiredPairingRequests = functions.pubsub.schedule('every 10 minutes').onRun(async () => {
  const now = new Date().toISOString();

  const querySnap = await db.collectionGroup('pendingDevices')
    .where('expiresAt', '<=', now)
    .limit(500)
    .get();

  if (querySnap.empty) {
    return null;
  }

  const batch = db.batch();
  querySnap.forEach((doc) => {
    batch.delete(doc.ref);
  });

  await batch.commit();
  console.log(`[Maintenance] Purged ${querySnap.size} expired pairing requests.`);
  return null;
});

/**
 * HTTP Function: revenuecatWebhook
 */
const revenuecatWebhook = functions.https.onRequest(async (req, res) => {
  if (req.method !== 'POST') {
    res.status(405).send('Method Not Allowed');
    return;
  }

  const result = await processRevenueCatWebhookPayload(req);
  res.status(result.status).json(result.body);
});

// Exports
module.exports = {
  revenuecatWebhook,
  setDeviceCustomClaim,
  purgeTombstonesCron,
  purgeExpiredPairingRequests,
  // Pure testable helpers:
  processRevenueCatWebhookPayload,
  processRevenueCatEvent,
  validateWebhookToken,
  getTombstonePurgeCutoff,
  getPairingPurgeCutoff,
  PLANS,
  MAX_DEVICES
};
