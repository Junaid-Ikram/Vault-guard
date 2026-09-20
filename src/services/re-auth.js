/**
 * VaultGuard — Re-Authentication Service (re-auth.js)
 * 
 * Verifies the user's master password before allowing sensitive operations:
 * - Changing master password
 * - Regenerating recovery key
 * - Exporting backup
 * - Importing backup
 * - Toggling vault wipe on max attempts
 * 
 * Protects against unauthorized access on already-unlocked devices.
 */

import { getVaultMeta } from '../db/database.js';
import { unlockWithPassword } from '../crypto/key-manager.js';

/**
 * Re-authenticates the user by verifying their master password against the current vault.
 * 
 * @param {string} password 
 * @returns {Promise<boolean>} Resolves true if password is correct, throws error if incorrect
 */
export async function reauthenticate(password) {
  if (!password || typeof password !== 'string') {
    throw new Error('Please enter your master password');
  }

  const meta = await getVaultMeta();
  if (!meta || !meta.encryptedVEK) {
    throw new Error('No vault found to verify password against');
  }

  try {
    // Attempt unwrap with provided password — throws if incorrect
    await unlockWithPassword(password, meta.salt, meta.encryptedVEK);
    return true;
  } catch (err) {
    throw new Error('Incorrect master password');
  }
}
