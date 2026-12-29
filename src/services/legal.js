/**
 * VaultGuard — Comprehensive Terms of Service & Privacy Policy (legal.js)
 * 
 * Provides legally airtight, zero-knowledge, and anti-sabotage legal disclosures:
 * 1. Zero-Knowledge Architecture & Cryptographic Boundaries (AES-256-GCM + PBKDF2 600,000 iter).
 * 2. Local Vault Reset Isolation (Anti-Sabotage Guarantee: local reset NEVER destroys cloud data).
 * 3. Master Password & 24-Word Recovery Key Sole Custody (Zero-Knowledge No-Recovery Disclaimer).
 * 4. Multi-Device Trust, Asymmetric ECDSA Device Identities & Immediate Revocation Rights.
 * 5. Metadata Privacy & Total Zero-Plaintext Transmission to Google Cloud Firestore.
 * 6. Zero Third-Party Monetization, Tracking, or Advertising.
 * 7. Android AutoFill & System Permissions Scope.
 * 8. GDPR / CCPA Right to Permanent Erasure & AEAD Backup Portability.
 */

import { getIcon } from '../components/icons.js';

export const TERMS_OF_SERVICE = {
  title: 'Terms of Service',
  lastUpdated: 'September 2026',
  sections: [
    {
      title: '1. Zero-Knowledge Architecture & Encryption Scope',
      content: `VaultGuard provides zero-knowledge password and identity management. All encryption (AES-256-GCM with 96-bit unique IVs) and key derivation (PBKDF2 with HMAC-SHA256 and 600,000 iterations) occurs exclusively on your local device hardware before any data is saved or transmitted. VaultGuard developers, cloud operators, and automated services possess zero mathematical ability to decrypt, read, or inspect your credentials, card details, or notes.`,
    },
    {
      title: '2. Local Device Reset vs. Cloud Vault Immunity (Anti-Sabotage Clause)',
      content: `Executing "Reset Vault & Start Fresh" or clearing local application data strictly purges local device storage, rotates local device identity, and severs authorization on that specific hardware unit. A local reset does NOT delete, overwrite, or compromise entries stored in your cloud vault. Any vault subsequently initialized on a reset device begins in an isolated, unlinked state and cannot access or overwrite prior cloud data without explicit authenticated credentials.`,
    },
    {
      title: '3. Master Password & Recovery Key Custody',
      content: `You maintain sole custody and responsibility for your Master Password and 24-word Recovery Key. Because VaultGuard employs strict zero-knowledge cryptography, lost credentials cannot be recovered, bypassed, or reset by customer support under any circumstances. If both your Master Password and Recovery Key are lost, encrypted vault contents are permanently irretrievable.`,
    },
    {
      title: '4. Multi-Device Trust & Hardware Revocation Rights',
      content: `Connecting multiple devices establishes cryptographically verified hardware identity (ECDSA P-256) and ephemeral key exchanges (ECDH P-256). You maintain the unrestricted right to revoke any lost, stolen, or untrusted hardware from any remaining authorized device at any time. Revocation triggers instant rotation of the Vault Encryption Key (VEK v2), locking out the compromised device permanently.`,
    },
    {
      title: '5. Android System Permissions & AutoFill',
      content: `VaultGuard requests Android AutoFill and Accessibility permissions strictly to identify application package names and website domains for credential auto-filling and credential saving upon user confirmation. VaultGuard never monitors background keystrokes outside form fields or logs interaction outside password management.`,
    },
    {
      title: '6. Acceptable Use & Prohibited Activities',
      content: `You agree to use VaultGuard solely for lawful, authorized credential storage. You may not utilize VaultGuard to facilitate unauthorized access to third-party accounts, deploy malware, conduct cryptanalytic attacks against other users, or attempt reverse engineering of cloud security rules.`,
    },
    {
      title: '7. Disclaimer of Warranties & Limitation of Liability',
      content: `VaultGuard is provided "AS IS" and "AS AVAILABLE" without express or implied warranties. While built with defense-in-grade zero-knowledge security standards, VaultGuard is not liable for data loss resulting from device hardware failure, forgotten passwords, lost recovery keys, or malicious operating system tampering (e.g., rooted malware or hardware keyloggers).`,
    },
  ],
};

export const PRIVACY_POLICY = {
  title: 'Privacy Policy',
  lastUpdated: 'September 2026',
  sections: [
    {
      title: '1. Absolute Zero Data Monetization & Zero Plaintext Guarantee',
      content: `We believe your privacy is fundamental. VaultGuard does not collect, sell, lease, monetize, or disclose your personal information, usernames, passwords, payment cards, or private notes to any third party, data broker, advertiser, or government entity.`,
    },
    {
      title: '2. Complete Metadata Privacy in Cloud Payloads',
      content: `When optional multi-device cloud synchronization is enabled, all entry records are encrypted client-side with AES-256-GCM before leaving your device. Cloud storage (Google Cloud Firestore) receives only opaque ciphertext blobs, cryptographic initialization vectors, sync version counters, and encrypted envelopes. Titles, usernames, passwords, notes, category names, package identifiers, and favorites are completely stripped from cloud documents and exist exclusively inside encrypted payloads.`,
    },
    {
      title: '3. Zero Third-Party Trackers or Analytics SDKs',
      content: `VaultGuard contains zero third-party advertising frameworks, zero commercial analytics software, zero cross-app tracking cookies, and zero behavioral telemetry. Your app usage, search queries, and vault interactions remain entirely private to your device.`,
    },
    {
      title: '4. Hardware Isolation & Local Data Protection',
      content: `Locally stored records in IndexedDB, biometric authentication states, and in-memory cryptographic keys are held within your device\'s application sandbox. Keys are actively evicted from memory upon vault lock, auto-lock timeout, or device revocation. Local vault resets completely eradicate local databases and rotate hardware identity keys.`,
    },
    {
      title: '5. GDPR & CCPA Compliance: Right to Erasure & Portability',
      content: `You maintain complete sovereignty over your data. You may export your entire encrypted database at any time using standard AEAD JSON backup format. Furthermore, you may permanently purge your cloud account and all cloud-stored documents via "Delete Cloud Account & All Data" in Cloud Settings, executing immediate and irreversible deletion across all cloud collections.`,
    },
    {
      title: '6. Clipboard Security & Auto-Clear Hygiene',
      content: `When copying passwords, credit card numbers, or notes to the Android clipboard, VaultGuard initiates an automated background timer (default 30 seconds) to wipe sensitive clipboard contents, mitigating interception by unauthorized background applications.`,
    },
  ],
};

/**
 * Displays the authoritative Terms of Service or Privacy Policy modal.
 * 
 * @param {'terms' | 'privacy'} type 
 */
export function showLegalModal(type = 'terms') {
  const doc = type === 'terms' ? TERMS_OF_SERVICE : PRIVACY_POLICY;

  // Remove existing modal if open
  const existing = document.querySelector('.tos-modal-overlay');
  if (existing) existing.remove();

  const overlay = document.createElement('div');
  overlay.className = 'tos-modal-overlay';
  overlay.innerHTML = `
    <div class="tos-modal" style="max-width: 480px; max-height: 85vh;">
      <div class="tos-modal-header" style="border-bottom: 1px solid var(--border-subtle); padding: var(--space-4) var(--space-5);">
        <div>
          <div style="display: flex; align-items: center; gap: 8px;">
            <span style="color: var(--accent-primary); display: flex;">
              ${getIcon(type === 'terms' ? 'shieldCheck' : 'lock', { size: 20 })}
            </span>
            <h3 class="tos-modal-title" style="margin: 0; font-size: var(--font-base, 15px); font-weight: 700;">
              ${doc.title}
            </h3>
          </div>
          <div style="font-size: 11px; color: var(--text-tertiary); margin-top: 2px;">
            VaultGuard Zero-Knowledge Standard • Updated ${doc.lastUpdated}
          </div>
        </div>
        <button type="button" class="btn-icon tos-modal-close" title="Close">
          ${getIcon('x', { size: 20 })}
        </button>
      </div>

      <div class="tos-modal-body" style="padding: var(--space-4) var(--space-5); overflow-y: auto; display: flex; flex-direction: column; gap: var(--space-4);">
        <div style="background: rgba(99, 102, 241, 0.08); border-left: 3px solid var(--accent-primary); padding: 10px 12px; border-radius: 6px; font-size: 11.5px; color: var(--text-secondary); line-height: 1.45;">
          ${type === 'terms'
            ? '<strong>Zero-Knowledge Contract:</strong> By using VaultGuard, you retain full ownership of your data. Your Master Password is your key; VaultGuard has zero plaintext access.'
            : '<strong>Privacy Guarantee:</strong> Zero ads, zero trackers, zero data selling. All synced items are client-encrypted with AES-256-GCM before leaving your device.'}
        </div>

        ${doc.sections.map((section, idx) => `
          <div class="legal-section" style="border-bottom: ${idx < doc.sections.length - 1 ? '1px solid var(--border-subtle)' : 'none'}; padding-bottom: ${idx < doc.sections.length - 1 ? '12px' : '0'};">
            <h4 style="font-size: 12.5px; font-weight: 700; color: var(--text-primary); margin: 0 0 4px 0;">
              ${section.title}
            </h4>
            <p style="font-size: 11.5px; color: var(--text-secondary); line-height: 1.5; margin: 0;">
              ${section.content}
            </p>
          </div>
        `).join('')}
      </div>

      <div class="tos-modal-footer" style="padding: var(--space-3) var(--space-5); border-top: 1px solid var(--border-subtle);">
        <button type="button" class="btn btn-primary tos-modal-ok" style="width: 100%; height: 42px; font-size: 13px; font-weight: 600;">
          I Understand & Agree
        </button>
      </div>
    </div>
  `;

  document.body.appendChild(overlay);

  // Animate in
  requestAnimationFrame(() => overlay.classList.add('visible'));

  const close = () => {
    overlay.classList.remove('visible');
    setTimeout(() => overlay.remove(), 250);
  };

  overlay.querySelector('.tos-modal-close').addEventListener('click', close);
  overlay.querySelector('.tos-modal-ok').addEventListener('click', close);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) close();
  });
}
