# Privacy Policy — VaultGuard-Password Manager

**Effective Date:** September 2026  
**Last Updated:** October 2026  
**Developer:** VaultGuard Security Engineering  
**Contact:** junaidikram17@gmail.com  

---

## 1. Absolute Zero Data Monetization & Zero Plaintext Guarantee
At **VaultGuard-Password Manager**, privacy is not a feature — it is the fundamental mathematical foundation of our software architecture. We do not collect, sell, lease, rent, trade, or monetize your personal information, credentials, payment card details, identities, or secure notes to any third party, data broker, advertising network, or corporate partner.

All encryption operations take place strictly on your local hardware device before any information is stored or transmitted. We possess **zero mathematical ability** to read, decrypt, or inspect your stored data.

---

## 2. Cryptographic Architecture & Client-Side Encryption
VaultGuard employs defense-in-grade, end-to-end zero-knowledge cryptography:
- **AES-256-GCM Authenticated Encryption:** Every item is individually sealed using AES-256 in Galois/Counter Mode with 96-bit cryptographically random initialization vectors (IVs) and canonical Associated Authenticated Data (AAD) to prevent tampering.
- **PBKDF2 Key Derivation:** Your Master Password is protected with PBKDF2 using HMAC-SHA256 and **600,000 iterations**, exceeding NIST recommendations to prevent brute-force and dictionary attacks.
- **Zero Plaintext in Cloud:** When optional multi-device cloud synchronization is activated, Google Cloud Firestore receives only opaque ciphertext envelopes, initialization vectors, and version counters. Item titles, usernames, passwords, URLs, notes, and categories exist purely within encrypted blobs.

---

## 3. Account Information & Data Collection Scope
We minimize collected data to the absolute technical minimum required to facilitate account authentication and subscription licensing:
- **Email Address:** If you choose to enable multi-device cloud sync, your email address is used solely for Firebase Authentication to identify your cloud account.
- **Subscription Tokens:** Subscription tier validation is processed via Google Play In-App Billing and RevenueCat. Payment details (credit card numbers, billing addresses) are handled directly by Google Play and never touch VaultGuard servers.
- **Device Identity Tokens:** Cryptographically generated asymmetric ECDSA P-256 public keys represent enrolled devices for hardware authorization and revocation.

---

## 4. Android AutoFill & System Permissions
To provide seamless credential autofilling on Android devices, VaultGuard requests the standard `AutofillService` permission:
- The autofill service inspects app package names and browser web domains strictly to query your local encrypted vault for matching saved credentials.
- VaultGuard **never** records background keystrokes, monitors screen activity outside password fields, or transmits autofill events over the internet.
- Vault authentication is verified strictly through your secure Master Password and device PIN. Sensitive key material is evicted from device memory immediately upon screen lock or vault closure.

---

## 5. Zero Third-Party Trackers & Telemetry
VaultGuard contains:
- **Zero** third-party advertising SDKs or frameworks.
- **Zero** commercial analytics or behavioral user tracking tools (no Google Analytics, no Facebook SDK, no advertising trackers).
- **Zero** cross-app identifiers or telemetry.

---

## 6. Clipboard Security & Auto-Clear Hygiene
When you copy a password, credit card number, or sensitive field to your device clipboard, VaultGuard automatically schedules a background timeout (default 30 seconds) to wipe your clipboard, mitigating interception by unauthorized background applications.

---

## 7. GDPR & CCPA Compliance: Your Rights
Under global privacy standards, including the General Data Protection Regulation (GDPR) and the California Consumer Privacy Act (CCPA), you retain complete sovereignty over your data:
- **Right to Portability:** You can export your full vault database at any time as an encrypted AEAD JSON backup or unencrypted archive.
- **Right to Permanent Erasure:** Inside the app, navigating to *Settings &rarr; Cloud Settings &rarr; Delete Cloud Account & All Data* immediately triggers permanent deletion of your cloud vault, authentication credentials, enrolled devices, and account metadata across all cloud servers.

---

## 8. Contact Information
If you have questions, inquiries, or privacy concerns regarding this Privacy Policy or VaultGuard-Password Manager, please contact:
- **Email:** junaidikram17@gmail.com
- **Website:** https://vaultguard-password-manager.web.app (or your hosted site URL)
