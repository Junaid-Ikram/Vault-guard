# VaultGuard — System Description & Technical Architecture

## 1. Executive Summary

**VaultGuard** is a zero-knowledge, offline-first Progressive Web App (PWA) password manager built with the native Web Crypto API. Designed with a mobile-first philosophy, it enables users to securely store and manage passwords, credit cards, secure notes, and identity profiles directly on their devices.

VaultGuard operates with a **Zero-Knowledge Guarantee**: cryptographic keys are derived solely on the client using the user's master password or recovery key. Data is encrypted using authenticated AES-256-GCM before it ever touches persistent storage, ensuring that no unencrypted sensitive data is ever stored in IndexedDB or exposed across the network.

---

## 2. Core Architecture & Key Hierarchy

VaultGuard implements a two-tier **Key Encryption Key (KEK) / Vault Encryption Key (VEK)** cryptographic hierarchy.

```
                      +-------------------+
                      |  Master Password  |
                      +---------+---------+
                                |
                         PBKDF2-SHA256
                         600,000 iterations
                         16-byte random salt
                                |
                                v
                      +-------------------+
                      |        KEK        |
                      |  Key Encryption   |
                      |  Key (256-bit)    |
                      +---------+---------+
                                |
                         AES-KW (wrap/unwrap)
                                |
                                v
+-------------------+       +-------------------+
|   Recovery Key    | ----> |        VEK        |
|   (256-bit KEK2)  |       |  Vault Encryption |
+-------------------+       |  Key (AES-256-GCM)|
                            +---------+---------+
                                |
                         AES-256-GCM
                         Fresh 12-byte IV
                         + Canonical AAD
                                |
                                v
                      +-------------------+
                      | Encrypted Record  |
                      +-------------------+
                                |
                                v
                      +-------------------+
                      | IndexedDB Storage |
                      +-------------------+
```

### 2.1 Key Derivation & Management

* **Vault Encryption Key (VEK)**: A random 256-bit key generated using `crypto.getRandomValues()`. All individual vault entries and categories are encrypted with this key using AES-256-GCM.
* **Key Encryption Key (KEK)**: Derived from the user's Master Password using PBKDF2 with HMAC-SHA-256, 600,000 iterations, and a unique 16-byte cryptographically random salt.
* **Recovery Key**: A 256-bit cryptographically secure random key formatted into 5-character groups (e.g. `ABCDE-FGHIJ-...`). It acts as an alternate KEK that wraps the same VEK, enabling account recovery without compromising zero-knowledge architecture.
* **$O(1)$ Master Password Changes**: Changing the master password requires only re-wrapping the 256-bit VEK with the newly derived KEK and writing the updated ciphertext to `vault_meta`. Vault entries do not require re-encryption.

### 2.2 Canonical Associated Authenticated Data (AAD)

Every AES-256-GCM encryption operation binds metadata to the ciphertext via a canonical AAD byte string:

$$\text{AAD} = \text{"cv:1|id:}\langle\text{entryId}\rangle\text{|t:}\langle\text{entryType}\rangle\text{|v:1"}$$

If an adversary attempts to modify the entry type, record ID, or format version in IndexedDB, the AES-GCM authentication tag verification will fail and reject decryption immediately.

---

## 3. Storage Architecture

VaultGuard uses **IndexedDB** (`vaultguard_db`, version 1) as its persistent local storage engine.

### 3.1 Object Stores

| Object Store | Key Path | Indexes | Purpose |
|:---|:---|:---|:---|
| `vault_meta` | `id` (`"master"`) | None | Stores PBKDF2 salt, AES-KW wrapped VEK, recovery key salt/wrapped VEK, and user settings. |
| `entries` | `id` (UUIDv4) | `type`, `category`, `isFavorite`, `updatedAt` | Stores encrypted credential payloads (`iv`, `ciphertext`), non-sensitive indexing metadata (`type`, `category`, `isFavorite`), and timestamps. |
| `categories` | `id` | `order` | Stores organizational category metadata (Social, Finance, Work, Shopping, Email, Personal). |

### 3.2 Security Verification in Storage
Stored records in `entries` contain only `iv` and `ciphertext`. Plaintext sensitive attributes (`password`, `cardNumber`, `cvv`, `pin`, `content`) are never written to disk in unencrypted form.

---

## 4. In-Memory Security & Rate Limiting

1. **In-Memory Surface Area Minimization**:
   - Full decrypted records are never retained in bulk memory.
   - On unlock, only lightweight searchable summaries (`id`, `title`, `url`, `username`) are loaded into an in-memory index.
   - Full credentials (passwords, card details, secure notes) are decrypted strictly on-demand when an entry is viewed or edited.
2. **Lock State Memory Eradication**:
   - When the vault is locked, all CryptoKey references (`VEK`, `KEK`) and the in-memory search index are erased from JavaScript runtime memory.
3. **Throttled Activity & Auto-Lock (Auth Guard)**:
   - Tracks user interactions (`pointerdown`, `keydown`, `touchmove`, `scroll`) via in-memory timestamps.
   - A single background heartbeat interval verifies idle time against the user's configured auto-lock threshold (1, 2, 5, 10, or 30 minutes).
   - Visibility tracking monitors time away from the active tab and triggers a lock if the elapsed time exceeds the idle limit.
4. **Brute-Force Rate Limiting**:
   - Failed unlock attempts enforce an exponential delay penalty:
     $$\text{delaySeconds} = \min(2^{\text{attempts}-1}, 60)$$
   - Inputs are locked and a visual countdown timer is displayed during the penalty window.
   - An optional opt-in setting allows automatic vault data wipe after 10 consecutive failed attempts.
5. **Tokenized Clipboard Auto-Clear**:
   - Copied credentials are tracked using a SHA-256 hash token.
   - After a configurable timeout (default: 30 seconds), the clipboard is automatically cleared only if the clipboard still contains the original secret.

---

## 5. Core Functional Modules

### 5.1 Multi-Type Vault Item Management
VaultGuard provides tailored interfaces for four credential types:
- **Login Credentials**: Title, URL, username/email, password (with show/hide and strength analysis), and notes.
- **Payment Cards**: Cardholder name, card number, expiration month/year, CVV, PIN, and card notes (all masked with reveal toggles).
- **Secure Notes**: Multi-line encrypted text with markdown-friendly formatting.
- **Identity Profiles**: Full name, email, phone number, address, city, state, zip code, and notes.

### 5.2 Cryptographic Password Generator
- Uses `crypto.getRandomValues()` with rejection sampling (zero `Math.random()`).
- Configurable length slider (8 to 64 characters) with character set toggles (uppercase, lowercase, digits, symbols, exclude ambiguous characters).
- Live entropy score and color-coded strength meter.

### 5.3 AEAD-Authenticated Encrypted Backups
- Exports the entire vault encrypted with a user-selected backup password.
- Derives a backup KEK via PBKDF2 (600K iterations) and encrypts the payload using AES-256-GCM.
- Authenticates the unencrypted JSON header (`formatVersion`, `appVersion`, `entryCount`, `createdAt`) as GCM AAD to prevent header tampering.
- Import operates atomically with full validation before applying changes.

### 5.4 Android AutoFill & AutoSave Engine
- **Android Package Association**: Each login credential maps directly to an Android package identifier (`androidPackage`, e.g., `com.instagram.android`, `com.facebook.katana`, `com.google.android.gm`, `com.twitter.android`, or custom packages).
- **Strict Application Isolation**: Prevents cross-app credential leakage; credentials are only offered when the requesting package or verified domain matches.
- **Multi-Account Selection**: When multiple accounts are saved for an app, an Android 11+ style bottom sheet presents all matching accounts.
- **Biometric / PIN Re-Authentication**: Sensitive credentials are decrypted and filled only after user authentication.
- **Direct Field Filling**: Populates target username/email and password fields via DOM event dispatch without using the system clipboard.
- **Auto-Detect & Auto-Save**: Detects new account registrations and credential submissions, prompting the user with an Android AutoSave sheet to immediately encrypt and save to the vault.

### 5.5 Multi-Theme Design System
VaultGuard features 9 complete, hot-swappable color themes:
1. **Dark Indigo**: Default signature dark palette with indigo/violet accents.
2. **Light**: Crisp white and cream with soft indigo accents.
3. **Midnight Blue**: Command-center deep navy with electric blue highlights.
4. **AMOLED Black**: True `#000000` background optimized for OLED battery efficiency.
5. **Cyberpunk**: Neon green (`#00ff88`) and vivid magenta on dark purple.
6. **Rose Gold**: Warm rose cream with ruby-pink accents.
7. **Ocean**: Deep marine teal with luminous aqua highlights.
8. **Emerald**: Charcoal with vibrant emerald green accents.
9. **Sunset**: Espresso dark with warm amber/orange gradients.

---

## 6. Directory Structure

```
App/
├── index.html                   # HTML entry point with CSP & mobile viewport
├── manifest.json                # PWA manifest
├── sw.js                        # Service worker (caches app shell only)
├── package.json                 # Project configuration & dependencies
├── vite.config.js               # Vite build configuration
├── src/
│   ├── main.js                  # Application bootstrap
│   ├── app.js                   # State router & navigation orchestrator
│   ├── crypto/                  # Cryptographic engine
│   │   ├── encoding.js          # Base64, Base32, UTF-8, recovery key formatting
│   │   ├── kdf.js               # PBKDF2-SHA256 key derivation
│   │   ├── key-wrap.js          # AES-KW key wrapping and unwrapping
│   │   ├── key-manager.js       # KEK/VEK lifecycle, unlock, password change
│   │   ├── encryption.js        # AES-256-GCM + Canonical AAD encryption
│   │   └── password-generator.js# Secure random generator & strength scorer
│   ├── db/
│   │   └── database.js          # IndexedDB wrapper with atomic transactions
│   ├── services/
│   │   ├── vault.js             # Vault state & lifecycle service
│   │   ├── search.js            # In-memory search index
│   │   ├── clipboard.js         # Token-based auto-clearing clipboard
│   │   ├── auth-guard.js        # Throttled inactivity & rate limiting
│   │   ├── backup.js            # AEAD backup export and import
│   │   └── re-auth.js           # Sensitive action master password verification
│   ├── components/              # Modular UI components
│   │   ├── icons.js             # Lucide SVG icon library
│   │   ├── modal.js             # Re-auth, change-password, and confirmation modals
│   │   ├── toast.js             # Toast notification system
│   │   ├── strength-meter.js    # Password strength meter UI
│   │   ├── entry-card.js        # Entry preview card
│   │   ├── search-bar.js        # Debounced search bar
│   │   ├── fab.js               # Floating action button
│   │   └── nav-bar.js           # 4-tab bottom navigation bar
│   ├── screens/                 # Application screens
│   │   ├── onboarding.js        # 3-step setup and recovery key display
│   │   ├── lock-screen.js       # Unlock and rate-limiting UI
│   │   ├── dashboard.js         # Home stats, quick actions, recent items
│   │   ├── vault-list.js        # Searchable and filterable entry list
│   │   ├── entry-detail.js      # Entry view/editor
│   │   ├── generator.js         # Standalone password generator
│   │   └── settings.js          # Settings, theme switcher, security tools
│   └── styles/
│       ├── index.css            # CSS tokens, reset, typography, 9 themes
│       ├── components.css       # Component-specific styles
│       └── screens.css          # Screen layouts and animations
└── tests/
    ├── crypto.test.js           # 35 cryptographic unit tests
    ├── database.test.js         # 24 IndexedDB & atomic transaction tests
    ├── services.test.js         # 33 service lifecycle & backup tests
    └── e2e.test.js              # 53 end-to-end user journey tests
```

---

## 7. Verification & Quality Assurance

VaultGuard is validated by an automated test suite comprising **145 automated tests**:

* **Crypto Test Suite (`tests/crypto.test.js`)**: 35 passed, 0 failed.
  - Verifies KDF salt generation, AES-KW wrap/unwrap, AES-256-GCM encryption, Canonical AAD tampering rejection, and password generator entropy.
* **Database Test Suite (`tests/database.test.js`)**: 24 passed, 0 failed.
  - Verifies IndexedDB store schemas, atomic transaction rollbacks, and confirms that stored records contain zero unencrypted secrets.
* **Services Test Suite (`tests/services.test.js`)**: 33 passed, 0 failed.
  - Verifies in-memory search index lifecycle, exponential rate-limiting calculations, re-authentication, and backup header AAD verification.
* **End-to-End Test Suite (`tests/e2e.test.js`)**: 53 passed, 0 failed.
  - Validates the complete user lifecycle: onboarding, multi-type CRUD, theme switching, memory clearing on lock, password change, recovery key regeneration, and full backup/restore.
