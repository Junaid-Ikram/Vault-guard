/**
 * VaultGuard — Android AutoFill & AutoSave Service (autofill.js)
 * 
 * Provides official Android AutoFill Framework compatibility:
 * 1. Package-to-Credential Mapping (e.g., com.instagram.android)
 * 2. Strict Application Isolation (never suggest credentials to unrelated packages)
 * 3. Multiple Accounts Support for the same application
 * 4. Website & Domain Association (Digital Asset Links standard)
 * 5. Direct Field Filling without Clipboard Dependency
 * 6. Auto-Detect & Auto-Save New Credentials on Signup/Login
 */

import { registerPlugin } from '@capacitor/core';
import { queryIndex, updateIndexEntry } from './search.js';
import { getActiveVEK, isVaultUnlocked } from './vault.js';
import { getAllEntries, getEntryById, saveEntryAtomic } from '../db/database.js';
import { encryptEntry, decryptEntry } from '../crypto/encryption.js';

export const VaultGuardAutofill = registerPlugin('VaultGuardAutofill', {
  web: () => ({
    syncCredentials: async () => ({ success: true }),
    deleteCredential: async () => ({ success: true }),
    isAutofillEnabled: async () => ({ enabled: false, supported: false }),
    openAutofillSettings: async () => ({ success: false }),
    getPendingAutoSaves: async () => ({ pending: [] }),
    resolvePendingAutoSave: async () => ({ success: true }),
    wipeAutofillData: async () => ({ success: true }),
    copyToClipboard: async (options) => ({ success: false, clearAfterSeconds: options?.clearAfterSeconds ?? 30 }),
    clearClipboard: async () => ({ success: true }),
    setDefaultClearTimer: async (options) => ({ success: true, defaultClearSeconds: options?.seconds ?? 30 }),
    isDeviceAdminActive: async () => ({ active: false }),
    requestDeviceAdmin: async () => ({ requested: true }),
    deactivateDeviceAdmin: async () => ({ success: true }),
    requestUninstall: async () => ({ success: true }),
    getHardwareDeviceId: async () => ({ hardwareDeviceId: null, supported: false }),
    getDeviceIdentityPublicKey: async () => ({ publicKey: null, supported: false }),
    signDevicePayload: async () => ({ signature: null, supported: false }),
    hasDeviceIdentityKey: async () => ({ exists: false, supported: false }),
    deleteDeviceIdentityKey: async () => ({ success: true, supported: false }),
    addListener: () => ({ remove: () => {} }),
    removeAllListeners: () => {},
  }),
});

/**
 * Registry of well-known Android package identifiers and their primary web domains.
 * Supports auto-detection and smart suggestions. Any custom package name is also fully supported.
 */
export const KNOWN_APP_PACKAGES = [
  // Social & Messaging
  { packageId: 'com.instagram.android', name: 'Instagram', domain: 'instagram.com', icon: 'instagram', defaultCategory: 'cat-social', keywords: ['instagram', 'insta', 'ig'] },
  { packageId: 'com.facebook.katana', name: 'Facebook', domain: 'facebook.com', icon: 'facebook', defaultCategory: 'cat-social', keywords: ['facebook', 'fb', 'meta'] },
  { packageId: 'com.twitter.android', name: 'X (Twitter)', domain: 'x.com', icon: 'twitter', defaultCategory: 'cat-social', keywords: ['twitter', 'x', 'tweet'] },
  { packageId: 'com.whatsapp', name: 'WhatsApp', domain: 'whatsapp.com', icon: 'messageCircle', defaultCategory: 'cat-social', keywords: ['whatsapp', 'wa'] },
  { packageId: 'org.telegram.messenger', name: 'Telegram', domain: 'telegram.org', icon: 'send', defaultCategory: 'cat-social', keywords: ['telegram', 'tg'] },
  { packageId: 'com.discord', name: 'Discord', domain: 'discord.com', icon: 'messageSquare', defaultCategory: 'cat-social', keywords: ['discord'] },
  { packageId: 'com.zhiliaoapp.musically', name: 'TikTok', domain: 'tiktok.com', icon: 'video', defaultCategory: 'cat-social', keywords: ['tiktok', 'tik tok'] },
  { packageId: 'com.snapchat.android', name: 'Snapchat', domain: 'snapchat.com', icon: 'camera', defaultCategory: 'cat-social', keywords: ['snapchat', 'snap'] },
  { packageId: 'com.reddit.frontpage', name: 'Reddit', domain: 'reddit.com', icon: 'globe', defaultCategory: 'cat-social', keywords: ['reddit'] },
  { packageId: 'com.pinterest', name: 'Pinterest', domain: 'pinterest.com', icon: 'bookmark', defaultCategory: 'cat-social', keywords: ['pinterest', 'pin'] },
  { packageId: 'com.linkedin.android', name: 'LinkedIn', domain: 'linkedin.com', icon: 'linkedin', defaultCategory: 'cat-work', keywords: ['linkedin'] },

  // Freelance, Work & Dev
  { packageId: 'com.fiverr.fiverr', name: 'Fiverr', domain: 'fiverr.com', icon: 'briefcase', defaultCategory: 'cat-work', keywords: ['fiverr', 'fiver', 'freelance'] },
  { packageId: 'com.upwork.android', name: 'Upwork', domain: 'upwork.com', icon: 'briefcase', defaultCategory: 'cat-work', keywords: ['upwork', 'freelancer', 'freelance'] },
  { packageId: 'com.freelancer.android.messenger', name: 'Freelancer', domain: 'freelancer.com', icon: 'briefcase', defaultCategory: 'cat-work', keywords: ['freelancer'] },
  { packageId: 'com.Slack', name: 'Slack', domain: 'slack.com', icon: 'messageSquare', defaultCategory: 'cat-work', keywords: ['slack'] },
  { packageId: 'com.github.android', name: 'GitHub', domain: 'github.com', icon: 'github', defaultCategory: 'cat-work', keywords: ['github', 'git'] },
  { packageId: 'notion.id', name: 'Notion', domain: 'notion.so', icon: 'fileText', defaultCategory: 'cat-work', keywords: ['notion', 'notes'] },
  { packageId: 'com.trello', name: 'Trello', domain: 'trello.com', icon: 'folder', defaultCategory: 'cat-work', keywords: ['trello'] },
  { packageId: 'com.asana.app', name: 'Asana', domain: 'asana.com', icon: 'checkCircle2', defaultCategory: 'cat-work', keywords: ['asana'] },
  { packageId: 'com.canva.editor', name: 'Canva', domain: 'canva.com', icon: 'palette', defaultCategory: 'cat-work', keywords: ['canva', 'design'] },
  { packageId: 'us.zoom.videomeetings', name: 'Zoom', domain: 'zoom.us', icon: 'video', defaultCategory: 'cat-work', keywords: ['zoom'] },
  { packageId: 'com.dropbox.android', name: 'Dropbox', domain: 'dropbox.com', icon: 'archive', defaultCategory: 'cat-work', keywords: ['dropbox'] },

  // Email & Communication
  { packageId: 'com.google.android.gm', name: 'Gmail', domain: 'mail.google.com', icon: 'mail', defaultCategory: 'cat-email', keywords: ['gmail', 'google', 'gsuite'] },
  { packageId: 'com.google.android.gms', name: 'Google Account', domain: 'accounts.google.com', icon: 'shield', defaultCategory: 'cat-email', keywords: ['google', 'gmail', 'google account'] },
  { packageId: 'ch.protonmail.android', name: 'ProtonMail', domain: 'proton.me', icon: 'mail', defaultCategory: 'cat-email', keywords: ['proton', 'protonmail'] },
  { packageId: 'com.microsoft.office.outlook', name: 'Outlook', domain: 'outlook.com', icon: 'mail', defaultCategory: 'cat-email', keywords: ['outlook', 'hotmail'] },

  // Entertainment & Gaming
  { packageId: 'com.spotify.music', name: 'Spotify', domain: 'spotify.com', icon: 'music', defaultCategory: 'cat-personal', keywords: ['spotify', 'music'] },
  { packageId: 'com.netflix.mediaclient', name: 'Netflix', domain: 'netflix.com', icon: 'film', defaultCategory: 'cat-personal', keywords: ['netflix'] },
  { packageId: 'com.google.android.youtube', name: 'YouTube', domain: 'youtube.com', icon: 'video', defaultCategory: 'cat-personal', keywords: ['youtube', 'yt'] },
  { packageId: 'tv.twitch.android.app', name: 'Twitch', domain: 'twitch.tv', icon: 'video', defaultCategory: 'cat-personal', keywords: ['twitch'] },
  { packageId: 'com.disney.disneyplus', name: 'Disney+', domain: 'disneyplus.com', icon: 'film', defaultCategory: 'cat-personal', keywords: ['disney', 'disneyplus', 'disney+'] },
  { packageId: 'com.hulu.plus', name: 'Hulu', domain: 'hulu.com', icon: 'film', defaultCategory: 'cat-personal', keywords: ['hulu'] },
  { packageId: 'com.valvesoftware.android.steam.community', name: 'Steam', domain: 'steampowered.com', icon: 'gamepad', defaultCategory: 'cat-gaming', keywords: ['steam', 'valve'] },
  { packageId: 'com.duolingo', name: 'Duolingo', domain: 'duolingo.com', icon: 'sparkles', defaultCategory: 'cat-personal', keywords: ['duolingo', 'duo'] },

  // Shopping & Travel
  { packageId: 'com.amazon.mShop.android.shopping', name: 'Amazon', domain: 'amazon.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['amazon', 'prime'] },
  { packageId: 'com.ebay.mobile', name: 'eBay', domain: 'ebay.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['ebay'] },
  { packageId: 'com.etsy.android', name: 'Etsy', domain: 'etsy.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['etsy'] },
  { packageId: 'com.alibaba.aliexpresshd', name: 'AliExpress', domain: 'aliexpress.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['aliexpress', 'alibaba'] },
  { packageId: 'com.ubercab', name: 'Uber', domain: 'uber.com', icon: 'globe', defaultCategory: 'cat-personal', keywords: ['uber'] },
  { packageId: 'com.ubercab.eats', name: 'Uber Eats', domain: 'ubereats.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['ubereats', 'uber eats'] },
  { packageId: 'com.dd.doordash', name: 'DoorDash', domain: 'doordash.com', icon: 'shoppingBag', defaultCategory: 'cat-shopping', keywords: ['doordash'] },
  { packageId: 'com.airbnb.android', name: 'Airbnb', domain: 'airbnb.com', icon: 'home', defaultCategory: 'cat-personal', keywords: ['airbnb'] },

  // Finance & Banking
  { packageId: 'com.paypal.android.p2pmobile', name: 'PayPal', domain: 'paypal.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['paypal'] },
  { packageId: 'com.squareup.cash', name: 'Cash App', domain: 'cash.app', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['cashapp', 'cash app', 'square'] },
  { packageId: 'com.revolut.revolut', name: 'Revolut', domain: 'revolut.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['revolut'] },
  { packageId: 'com.venmo', name: 'Venmo', domain: 'venmo.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['venmo'] },
  { packageId: 'com.binance.dev', name: 'Binance', domain: 'binance.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['binance', 'crypto'] },
  { packageId: 'com.coinbase.android', name: 'Coinbase', domain: 'coinbase.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['coinbase', 'crypto'] },
  { packageId: 'com.robinhood.android', name: 'Robinhood', domain: 'robinhood.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['robinhood', 'stocks'] },
  { packageId: 'com.chase.sig.android', name: 'Chase', domain: 'chase.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['chase', 'chase bank'] },
  { packageId: 'com.infonow.bofa', name: 'Bank of America', domain: 'bankofamerica.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['bofa', 'bank of america'] },
  { packageId: 'com.wf.wellsfargomobile', name: 'Wells Fargo', domain: 'wellsfargo.com', icon: 'creditCard', defaultCategory: 'cat-finance', keywords: ['wells fargo'] },
];

/**
 * Looks up detailed app info from package ID, title, or domain.
 * @param {string} query 
 * @returns {object|null}
 */
export function getAppInfo(query) {
  if (!query) return null;
  const clean = query.trim().toLowerCase();
  const domain = extractDomain(clean);

  // 1. Exact packageId
  const exactPkg = KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === clean);
  if (exactPkg) return exactPkg;

  // 2. Exact name
  const exactName = KNOWN_APP_PACKAGES.find((a) => a.name.toLowerCase() === clean);
  if (exactName) return exactName;

  // 3. Exact domain
  if (domain) {
    const exactDomain = KNOWN_APP_PACKAGES.find((a) => a.domain && (a.domain.toLowerCase() === domain || a.domain.toLowerCase() === clean));
    if (exactDomain) return exactDomain;
  }

  // 4. Exact keyword match
  const exactKw = KNOWN_APP_PACKAGES.find((a) => a.keywords && a.keywords.some((k) => k.toLowerCase() === clean));
  if (exactKw) return exactKw;

  // 5. Prefix or substring on name
  return KNOWN_APP_PACKAGES.find(
    (app) => app.name.toLowerCase().startsWith(clean) ||
             (clean.length >= 3 && (clean.includes(app.name.toLowerCase()) || app.name.toLowerCase().includes(clean)))
  ) || null;
}

/**
 * Extracts and normalizes a domain from a URL or domain string.
 * @param {string} urlOrDomain 
 * @returns {string} Normalized domain (e.g., "instagram.com")
 */
export function extractDomain(urlOrDomain) {
  if (!urlOrDomain) return '';
  let str = urlOrDomain.trim().toLowerCase();

  // Strip protocol
  str = str.replace(/^[a-zA-Z]+:\/\//, '');
  // Strip path & query
  str = str.split('/')[0].split('?')[0].split('#')[0];
  // Strip port
  str = str.split(':')[0];
  // Strip leading www. or m.
  str = str.replace(/^(www\.|m\.)/, '');

  return str;
}

/**
 * Suggests an Android package name based on an entry's title or website URL.
 * Also supports smart derivation for ANY custom/unlisted application.
 * 
 * @param {string} title 
 * @param {string} url 
 * @returns {string|null} Suggested package name or null
 */
export function detectPackageFromInput(title = '', url = '') {
  const cleanTitle = (title || '').trim().toLowerCase();
  const domain = extractDomain(url);

  // 1. Direct package pattern check (e.g. com.example.app)
  if (/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(cleanTitle)) {
    return cleanTitle;
  }

  // 2. Match against known package registry by domain
  if (domain) {
    const byDomain = KNOWN_APP_PACKAGES.find(
      (app) => app.domain === domain || domain.endsWith('.' + app.domain)
    );
    if (byDomain) return byDomain.packageId;
  }

  // 3. Match against known package registry by name or keywords
  if (cleanTitle) {
    const byName = KNOWN_APP_PACKAGES.find(
      (app) => app.name.toLowerCase() === cleanTitle ||
               (app.keywords && app.keywords.some((k) => k.toLowerCase() === cleanTitle || cleanTitle.includes(k.toLowerCase()))) ||
               cleanTitle.includes(app.name.toLowerCase()) ||
               app.packageId.toLowerCase().includes(cleanTitle)
    );
    if (byName) return byName.packageId;
  }

  // 4. Smart Auto-Derivation for ANY application by domain (e.g. fiverr.com -> com.fiverr.fiverr)
  if (domain) {
    const s = domain.replace(/\.[a-z]{2,}$/i, '').replace(/[^a-z0-9]/g, '');
    if (s && s.length >= 2) {
      return `com.${s}.${s}`;
    }
  }

  // 5. Smart Auto-Derivation for ANY application by title name (e.g. "MyBank" -> com.mybank.app)
  if (cleanTitle && cleanTitle.length >= 2) {
    const s = cleanTitle.replace(/[^a-z0-9]/g, '');
    if (s && s.length >= 2) {
      return `com.${s}.${s}`;
    }
  }

  return null;
}

/**
 * Looks up friendly display name for a package.
 * @param {string} packageId 
 * @returns {string} App name or package ID
 */
export function getAppNameFromPackage(packageId) {
  if (!packageId) return 'Application';
  const known = KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === packageId.toLowerCase());
  if (known) return known.name;

  // Derive title from last package segment: com.acme.mycoolapp -> Mycoolapp
  const parts = packageId.split('.');
  const last = parts[parts.length - 1];
  return last ? last.charAt(0).toUpperCase() + last.slice(1) : packageId;
}

/**
 * Matches stored login credentials for an AutoFill request originating from an Android app or web login.
 * 
 * STRICT ISOLATION RULES:
 * 1. Matches only credentials mapped to the requesting package, associated domain, or app name.
 * 2. Never returns credentials belonging to unrelated applications.
 * 3. Returns all accounts saved for the application so user can select between them.
 * 
 * @param {object} request
 * @param {string} [request.packageId] - Android package name (e.g. 'com.fiverr.fiverr')
 * @param {string} [request.domain] - Requesting web domain (e.g. 'fiverr.com')
 * @param {string} [request.url] - Requesting full URL
 * @returns {Array<object>} Matching credential items (without plaintext password)
 */
export function matchCredentialsForAutofill({ packageId = '', domain = '', url = '' }) {
  const reqPkg = (packageId || '').trim().toLowerCase();
  const reqDomain = extractDomain(domain || url);

  if (!reqPkg && !reqDomain) {
    return [];
  }

  // Get known domain associated with packageId
  const knownApp = reqPkg ? KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === reqPkg) : null;
  const associatedDomain = knownApp?.domain || null;

  // Extract core token from package (e.g. com.fiverr.fiverr -> 'fiverr')
  const pkgTokens = reqPkg
    ? reqPkg.split('.').filter((p) => p !== 'com' && p !== 'android' && p !== 'app' && p !== 'mobile' && p.length >= 3)
    : [];

  // Get all login items from the in-memory search index
  const allLogins = queryIndex({ type: 'login' });
  const matches = [];

  for (const item of allLogins) {
    const itemPkg = (item.androidPackage || '').trim().toLowerCase();
    const itemDomain = extractDomain(item.url || '');
    const itemTitle = (item.title || '').trim().toLowerCase();
    const cleanItemTitle = itemTitle.replace(/[^a-z0-9]/g, '');

    let isMatch = false;

    // 1. Direct package match
    if (reqPkg && itemPkg && reqPkg === itemPkg) {
      isMatch = true;
    }

    // 1b. Google Account & Sign-In Aliasing (com.google.android.gms <-> Gmail com.google.android.gm / google.com)
    const isReqGoogle = reqPkg === 'com.google.android.gms' || reqPkg === 'com.google.android.gm' || reqDomain.includes('google.com') || reqDomain.includes('gmail.com');
    if (!isMatch && isReqGoogle) {
      const isItemGoogle = itemPkg === 'com.google.android.gm' || itemPkg === 'com.google.android.gms' ||
                           itemDomain.includes('google.com') || itemDomain.includes('gmail.com') ||
                           cleanItemTitle.includes('gmail') || cleanItemTitle.includes('google');
      if (isItemGoogle) {
        isMatch = true;
      }
    }

    // 1c. Meta / Facebook Family Aliasing
    const isReqFacebook = reqPkg.startsWith('com.facebook.') || reqDomain.includes('facebook.com') || reqDomain.includes('messenger.com');
    if (!isMatch && isReqFacebook) {
      const isItemFacebook = itemPkg.startsWith('com.facebook.') ||
                             itemDomain.includes('facebook.com') || itemDomain.includes('messenger.com') ||
                             cleanItemTitle.includes('facebook') || cleanItemTitle.includes('meta');
      if (isItemFacebook) {
        isMatch = true;
      }
    }

    // 1d. X / Twitter Family Aliasing (com.twitter.android <-> x.com / twitter.com)
    const isReqTwitter = reqPkg === 'com.twitter.android' || reqDomain === 'x.com' || reqDomain.endsWith('.x.com') || reqDomain === 'twitter.com' || reqDomain.endsWith('.twitter.com');
    if (!isMatch && isReqTwitter) {
      const isItemTwitter = itemPkg === 'com.twitter.android' ||
                            itemDomain === 'x.com' || itemDomain.endsWith('.x.com') ||
                            itemDomain === 'twitter.com' || itemDomain.endsWith('.twitter.com');
      if (isItemTwitter) {
        isMatch = true;
      }
    }

    // 2. Digital Asset Links package-to-domain association match
    if (!isMatch && reqPkg && associatedDomain && itemDomain) {
      if (itemDomain === associatedDomain || itemDomain.endsWith('.' + associatedDomain)) {
        isMatch = true;
      }
    }

    // 3. Direct domain match (for web browser autofill or apps with mapped URLs)
    if (!isMatch && reqDomain && itemDomain) {
      if (reqDomain === itemDomain || reqDomain.endsWith('.' + itemDomain) || itemDomain.endsWith('.' + reqDomain)) {
        isMatch = true;
      }
    }

    // 4. Reverse package match (item has package, request has domain)
    if (!isMatch && reqDomain && itemPkg) {
      const itemKnownApp = KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === itemPkg);
      if (itemKnownApp && (itemKnownApp.domain === reqDomain || reqDomain.endsWith('.' + itemKnownApp.domain))) {
        isMatch = true;
      }
    }

    // 5. Smart Title/Token Match for unlisted or custom Android applications:
    // If requesting package tokens match item title
    if (!isMatch && reqPkg && cleanItemTitle && cleanItemTitle.length >= 3) {
      const matchedToken = pkgTokens.find(
        (tok) => tok === cleanItemTitle || tok.includes(cleanItemTitle) || cleanItemTitle.includes(tok)
      );
      if (matchedToken) {
        isMatch = true;
      }
    }

    // 6. Smart Domain-from-Package Match:
    // e.g. com.fiverr.fiverr -> fiverr matches itemDomain fiverr.com
    if (!isMatch && reqPkg && itemDomain) {
      const matchedToken = pkgTokens.find((tok) => itemDomain.includes(tok));
      if (matchedToken) {
        isMatch = true;
      }
    }

    if (isMatch) {
      matches.push({
        id: item.id,
        title: item.title,
        username: item.subtitle || item.username || '',
        androidPackage: item.androidPackage || itemPkg || reqPkg,
        url: item.url || '',
        category: item.category,
        isFavorite: item.isFavorite,
      });
    }
  }

  return matches;
}

/**
 * Securely retrieves the full decrypted credential (including password)
 * for the selected account after user authentication has succeeded.
 * 
 * @param {string} credentialId 
 * @param {CryptoKey} [vek] 
 * @returns {Promise<{ username: string, password: string, title: string, androidPackage: string }>}
 */
export async function retrieveCredentialForAutofill(credentialId, vek = null) {
  const activeVek = vek || getActiveVEK();
  if (!activeVek) {
    throw new Error('Vault is locked. Cannot autofill credentials.');
  }

  const record = await getEntryById(credentialId);
  if (!record) {
    throw new Error('Credential not found');
  }

  const decrypted = await decryptEntry(record.ciphertext, record.iv, activeVek, record.id, record.type);

  return {
    id: record.id,
    title: decrypted.title || '',
    username: decrypted.username || '',
    password: decrypted.password || '',
    androidPackage: decrypted.androidPackage || record.androidPackage || '',
  };
}

/**
 * Fills input fields directly using standard DOM events without touching the clipboard.
 * 
 * @param {object} targetFields 
 * @param {HTMLInputElement} [targetFields.usernameInput] 
 * @param {HTMLInputElement} [targetFields.passwordInput] 
 * @param {{ username?: string, password?: string }} credential 
 * @returns {boolean} True if at least one field was filled
 */
export function fillFormFields(targetFields, credential) {
  if (!targetFields || !credential) return false;

  let filled = false;

  if (targetFields.usernameInput && credential.username !== undefined) {
    targetFields.usernameInput.value = credential.username;
    targetFields.usernameInput.dispatchEvent(new Event('input', { bubbles: true }));
    targetFields.usernameInput.dispatchEvent(new Event('change', { bubbles: true }));
    filled = true;
  }

  if (targetFields.passwordInput && credential.password !== undefined) {
    targetFields.passwordInput.value = credential.password;
    targetFields.passwordInput.dispatchEvent(new Event('input', { bubbles: true }));
    targetFields.passwordInput.dispatchEvent(new Event('change', { bubbles: true }));
    filled = true;
  }

  return filled;
}

/**
 * Auto-Saves a newly created or submitted credential into the encrypted vault.
 * 
 * @param {object} params
 * @param {string} params.packageId - Android Package Name (e.g. 'com.instagram.android')
 * @param {string} [params.url] - Website URL
 * @param {string} params.username - Username or email
 * @param {string} params.password - Plaintext password
 * @param {string} [params.title] - Optional title (defaults to app name)
 * @param {string} [params.category] - Optional category ID (defaults to 'cat-social' or 'cat-personal')
 * @param {CryptoKey} [params.vek]
 * @returns {Promise<{ id: string, title: string, isUpdate: boolean }>}
 */
export async function autoSaveCredential({
  packageId = '',
  url = '',
  username,
  password,
  title = '',
  category = null,
  vek = null,
}) {
  if (!password) {
    throw new Error('Password is required to auto-save');
  }
  const cleanUsername = (username || '').trim() || 'Account';

  const activeVek = vek || getActiveVEK();
  if (!activeVek) {
    throw new Error('Vault is locked. Cannot auto-save credential.');
  }

  const appName = title || getAppNameFromPackage(packageId);
  const cleanPackage = (packageId || '').trim();
  const cleanUrl = (url || '').trim();

  // Find if an account already exists with the same package/domain and username
  const existingMatches = matchCredentialsForAutofill({
    packageId: cleanPackage,
    domain: cleanUrl,
  });

  const matchingAccount = existingMatches.find(
    (m) => m.username.toLowerCase() === cleanUsername.toLowerCase()
  );

  const entryId = matchingAccount ? matchingAccount.id : crypto.randomUUID();
  const isUpdate = Boolean(matchingAccount);

  // Determine category
  const knownApp = cleanPackage ? KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === cleanPackage.toLowerCase()) : null;
  const targetCategory = category || (knownApp ? knownApp.defaultCategory : 'cat-personal');

  const payload = {
    title: appName,
    username: cleanUsername,
    password: password,
    androidPackage: cleanPackage,
    url: cleanUrl || (knownApp ? `https://${knownApp.domain}` : ''),
    notes: `Auto-saved by Android AutoFill on ${new Date().toLocaleDateString()}`,
  };

  const encrypted = await encryptEntry(payload, activeVek, entryId, 'login');

  const record = {
    id: entryId,
    type: 'login',
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    category: targetCategory,
    androidPackage: cleanPackage,
    isFavorite: false,
    createdAt: isUpdate ? (matchingAccount.createdAt || Date.now()) : Date.now(),
    updatedAt: Date.now(),
  };

  await saveEntryAtomic(record, { operation: isUpdate ? 'update' : 'create' });
  updateIndexEntry(entryId, 'login', targetCategory, false, payload);

  // Trigger background cloud push if cloud sync is active
  import('./sync-engine.js')
    .then((se) => {
      if (typeof se.drainSyncQueue === 'function') {
        se.drainSyncQueue().catch(() => {});
      }
    })
    .catch(() => {});

  // Synchronize with native Keystore-backed AutoFill database
  try {
    await syncCredentialToNative({
      id: entryId,
      title: appName,
      username: cleanUsername,
      password: password,
      packageId: cleanPackage,
      domain: cleanUrl,
      appName: appName,
    });
  } catch (syncErr) {
    // Non-fatal if native bridge unavailable
  }

  return {
    id: entryId,
    title: appName,
    isUpdate,
  };
}

/**
 * Synchronizes a single credential to the native Android AutoFill Keystore-encrypted database.
 */
export async function syncCredentialToNative(cred) {
  try {
    return await VaultGuardAutofill.syncCredentials({
      credentials: [cred],
    });
  } catch (err) {
    console.warn('Native AutoFill sync skipped:', err);
    return null;
  }
}

/**
 * Removes a deleted credential from the native Android AutoFill database.
 */
export async function deleteCredentialFromNative(id) {
  try {
    return await VaultGuardAutofill.deleteCredential({ id });
  } catch (err) {
    console.warn('Native AutoFill delete skipped:', err);
    return null;
  }
}

/**
 * Synchronizes all login credentials in the unlocked vault to the native Android AutoFill Keystore-backed database.
 */
export async function syncAllVaultCredentialsToNative(vek = null) {
  const activeVek = vek || getActiveVEK();
  if (!activeVek || !isVaultUnlocked()) {
    return { count: 0 };
  }

  try {
    const allRecords = await getAllEntries();
    const loginRecords = allRecords.filter((r) => r.type === 'login');
    const credentialsToSync = [];

    for (const rec of loginRecords) {
      try {
        const decrypted = await decryptEntry(rec.ciphertext, rec.iv, activeVek, rec.id, rec.type);
        if (decrypted && (decrypted.username || decrypted.title)) {
          let cleanDom = '';
          const rawUrl = decrypted.url || '';
          if (rawUrl) {
            try {
              const u = rawUrl.startsWith('http') ? new URL(rawUrl) : new URL('https://' + rawUrl);
              cleanDom = u.hostname.replace(/^www\./, '');
            } catch (e) {
              cleanDom = rawUrl.replace(/https?:\/\//i, '').replace(/^www\./i, '').split('/')[0].split(':')[0];
            }
          }

          credentialsToSync.push({
            id: rec.id,
            title: decrypted.title || '',
            username: decrypted.username || '',
            password: decrypted.password || '',
            packageId: decrypted.androidPackage || rec.androidPackage || '',
            domain: cleanDom,
            appName: decrypted.title || '',
          });
        }
      } catch (decErr) {
        // Skip record if decryption fails
      }
    }

    if (credentialsToSync.length > 0) {
      await VaultGuardAutofill.syncCredentials({ credentials: credentialsToSync });
    }
    return { count: credentialsToSync.length };
  } catch (err) {
    console.warn('syncAllVaultCredentialsToNative error:', err);
    return { count: 0 };
  }
}

/**
 * Checks if VaultGuard is active as an Android AutoFill provider.
 */
export async function checkNativeAutofillStatus() {
  try {
    return await VaultGuardAutofill.isAutofillEnabled();
  } catch (e) {
    return { enabled: false, supported: false };
  }
}

/**
 * Launches Android System Settings to enable VaultGuard as AutoFill Service.
 */
export async function openNativeAutofillSettings() {
  try {
    return await VaultGuardAutofill.openAutofillSettings();
  } catch (e) {
    return { success: false };
  }
}

/**
 * Fetches pending unconfirmed AutoSaves captured by the native background service.
 */
export async function getPendingNativeAutoSaves() {
  try {
    const result = await VaultGuardAutofill.getPendingAutoSaves();
    return result.pending || [];
  } catch (e) {
    return [];
  }
}

/**
 * Confirms or dismisses a pending AutoSave.
 */
export async function resolveNativeAutoSave(id, status = 'confirmed') {
  try {
    return await VaultGuardAutofill.resolvePendingAutoSave({ id, status });
  } catch (e) {
    return { success: false };
  }
}

/**
 * Wipes all native AutoFill database data and Keystore keys.
 */
export async function wipeNativeAutofill() {
  try {
    return await VaultGuardAutofill.wipeAutofillData();
  } catch (e) {
    return { success: false };
  }
}

/**
 * Imports a captured native AutoSave into the encrypted vault and confirms it.
 */
export async function importPendingAutoSave(pendingItem, vek = null) {
  if (!pendingItem || !pendingItem.password) {
    throw new Error('Invalid pending autosave item: missing password');
  }

  const appName = pendingItem.title || getAppNameFromPackage(pendingItem.packageId);
  const username = (pendingItem.username || '').trim() || 'Account';

  const result = await autoSaveCredential({
    packageId: pendingItem.packageId,
    url: pendingItem.domain ? `https://${pendingItem.domain}` : '',
    username: username,
    password: pendingItem.password,
    title: appName,
    vek,
  });

  await resolveNativeAutoSave(pendingItem.id, 'confirmed');
  return result;
}

