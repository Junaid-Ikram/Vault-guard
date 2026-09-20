/**
 * VaultGuard — Official Brand Logos (brand-logos.js)
 * 
 * Uses 100% authentic official brand vector SVGs sourced directly from:
 * - selfh.st/icons (https://selfh.st/icons/)
 * - developer-icons (https://xandemon.github.io/developer-icons/)
 * 
 * Inlined vector SVGs ensure 0ms instant rendering, zero CORS restrictions,
 * full color fidelity, and 100% offline availability.
 */

import { KNOWN_APP_PACKAGES } from '../services/autofill.js';
import { OFFICIAL_BRAND_SVGS } from './brand-svgs-data.js';

/**
 * Maps query identifiers, packages, and domains to official SVG keys in OFFICIAL_BRAND_SVGS.
 */
const BUNDLED_OFFICIAL_ICONS = {
  // Social
  'instagram': 'instagram',
  'com.instagram.android': 'instagram',
  'instagram.com': 'instagram',
  'insta': 'instagram',

  'facebook': 'facebook',
  'com.facebook.katana': 'facebook',
  'com.facebook.orca': 'facebook',
  'facebook.com': 'facebook',
  'fb': 'facebook',
  'meta': 'facebook',

  'x (twitter)': 'x',
  'twitter': 'x',
  'com.twitter.android': 'x',
  'x.com': 'x',
  'twitter.com': 'x',
  'x': 'x',

  'whatsapp': 'whatsapp',
  'com.whatsapp': 'whatsapp',
  'whatsapp.com': 'whatsapp',

  'telegram': 'telegram',
  'org.telegram.messenger': 'telegram',
  'telegram.org': 'telegram',

  'discord': 'discord',
  'com.discord': 'discord',
  'discord.com': 'discord',

  'tiktok': 'tiktok',
  'com.zhiliaoapp.musically': 'tiktok',
  'tiktok.com': 'tiktok',

  'snapchat': 'snapchat',
  'com.snapchat.android': 'snapchat',
  'snapchat.com': 'snapchat',

  'reddit': 'reddit',
  'com.reddit.frontpage': 'reddit',
  'reddit.com': 'reddit',

  'pinterest': 'pinterest',
  'com.pinterest': 'pinterest',
  'pinterest.com': 'pinterest',

  'linkedin': 'linkedin',
  'com.linkedin.android': 'linkedin',
  'linkedin.com': 'linkedin',

  // Email & Tech
  'gmail': 'gmail',
  'com.google.android.gm': 'gmail',
  'mail.google.com': 'gmail',

  'google': 'google',
  'google.com': 'google',

  'protonmail': 'protonmail',
  'ch.protonmail.android': 'protonmail',
  'proton.me': 'protonmail',

  'microsoft': 'microsoft',
  'microsoft.com': 'microsoft',
  'outlook': 'outlook',
  'com.microsoft.office.outlook': 'outlook',
  'outlook.com': 'outlook',

  'apple': 'apple',
  'apple.com': 'apple',
  'icloud': 'apple',

  // Work & Dev
  'fiverr': 'fiverr',
  'com.fiverr.fiverr': 'fiverr',
  'fiverr.com': 'fiverr',

  'upwork': 'upwork',
  'com.upwork.android': 'upwork',
  'upwork.com': 'upwork',

  'freelancer': 'freelancer',
  'com.freelancer.android.messenger': 'freelancer',
  'freelancer.com': 'freelancer',

  'github': 'github',
  'com.github.android': 'github',
  'github.com': 'github',

  'slack': 'slack',
  'com.slack': 'slack',
  'slack.com': 'slack',

  'notion': 'notion',
  'notion.id': 'notion',
  'notion.so': 'notion',

  'trello': 'trello',
  'com.trello': 'trello',
  'trello.com': 'trello',

  'asana': 'asana',
  'com.asana.app': 'asana',
  'asana.com': 'asana',

  'canva': 'canva',
  'com.canva.editor': 'canva',
  'canva.com': 'canva',

  'zoom': 'zoom',
  'us.zoom.videomeetings': 'zoom',
  'zoom.us': 'zoom',

  'dropbox': 'dropbox',
  'com.dropbox.android': 'dropbox',
  'dropbox.com': 'dropbox',

  // Entertainment
  'spotify': 'spotify',
  'com.spotify.music': 'spotify',
  'spotify.com': 'spotify',

  'netflix': 'netflix',
  'com.netflix.mediaclient': 'netflix',
  'netflix.com': 'netflix',

  'youtube': 'youtube',
  'com.google.android.youtube': 'youtube',
  'youtube.com': 'youtube',

  'twitch': 'twitch',
  'tv.twitch.android.app': 'twitch',
  'twitch.tv': 'twitch',

  'hulu': 'hulu',
  'com.hulu.plus': 'hulu',
  'hulu.com': 'hulu',

  'steam': 'steam',
  'com.valvesoftware.android.steam.community': 'steam',
  'steampowered.com': 'steam',

  'duolingo': 'duolingo',
  'com.duolingo': 'duolingo',
  'duolingo.com': 'duolingo',

  'disneyplus': 'disneyplus',
  'disney+': 'disneyplus',
  'disney': 'disneyplus',
  'com.disney.disneyplus': 'disneyplus',
  'disneyplus.com': 'disneyplus',

  // Shopping & Travel
  'amazon': 'amazon',
  'com.amazon.mshop.android.shopping': 'amazon',
  'amazon.com': 'amazon',

  'ebay': 'ebay',
  'com.ebay.mobile': 'ebay',
  'ebay.com': 'ebay',

  'etsy': 'etsy',
  'com.etsy.android': 'etsy',
  'etsy.com': 'etsy',

  'aliexpress': 'aliexpress',
  'com.alibaba.aliexpresshd': 'aliexpress',
  'aliexpress.com': 'aliexpress',

  'uber': 'uber',
  'com.ubercab': 'uber',
  'uber.com': 'uber',

  'ubereats': 'ubereats',
  'com.ubercab.eats': 'ubereats',
  'ubereats.com': 'ubereats',

  'doordash': 'doordash',
  'com.dd.doordash': 'doordash',
  'doordash.com': 'doordash',

  'airbnb': 'airbnb',
  'com.airbnb.android': 'airbnb',
  'airbnb.com': 'airbnb',

  // Finance
  'paypal': 'paypal',
  'com.paypal.android.p2pmobile': 'paypal',
  'paypal.com': 'paypal',

  'cashapp': 'cashapp',
  'cash app': 'cashapp',
  'com.squareup.cash': 'cashapp',
  'cash.app': 'cashapp',

  'revolut': 'revolut',
  'com.revolut.revolut': 'revolut',
  'revolut.com': 'revolut',

  'binance': 'binance',
  'com.binance.dev': 'binance',
  'binance.com': 'binance',

  'coinbase': 'coinbase',
  'com.coinbase.android': 'coinbase',
  'coinbase.com': 'coinbase',

  'robinhood': 'robinhood',
  'com.robinhood.android': 'robinhood',
  'robinhood.com': 'robinhood',

  'chase': 'chase',
  'com.chase.sig.android': 'chase',
  'chase.com': 'chase',

  'venmo': 'venmo',
  'com.venmo': 'venmo',
  'venmo.com': 'venmo',

  'bank of america': 'bankofamerica',
  'bankofamerica.com': 'bankofamerica',
  'bofa': 'bankofamerica',
  'com.infonow.bofa': 'bankofamerica',

  'wells fargo': 'wellsfargo',
  'wellsfargo': 'wellsfargo',
  'wellsfargo.com': 'wellsfargo',
  'com.wf.wellsfargomobile': 'wellsfargo',
};

/**
 * Extracts clean domain hostname from URL string.
 * @param {string} str 
 * @returns {string}
 */
export function extractDomainFromUrl(str) {
  if (!str) return '';
  let s = str.trim().toLowerCase();
  try {
    if (!s.startsWith('http://') && !s.startsWith('https://')) {
      s = 'https://' + s;
    }
    const url = new URL(s);
    return url.hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

/**
 * Finds the bundled SVG key if available.
 * @param {string|object} query 
 * @returns {string|null}
 */
export function getBundledIconKey(query) {
  if (!query) return null;

  let candidates = [];
  if (typeof query === 'string') {
    candidates.push(query.toLowerCase().trim());
  } else if (typeof query === 'object') {
    if (query.packageId) candidates.push(query.packageId.toLowerCase().trim());
    if (query.androidPackage) candidates.push(query.androidPackage.toLowerCase().trim());
    if (query.name) candidates.push(query.name.toLowerCase().trim());
    if (query.title) candidates.push(query.title.toLowerCase().trim());
    if (query.domain) candidates.push(query.domain.toLowerCase().trim());
    if (query.url) {
      const d = extractDomainFromUrl(query.url);
      if (d) candidates.push(d);
    }
  }

  for (const c of candidates) {
    if (!c) continue;
    if (BUNDLED_OFFICIAL_ICONS[c] && OFFICIAL_BRAND_SVGS[BUNDLED_OFFICIAL_ICONS[c]]) {
      return BUNDLED_OFFICIAL_ICONS[c];
    }
  }

  // Check known app packages
  for (const c of candidates) {
    const known = KNOWN_APP_PACKAGES.find(
      (a) =>
        a.packageId.toLowerCase() === c ||
        a.name.toLowerCase() === c ||
        (a.keywords && a.keywords.some((k) => k.toLowerCase() === c))
    );
    if (known) {
      const matchKey = known.packageId.toLowerCase();
      if (BUNDLED_OFFICIAL_ICONS[matchKey] && OFFICIAL_BRAND_SVGS[BUNDLED_OFFICIAL_ICONS[matchKey]]) {
        return BUNDLED_OFFICIAL_ICONS[matchKey];
      }
      const nameKey = known.name.toLowerCase();
      if (BUNDLED_OFFICIAL_ICONS[nameKey] && OFFICIAL_BRAND_SVGS[BUNDLED_OFFICIAL_ICONS[nameKey]]) {
        return BUNDLED_OFFICIAL_ICONS[nameKey];
      }
    }
  }

  return null;
}

/**
 * Resolves the primary domain for custom favicon lookup.
 * @param {string|object} query 
 * @returns {string}
 */
export function resolveDomain(query) {
  if (!query) return '';

  if (typeof query === 'object') {
    if (query.domain) {
      const d = extractDomainFromUrl(query.domain);
      if (d) return d;
    }
    if (query.url) {
      const d = extractDomainFromUrl(query.url);
      if (d) return d;
    }
    if (query.packageId) {
      const known = KNOWN_APP_PACKAGES.find((a) => a.packageId.toLowerCase() === query.packageId.toLowerCase());
      if (known?.domain) return known.domain;
    }
    if (query.title) {
      return resolveDomain(query.title);
    }
    if (query.name) {
      return resolveDomain(query.name);
    }
    return '';
  }

  const clean = query.trim().toLowerCase();
  const known = KNOWN_APP_PACKAGES.find(
    (a) =>
      a.packageId.toLowerCase() === clean ||
      a.name.toLowerCase() === clean ||
      (a.keywords && a.keywords.some((k) => k.toLowerCase() === clean))
  );
  if (known?.domain) return known.domain;

  if (clean.includes('.')) {
    const extracted = extractDomainFromUrl(clean);
    if (extracted && extracted.includes('.')) return extracted;
  }

  const cleanWord = clean.replace(/[^a-z0-9]/g, '');
  if (cleanWord.length >= 3) {
    return `${cleanWord}.com`;
  }

  return '';
}

/**
 * Resolves initial letter fallback.
 * @param {string|object} query 
 * @returns {string}
 */
function resolveInitialLetter(query) {
  if (!query) return 'A';
  if (typeof query === 'string') {
    const letter = query.trim().charAt(0).toUpperCase();
    return /[A-Z0-9]/.test(letter) ? letter : 'A';
  }
  const name = query.name || query.title || query.packageId || query.domain || 'A';
  const letter = name.trim().charAt(0).toUpperCase();
  return /[A-Z0-9]/.test(letter) ? letter : 'A';
}

/**
 * Returns an HTML string rendering the official brand logo.
 * 
 * Priorities:
 * 1. Inlined official vector SVG from selfh.st/icons and developer-icons (0ms, 100% offline, crisp vector)
 * 2. High-res official favicon from Google Favicon API (sz=128)
 * 3. DuckDuckGo high-res icon API
 * 4. Elegant initial letter avatar fallback
 * 
 * @param {string|object} query 
 * @param {number} [size=34] 
 * @param {string} [fallbackText=''] 
 * @returns {string}
 */
export function getAppLogoHtml(query, size = 34, fallbackText = '') {
  const letter = fallbackText || resolveInitialLetter(query);
  const iconKey = getBundledIconKey(query);

  // 1. Inlined official vector SVG directly from selfh.st/icons / developer-icons
  if (iconKey && OFFICIAL_BRAND_SVGS[iconKey]) {
    return `
      <div class="brand-logo-container" style="width: ${size}px; height: ${size}px; border-radius: 8px; background: #ffffff; display: inline-flex; align-items: center; justify-content: center; overflow: hidden; flex-shrink: 0; box-shadow: 0 1px 3px rgba(0,0,0,0.12); border: 1px solid rgba(0,0,0,0.08); padding: 4px; vertical-align: middle;">
        ${OFFICIAL_BRAND_SVGS[iconKey]}
      </div>
    `;
  }

  // 2. Custom or user-entered domain: fetch official favicon from Google without CORS restrictions
  const domain = resolveDomain(query);
  if (!domain) {
    return `
      <div class="brand-logo-fallback" style="width: ${size}px; height: ${size}px; border-radius: 8px; background: var(--accent-glow); color: var(--accent-primary); display: inline-flex; align-items: center; justify-content: center; font-weight: 700; font-size: ${Math.round(size * 0.42)}px; flex-shrink: 0; border: 1px solid var(--border-subtle); vertical-align: middle;">
        ${letter}
      </div>
    `;
  }

  const primaryUrl = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=128`;
  const fallbackDdUrl = `https://icons.duckduckgo.com/ip3/${encodeURIComponent(domain)}.ico`;

  return `
    <div class="brand-logo-container" style="width: ${size}px; height: ${size}px; border-radius: 8px; background: #ffffff; display: inline-flex; align-items: center; justify-content: center; overflow: hidden; flex-shrink: 0; box-shadow: 0 1px 3px rgba(0,0,0,0.12); border: 1px solid rgba(0,0,0,0.08); padding: 4px; vertical-align: middle;">
      <img 
        src="${primaryUrl}" 
        alt="${domain}" 
        loading="lazy"
        style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 4px;"
        onerror="if (this.dataset.triedFallback) { this.parentElement.style.background='var(--accent-glow)'; this.parentElement.style.color='var(--accent-primary)'; this.parentElement.innerHTML='${letter}'; } else { this.dataset.triedFallback='1'; this.src='${fallbackDdUrl}'; }"
      />
    </div>
  `;
}

/**
 * Backward compatibility: getBrandLogoSvg delegates directly to getAppLogoHtml
 */
export function getBrandLogoSvg(query, size = 32) {
  return getAppLogoHtml(query, size);
}
