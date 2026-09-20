import fs from 'fs';
import path from 'path';

const outDir = path.resolve('public/brand-icons');
if (!fs.existsSync(outDir)) {
  fs.mkdirSync(outDir, { recursive: true });
}

// Map each app identifier to candidate filenames in selfhst/icons and developer-icons
const appTargets = [
  { id: 'facebook', candidates: ['facebook', 'facebook-color'] },
  { id: 'gmail', candidates: ['gmail', 'google-gmail'] },
  { id: 'google', candidates: ['google', 'google-color'] },
  { id: 'instagram', candidates: ['instagram', 'instagram-color'] },
  { id: 'x', candidates: ['x', 'twitter', 'x-color', 'twitter-color'] },
  { id: 'whatsapp', candidates: ['whatsapp', 'whatsapp-color'] },
  { id: 'telegram', candidates: ['telegram', 'telegram-color'] },
  { id: 'discord', candidates: ['discord', 'discord-color'] },
  { id: 'spotify', candidates: ['spotify', 'spotify-color'] },
  { id: 'netflix', candidates: ['netflix', 'netflix-color'] },
  { id: 'youtube', candidates: ['youtube', 'youtube-color'] },
  { id: 'github', candidates: ['github', 'github-color'] },
  { id: 'slack', candidates: ['slack', 'slack-color'] },
  { id: 'notion', candidates: ['notion', 'notion-color'] },
  { id: 'trello', candidates: ['trello', 'trello-color'] },
  { id: 'asana', candidates: ['asana', 'asana-color'] },
  { id: 'canva', candidates: ['canva', 'canva-color'] },
  { id: 'zoom', candidates: ['zoom', 'zoom-color'] },
  { id: 'dropbox', candidates: ['dropbox', 'dropbox-color'] },
  { id: 'linkedin', candidates: ['linkedin', 'linkedin-color'] },
  { id: 'tiktok', candidates: ['tiktok', 'tiktok-color'] },
  { id: 'snapchat', candidates: ['snapchat', 'snapchat-color'] },
  { id: 'reddit', candidates: ['reddit', 'reddit-color'] },
  { id: 'pinterest', candidates: ['pinterest', 'pinterest-color'] },
  { id: 'protonmail', candidates: ['protonmail', 'proton-mail', 'proton'] },
  { id: 'outlook', candidates: ['outlook', 'microsoft-outlook', 'microsoft'] },
  { id: 'microsoft', candidates: ['microsoft', 'microsoft-color'] },
  { id: 'apple', candidates: ['apple', 'apple-color'] },
  { id: 'steam', candidates: ['steam', 'steam-color'] },
  { id: 'twitch', candidates: ['twitch', 'twitch-color'] },
  { id: 'hulu', candidates: ['hulu', 'hulu-color'] },
  { id: 'disneyplus', candidates: ['disney-plus', 'disneyplus', 'disney'] },
  { id: 'duolingo', candidates: ['duolingo', 'duolingo-color'] },
  { id: 'amazon', candidates: ['amazon', 'amazon-color'] },
  { id: 'ebay', candidates: ['ebay', 'ebay-color'] },
  { id: 'etsy', candidates: ['etsy', 'etsy-color'] },
  { id: 'aliexpress', candidates: ['aliexpress', 'aliexpress-color'] },
  { id: 'uber', candidates: ['uber', 'uber-color'] },
  { id: 'ubereats', candidates: ['uber-eats', 'ubereats'] },
  { id: 'doordash', candidates: ['doordash', 'doordash-color'] },
  { id: 'airbnb', candidates: ['airbnb', 'airbnb-color'] },
  { id: 'paypal', candidates: ['paypal', 'paypal-color'] },
  { id: 'cashapp', candidates: ['cash-app', 'cashapp'] },
  { id: 'revolut', candidates: ['revolut', 'revolut-color'] },
  { id: 'venmo', candidates: ['venmo', 'venmo-color'] },
  { id: 'binance', candidates: ['binance', 'binance-color'] },
  { id: 'coinbase', candidates: ['coinbase', 'coinbase-color'] },
  { id: 'robinhood', candidates: ['robinhood', 'robinhood-color'] },
  { id: 'chase', candidates: ['chase', 'chase-color'] },
  { id: 'bankofamerica', candidates: ['bank-of-america', 'bankofamerica'] },
  { id: 'wellsfargo', candidates: ['wells-fargo', 'wellsfargo'] },
  { id: 'fiverr', candidates: ['fiverr', 'fiverr-color'] },
  { id: 'upwork', candidates: ['upwork', 'upwork-color'] },
  { id: 'freelancer', candidates: ['freelancer', 'freelancer-color'] },
];

async function tryFetch(url) {
  try {
    const res = await fetch(url);
    if (res.ok) {
      const text = await res.text();
      if (text.includes('<svg') && text.length > 50) {
        return text;
      }
    }
  } catch (err) {
    // ignore
  }
  return null;
}

let foundCount = 0;
let missing = [];

for (const target of appTargets) {
  let svg = null;
  let source = '';

  // 1. Try selfh.st/icons
  for (const cand of target.candidates) {
    const url = `https://cdn.jsdelivr.net/gh/selfhst/icons/svg/${cand}.svg`;
    svg = await tryFetch(url);
    if (svg) {
      source = `selfh.st/icons (${cand}.svg)`;
      break;
    }
  }

  // 2. Try developer-icons
  if (!svg) {
    for (const cand of target.candidates) {
      const url = `https://cdn.jsdelivr.net/gh/xandemon/developer-icons/icons/${cand}.svg`;
      svg = await tryFetch(url);
      if (svg) {
        source = `developer-icons (${cand}.svg)`;
        break;
      }
    }
  }

  if (svg) {
    const destPath = path.join(outDir, `${target.id}.svg`);
    fs.writeFileSync(destPath, svg, 'utf-8');
    console.log(`✅ [${target.id}] from ${source} (${svg.length} bytes)`);
    foundCount++;
  } else {
    console.warn(`❌ [${target.id}] not found in selfhst or developer-icons`);
    missing.push(target.id);
  }
}

console.log(`\n========================================`);
console.log(`Total Downloaded: ${foundCount}/${appTargets.length}`);
if (missing.length > 0) {
  console.log(`Missing from both repositories:`, missing.join(', '));
}
console.log(`========================================`);
