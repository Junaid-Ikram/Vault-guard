import fs from 'fs';
import path from 'path';

const outDir = path.resolve('public/brand-icons');
if (!fs.existsSync(outDir)) {
  fs.mkdirSync(outDir, { recursive: true });
}

const icons = [
  { name: 'facebook', slug: 'facebook', color: '1877F2' },
  { name: 'gmail', slug: 'gmail', color: 'EA4335' },
  { name: 'google', slug: 'google', color: '4285F4' },
  { name: 'instagram', slug: 'instagram', color: 'E4405F' },
  { name: 'x', slug: 'x', color: '000000' },
  { name: 'whatsapp', slug: 'whatsapp', color: '25D366' },
  { name: 'telegram', slug: 'telegram', color: '26A5E4' },
  { name: 'discord', slug: 'discord', color: '5865F2' },
  { name: 'spotify', slug: 'spotify', color: '1ED760' },
  { name: 'netflix', slug: 'netflix', color: 'E50914' },
  { name: 'youtube', slug: 'youtube', color: 'FF0000' },
  { name: 'fiverr', slug: 'fiverr', color: '1DBF73' },
  { name: 'upwork', slug: 'upwork', color: '14A800' },
  { name: 'freelancer', slug: 'freelancer', color: '29B2FE' },
  { name: 'github', slug: 'github', color: '181717' },
  { name: 'slack', slug: 'slack', color: '4A154B' },
  { name: 'notion', slug: 'notion', color: '000000' },
  { name: 'trello', slug: 'trello', color: '0052CC' },
  { name: 'asana', slug: 'asana', color: 'F06A6A' },
  { name: 'canva', slug: 'canva', color: '00C4CC' },
  { name: 'zoom', slug: 'zoom', color: '0B5CFF' },
  { name: 'dropbox', slug: 'dropbox', color: '0061FF' },
  { name: 'tiktok', slug: 'tiktok', color: '000000' },
  { name: 'snapchat', slug: 'snapchat', color: 'FFFC00' },
  { name: 'reddit', slug: 'reddit', color: 'FF4500' },
  { name: 'pinterest', slug: 'pinterest', color: 'BD081C' },
  { name: 'linkedin', slug: 'linkedin', color: '0A66C2' },
  { name: 'amazon', slug: 'amazon', color: 'FF9900' },
  { name: 'ebay', slug: 'ebay', color: 'E53238' },
  { name: 'etsy', slug: 'etsy', color: 'F16521' },
  { name: 'aliexpress', slug: 'aliexpress', color: 'FF4747' },
  { name: 'uber', slug: 'uber', color: '000000' },
  { name: 'ubereats', slug: 'ubereats', color: '06C167' },
  { name: 'doordash', slug: 'doordash', color: 'FF3008' },
  { name: 'airbnb', slug: 'airbnb', color: 'FF5A5F' },
  { name: 'paypal', slug: 'paypal', color: '00457C' },
  { name: 'cashapp', slug: 'cashapp', color: '00D632' },
  { name: 'revolut', slug: 'revolut', color: '000000' },
  { name: 'binance', slug: 'binance', color: 'F0B90B' },
  { name: 'coinbase', slug: 'coinbase', color: '0052FF' },
  { name: 'robinhood', slug: 'robinhood', color: '00C805' },
  { name: 'chase', slug: 'chase', color: '117ACA' },
  { name: 'steam', slug: 'steam', color: '000000' },
  { name: 'twitch', slug: 'twitch', color: '9146FF' },
  { name: 'apple', slug: 'apple', color: '000000' },
  { name: 'microsoft', slug: 'microsoft', color: '5E5E5E' }
];

console.log(`Fetching ${icons.length} official brand icons...`);
let saved = 0;
for (const item of icons) {
  const url = `https://cdn.simpleicons.org/${item.slug}/${item.color}`;
  try {
    const res = await fetch(url);
    if (res.ok) {
      const svg = await res.text();
      fs.writeFileSync(path.join(outDir, `${item.name}.svg`), svg, 'utf-8');
      saved++;
    } else {
      console.warn(`Failed ${item.name}: ${res.status}`);
    }
  } catch (err) {
    console.warn(`Error ${item.name}:`, err.message);
  }
}
console.log(`Saved ${saved}/${icons.length} official icons into public/brand-icons/`);
