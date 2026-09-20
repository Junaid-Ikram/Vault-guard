import fs from 'fs';
import path from 'path';

const dir = path.resolve('public/brand-icons');
const files = fs.readdirSync(dir).filter(f => f.endsWith('.svg'));

const svgs = {};

for (const f of files) {
  const name = f.replace('.svg', '');
  let content = fs.readFileSync(path.join(dir, f), 'utf-8').trim();

  // Ensure svg has width="100%" height="100%" and preserves viewBox
  content = content
    .replace(/<svg([^>]*)>/i, (match, attrs) => {
      let cleanAttrs = attrs
        .replace(/\s+(width|height)=["'][^"']*["']/gi, '')
        .trim();
      return `<svg ${cleanAttrs} width="100%" height="100%">`;
    });

  svgs[name] = content;
}

const code = `/**
 * VaultGuard — Official Brand SVGs (brand-svgs-data.js)
 * 
 * Auto-generated from official upstream sources:
 * - selfh.st/icons (https://selfh.st/icons/)
 * - developer-icons (https://xandemon.github.io/developer-icons/)
 * 
 * 100% authentic vector SVGs in full official colors.
 */

export const OFFICIAL_BRAND_SVGS = ${JSON.stringify(svgs, null, 2)};
`;

fs.writeFileSync(path.resolve('src/components/brand-svgs-data.js'), code, 'utf-8');
console.log(`Generated src/components/brand-svgs-data.js with ${Object.keys(svgs).length} official SVGs.`);
