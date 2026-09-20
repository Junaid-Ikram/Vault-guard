import { KNOWN_APP_PACKAGES } from '../src/services/autofill.js';
import { getBundledIconKey, getAppLogoHtml } from '../src/components/brand-logos.js';

let count = 0;
for (const app of KNOWN_APP_PACKAGES) {
  const key = getBundledIconKey(app);
  const html = getAppLogoHtml(app, 34);
  const isInlinedSvg = html.includes('<svg');
  if (key && isInlinedSvg) {
    count++;
    console.log(`✅ [${app.name.padEnd(16)}] inlined SVG: ${key}`);
  } else {
    console.log(`⚠️ [${app.name.padEnd(16)}] fallback: key=${key}, svg=${isInlinedSvg}`);
  }
}
console.log(`\nTOTAL: ${KNOWN_APP_PACKAGES.length}, INLINED OFFICIAL SVGS: ${count}`);
