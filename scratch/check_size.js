import fs from 'fs';
import path from 'path';

const dir = path.resolve('public/brand-icons');
const files = fs.readdirSync(dir);
let totalBytes = 0;
for (const f of files) {
  totalBytes += fs.statSync(path.join(dir, f)).size;
}
console.log(`Files: ${files.length}, Total size: ${totalBytes} bytes (~${(totalBytes/1024).toFixed(1)} KB)`);
