import fs from 'fs';
import path from 'path';

const remaining = ['venmo', 'bankofamerica', 'wellsfargo', 'disney'];
for (const name of remaining) {
  const url = `https://cdn.jsdelivr.net/npm/simple-icons@latest/icons/${name}.svg`;
  try {
    const res = await fetch(url);
    if (res.ok) {
      const text = await res.text();
      fs.writeFileSync(path.resolve(`public/brand-icons/${name}.svg`), text, 'utf-8');
      console.log('Saved:', name);
    } else {
      console.warn('Failed:', name, res.status);
    }
  } catch (err) {
    console.warn('Error:', name, err.message);
  }
}
