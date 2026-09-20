const list = ['thewaltdisneycompany', 'waltdisneyworld', 'disneyparks', 'disney'];
for (const s of list) {
  const r = await fetch(`https://cdn.jsdelivr.net/npm/simple-icons@latest/icons/${s}.svg`);
  console.log(s, '=>', r.status);
  if (r.ok) {
    const fs = await import('fs');
    fs.writeFileSync(`public/brand-icons/disneyplus.svg`, await r.text(), 'utf-8');
    console.log('Saved disneyplus as', s);
    break;
  }
}
