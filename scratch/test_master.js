const testList = ['slack', 'canva', 'linkedin', 'amazon', 'microsoft'];
for (const name of testList) {
  const url = `https://raw.githubusercontent.com/simple-icons/simple-icons/master/icons/${name}.svg`;
  const res = await fetch(url);
  console.log(name, '=>', res.status);
  if (res.ok) {
    const fs = await import('fs');
    fs.writeFileSync(`public/brand-icons/${name}.svg`, await res.text(), 'utf-8');
  }
}
