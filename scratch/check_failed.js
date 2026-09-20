const failed = ['slack', 'canva', 'linkedin', 'amazon', 'microsoft'];
for (const s of failed) {
  const r = await fetch(`https://cdn.simpleicons.org/${s}`);
  console.log(s, '=>', r.status);
}
