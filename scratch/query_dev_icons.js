const r = await fetch('https://api.github.com/repos/xandemon/developer-icons/git/trees/main?recursive=1');
if (r.ok) {
  const data = await r.json();
  const files = data.tree.map(t => t.path);
  const targets = ['asana', 'airbnb', 'cash', 'revolut', 'venmo', 'binance', 'coinbase', 'fiverr', 'freelancer'];
  for (const t of targets) {
    const matches = files.filter(f => f.toLowerCase().includes(t));
    console.log(t, '=>', matches.slice(0, 5));
  }
} else {
  console.log('GitHub API error:', r.status);
}
