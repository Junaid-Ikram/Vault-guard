const testList = ['slack', 'canva', 'linkedin', 'amazon', 'microsoft'];
for (const name of testList) {
  const url = `https://raw.githubusercontent.com/simple-icons/simple-icons/develop/icons/${name}.svg`;
  const res = await fetch(url);
  console.log(name, '=>', res.status);
}
