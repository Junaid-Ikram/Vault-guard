const fb = await (await fetch('https://cdn.jsdelivr.net/gh/selfhst/icons/svg/facebook.svg')).text();
const gmail = await (await fetch('https://cdn.jsdelivr.net/gh/selfhst/icons/svg/gmail.svg')).text();
const ig = await (await fetch('https://cdn.jsdelivr.net/gh/selfhst/icons/svg/instagram.svg')).text();
console.log('--- FB SVG ---');
console.log(fb);
console.log('--- GMAIL SVG ---');
console.log(gmail);
console.log('--- IG SVG (first 100 chars) ---');
console.log(ig.slice(0, 100));
