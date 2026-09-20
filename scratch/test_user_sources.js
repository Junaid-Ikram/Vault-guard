const testUrls = [
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/facebook.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/gmail.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/instagram.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/whatsapp.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/spotify.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/netflix.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/youtube.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/github.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/discord.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/telegram.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/x.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/twitter.svg',
  'https://cdn.jsdelivr.net/gh/selfhst/icons/svg/google.svg',
  'https://cdn.jsdelivr.net/gh/xandemon/developer-icons/icons/facebook.svg',
  'https://cdn.jsdelivr.net/gh/xandemon/developer-icons/icons/gmail.svg',
  'https://cdn.jsdelivr.net/gh/xandemon/developer-icons/icons/google.svg'
];

for (const url of testUrls) {
  try {
    const res = await fetch(url);
    console.log(url, '=> Status:', res.status, 'Size:', (await res.arrayBuffer()).byteLength);
  } catch (err) {
    console.error(url, '=> Error:', err.message);
  }
}
