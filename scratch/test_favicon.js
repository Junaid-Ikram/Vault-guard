const urls = [
  'https://www.google.com/s2/favicons?domain=mail.google.com&sz=128',
  'https://www.google.com/s2/favicons?domain=gmail.com&sz=128',
  'https://www.google.com/s2/favicons?domain=facebook.com&sz=128'
];

for (const url of urls) {
  try {
    const res = await fetch(url);
    console.log(url, '=> Status:', res.status, 'Bytes:', (await res.arrayBuffer()).byteLength);
  } catch (err) {
    console.error(url, '=> Error:', err.message);
  }
}
