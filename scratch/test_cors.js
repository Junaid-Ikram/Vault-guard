const res = await fetch('https://www.google.com/s2/favicons?domain=instagram.com&sz=128');
console.log('Access-Control-Allow-Origin:', res.headers.get('access-control-allow-origin'));
