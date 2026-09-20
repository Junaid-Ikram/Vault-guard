const res1 = await fetch('https://cdn.simpleicons.org/facebook');
console.log('SimpleIcons CORS:', res1.headers.get('access-control-allow-origin'));
