register({ id: 'storage', name: 'Cookies & storage', category: 'Session', run() {
  const items = document.cookie.split('; ').filter(Boolean).map((c) => ['cookie', c.split('=')[0], c.slice(c.indexOf('=') + 1)]);
  for (const [label, store] of [['localStorage', localStorage], ['sessionStorage', sessionStorage]])
    for (const key of Object.keys(store)) items.push([label, key, store.getItem(key)]);
  return items.map(([where, key, value]) => finding(
    /sess|token|auth|jwt|secret|key/i.test(key) || /^eyJ/.test(value) ? 'medium' : 'info',
    `${where}: ${key} (script-readable)`, mask(value)));
} });

register({ id: 'jwt', name: 'JWT inspector', category: 'Session', run() {
  const text = [document.cookie, ...Object.values(localStorage), ...Object.values(sessionStorage)].join(' ');
  const decode = (p) => JSON.parse(atob(p.replace(/-/g, '+').replace(/_/g, '/')));
  return [...new Set(text.match(/eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*/g) || [])].flatMap((t) => {
    const [head, body] = t.split('.').slice(0, 2).map(decode);
    const claims = `alg=${head.alg}\nclaims: ${Object.keys(body).join(', ')}`;
    if (String(head.alg).toLowerCase() === 'none') return [finding('high', 'Unsigned JWT (alg none)', claims)];
    if (!body.exp) return [finding('medium', 'JWT has no expiry', claims)];
    const hours = (body.exp - (body.iat || Date.now() / 1000)) / 3600;
    return [finding(hours > 24 ? 'low' : 'info', `JWT lifetime about ${hours.toFixed(1)}h`, claims)];
  });
} });
