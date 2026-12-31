const PATHS = {
  '/.git/HEAD': ['high', /^ref: /],
  '/.git/config': ['high', /\[core\]/],
  '/.env': ['high', /^[A-Z_]+=/m],
  '/.aws/credentials': ['high', /aws_access_key_id/],
  '/.well-known/security.txt': ['info', /contact:/i],
  '/robots.txt': ['info', /user-agent/i],
  '/sitemap.xml': ['info', /<urlset|<sitemapindex/],
  '/server-status': ['high', /Apache Server Status/],
  '/phpinfo.php': ['medium', /phpinfo\(\)/i],
  '/wp-json/': ['info', /"routes"/],
  '/swagger.json': ['medium', /"(swagger|openapi)"/],
  '/swagger-ui/': ['medium', /swagger-ui/i],
  '/openapi.json': ['medium', /"openapi"/],
  '/graphql': ['medium', /"errors"|"data"/],
  '/.well-known/openid-configuration': ['info', /"issuer"/],
  '/actuator/health': ['medium', /"status"/],
  '/backup.zip': ['medium', null],
  '/admin/': ['medium', null],
  '/.DS_Store': ['medium', null],
};

register({ id: 'discovery', name: 'Endpoint discovery', category: 'Active', active: true, async run() {
  const out = [];
  for (const [path, [severity, signature]] of Object.entries(PATHS)) {
    let res;
    try { res = await get(path); } catch { continue; }
    if (!res.ok) continue;
    if (!signature) { out.push(finding(severity, `Found ${path}`, `HTTP ${res.status}`)); continue; }
    if (signature.test(await res.text())) out.push(finding(severity, `Found ${path}`, `HTTP ${res.status}`));
  }
  return out.length ? out : [finding('info', 'None of the common paths checked were found')];
} });

register({ id: 'methods', name: 'HTTP methods', category: 'Active', active: true, run() {
  return new Promise((resolve) => GM_xmlhttpRequest({
    method: 'OPTIONS', url: location.href,
    onerror: () => resolve([finding('info', 'OPTIONS request failed or was blocked')]),
    onload: (r) => {
      const allow = r.responseHeaders.match(/^allow:\s*(.*)$/im)?.[1];
      if (!allow) return resolve([finding('info', 'No Allow header returned by OPTIONS')]);
      const risky = allow.split(',').map((m) => m.trim().toUpperCase()).filter((m) => ['PUT', 'DELETE', 'TRACE', 'CONNECT'].includes(m));
      resolve([finding(risky.length ? 'medium' : 'info', `Allowed methods: ${allow}`, risky.length ? `Confirm these aren't reachable without auth: ${risky.join(', ')}` : '')]);
    },
  }));
} });
