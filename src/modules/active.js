register({ id: 'files', name: 'Exposed files', category: 'Active', active: true, async run() {
  const checks = { '/.git/HEAD': /^ref: /, '/.env': /^[A-Z_]+=/m, '/robots.txt': /user-agent/i,
    '/.well-known/security.txt': /contact:/i, '/server-status': /Apache Server Status/, '/swagger.json': /"(swagger|openapi)"/ };
  const out = [];
  for (const [path, signature] of Object.entries(checks)) {
    const res = await get(path);
    if (res.ok && signature.test(await res.text()))
      out.push(finding(/git|env|status/.test(path) ? 'high' : 'info', `Found ${path}`));
  }
  return out;
} });

register({ id: 'cors', name: 'CORS origin reflection', category: 'Active', active: true, run() {
  const origin = 'https://cors-test.invalid';
  return new Promise((resolve, reject) => GM_xmlhttpRequest({
    method: 'GET', url: location.href, headers: { Origin: origin }, onerror: () => reject(new Error('request failed')),
    onload: (r) => {
      const h = (name) => r.responseHeaders.match(new RegExp(`^${name}:\\s*(.*)$`, 'im'))?.[1].trim();
      const allow = h('access-control-allow-origin');
      const creds = h('access-control-allow-credentials') === 'true';
      resolve([allow === origin ? finding(creds ? 'high' : 'medium', 'Arbitrary origin reflected', `credentials: ${creds}`)
        : finding('info', 'Test origin not reflected', `${allow || 'no ACAO header'}\nConfirm with curl; test API endpoints too.`)]);
    },
  }));
} });

register({ id: 'reflect', name: 'Reflected input', category: 'Active', active: true, async run() {
  const params = [...new URL(location.href).searchParams.keys()];
  if (!params.length) return [finding('info', 'No query parameters on this URL')];
  const out = [];
  for (const name of params) {
    const url = new URL(location.href);
    url.searchParams.set(name, 'zq7"\'<zq7>');
    const body = await (await get(url)).text();
    if (body.includes('zq7"\'<zq7>')) out.push(finding('medium', `${name}: reflected unencoded`, 'Check the context manually for XSS.'));
    else if (body.includes('zq7')) out.push(finding('info', `${name}: reflected, encoded or filtered`));
  }
  return out;
} });
