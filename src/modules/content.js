register({ id: 'forms', name: 'Forms & inputs', category: 'Page', run() {
  return [...document.forms].map((f, i) => {
    const fields = [...f.elements];
    const issues = [];
    if (f.action.startsWith('http:')) issues.push('submits over HTTP');
    if (f.method === 'post' && !fields.some((x) => /csrf|xsrf|token/i.test(x.name))) issues.push('no visible CSRF token (check headers/SameSite)');
    if (f.method === 'get' && fields.some((x) => x.type === 'password')) issues.push('password sent in URL');
    const hidden = fields.filter((x) => x.type === 'hidden').map((x) => x.name);
    return finding(issues.length ? 'medium' : 'info', `Form ${i + 1}: ${f.method.toUpperCase()} ${f.action}`,
      [...issues, `hidden: ${hidden.join(', ') || 'none'}`].join('\n'));
  });
} });

register({ id: 'thirdparty', name: 'Third parties & SRI', category: 'Page', run() {
  return [...document.querySelectorAll('script[src], link[rel=stylesheet][href], iframe[src]')]
    .map((n) => [n, new URL(n.src || n.href, location.href)])
    .filter(([, u]) => u.origin !== location.origin)
    .map(([n, u]) => finding(n.tagName !== 'IFRAME' && !n.integrity ? 'low' : 'info',
      `${n.tagName.toLowerCase()}${n.integrity ? ' (SRI)' : ''}`, u.origin + u.pathname));
} });

register({ id: 'endpoints', name: 'Observed requests', category: 'Recon', run() {
  const seen = performance.getEntriesByType('resource').filter((e) => ['fetch', 'xmlhttprequest'].includes(e.initiatorType));
  return [...new Set(seen.map((e) => e.name.split('?')[0]))].map((u) => finding('info', 'API call', u));
} });

register({ id: 'params', name: 'Interesting parameters', category: 'Recon', run() {
  const urls = [location.href, ...[...document.links].map((a) => a.href)];
  const names = new Set(urls.flatMap((u) => [...new URL(u).searchParams.keys()]));
  return [...names].map((n) => finding(/url|redirect|next|return|file|path|id$/i.test(n) ? 'low' : 'info',
    `Parameter: ${n}`, /url|redirect|next|return/i.test(n) ? 'Test for open redirect / SSRF' : /file|path/i.test(n) ? 'Test for path traversal' : /id$/i.test(n) ? 'Test for IDOR' : ''));
} });

register({ id: 'leaks', name: 'Secrets & source maps', category: 'Recon', active: true, async run() {
  const urls = [...document.scripts].map((s) => s.src).filter((s) => s.startsWith(location.origin + '/')).slice(0, 30);
  const sources = [['inline', [...document.scripts].map((s) => s.textContent).join('\n')]];
  for (const u of urls) sources.push([u, await (await get(u)).text()]);
  const patterns = { 'AWS access key': /AKIA[0-9A-Z]{16}/, 'Private key': /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    'Google API key': /AIza[\w-]{35}/, 'Slack token': /xox[baprs]-[\w-]{10,}/, 'GitHub token': /gh[pousr]_\w{36}/,
    'Source map': /\/\/# sourceMappingURL=(?!data:)\S+/, 'Private IP': /\b(10\.\d+|192\.168)\.\d+\.\d+\b/ };
  return sources.flatMap(([u, text]) => Object.entries(patterns).filter(([, re]) => re.test(text))
    .map(([name, re]) => finding(/map|IP|Google/.test(name) ? 'low' : 'high', name, `${u}\n${mask(text.match(re)[0])}`)));
} });
