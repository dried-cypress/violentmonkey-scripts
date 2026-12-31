// ==UserScript==
// @name         Web Test Toolkit
// @namespace    dried-cypress
// @version      0.1.1
// @description  Modular security checks for sites you are authorised to test
// @match        *://*/*
// @noframes
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_registerMenuCommand
// @grant        GM_xmlhttpRequest
// ==/UserScript==
(() => {
'use strict';
const modules = [];
const register = (m) => modules.push(m);
const finding = (severity, title, detail = '') => ({ severity, title, detail: String(detail) });
const host = location.hostname;
const getScope = () => GM_getValue('scope', []);
const get = (url, opts = {}) => fetch(new URL(url, location.href).href, { credentials: 'same-origin', cache: 'no-store', ...opts });
const mask = (v) => `${String(v).slice(0, 6)}… (${String(v).length} chars)`;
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
register({ id: 'headers', name: 'Security headers', category: 'Configuration', async run() {
  const h = (await get(location.href)).headers;
  const out = [];
  const need = (name, severity) => h.get(name)
    ? out.push(finding('ok', name, h.get(name))) : out.push(finding(severity, `Missing ${name}`));
  need('content-security-policy', 'medium');
  if (location.protocol === 'https:') need('strict-transport-security', 'medium');
  else out.push(finding('high', 'Page served over plain HTTP'));
  need('x-content-type-options', 'low');
  need('referrer-policy', 'low');
  need('permissions-policy', 'info');
  const csp = h.get('content-security-policy') || '';
  if (!h.get('x-frame-options') && !csp.includes('frame-ancestors')) out.push(finding('medium', 'No clickjacking protection'));
  for (const weak of ["'unsafe-inline'", "'unsafe-eval'"]) if (csp.includes(weak)) out.push(finding('low', `CSP contains ${weak}`));
  for (const n of ['server', 'x-powered-by', 'x-aspnet-version']) if (h.get(n)) out.push(finding('info', `Discloses ${n}`, h.get(n)));
  return out;
} });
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
register({ id: 'transport', name: 'TLS & PQC', category: 'Transport', active: true, async run() {
  const nav = performance.getEntriesByType('navigation')[0];
  const out = [finding('info', 'HTTP protocol', nav?.nextHopProtocol || 'unknown')];
  const res = await get('/cdn-cgi/trace');
  const text = res.ok ? await res.text() : '';
  const kex = text.match(/^kex=(.*)$/m)?.[1];
  if (kex) {
    out.push(finding(/MLKEM|Kyber/i.test(kex) ? 'ok' : 'low', `Key exchange: ${kex}`, 'As negotiated between this browser and Cloudflare. Says nothing about the origin server.'));
    out.push(finding('info', 'TLS version', text.match(/^tls=(.*)$/m)?.[1]));
  } else out.push(finding('info', 'PQC cannot be checked from the browser here', `Run: tools/tlscheck.sh ${host}`));
  return out;
} });
// Page data is untrusted, so the panel is built with textContent only.
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};
const results = {};
function start() {
  const root = el('div');
  const shadow = root.attachShadow({ mode: 'closed' });
  const out = el('div', { className: 'out' });
  const panel = el('div', { className: 'panel', hidden: true });
  const show = (m, list) => {
    out.replaceChildren(el('h4', { textContent: m.name }), ...list.map((f) =>
      el('div', { className: `f ${f.severity}` },
        el('b', { textContent: `[${f.severity}] ${f.title}` }), el('pre', { textContent: f.detail }))));
  };
  const run = async (m) => {
    out.textContent = `Running ${m.name}…`;
    let list;
    try { list = await m.run(); } catch (e) { list = [finding('error', 'Module failed', e.message)]; }
    results[m.id] = list;
    show(m, list.length ? list : [finding('info', 'Nothing found')]);
  };
  for (const category of [...new Set(modules.map((m) => m.category))]) {
    panel.append(el('h3', { textContent: category }));
    for (const m of modules.filter((x) => x.category === category)) {
      panel.append(el('button', {
        textContent: m.active ? `${m.name} ⚡` : m.name,
        title: m.active ? 'Sends extra requests' : 'Passive or read-only',
        onclick: () => (!m.active || confirm(`${m.name} sends test requests to ${host}. Continue?`)) && run(m),
      }));
    }
  }
  const exportBtn = el('button', { textContent: 'Export report (JSON)', onclick: () => {
    const report = { url: location.origin + location.pathname, time: new Date().toISOString(), results };
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    el('a', { href: url, download: `webtest-${host}-${Date.now()}.json` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } });
  panel.append(el('hr'), exportBtn, out);
  const toggle = el('button', { className: 'toggle', textContent: '🛡 Tests', onclick: () => { panel.hidden = !panel.hidden; } });
  const style = el('style', { textContent: `
    :host{all:initial} *{box-sizing:border-box;font:12px system-ui,sans-serif}
    .toggle{position:fixed;right:16px;bottom:16px;z-index:2147483647;padding:10px 16px;border-radius:20px}
    .panel{position:fixed;right:16px;bottom:64px;z-index:2147483647;width:380px;max-height:75vh;overflow:auto;padding:12px;background:#111827;color:#e5e7eb;border-radius:12px;box-shadow:0 8px 30px #0008}
    .panel[hidden]{display:none} button{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:6px 10px;margin:2px;cursor:pointer}
    h3,h4{margin:8px 0 4px;font-weight:700} b{font-weight:700} pre{margin:2px 0;white-space:pre-wrap;word-break:break-all}
    .f{border-left:3px solid #6b7280;padding-left:8px;margin:6px 0} .high{border-color:#ef4444} .medium{border-color:#f59e0b} .low{border-color:#eab308} .ok{border-color:#22c55e}` });
  shadow.append(style, panel, toggle);
  document.documentElement.append(root);
}
GM_registerMenuCommand(getScope().includes(host) ? `Remove ${host} from scope` : `Authorise testing on ${host}`, () => {
  const scope = getScope();
  const next = scope.includes(host) ? scope.filter((h) => h !== host)
    : confirm(`Do you have permission to test ${host}?`) ? [...scope, host] : scope;
  GM_setValue('scope', next);
  location.reload();
});
if (getScope().includes(host)) start();
})();
