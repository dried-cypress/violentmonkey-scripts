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
