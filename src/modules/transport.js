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
