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
