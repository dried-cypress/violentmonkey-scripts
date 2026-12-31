const modules = [];
const register = (m) => modules.push(m);
const finding = (severity, title, detail = '') => ({ severity, title, detail: String(detail) });
const host = location.hostname;
const getScope = () => GM_getValue('scope', []);
const get = (url, opts = {}) => fetch(new URL(url, location.href).href, { credentials: 'same-origin', cache: 'no-store', ...opts });
const mask = (v) => `${String(v).slice(0, 6)}… (${String(v).length} chars)`;
