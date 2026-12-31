const modules = [];
const register = (m) => modules.push(m);
const finding = (severity, title, detail = '') => ({ severity, title, detail: String(detail) });
const host = location.hostname;
const getScope = () => GM_getValue('scope', []);

// Resolving relative URLs and reading query strings via an <a> element uses the
// browser's native href parsing, so it keeps working even if a site's own
// script has replaced window.URL/URLSearchParams with a partial polyfill.
const anchor = document.createElement('a');
const absUrl = (href) => { anchor.href = href; return anchor.href; };
const originOf = (href) => { anchor.href = href; return `${anchor.protocol}//${anchor.host}`; };
const parseQuery = (href) => {
  anchor.href = href;
  return anchor.search.replace(/^\?/, '').split('&').filter(Boolean).map((pair) => {
    const [k, v = ''] = pair.split('=');
    const dec = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };
    return [dec(k), dec(v)];
  });
};
const setQueryParam = (href, name, value) => {
  const pairs = parseQuery(href).filter(([k]) => k !== name);
  pairs.push([name, value]);
  const qs = pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  return absUrl(href).split('?')[0].split('#')[0] + (qs ? `?${qs}` : '');
};

const get = (url, opts = {}) => fetch(absUrl(url), { credentials: 'same-origin', cache: 'no-store', ...opts });
const mask = (v) => `${String(v).slice(0, 6)}… (${String(v).length} chars)`;
