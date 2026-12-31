const DB_ERRORS = [
  [/SQL syntax.*MySQL|mysqli_|Warning.*mysql_/i, 'MySQL'],
  [/PostgreSQL.*ERROR|pg_query\(\)|org\.postgresql/i, 'PostgreSQL'],
  [/SQLite\/JDBCDriver|SQLITE_ERROR|sqlite3\.OperationalError/i, 'SQLite'],
  [/Unclosed quotation mark|Microsoft OLE DB Provider|System\.Data\.SqlClient/i, 'MSSQL'],
  [/ORA-\d{5}/, 'Oracle'],
];

register({ id: 'sqli', name: 'Error-based SQLi probe', category: 'Active', active: true, async run() {
  const params = parseQuery(location.href).filter(([k]) => !/^(utm_|fbclid)/i.test(k));
  if (!params.length) return [finding('info', 'No query parameters on this URL')];
  const out = [];
  for (const [name, value] of params) {
    const baseline = await (await get(location.href)).text();
    for (const payload of [`${value}'`, `${value}''`]) {
      const body = await (await get(setQueryParam(location.href, name, payload))).text();
      const match = DB_ERRORS.find(([re]) => re.test(body) && !re.test(baseline));
      if (match) { out.push(finding('high', `${name}: likely SQL injection (${match[1]})`, `payload: ${payload}`)); break; }
    }
  }
  return out.length ? out : [finding('info', 'No error-based SQLi signatures found', 'Blind/time-based injection needs a dedicated tool (e.g. sqlmap).')];
} });

register({ id: 'traversal', name: 'Path traversal probe', category: 'Active', active: true, async run() {
  const params = parseQuery(location.href).filter(([k]) => /file|path|page|doc|template|include|dir/i.test(k));
  if (!params.length) return [finding('info', 'No file/path-like parameters on this URL')];
  const out = [];
  for (const [name] of params) {
    for (const payload of ['../../../../../../etc/passwd', '..%2f..%2f..%2f..%2fetc%2fpasswd']) {
      const body = await (await get(setQueryParam(location.href, name, payload))).text();
      if (/root:.*:0:0:/.test(body)) { out.push(finding('high', `${name}: path traversal`, `payload: ${payload}`)); break; }
    }
  }
  return out.length ? out : [finding('info', 'No traversal signature found on these parameters')];
} });
