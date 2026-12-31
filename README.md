# violentmonkey-scripts

## Web Test Toolkit

An overlay panel of security checks. **Only use it on systems you have permission to test.**

### Install
Open [dist/webtest.user.js](https://raw.githubusercontent.com/dried-cypress/violentmonkey-scripts/main/dist/webtest.user.js) with Violentmonkey installed. Then, on a site you may test, use the Violentmonkey menu: **Authorise testing on …**. The panel stays hidden everywhere else.

### Checks
Security headers, cookies and storage, JWTs, forms, third parties and SRI, observed API calls, parameters, secrets and source maps, exposed files, CORS, reflected input, TLS/PQC. Buttons marked ⚡ send extra requests and ask first.

### Certificates and PQC
Browsers don't let scripts read certificates or the key exchange. The panel can report them only for Cloudflare-fronted sites (key exchange and TLS version). Otherwise use `tools/tlscheck.sh host`.

### Adding a module
Add a file to `src/modules/`, run `./build.sh`, and bump `@version` in `src/header.js`.

```js
register({ id: 'title', name: 'Page title', category: 'Page', active: false,
  run() { return [finding('info', 'Title', document.title)]; } });
```

`run` may be async and returns findings: `high`, `medium`, `low`, `info` or `ok`. Set `active: true` if it sends test requests.

### Limits
This is a triage aid, not a penetration test. It can't intercept traffic, fuzz properly, or test authorisation and business logic. Findings need manual confirmation.
